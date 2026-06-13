package observability

import (
	"context"
	"log/slog"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/rexfordmachu/dns-resolver/internal/dns"
)

// Hooks is an optional set of user-supplied callbacks. They fire alongside the
// built-in metrics/log/trace instrumentation, giving an embedder a place to
// bolt on custom behaviour (audit logs, sampling, rate-limit feedback, a SIEM
// feed) without modifying the resolver. Any nil callback is skipped.
type Hooks struct {
	OnQueryStart    func(ctx context.Context, q dns.Question, protocol string)
	OnCacheLookup   func(ctx context.Context, q dns.Question, hit bool)
	OnUpstream      func(ctx context.Context, server string, q dns.Question, rtt time.Duration, err error)
	OnQueryComplete func(ctx context.Context, q dns.Question, rcode dns.RCode, d time.Duration, source string, err error)
}

// Observer is the single instrumentation handle threaded through the resolver
// and server. It is safe for concurrent use.
type Observer struct {
	metrics *Metrics
	logger  *slog.Logger
	tracer  trace.Tracer
	hooks   Hooks
}

// NewObserver wires the three backends together. A nil logger falls back to the
// slog default; a nil tracer disables span creation.
func NewObserver(m *Metrics, logger *slog.Logger, tracer trace.Tracer, hooks Hooks) *Observer {
	if logger == nil {
		logger = slog.Default()
	}
	return &Observer{metrics: m, logger: logger, tracer: tracer, hooks: hooks}
}

// Logger exposes the structured logger for components that want to log directly.
func (o *Observer) Logger() *slog.Logger { return o.logger }

// QuerySpan tracks one in-flight client query across its whole lifetime.
type QuerySpan struct {
	obs   *Observer
	span  trace.Span
	start time.Time
	q     dns.Question
}

// StartQuery opens a new root span for a client query, increments the in-flight
// gauge, and returns a QuerySpan whose End method must be called exactly once.
func (o *Observer) StartQuery(ctx context.Context, q dns.Question, protocol string) (context.Context, *QuerySpan) {
	if o.metrics != nil {
		o.metrics.QueriesTotal.WithLabelValues(protocol, q.Type.String()).Inc()
		o.metrics.InFlight.Inc()
	}
	if o.tracer != nil {
		ctx, _ = o.tracer.Start(ctx, "dns.query",
			trace.WithAttributes(
				attribute.String("dns.name", q.Name),
				attribute.String("dns.qtype", q.Type.String()),
				attribute.String("net.protocol", protocol),
			))
	}
	span := trace.SpanFromContext(ctx)

	o.logger.LogAttrs(ctx, slog.LevelInfo, "query received",
		slog.String("name", q.Name),
		slog.String("qtype", q.Type.String()),
		slog.String("protocol", protocol),
	)
	if o.hooks.OnQueryStart != nil {
		o.hooks.OnQueryStart(ctx, q, protocol)
	}
	return ctx, &QuerySpan{obs: o, span: span, start: time.Now(), q: q}
}

// End records the outcome of the query: latency histogram, response counter,
// in-flight decrement, span status, a summary log line, and the completion hook.
// source is "cache" or "recursive".
func (qs *QuerySpan) End(ctx context.Context, rcode dns.RCode, source string, err error) {
	d := time.Since(qs.start)
	o := qs.obs
	if o.metrics != nil {
		o.metrics.InFlight.Dec()
		o.metrics.ResponsesTotal.WithLabelValues(rcode.String()).Inc()
		o.metrics.ResolveDuration.WithLabelValues(source).Observe(d.Seconds())
	}
	if qs.span != nil {
		qs.span.SetAttributes(
			attribute.String("dns.rcode", rcode.String()),
			attribute.String("dns.answer_source", source),
			attribute.Float64("dns.duration_ms", float64(d.Microseconds())/1000),
		)
		if err != nil {
			qs.span.RecordError(err)
			qs.span.SetStatus(codes.Error, err.Error())
		}
		qs.span.End()
	}

	level := slog.LevelInfo
	if err != nil {
		level = slog.LevelError
	}
	o.logger.LogAttrs(ctx, level, "query complete",
		slog.String("name", qs.q.Name),
		slog.String("qtype", qs.q.Type.String()),
		slog.String("rcode", rcode.String()),
		slog.String("source", source),
		slog.Duration("duration", d),
		errAttr(err),
	)
	if o.hooks.OnQueryComplete != nil {
		o.hooks.OnQueryComplete(ctx, qs.q, rcode, d, source, err)
	}
}

// CacheLookup records the result of consulting the cache.
func (o *Observer) CacheLookup(ctx context.Context, q dns.Question, hit bool) {
	result := "miss"
	if hit {
		result = "hit"
	}
	if o.metrics != nil {
		o.metrics.CacheLookups.WithLabelValues(result).Inc()
	}
	if span := trace.SpanFromContext(ctx); span.IsRecording() {
		span.AddEvent("cache." + result)
	}
	o.logger.LogAttrs(ctx, slog.LevelDebug, "cache lookup",
		slog.String("name", q.Name), slog.String("qtype", q.Type.String()), slog.Bool("hit", hit))
	if o.hooks.OnCacheLookup != nil {
		o.hooks.OnCacheLookup(ctx, q, hit)
	}
}

// ExchangeSpan tracks a single query/response exchange with one upstream server.
type ExchangeSpan struct {
	obs    *Observer
	span   trace.Span
	start  time.Time
	server string
	q      dns.Question
}

// StartExchange opens a child span for one upstream exchange.
func (o *Observer) StartExchange(ctx context.Context, server string, q dns.Question) (context.Context, *ExchangeSpan) {
	if o.tracer != nil {
		ctx, _ = o.tracer.Start(ctx, "dns.upstream_exchange",
			trace.WithAttributes(
				attribute.String("dns.server", server),
				attribute.String("dns.name", q.Name),
				attribute.String("dns.qtype", q.Type.String()),
			))
	}
	return ctx, &ExchangeSpan{
		obs: o, span: trace.SpanFromContext(ctx), start: time.Now(), server: server, q: q,
	}
}

// End records the round-trip time and outcome of an upstream exchange.
func (es *ExchangeSpan) End(ctx context.Context, bytes int, err error) {
	rtt := time.Since(es.start)
	o := es.obs
	outcome := "ok"
	switch {
	case err != nil && ctx.Err() != nil:
		outcome = "timeout"
	case err != nil:
		outcome = "error"
	}
	if o.metrics != nil {
		o.metrics.UpstreamQueries.WithLabelValues(outcome).Inc()
		o.metrics.UpstreamRTT.Observe(rtt.Seconds())
	}
	if es.span != nil {
		es.span.SetAttributes(
			attribute.Int("dns.response_bytes", bytes),
			attribute.Float64("dns.rtt_ms", float64(rtt.Microseconds())/1000),
		)
		if err != nil {
			es.span.RecordError(err)
			es.span.SetStatus(codes.Error, err.Error())
		}
		es.span.End()
	}
	o.logger.LogAttrs(ctx, slog.LevelDebug, "upstream exchange",
		slog.String("server", es.server),
		slog.String("name", es.q.Name),
		slog.String("outcome", outcome),
		slog.Duration("rtt", rtt),
		errAttr(err),
	)
	if o.hooks.OnUpstream != nil {
		o.hooks.OnUpstream(ctx, es.server, es.q, rtt, err)
	}
}

// UpdateCacheGauges refreshes the cache size and hit-ratio gauges. The server
// calls this on a ticker so the values stay current without the cache needing a
// dependency on this package.
func (o *Observer) UpdateCacheGauges(entries int, hitRatio float64) {
	if o.metrics == nil {
		return
	}
	o.metrics.CacheEntries.Set(float64(entries))
	o.metrics.CacheHitRate.Set(hitRatio)
}

func errAttr(err error) slog.Attr {
	if err == nil {
		return slog.Attr{}
	}
	return slog.String("error", err.Error())
}
