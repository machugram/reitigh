// Package observability is the instrumentation seam of the resolver. Every
// interesting moment in a query's life — arrival, cache lookup, each upstream
// exchange, and final completion — flows through an Observer, which fans the
// event out to three backends:
//
//   - Prometheus metrics (counters, histograms, gauges) for dashboards & alerts
//   - structured logs (log/slog) for after-the-fact debugging
//   - OpenTelemetry spans for distributed traces of a single resolution
//
// Keeping all three behind one type means the resolver has exactly one
// dependency to reason about, and adding a new signal later touches one file.
package observability

import "github.com/prometheus/client_golang/prometheus"

// Metrics holds every Prometheus collector the resolver exports. Construct it
// with NewMetrics, which registers the collectors on a registry of your choice.
type Metrics struct {
	QueriesTotal    *prometheus.CounterVec   // by protocol, qtype
	ResponsesTotal  *prometheus.CounterVec   // by rcode
	ResolveDuration *prometheus.HistogramVec // end-to-end latency, by source (cache/recursive)
	CacheLookups    *prometheus.CounterVec   // by result (hit/miss)
	UpstreamQueries *prometheus.CounterVec   // by outcome (ok/timeout/error)
	UpstreamRTT     prometheus.Histogram     // per-exchange round-trip time
	InFlight        prometheus.Gauge         // queries currently being resolved

	// Cache gauges are sampled from the cache on scrape via SetCacheStats.
	CacheEntries prometheus.Gauge
	CacheHitRate prometheus.Gauge
}

// NewMetrics creates and registers all collectors on reg. Passing a dedicated
// registry (rather than the global default) keeps tests isolated and lets the
// caller decide what else shares the endpoint.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		QueriesTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "dns", Subsystem: "resolver", Name: "queries_total",
			Help: "Total DNS queries received, by transport protocol and query type.",
		}, []string{"protocol", "qtype"}),

		ResponsesTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "dns", Subsystem: "resolver", Name: "responses_total",
			Help: "Total DNS responses sent, by response code.",
		}, []string{"rcode"}),

		ResolveDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "dns", Subsystem: "resolver", Name: "resolve_duration_seconds",
			Help: "End-to-end time to resolve a query, labelled by answer source.",
			// Buckets span a cache hit (tens of microseconds) to a deep recursion
			// over the network (hundreds of milliseconds).
			Buckets: []float64{
				0.0001, 0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5,
			},
		}, []string{"source"}),

		CacheLookups: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "dns", Subsystem: "cache", Name: "lookups_total",
			Help: "Cache lookups, by result.",
		}, []string{"result"}),

		UpstreamQueries: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "dns", Subsystem: "upstream", Name: "queries_total",
			Help: "Queries sent to upstream/authoritative servers, by outcome.",
		}, []string{"outcome"}),

		UpstreamRTT: prometheus.NewHistogram(prometheus.HistogramOpts{
			Namespace: "dns", Subsystem: "upstream", Name: "rtt_seconds",
			Help:    "Round-trip time of a single upstream exchange.",
			Buckets: prometheus.DefBuckets,
		}),

		InFlight: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "dns", Subsystem: "resolver", Name: "inflight_queries",
			Help: "Number of queries currently being resolved.",
		}),

		CacheEntries: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "dns", Subsystem: "cache", Name: "entries",
			Help: "Current number of entries held in the cache.",
		}),

		CacheHitRate: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "dns", Subsystem: "cache", Name: "hit_ratio",
			Help: "Cache hit ratio over the process lifetime (0..1).",
		}),
	}

	reg.MustRegister(
		m.QueriesTotal, m.ResponsesTotal, m.ResolveDuration, m.CacheLookups,
		m.UpstreamQueries, m.UpstreamRTT, m.InFlight, m.CacheEntries, m.CacheHitRate,
	)
	return m
}
