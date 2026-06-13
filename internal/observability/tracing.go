package observability

import (
	"context"
	"fmt"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/exporters/stdout/stdouttrace"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

// TracingConfig selects how spans are exported.
type TracingConfig struct {
	// Exporter is one of "none", "stdout", or "otlp". Anything else is rejected.
	Exporter string
	// Endpoint is the OTLP/HTTP collector address (host:port) when Exporter=="otlp".
	Endpoint string
	// ServiceName labels the traces in the backend.
	ServiceName string
}

// InitTracer configures a global OpenTelemetry tracer provider and returns a
// Tracer plus a shutdown function that flushes pending spans. When tracing is
// disabled ("none"), it returns a no-op tracer and a no-op shutdown so callers
// never need to special-case the disabled path.
func InitTracer(ctx context.Context, cfg TracingConfig) (trace.Tracer, func(context.Context) error, error) {
	if cfg.ServiceName == "" {
		cfg.ServiceName = "dns-resolver"
	}

	if cfg.Exporter == "" || cfg.Exporter == "none" {
		return noop.NewTracerProvider().Tracer(cfg.ServiceName),
			func(context.Context) error { return nil }, nil
	}

	var exporter sdktrace.SpanExporter
	var err error
	switch cfg.Exporter {
	case "stdout":
		exporter, err = stdouttrace.New(stdouttrace.WithPrettyPrint())
	case "otlp":
		// Insecure is acceptable for a local collector in docker-compose; a real
		// deployment would terminate TLS at the collector or a sidecar.
		exporter, err = otlptracehttp.New(ctx,
			otlptracehttp.WithEndpoint(cfg.Endpoint),
			otlptracehttp.WithInsecure(),
		)
	default:
		return nil, nil, fmt.Errorf("observability: unknown trace exporter %q", cfg.Exporter)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("observability: init trace exporter: %w", err)
	}

	// Merge the SDK's default resource (which carries its own schema URL) with a
	// *schemaless* resource holding our service name. Using NewSchemaless here
	// avoids a "conflicting Schema URL" error when the semconv version we import
	// differs from the one the SDK's default resource was built with.
	res, err := resource.Merge(resource.Default(), resource.NewSchemaless(
		semconv.ServiceName(cfg.ServiceName),
	))
	if err != nil {
		return nil, nil, fmt.Errorf("observability: build resource: %w", err)
	}

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(res),
	)
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{}, propagation.Baggage{},
	))

	return tp.Tracer(cfg.ServiceName), tp.Shutdown, nil
}
