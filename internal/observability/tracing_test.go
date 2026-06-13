package observability

import (
	"context"
	"testing"
)

// TestInitTracer exercises every exporter path. The "stdout" and "otlp" cases
// matter because they actually build the OTel resource — the step that once
// failed at runtime with a conflicting-schema-URL error that -trace=none hides.
func TestInitTracer(t *testing.T) {
	cases := []struct {
		name    string
		cfg     TracingConfig
		wantErr bool
	}{
		{"none", TracingConfig{Exporter: "none"}, false},
		{"empty defaults to none", TracingConfig{}, false},
		{"stdout builds a real resource", TracingConfig{Exporter: "stdout"}, false},
		{"otlp builds a real resource", TracingConfig{Exporter: "otlp", Endpoint: "localhost:4318"}, false},
		{"unknown exporter", TracingConfig{Exporter: "bogus"}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tracer, shutdown, err := InitTracer(context.Background(), tc.cfg)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected an error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("InitTracer: %v", err)
			}
			if tracer == nil || shutdown == nil {
				t.Fatal("tracer and shutdown must be non-nil")
			}
			// A span should be creatable without panicking.
			_, span := tracer.Start(context.Background(), "test")
			span.End()
			if err := shutdown(context.Background()); err != nil {
				t.Errorf("shutdown: %v", err)
			}
		})
	}
}
