package server

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/rexfordmachu/dns-resolver/internal/cache"
	"github.com/rexfordmachu/dns-resolver/internal/dns"
	"github.com/rexfordmachu/dns-resolver/internal/observability"
	"github.com/rexfordmachu/dns-resolver/internal/resolver"
)

// mockUpstream is a fake recursive resolver the server forwards to.
func mockUpstream(t *testing.T) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	t.Cleanup(func() { pc.Close() })

	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q, err := dns.Unpack(buf[:n])
			if err != nil {
				continue
			}
			resp := &dns.Message{
				Header:    dns.Header{ID: q.Header.ID, Response: true, RecursionAvailable: true},
				Questions: q.Questions,
				Answers: []dns.ResourceRecord{{
					Name: q.Questions[0].Name, Type: dns.TypeA, Class: dns.ClassIN,
					TTL: 120, Data: netip.MustParseAddr("203.0.113.42"),
				}},
			}
			wire, _ := resp.Pack()
			_, _ = pc.WriteTo(wire, from)
		}
	}()

	ap := pc.LocalAddr().(*net.UDPAddr)
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(ap.Port))
}

// freePort returns an available localhost address for the server to bind.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freeAddr: %v", err)
	}
	addr := l.LocalAddr().String()
	l.Close()
	return addr
}

func TestServerEndToEndUDP(t *testing.T) {
	upstream := mockUpstream(t)

	reg := prometheus.NewRegistry()
	metrics := observability.NewMetrics(reg)
	obs := observability.NewObserver(metrics, observability.NewLogger(discard{}, observability.LogConfig{Level: "error"}), nil, observability.Hooks{})

	c := cache.New(100)
	res := resolver.New(resolver.Config{
		Mode:            resolver.ModeForward,
		Forwarders:      []netip.AddrPort{upstream},
		ExchangeTimeout: time.Second,
	}, c, obs)

	dnsAddr := freeAddr(t)
	metricsAddr := freeAddr(t)
	srv := New(Config{DNSAddr: dnsAddr, MetricsAddr: metricsAddr, QueryTimeout: 2 * time.Second}, res, c, obs, reg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Run(ctx) }()
	waitForUDP(t, dnsAddr)

	// Send a real DNS query over UDP and check the response.
	resp := queryUDP(t, dnsAddr, "example.test.", dns.TypeA)
	if resp.Header.RCode != dns.RCodeNoError {
		t.Fatalf("rcode = %s", resp.Header.RCode)
	}
	if len(resp.Answers) != 1 || resp.Answers[0].Data.(netip.Addr).String() != "203.0.113.42" {
		t.Fatalf("unexpected answer: %+v", resp.Answers)
	}
	if !resp.Header.RecursionAvailable || !resp.Header.Response {
		t.Errorf("flags wrong: %+v", resp.Header)
	}

	// A second query should be served from cache.
	_ = queryUDP(t, dnsAddr, "example.test.", dns.TypeA)

	// The /metrics endpoint should reflect the traffic.
	body := scrape(t, metricsAddr)
	if !strings.Contains(body, "dns_resolver_queries_total") {
		t.Errorf("metrics missing query counter:\n%s", body)
	}
	if !strings.Contains(body, `dns_cache_lookups_total{result="hit"}`) {
		t.Errorf("expected a cache hit to be recorded")
	}
}

func TestServerNotImplementedForMultiQuestion(t *testing.T) {
	// A query with no questions is malformed for our single-question server.
	reg := prometheus.NewRegistry()
	obs := observability.NewObserver(observability.NewMetrics(reg),
		observability.NewLogger(discard{}, observability.LogConfig{Level: "error"}), nil, observability.Hooks{})
	c := cache.New(10)
	res := resolver.New(resolver.Config{Mode: resolver.ModeForward, Forwarders: []netip.AddrPort{mockUpstream(t)}}, c, obs)
	s := New(Config{}, res, c, obs, reg)

	query := &dns.Message{Header: dns.Header{ID: 7}} // zero questions
	wire, _ := query.Pack()
	resp := s.handlePacket(context.Background(), wire, "udp")
	if resp == nil || resp.Header.RCode != dns.RCodeNotImpl {
		t.Fatalf("expected NOTIMP, got %+v", resp)
	}
}

// --- helpers --------------------------------------------------------------

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

func waitForUDP(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.Dial("udp", addr)
		if err == nil {
			conn.Close()
			time.Sleep(50 * time.Millisecond) // small grace for the read loop
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("server did not come up")
}

func queryUDP(t *testing.T, addr, name string, qtype dns.Type) *dns.Message {
	t.Helper()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	q := dns.NewQuery(0x4242, name, qtype, true)
	wire, _ := q.Pack()
	if _, err := conn.Write(wire); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	resp, err := dns.Unpack(buf[:n])
	if err != nil {
		t.Fatalf("unpack: %v", err)
	}
	return resp
}

func scrape(t *testing.T, addr string) string {
	t.Helper()
	// metricsAddr may be 127.0.0.1:0-resolved; build a URL from it.
	url := "http://" + addr + "/metrics"
	var lastErr error
	for i := 0; i < 50; i++ {
		resp, err := http.Get(url)
		if err != nil {
			lastErr = err
			time.Sleep(20 * time.Millisecond)
			continue
		}
		defer resp.Body.Close()
		buf := make([]byte, 1<<16)
		n, _ := resp.Body.Read(buf)
		return string(buf[:n])
	}
	t.Fatalf("scrape failed: %v", lastErr)
	return ""
}
