// Package server exposes the resolver over the network: a DNS listener (UDP and
// TCP on the same port, as the protocol requires) and a sidecar HTTP server for
// Prometheus scraping and health checks.
package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/sync/errgroup"

	"github.com/rexfordmachu/dns-resolver/internal/cache"
	"github.com/rexfordmachu/dns-resolver/internal/dns"
	"github.com/rexfordmachu/dns-resolver/internal/observability"
	"github.com/rexfordmachu/dns-resolver/internal/resolver"
)

// maxUDPResponse is the largest UDP payload we send without EDNS0. Responses
// that don't fit get the TC bit so the client retries over TCP.
const maxUDPResponse = 512

// Config configures the network listeners.
type Config struct {
	DNSAddr      string        // e.g. "0.0.0.0:53"
	MetricsAddr  string        // e.g. "0.0.0.0:9153"
	QueryTimeout time.Duration // overall deadline applied to each client query
}

// Server ties the resolver, cache, and observability together behind the
// network listeners.
type Server struct {
	cfg      Config
	resolver *resolver.Resolver
	cache    *cache.Cache
	obs      *observability.Observer
	registry *prometheus.Registry
}

// New constructs a Server.
func New(cfg Config, r *resolver.Resolver, c *cache.Cache, obs *observability.Observer, reg *prometheus.Registry) *Server {
	if cfg.QueryTimeout == 0 {
		cfg.QueryTimeout = 5 * time.Second
	}
	return &Server{cfg: cfg, resolver: r, cache: c, obs: obs, registry: reg}
}

// Run starts every listener and blocks until ctx is cancelled or a listener
// fails. All goroutines share an errgroup so the first error tears the rest down.
func (s *Server) Run(ctx context.Context) error {
	g, ctx := errgroup.WithContext(ctx)

	g.Go(func() error { return s.serveUDP(ctx) })
	g.Go(func() error { return s.serveTCP(ctx) })
	g.Go(func() error { return s.serveHTTP(ctx) })
	g.Go(func() error { s.maintain(ctx); return nil })

	return g.Wait()
}

// serveUDP reads datagrams and handles each in its own goroutine so a slow
// recursion never blocks the listener.
func (s *Server) serveUDP(ctx context.Context) error {
	pc, err := net.ListenPacket("udp", s.cfg.DNSAddr)
	if err != nil {
		return fmt.Errorf("listen udp %s: %w", s.cfg.DNSAddr, err)
	}
	defer pc.Close()
	s.obs.Logger().Info("dns udp listener started", "addr", s.cfg.DNSAddr)

	go func() { <-ctx.Done(); pc.Close() }()

	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil // clean shutdown
			}
			return fmt.Errorf("read udp: %w", err)
		}
		// Copy the bytes out of the shared buffer before handing to a goroutine.
		packet := append([]byte(nil), buf[:n]...)
		go s.handleUDP(ctx, pc, addr, packet)
	}
}

func (s *Server) handleUDP(ctx context.Context, pc net.PacketConn, addr net.Addr, packet []byte) {
	resp := s.handlePacket(ctx, packet, "udp")
	if resp == nil {
		return
	}
	wire, err := resp.Pack()
	if err != nil {
		return
	}
	if len(wire) > maxUDPResponse {
		// Too big for an unextended UDP reply: send a truncated header so the
		// client retries over TCP.
		wire = truncatedResponse(resp)
	}
	_ = pc.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, _ = pc.WriteTo(wire, addr)
}

// serveTCP accepts connections and handles length-prefixed DNS messages.
func (s *Server) serveTCP(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.DNSAddr)
	if err != nil {
		return fmt.Errorf("listen tcp %s: %w", s.cfg.DNSAddr, err)
	}
	defer ln.Close()
	s.obs.Logger().Info("dns tcp listener started", "addr", s.cfg.DNSAddr)

	go func() { <-ctx.Done(); ln.Close() }()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept tcp: %w", err)
		}
		go s.handleTCP(ctx, conn)
	}
}

func (s *Server) handleTCP(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	var lenBuf [2]byte
	if err := readFull(conn, lenBuf[:]); err != nil {
		return
	}
	msgLen := int(lenBuf[0])<<8 | int(lenBuf[1])
	packet := make([]byte, msgLen)
	if err := readFull(conn, packet); err != nil {
		return
	}

	resp := s.handlePacket(ctx, packet, "tcp")
	if resp == nil {
		return
	}
	wire, err := resp.Pack()
	if err != nil {
		return
	}
	framed := make([]byte, 2+len(wire))
	framed[0] = byte(len(wire) >> 8)
	framed[1] = byte(len(wire))
	copy(framed[2:], wire)
	_, _ = conn.Write(framed)
}

// handlePacket decodes a query, resolves it, and builds the response message.
// It returns nil only when the input is too malformed to even reply to.
func (s *Server) handlePacket(ctx context.Context, packet []byte, proto string) *dns.Message {
	query, err := dns.Unpack(packet)
	if err != nil {
		s.obs.Logger().Warn("dropping malformed query", "error", err, "protocol", proto)
		return nil
	}
	if len(query.Questions) != 1 || query.Header.OpCode != dns.OpQuery {
		// We only implement standard single-question queries.
		return errorResponse(query, dns.RCodeNotImpl)
	}

	q := query.Questions[0]
	ctx, cancel := context.WithTimeout(ctx, s.cfg.QueryTimeout)
	defer cancel()

	ctx, span := s.obs.StartQuery(ctx, q, proto)

	ans, err := s.resolver.Resolve(ctx, q.Name, q.Type)
	resp := &dns.Message{
		Header: dns.Header{
			ID:                 query.Header.ID,
			Response:           true,
			RecursionDesired:   query.Header.RecursionDesired,
			RecursionAvailable: true,
		},
		Questions: query.Questions,
	}

	source := "recursive"
	if err != nil {
		resp.Header.RCode = dns.RCodeServFail
		span.End(ctx, dns.RCodeServFail, source, err)
		return resp
	}

	resp.Header.RCode = ans.RCode
	resp.Answers = ans.Records
	resp.Authority = ans.Authority
	source = ans.Source
	span.End(ctx, ans.RCode, source, nil)
	return resp
}

// maintain runs periodic housekeeping: expiring stale cache entries and
// refreshing the cache gauges so the metrics stay current between scrapes.
func (s *Server) maintain(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.cache.Sweep()
			st := s.cache.Stats()
			var ratio float64
			if total := st.Hits + st.Misses; total > 0 {
				ratio = float64(st.Hits) / float64(total)
			}
			s.obs.UpdateCacheGauges(st.Entries, ratio)
		}
	}
}

// serveHTTP exposes /metrics and /healthz.
func (s *Server) serveHTTP(ctx context.Context) error {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(s.registry, promhttp.HandlerOpts{}))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("dns-resolver — see /metrics and /healthz\n"))
	})

	srv := &http.Server{Addr: s.cfg.MetricsAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	s.obs.Logger().Info("metrics listener started", "addr", s.cfg.MetricsAddr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("metrics http: %w", err)
	}
	return nil
}

// --- helpers --------------------------------------------------------------

func errorResponse(query *dns.Message, rcode dns.RCode) *dns.Message {
	return &dns.Message{
		Header: dns.Header{
			ID:                 query.Header.ID,
			Response:           true,
			RecursionAvailable: true,
			RCode:              rcode,
		},
		Questions: query.Questions,
	}
}

// truncatedResponse returns the wire form of resp's header with the TC bit set
// and all sections emptied, telling the client to retry over TCP.
func truncatedResponse(resp *dns.Message) []byte {
	tc := &dns.Message{Header: resp.Header, Questions: resp.Questions}
	tc.Header.Truncated = true
	tc.Answers = nil
	tc.Authority = nil
	tc.Additional = nil
	wire, _ := tc.Pack()
	return wire
}

func readFull(conn net.Conn, buf []byte) error {
	var total int
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		total += n
		if err != nil {
			return err
		}
	}
	return nil
}
