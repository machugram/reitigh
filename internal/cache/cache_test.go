package cache

import (
	"net/netip"
	"testing"
	"time"

	"github.com/rexfordmachu/dns-resolver/internal/dns"
)

// clock is a controllable time source for deterministic TTL tests.
type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newTestCache(maxSize int) (*Cache, *clock) {
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	c := New(maxSize)
	c.now = clk.now
	return c, clk
}

func aRecord(name string, ttl uint32, ip string) dns.ResourceRecord {
	return dns.ResourceRecord{
		Name: name, Type: dns.TypeA, Class: dns.ClassIN, TTL: ttl,
		Data: netip.MustParseAddr(ip),
	}
}

func TestCacheHitAndTTLDecay(t *testing.T) {
	c, clk := newTestCache(10)
	key := NewKey("example.com.", dns.TypeA)
	c.Put(key, []dns.ResourceRecord{aRecord("example.com.", 300, "1.2.3.4")})

	clk.advance(100 * time.Second)
	res, ok := c.Get(key)
	if !ok {
		t.Fatal("expected hit")
	}
	if got := res.Records[0].TTL; got != 200 {
		t.Errorf("TTL = %d, want 200 after 100s elapsed", got)
	}
}

func TestCacheExpiry(t *testing.T) {
	c, clk := newTestCache(10)
	key := NewKey("example.com.", dns.TypeA)
	c.Put(key, []dns.ResourceRecord{aRecord("example.com.", 60, "1.2.3.4")})

	clk.advance(61 * time.Second)
	if _, ok := c.Get(key); ok {
		t.Fatal("expected miss after expiry")
	}
	if s := c.Stats(); s.Expired == 0 {
		t.Error("expected an expiry to be counted")
	}
}

func TestCaseInsensitiveLookup(t *testing.T) {
	c, _ := newTestCache(10)
	c.Put(NewKey("Example.COM.", dns.TypeA), []dns.ResourceRecord{aRecord("Example.COM.", 300, "1.2.3.4")})
	if _, ok := c.Get(NewKey("example.com.", dns.TypeA)); !ok {
		t.Fatal("lookup should be case-insensitive")
	}
}

func TestUsesMinTTL(t *testing.T) {
	c, clk := newTestCache(10)
	key := NewKey("example.com.", dns.TypeA)
	c.Put(key, []dns.ResourceRecord{
		aRecord("example.com.", 300, "1.2.3.4"),
		aRecord("example.com.", 60, "5.6.7.8"), // shorter TTL governs the set
	})
	clk.advance(61 * time.Second)
	if _, ok := c.Get(key); ok {
		t.Fatal("entry should expire at the minimum TTL of the set")
	}
}

func TestNegativeCaching(t *testing.T) {
	c, clk := newTestCache(10)
	key := NewKey("nope.example.com.", dns.TypeA)
	c.PutNegative(key, dns.RCodeNXDomain, 30)

	res, ok := c.Get(key)
	if !ok || !res.Negative || res.RCode != dns.RCodeNXDomain {
		t.Fatalf("expected cached NXDOMAIN, got ok=%v res=%+v", ok, res)
	}
	clk.advance(31 * time.Second)
	if _, ok := c.Get(key); ok {
		t.Fatal("negative entry should expire")
	}
}

func TestZeroTTLNotCached(t *testing.T) {
	c, _ := newTestCache(10)
	key := NewKey("example.com.", dns.TypeA)
	c.Put(key, []dns.ResourceRecord{aRecord("example.com.", 0, "1.2.3.4")})
	if _, ok := c.Get(key); ok {
		t.Fatal("records with TTL 0 must not be cached")
	}
}

func TestEvictionWhenFull(t *testing.T) {
	c, _ := newTestCache(2)
	c.Put(NewKey("a.com.", dns.TypeA), []dns.ResourceRecord{aRecord("a.com.", 30, "1.1.1.1")})
	c.Put(NewKey("b.com.", dns.TypeA), []dns.ResourceRecord{aRecord("b.com.", 300, "2.2.2.2")})
	c.Put(NewKey("c.com.", dns.TypeA), []dns.ResourceRecord{aRecord("c.com.", 300, "3.3.3.3")})

	if c.Len() != 2 {
		t.Fatalf("cache should be bounded to 2 entries, got %d", c.Len())
	}
	// a.com had the soonest expiry, so it should have been the victim.
	if _, ok := c.Get(NewKey("a.com.", dns.TypeA)); ok {
		t.Error("expected the nearest-to-expiry entry to be evicted")
	}
	if s := c.Stats(); s.Evictions != 1 {
		t.Errorf("Evictions = %d, want 1", s.Evictions)
	}
}

func TestSweep(t *testing.T) {
	c, clk := newTestCache(10)
	c.Put(NewKey("a.com.", dns.TypeA), []dns.ResourceRecord{aRecord("a.com.", 30, "1.1.1.1")})
	c.Put(NewKey("b.com.", dns.TypeA), []dns.ResourceRecord{aRecord("b.com.", 300, "2.2.2.2")})

	clk.advance(31 * time.Second)
	if removed := c.Sweep(); removed != 1 {
		t.Errorf("Sweep removed %d, want 1", removed)
	}
	if c.Len() != 1 {
		t.Errorf("Len = %d after sweep, want 1", c.Len())
	}
}
