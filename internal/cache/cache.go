// Package cache provides a TTL-aware, size-bounded cache for DNS answers.
//
// DNS caching is deceptively subtle. The TTL on a record is not a fixed
// lifetime — it is the remaining lifetime as of the moment the authoritative
// server answered, and it must count down in real time so that downstream
// clients are never handed a record that claims more freshness than it has.
// The cache also has to remember *negative* answers (NXDOMAIN and NODATA),
// whose lifetime is governed by the SOA minimum field of the enclosing zone
// (RFC 2308), not by any record TTL.
package cache

import (
	"strings"
	"sync"
	"time"

	"github.com/rexfordmachu/dns-resolver/internal/dns"
)

// Key identifies a cache entry. Names are lower-cased so lookups are
// case-insensitive, matching DNS semantics.
type Key struct {
	Name string
	Type dns.Type
}

// NewKey normalises name into a cache key.
func NewKey(name string, t dns.Type) Key {
	return Key{Name: strings.ToLower(name), Type: t}
}

// entry is a stored answer together with the instant it stops being valid.
type entry struct {
	records  []dns.ResourceRecord
	rcode    dns.RCode // for negative entries (NXDOMAIN / NODATA)
	negative bool
	storedAt time.Time
	expires  time.Time
}

// Stats is an immutable snapshot of cache counters, suitable for exporting.
type Stats struct {
	Hits      uint64
	Misses    uint64
	Evictions uint64
	Expired   uint64
	Entries   int
}

// Cache is a concurrency-safe DNS cache. The zero value is not usable; call New.
type Cache struct {
	mu       sync.Mutex
	entries  map[Key]*entry
	maxSize  int
	now      func() time.Time // injectable clock for tests
	hits     uint64
	misses   uint64
	evicts   uint64
	expiries uint64
}

// New returns a cache that holds at most maxSize entries. When full, inserting a
// new entry evicts the one closest to expiry (an approximate-LRU by deadline).
func New(maxSize int) *Cache {
	if maxSize <= 0 {
		maxSize = 10000
	}
	return &Cache{
		entries: make(map[Key]*entry),
		maxSize: maxSize,
		now:     time.Now,
	}
}

// Result is what a cache lookup yields on a hit.
type Result struct {
	Records  []dns.ResourceRecord // answer records, with TTLs adjusted for elapsed time
	RCode    dns.RCode            // meaningful when Negative is true
	Negative bool                 // true for cached NXDOMAIN / NODATA
}

// Get returns the cached answer for key, or ok=false on a miss or expiry.
// On a hit, the returned record TTLs are decremented by the time elapsed since
// the entry was stored, so callers can pass them straight back to clients.
func (c *Cache) Get(key Key) (Result, bool) {
	key.Name = strings.ToLower(key.Name)
	now := c.now()

	c.mu.Lock()
	defer c.mu.Unlock()

	e, ok := c.entries[key]
	if !ok {
		c.misses++
		return Result{}, false
	}
	if !now.Before(e.expires) {
		// Expired: drop it and report a miss.
		delete(c.entries, key)
		c.expiries++
		c.misses++
		return Result{}, false
	}

	c.hits++
	elapsed := uint32(now.Sub(e.storedAt).Seconds())
	out := make([]dns.ResourceRecord, len(e.records))
	for i, rr := range e.records {
		rr.TTL = subTTL(rr.TTL, elapsed)
		out[i] = rr
	}
	return Result{Records: out, RCode: e.rcode, Negative: e.negative}, true
}

// Put stores a positive answer. The entry's lifetime is the smallest TTL among
// the records (the answer is only as fresh as its least-fresh component). A
// record set with no TTLs, or a minimum TTL of zero, is not cached.
func (c *Cache) Put(key Key, records []dns.ResourceRecord) {
	if len(records) == 0 {
		return
	}
	minTTL := records[0].TTL
	for _, rr := range records[1:] {
		if rr.TTL < minTTL {
			minTTL = rr.TTL
		}
	}
	if minTTL == 0 {
		return
	}
	c.store(key, &entry{
		records: append([]dns.ResourceRecord(nil), records...),
		expires: c.now().Add(time.Duration(minTTL) * time.Second),
	})
}

// PutNegative caches a negative answer (NXDOMAIN or NODATA) for ttl seconds,
// which the caller derives from the SOA minimum of the authority section.
func (c *Cache) PutNegative(key Key, rcode dns.RCode, ttl uint32) {
	if ttl == 0 {
		return
	}
	c.store(key, &entry{
		negative: true,
		rcode:    rcode,
		expires:  c.now().Add(time.Duration(ttl) * time.Second),
	})
}

func (c *Cache) store(key Key, e *entry) {
	key.Name = strings.ToLower(key.Name)
	e.storedAt = c.now()

	c.mu.Lock()
	defer c.mu.Unlock()

	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.maxSize {
		c.evictLocked()
	}
	c.entries[key] = e
}

// evictLocked removes the entry nearest to expiry. Callers must hold c.mu.
func (c *Cache) evictLocked() {
	var victim Key
	var soonest time.Time
	first := true
	for k, e := range c.entries {
		if first || e.expires.Before(soonest) {
			victim, soonest, first = k, e.expires, false
		}
	}
	if !first {
		delete(c.entries, victim)
		c.evicts++
	}
}

// Sweep removes all expired entries and returns how many it reclaimed. A
// resolver typically calls this on a ticker to keep memory bounded even for
// keys that are never looked up again.
func (c *Cache) Sweep() int {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()

	var removed int
	for k, e := range c.entries {
		if !now.Before(e.expires) {
			delete(c.entries, k)
			removed++
		}
	}
	c.expiries += uint64(removed)
	return removed
}

// Stats returns a snapshot of the cache counters.
func (c *Cache) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Stats{
		Hits:      c.hits,
		Misses:    c.misses,
		Evictions: c.evicts,
		Expired:   c.expiries,
		Entries:   len(c.entries),
	}
}

// Len returns the current number of entries.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

func subTTL(ttl, elapsed uint32) uint32 {
	if elapsed >= ttl {
		return 0
	}
	return ttl - elapsed
}
