package server

import (
	"math"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxRateEntries = 65536
	rateIdleTTL    = 10 * time.Minute
	// evictBackoff is how long a full map that yielded nothing to evict
	// denies new keys without rescanning, so a flood of fresh addresses
	// cannot force a 65,536-entry scan per request.
	evictBackoff = time.Second
)

type bucket struct {
	tokens float64
	last   time.Time
}

// RateLimiter is a per-address token bucket. It holds no goroutines or
// timers: idle entries are evicted lazily, only when an insert finds the map
// full. Keys are client addresses; the zero Addr is a valid shared key.
type RateLimiter struct {
	mu           sync.Mutex
	buckets      map[netip.Addr]*bucket
	rps, burst   float64
	now          func() time.Time
	maxEntries   int
	noEvictUntil time.Time
	scans        int // number of eviction scans performed (tests)
}

// NewRateLimiter returns a limiter refilling rps tokens per second up to
// burst. Both must be positive (configuration validation guarantees it).
func NewRateLimiter(rps, burst int) *RateLimiter {
	return &RateLimiter{
		buckets:    make(map[netip.Addr]*bucket),
		rps:        float64(rps),
		burst:      float64(burst),
		now:        time.Now,
		maxEntries: maxRateEntries,
	}
}

// Allow consumes one token for ip. When denied, retryAfter is the time until
// a token is available, rounded up to the millisecond. When the table is full
// and nothing can be evicted, new addresses are denied with retryAfter 1s.
func (l *RateLimiter) Allow(ip netip.Addr) (ok bool, retryAfter time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()

	b, found := l.buckets[ip]
	if !found {
		if len(l.buckets) >= l.maxEntries && !l.makeRoom(now) {
			return false, evictBackoff
		}
		l.buckets[ip] = &bucket{tokens: l.burst - 1, last: now}
		return true, 0
	}

	if el := now.Sub(b.last); el > 0 {
		b.tokens = math.Min(l.burst, b.tokens+el.Seconds()*l.rps)
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	need := time.Duration(math.Ceil((1 - b.tokens) / l.rps * 1000))
	return false, need * time.Millisecond
}

// makeRoom evicts entries idle longer than rateIdleTTL. It reports whether a
// slot is free. Must be called with l.mu held.
func (l *RateLimiter) makeRoom(now time.Time) bool {
	if now.Before(l.noEvictUntil) {
		return false
	}
	l.scans++
	for k, b := range l.buckets {
		if now.Sub(b.last) > rateIdleTTL {
			delete(l.buckets, k)
		}
	}
	if len(l.buckets) >= l.maxEntries {
		l.noEvictUntil = now.Add(evictBackoff)
		return false
	}
	return true
}

// DownloadLimiter bounds concurrent downloads per address and in total.
type DownloadLimiter struct {
	mu                 sync.Mutex
	perIP              map[netip.Addr]int
	total              int
	maxPerIP, maxTotal int
	active             atomic.Int64 // mirrors total, readable without the mutex
}

// NewDownloadLimiter returns a limiter allowing perIP concurrent slots per
// address and total slots overall.
func NewDownloadLimiter(perIP, total int) *DownloadLimiter {
	return &DownloadLimiter{
		perIP:    make(map[netip.Addr]int),
		maxPerIP: perIP,
		maxTotal: total,
	}
}

// Active returns the number of download slots in use. It is O(1), takes no
// lock and is safe to call concurrently; the hasher uses it to throttle.
func (l *DownloadLimiter) Active() int { return int(l.active.Load()) }

// Acquire reserves a slot for ip. On success the returned release func frees
// it and is safe to call more than once.
func (l *DownloadLimiter) Acquire(ip netip.Addr) (release func(), ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= l.maxTotal || l.perIP[ip] >= l.maxPerIP {
		return nil, false
	}
	l.total++
	l.active.Add(1)
	l.perIP[ip]++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.total--
			l.active.Add(-1)
			if l.perIP[ip]--; l.perIP[ip] <= 0 {
				delete(l.perIP, ip)
			}
		})
	}, true
}
