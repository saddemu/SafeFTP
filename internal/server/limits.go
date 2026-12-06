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
	// evictSample is how many entries a full table inspects to pick a victim.
	evictSample = 64
)

type bucket struct {
	tokens float64
	last   time.Time
}

// RateLimiter is a per-address token bucket. It holds no goroutines or
// timers. When an insert finds the map full it evicts the least recently seen
// of a bounded sample of entries (see makeRoom), so a new address is never
// refused. Keys are client addresses; the zero Addr is a valid shared key.
type RateLimiter struct {
	mu         sync.Mutex
	buckets    map[netip.Addr]*bucket
	rps, burst float64
	now        func() time.Time
	maxEntries int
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
// a token is available, rounded up to the millisecond. A new address is
// always admitted: a full table evicts one entry first (see makeRoom).
func (l *RateLimiter) Allow(ip netip.Addr) (ok bool, retryAfter time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()

	b, found := l.buckets[ip]
	if !found {
		if len(l.buckets) >= l.maxEntries {
			l.makeRoom()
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

// makeRoom evicts the least recently seen of up to evictSample entries (Go
// map iteration order is randomized, so the sample is arbitrary). An idle
// entry, if sampled, is older than any active one and goes first. The work is
// O(evictSample) per insert however many addresses a flood presents. A flood
// can thereby displace live clients' buckets (they restart full), the price
// of never refusing a new address. Must be called with l.mu held.
func (l *RateLimiter) makeRoom() {
	var (
		victim netip.Addr
		oldest time.Time
		n      int
	)
	for k, b := range l.buckets {
		if n == 0 || b.last.Before(oldest) {
			victim, oldest = k, b.last
		}
		if n++; n >= evictSample {
			break
		}
	}
	if n > 0 {
		delete(l.buckets, victim)
	}
}

// DownloadLimiter bounds concurrent downloads per address, per IPv6 /48 and
// in total.
type DownloadLimiter struct {
	mu                 sync.Mutex
	perIP              map[netip.Addr]int
	perPrefix          map[netip.Addr]int // IPv6 only, keyed by the /48
	total              int
	maxPerIP, maxTotal int
	maxPerPrefix       int
	active             atomic.Int64 // mirrors total, readable without the mutex
}

// prefixShare is the per-/48 aggregate in multiples of the per-address cap.
const prefixShare = 2

// NewDownloadLimiter returns a limiter allowing perIP concurrent slots per
// address and total slots overall. The IPv6 /64s of one /48 (a typical
// single-customer allocation) share 2 x perIP slots, so one allocation
// cannot hold the whole pool with stalled transfers.
func NewDownloadLimiter(perIP, total int) *DownloadLimiter {
	return &DownloadLimiter{
		perIP:        make(map[netip.Addr]int),
		perPrefix:    make(map[netip.Addr]int),
		maxPerIP:     perIP,
		maxTotal:     total,
		maxPerPrefix: prefixShare * perIP,
	}
}

// prefix48 returns the /48 of an IPv6 key; ok is false for IPv4.
func prefix48(ip netip.Addr) (netip.Addr, bool) {
	if !ip.Is6() || ip.Is4In6() {
		return netip.Addr{}, false
	}
	return netip.PrefixFrom(ip, 48).Masked().Addr(), true
}

// Active returns the number of download slots in use. It is O(1), takes no
// lock and is safe to call concurrently; the hasher uses it to throttle.
func (l *DownloadLimiter) Active() int { return int(l.active.Load()) }

// Acquire reserves a slot for ip. On success the returned release func frees
// it and is safe to call more than once.
func (l *DownloadLimiter) Acquire(ip netip.Addr) (release func(), ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	p, v6 := prefix48(ip)
	if l.total >= l.maxTotal || l.perIP[ip] >= l.maxPerIP || (v6 && l.perPrefix[p] >= l.maxPerPrefix) {
		return nil, false
	}
	l.total++
	l.active.Add(1)
	l.perIP[ip]++
	if v6 {
		l.perPrefix[p]++
	}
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
			if v6 {
				if l.perPrefix[p]--; l.perPrefix[p] <= 0 {
					delete(l.perPrefix, p)
				}
			}
		})
	}, true
}
