package server

import (
	"net/netip"
	"sync"
	"testing"
	"time"
)

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func newTestRL() (*RateLimiter, *time.Time) {
	l := NewRateLimiter(10, 20)
	cur := t0
	l.now = func() time.Time { return cur }
	return l, &cur
}

func ipN(n int) netip.Addr {
	return netip.AddrFrom4([4]byte{10, byte(n >> 16 & 0xff), byte(n >> 8 & 0xff), byte(n & 0xff)})
}

func fillFull(t *testing.T, l *RateLimiter) {
	t.Helper()
	for i := range 65536 {
		if ok, _ := l.Allow(ipN(i)); !ok {
			t.Fatalf("insert %d denied", i)
		}
	}
}

func TestRateLimiterBurstAndRefill(t *testing.T) {
	l, cur := newTestRL()
	ip := netip.MustParseAddr("192.0.2.1")
	for i := range 20 {
		if ok, _ := l.Allow(ip); !ok {
			t.Fatalf("call %d denied", i+1)
		}
	}
	ok, ra := l.Allow(ip)
	if ok {
		t.Fatal("21st call allowed")
	}
	if ra <= 0 || ra > time.Second {
		t.Fatalf("retryAfter = %v, want (0,1s]", ra)
	}
	if ra != 100*time.Millisecond {
		t.Fatalf("retryAfter = %v, want 100ms", ra)
	}
	*cur = cur.Add(100 * time.Millisecond)
	if ok, _ := l.Allow(ip); !ok {
		t.Fatal("call after 100ms denied")
	}
	if ok, _ := l.Allow(ip); ok {
		t.Fatal("second call after 100ms allowed")
	}
}

func TestRateLimiterRefillCapsAtBurst(t *testing.T) {
	l, cur := newTestRL()
	ip := netip.MustParseAddr("192.0.2.1")
	l.Allow(ip)
	*cur = cur.Add(5 * time.Minute)
	n := 0
	for ok, _ := l.Allow(ip); ok; ok, _ = l.Allow(ip) {
		n++
	}
	if n != 20 {
		t.Fatalf("allowed %d after long idle, want 20", n)
	}
}

func TestRateLimiterPerIP(t *testing.T) {
	l, _ := newTestRL()
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	for range 20 {
		l.Allow(a)
	}
	if ok, _ := l.Allow(a); ok {
		t.Fatal("a not exhausted")
	}
	if ok, _ := l.Allow(b); !ok {
		t.Fatal("b affected by a")
	}
	if ok, _ := l.Allow(netip.Addr{}); !ok {
		t.Fatal("zero addr key denied")
	}
}

func TestRateLimiterEviction(t *testing.T) {
	l, cur := newTestRL()
	fillFull(t, l)
	*cur = cur.Add(11 * time.Minute)
	if ok, _ := l.Allow(ipN(70000)); !ok {
		t.Fatal("new ip denied after idle")
	}
	if len(l.buckets) != 65536 {
		t.Fatalf("len = %d, want 65536", len(l.buckets))
	}
	if _, ok := l.buckets[ipN(70000)]; !ok {
		t.Fatal("new entry missing")
	}
}

func TestRateLimiterKeepsRecentOnEviction(t *testing.T) {
	l, cur := newTestRL()
	fillFull(t, l)
	*cur = cur.Add(9 * time.Minute)
	l.Allow(ipN(5)) // touched
	*cur = cur.Add(2 * time.Minute)
	if ok, _ := l.Allow(ipN(70000)); !ok {
		t.Fatal("denied")
	}
	if _, ok := l.buckets[ipN(5)]; !ok {
		t.Fatal("recent entry evicted")
	}
	if len(l.buckets) != 65536 {
		t.Fatalf("len = %d, want 65536", len(l.buckets))
	}
}

// TestRateLimiterFullTableAdmitsNewClient: a full table with every entry
// active still admits a new address (R10) and stays bounded.
func TestRateLimiterFullTableAdmitsNewClient(t *testing.T) {
	l, _ := newTestRL()
	l.maxEntries = 8
	for i := range 8 {
		if ok, _ := l.Allow(ipN(i)); !ok {
			t.Fatalf("insert %d denied", i)
		}
	}
	if ok, ra := l.Allow(ipN(100)); !ok || ra != 0 {
		t.Fatalf("9th key: ok=%v ra=%v, want admitted", ok, ra)
	}
	if len(l.buckets) > 8 {
		t.Fatalf("len = %d, want <= 8", len(l.buckets))
	}
	if _, ok := l.buckets[ipN(100)]; !ok {
		t.Fatal("new key not stored")
	}
}

// TestRateLimiterEvictsLeastRecentlySeen: with the whole table inside the
// sample, the oldest entry is the victim.
func TestRateLimiterEvictsLeastRecentlySeen(t *testing.T) {
	l, cur := newTestRL()
	l.maxEntries = 8
	for i := range 8 {
		l.Allow(ipN(i))
		*cur = cur.Add(time.Second)
	}
	l.Allow(ipN(0)) // refresh the oldest; ipN(1) is now the stalest
	if ok, _ := l.Allow(ipN(100)); !ok {
		t.Fatal("denied")
	}
	if _, ok := l.buckets[ipN(1)]; ok {
		t.Fatal("least recently seen entry survived")
	}
	if _, ok := l.buckets[ipN(0)]; !ok {
		t.Fatal("refreshed entry evicted")
	}
}

func TestRateLimiterBoundedUnderFlood(t *testing.T) {
	l, _ := newTestRL()
	fillFull(t, l)
	for i := 65536; i < 70000; i++ {
		if ok, _ := l.Allow(ipN(i)); !ok {
			t.Fatalf("flood ip %d denied", i)
		}
	}
	if len(l.buckets) != 65536 {
		t.Fatalf("len = %d", len(l.buckets))
	}
}

func TestDownloadLimiterPerIP(t *testing.T) {
	l := NewDownloadLimiter(16, 128)
	ip := netip.MustParseAddr("192.0.2.1")
	var rel []func()
	for i := range 16 {
		r, ok := l.Acquire(ip)
		if !ok {
			t.Fatalf("acquire %d denied", i+1)
		}
		rel = append(rel, r)
	}
	if r, ok := l.Acquire(ip); ok || r != nil {
		t.Fatal("17th allowed or release non-nil")
	}
	rel[0]()
	if _, ok := l.Acquire(ip); !ok {
		t.Fatal("release did not free slot")
	}
}

func TestDownloadLimiterTotal(t *testing.T) {
	l := NewDownloadLimiter(16, 128)
	var rel []func()
	for i := range 128 {
		r, ok := l.Acquire(ipN(i / 8)) // 16 IPs x 8
		if !ok {
			t.Fatalf("acquire %d denied", i+1)
		}
		rel = append(rel, r)
	}
	if _, ok := l.Acquire(ipN(999)); ok {
		t.Fatal("129th allowed")
	}
	rel[0]()
	if _, ok := l.Acquire(ipN(999)); !ok {
		t.Fatal("slot not freed")
	}
}

func TestDownloadLimiterDoubleRelease(t *testing.T) {
	l := NewDownloadLimiter(2, 4)
	ip := netip.MustParseAddr("192.0.2.1")
	r1, _ := l.Acquire(ip)
	r2, _ := l.Acquire(ip)
	r1()
	r1()
	r1()
	if l.total != 1 || l.perIP[ip] != 1 {
		t.Fatalf("total=%d perIP=%d, want 1/1", l.total, l.perIP[ip])
	}
	r2()
	if l.total != 0 || len(l.perIP) != 0 {
		t.Fatalf("total=%d len(perIP)=%d, want 0/0", l.total, len(l.perIP))
	}
}

func TestDownloadLimiterConcurrent(t *testing.T) {
	l := NewDownloadLimiter(16, 128)
	var wg sync.WaitGroup
	for g := range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ip := ipN(g % 10)
			for range 1000 {
				if r, ok := l.Acquire(ip); ok {
					r()
				}
			}
		}()
	}
	wg.Wait()
	if l.total != 0 || len(l.perIP) != 0 {
		t.Fatalf("total=%d len(perIP)=%d, want 0/0", l.total, len(l.perIP))
	}
}

func TestRateLimiterConcurrent(_ *testing.T) {
	l := NewRateLimiter(10, 20)
	var wg sync.WaitGroup
	for g := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 500 {
				l.Allow(ipN(g))
			}
		}()
	}
	wg.Wait()
}

func TestDownloadLimiterActive(t *testing.T) {
	l := NewDownloadLimiter(2, 4)
	if got := l.Active(); got != 0 {
		t.Fatalf("Active() = %d, want 0", got)
	}
	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("192.0.2.2")
	r1, ok1 := l.Acquire(a)
	r2, ok2 := l.Acquire(b)
	if !ok1 || !ok2 {
		t.Fatal("acquire failed")
	}
	if got := l.Active(); got != 2 {
		t.Fatalf("Active() = %d, want 2", got)
	}
	// Readers race with the writers under -race.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				if n := l.Active(); n < 0 || n > 4 {
					t.Errorf("Active() = %d out of range", n)
				}
			}
		}()
	}
	for range 50 {
		r, ok := l.Acquire(a)
		if ok {
			r()
		}
	}
	wg.Wait()
	r1()
	r1() // once-only: the second call must not decrement again
	if got := l.Active(); got != 1 {
		t.Fatalf("Active() after releasing one slot twice = %d, want 1", got)
	}
	r2()
	r2()
	if got := l.Active(); got != 0 {
		t.Fatalf("Active() = %d, want 0", got)
	}
}

// TestDownloadLimiterIPv6Prefix48: the /64s of one IPv6 /48 share an
// aggregate of 2 x downloads_per_ip, so one allocation cannot take the whole
// pool (M-01). IPv4 addresses are not aggregated.
func TestDownloadLimiterIPv6Prefix48(t *testing.T) {
	l := NewDownloadLimiter(16, 128)
	key := func(s string) netip.Addr { return limiterKey(netip.MustParseAddr(s)) }
	var rel []func()
	for i, ip := range []string{"2001:db8:7:1::1", "2001:db8:7:2::1"} {
		for j := range 16 {
			r, ok := l.Acquire(key(ip))
			if !ok {
				t.Fatalf("/64 %d acquire %d denied", i, j+1)
			}
			rel = append(rel, r)
		}
	}
	// A third /64 in the same /48: the aggregate (32) is used up.
	if r, ok := l.Acquire(key("2001:db8:7:3::1")); ok || r != nil {
		t.Fatal("33rd slot in one /48 allowed")
	}
	if r, ok := l.Acquire(key("2001:db8:7:ffff:ffff:ffff:ffff:ffff")); ok || r != nil {
		t.Fatal("last /64 of the /48 allowed")
	}
	// Another /48 is unaffected.
	other, ok := l.Acquire(key("2001:db8:8:1::1"))
	if !ok {
		t.Fatal("other /48 denied")
	}
	other()
	rel[0]()
	r, ok := l.Acquire(key("2001:db8:7:3::1"))
	if !ok {
		t.Fatal("release did not free the /48 aggregate")
	}
	r()
	for _, r := range rel[1:] {
		r()
	}
	if l.total != 0 || len(l.perIP) != 0 || len(l.perPrefix) != 0 {
		t.Fatalf("total=%d perIP=%d perPrefix=%d, want 0/0/0", l.total, len(l.perIP), len(l.perPrefix))
	}

	// IPv4: 8 addresses of one /24 each get their full 16.
	for i := range 8 {
		ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
		for j := range 16 {
			if _, ok := l.Acquire(ip); !ok {
				t.Fatalf("IPv4 %v acquire %d denied", ip, j+1)
			}
		}
	}
}
