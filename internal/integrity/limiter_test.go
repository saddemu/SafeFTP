package integrity

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestLimiterReachesCap(t *testing.T) {
	const (
		capRate = int64(200_000_000)
		chunk   = int64(4 << 20)
		n       = 400
		read    = 5 * time.Millisecond
	)
	clk := newClock()
	l := newLimiter(clk.now, clk.sleep)
	start := clk.now()
	for i := 0; i < n; i++ {
		clk.mu.Lock()
		clk.t = clk.t.Add(read) // simulated read time between waits
		clk.mu.Unlock()
		if err := l.wait(context.Background(), chunk, capRate); err != nil {
			t.Fatal(err)
		}
	}
	rate := float64(chunk*n) / clk.now().Sub(start).Seconds()
	if rate < 0.97*float64(capRate) || rate > float64(capRate) {
		t.Fatalf("rate %.0f B/s, want within [0.97, 1.0] x %d", rate, capRate)
	}
}

func TestLimiterIdleNoBurst(t *testing.T) {
	const (
		capRate = int64(200_000_000)
		chunk   = int64(1_000_000)
	)
	clk := newClock()
	l := newLimiter(clk.now, clk.sleep)
	ctx := context.Background()
	_ = l.wait(ctx, chunk, capRate)
	clk.mu.Lock()
	clk.t = clk.t.Add(time.Hour)
	clk.mu.Unlock()
	start := clk.now()
	var admitted int64
	for clk.now().Sub(start) <= time.Second {
		_ = l.wait(ctx, chunk, capRate)
		if clk.now().Sub(start) <= time.Second {
			admitted += chunk
		}
	}
	limit := float64(capRate) * (1 + limiterCredit.Seconds())
	if float64(admitted) > limit {
		t.Fatalf("admitted %d bytes in first second after idle, limit %.0f", admitted, limit)
	}
}

func TestLimiterRateSwitch(t *testing.T) {
	const (
		fast  = int64(200_000_000)
		slow  = int64(25_000_000)
		chunk = int64(1_000_000)
	)
	clk := newClock()
	l := newLimiter(clk.now, clk.sleep)
	ctx := context.Background()
	for i := 0; i < 50; i++ {
		_ = l.wait(ctx, chunk, fast)
	}
	clk.mu.Lock()
	clk.t = clk.t.Add(time.Second) // idle gap: credit is capped at limiterCredit
	clk.mu.Unlock()
	start := clk.now()
	const n = 100
	var burst int64
	for i := 0; i < n; i++ {
		before := clk.now()
		_ = l.wait(ctx, chunk, slow)
		if burst == int64(i)*chunk && clk.now().Equal(before) {
			burst += chunk // admitted without sleeping
		}
	}
	if limit := float64(slow) * limiterCredit.Seconds(); float64(burst) > limit {
		t.Fatalf("burst after idle %d bytes, limit %.0f", burst, limit)
	}
	if burst == 0 {
		t.Fatal("expected some bounded credit after idle")
	}
	want := time.Duration(float64(n*chunk) / float64(slow) * float64(time.Second))
	got := clk.now().Sub(start)
	if got < want-limiterCredit || got > want {
		t.Fatalf("slow phase took %v, want within [%v, %v]", got, want-limiterCredit, want)
	}
}

// The fake clock cannot model concurrent readers (a shared clock advanced by
// every sleeper does not give each worker its own timeline), so this test
// uses the real clock at a tiny scale with generous tolerances.
func TestLimiterConcurrentWorkersCap(t *testing.T) {
	const (
		rate    = int64(10_000_000)
		chunk   = int64(64 << 10)
		workers = 4
		each    = 40
		read    = time.Millisecond
	)
	l := newLimiter(nil, nil)
	ctx := context.Background()
	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				time.Sleep(read)
				_ = l.wait(ctx, chunk, rate)
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()
	total := float64(chunk * workers * each)
	if hi := float64(rate) * (elapsed + limiterCredit.Seconds()); total > hi {
		t.Fatalf("admitted %.0f bytes in %.2fs, above cap+credit %.0f", total, elapsed, hi)
	}
	// 0.5x catches serialising or deadlocking workers without flaking on
	// loaded -race CI runners; over-admission is guarded by the upper bound.
	if got := total / elapsed; got < 0.5*float64(rate) {
		t.Fatalf("rate %.0f B/s, want >= 0.5 x %d", got, rate)
	}
}
