package integrity

import (
	"context"
	"sync"
	"time"
)

// limiterCredit bounds how far behind "now" the next-free instant may lag.
const limiterCredit = 250 * time.Millisecond

// limiter is a byte-rate throttle shared by all hash workers. It keeps one
// "next free" instant: taking n bytes at rate r pushes it forward by n/r and
// the caller sleeps until the previous value plus its own share. Time spent
// reading between calls is credited, but the credit is bounded by
// limiterCredit, so idle time never buys more than that much burst.
// Clock and sleeper are injectable so tests never really sleep.
type limiter struct {
	now   func() time.Time
	sleep func(ctx context.Context, d time.Duration) error

	mu   sync.Mutex
	next time.Time
}

func newLimiter(now func() time.Time, sleep func(context.Context, time.Duration) error) *limiter {
	if now == nil {
		now = time.Now
	}
	if sleep == nil {
		sleep = realSleep
	}
	return &limiter{now: now, sleep: sleep}
}

func realSleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// wait accounts n bytes at bytesPerSec and sleeps as long as that requires.
// A rate <= 0 means unlimited.
func (l *limiter) wait(ctx context.Context, n, bytesPerSec int64) error {
	if bytesPerSec <= 0 || n <= 0 {
		return ctx.Err()
	}
	cost := time.Duration(float64(n) / float64(bytesPerSec) * float64(time.Second))
	l.mu.Lock()
	now := l.now()
	switch floor := now.Add(-limiterCredit); {
	case l.next.IsZero():
		l.next = now // first use: no credit
	case l.next.Before(floor):
		l.next = floor
	}
	l.next = l.next.Add(cost)
	d := l.next.Sub(now)
	l.mu.Unlock()
	if d <= 0 {
		return ctx.Err()
	}
	return l.sleep(ctx, d)
}
