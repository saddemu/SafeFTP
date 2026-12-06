package server

import (
	"context"
	"net"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/saddemu/safeftp/internal/config"
	"github.com/saddemu/safeftp/internal/integrity"
	"github.com/saddemu/safeftp/internal/listing"
	"github.com/saddemu/safeftp/internal/resolve"
)

func TestWorkSlotsFor(t *testing.T) {
	for _, c := range []struct{ procs, want int }{{1, 8}, {2, 8}, {3, 12}, {16, 64}} {
		if got := workSlotsFor(c.procs); got != c.want {
			t.Errorf("workSlotsFor(%d) = %d, want %d", c.procs, got, c.want)
		}
	}
}

// TestWorkSlotsBound (M-02): listings, search (HTML and JSON) and SHA256SUMS
// share one global bound. With every slot held, the next request of each
// kind waits until the handler deadline and then gets 503 + Retry-After; a
// freed slot serves again.
func TestWorkSlotsBound(t *testing.T) {
	const deadline = 150 * time.Millisecond
	f := newIntegrityFixture(t, func(c *config.Config) { c.Limits.HandlerTimeout = deadline })
	f.s.work = make(chan struct{}, 2)
	entered := make(chan struct{}, 8)
	unblock := make(chan struct{})
	inner := f.s.list
	f.s.list = func(ctx context.Context, res *resolve.Resolver, tg resolve.Target, page, size int, salt string) (listing.Page, error) {
		if len(tg.Rel) > 0 && tg.Rel[0] == "sub" {
			entered <- struct{}{}
			<-unblock
			// Held past the deadline on purpose: finish the work anyway.
			ctx = context.WithoutCancel(ctx)
		}
		return inner(ctx, res, tg, page, size, salt)
	}
	// Two slow listings hold both slots.
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = f.do("GET", "/iso/linux/sub/").Code
		}()
	}
	for range 2 {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("slow listings did not start")
		}
	}
	for _, target := range []string{
		"/iso/linux/",
		"/-/search?q=hello",
		"/-/api/search?q=hello",
		"/-/sums/iso/linux/SHA256SUMS",
	} {
		start := time.Now()
		rec := f.do("GET", target)
		el := time.Since(start)
		checkErrorResponse(t, target, rec, 503)
		if got := rec.Header().Values("Retry-After"); len(got) != 1 || got[0] != workRetryAfter {
			t.Errorf("%s: Retry-After = %q, want [%s]", target, got, workRetryAfter)
		}
		if el < deadline {
			t.Errorf("%s: answered after %v, before the %v deadline", target, el, deadline)
		}
		if el > deadline+2*time.Second {
			t.Errorf("%s: answered after %v, long past the deadline", target, el)
		}
	}
	var warned bool
	for _, r := range logRecords(t, f.logs.String()) {
		if r["msg"] == "busy: no work slot before the deadline" && r["level"] == "WARN" {
			warned = true
		}
	}
	if !warned {
		t.Error("full work slots not logged at WARN")
	}
	close(unblock)
	wg.Wait()
	for i, c := range codes {
		if c != 200 {
			t.Errorf("slow listing %d: %d, want 200", i, c)
		}
	}
	// Slots are released on every path: all of them are free again.
	if n := len(f.s.work); n != 0 {
		t.Fatalf("%d work slots still held", n)
	}
	for _, target := range []string{"/iso/linux/", "/-/search?q=hello", "/-/api/search?q=hello"} {
		if got := f.do("GET", target).Code; got != 200 {
			t.Errorf("%s after release: %d, want 200", target, got)
		}
	}
}

// TestWorkSlotsReleasedOnPanic: a handler that panics while holding a work
// slot (recovered as a 500) gives the slot back, so the next requests are
// served instead of waiting for a slot that never frees.
func TestWorkSlotsReleasedOnPanic(t *testing.T) {
	f := newIntegrityFixture(t, func(c *config.Config) { c.Limits.HandlerTimeout = 200 * time.Millisecond })
	f.s.work = make(chan struct{}, 2)
	inner := f.s.list
	f.s.list = func(ctx context.Context, res *resolve.Resolver, tg resolve.Target, page, size int, salt string) (listing.Page, error) {
		if len(tg.Rel) > 0 && tg.Rel[0] == "sub" {
			panic("listing exploded")
		}
		return inner(ctx, res, tg, page, size, salt)
	}
	f.s.buildSums = func(context.Context, *resolve.Resolver, *integrity.Cache, *integrity.Hasher, string, string, []string) (integrity.SumsResult, error) {
		panic("sums exploded")
	}
	for i, target := range []string{"/iso/linux/sub/", "/iso/linux/sub/", "/-/sums/iso/linux/SHA256SUMS", "/iso/linux/sub/"} {
		if got := f.do("GET", target).Code; got != 500 {
			t.Fatalf("request %d %s: %d, want 500 (recovered panic)", i, target, got)
		}
	}
	if n := len(f.s.work); n != 0 {
		t.Fatalf("%d work slots leaked by panics", n)
	}
	if got := f.do("GET", "/iso/linux/").Code; got != 200 {
		t.Fatalf("listing after panics: %d, want 200", got)
	}
}

// TestWorkSlotsWaitThenServe: a request that finds the slots full is served
// as soon as one frees, within its deadline.
func TestWorkSlotsWaitThenServe(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.Limits.HandlerTimeout = 5 * time.Second })
	f.s.work = make(chan struct{}, 1)
	f.s.work <- struct{}{}
	go func() {
		time.Sleep(50 * time.Millisecond)
		<-f.s.work
	}()
	if got := f.do("GET", "/iso/linux/").Code; got != 200 {
		t.Fatalf("waiting listing: %d, want 200", got)
	}
	if n := len(f.s.work); n != 0 {
		t.Fatalf("%d work slots still held", n)
	}
}

// TestWorkSlotsCanceled: a client that goes away while waiting gets the
// 503 and holds no slot.
func TestWorkSlotsCanceled(t *testing.T) {
	f := newFixture(t)
	f.s.work = make(chan struct{}, 1)
	f.s.work <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rec := f.doCtx(ctx, "GET", "/iso/linux/")
	if rec.Code != 503 {
		t.Fatalf("canceled waiter: %d, want 503", rec.Code)
	}
	if n := len(f.s.work); n != 1 {
		t.Fatalf("work slots held = %d, want 1 (only the test's)", n)
	}
}

// doCtx is do with a request context.
func (f *fixture) doCtx(ctx context.Context, method, target string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, method, target, nil)
	r.RemoteAddr = net.JoinHostPort(testIP, "40000")
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, r)
	return rec
}
