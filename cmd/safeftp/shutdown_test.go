package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/saddemu/safeftp/internal/scanner"
)

func TestSignalContextSecondSignalForces(t *testing.T) {
	sigs := make(chan os.Signal, 2)
	forced := make(chan struct{}, 2)
	ctx, stop := signalContext(context.Background(), sigs, func() { forced <- struct{}{} })
	defer stop()

	select {
	case <-ctx.Done():
		t.Fatal("ctx cancelled before any signal")
	default:
	}
	sigs <- syscall.SIGTERM
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("first signal did not cancel the context")
	}
	select {
	case <-forced:
		t.Fatal("first signal forced an exit")
	default:
	}
	sigs <- os.Interrupt
	select {
	case <-forced:
	case <-time.After(5 * time.Second):
		t.Fatal("second signal did not force an exit")
	}
}

func TestSignalContextStopEndsWatcher(t *testing.T) {
	sigs := make(chan os.Signal, 2)
	forced := make(chan struct{}, 1)
	ctx, stop := signalContext(context.Background(), sigs, func() { forced <- struct{}{} })
	stop()
	stop() // idempotent
	if ctx.Err() == nil {
		t.Fatal("stop did not cancel the context")
	}
	sigs <- os.Interrupt
	sigs <- os.Interrupt
	select {
	case <-forced:
		t.Fatal("forced after stop")
	case <-time.After(50 * time.Millisecond): // negative check: nothing may happen
	}
}

// A scanner stuck in a syscall cannot be interrupted: serve must give up
// after shutdownGrace, say so, and leave the roots open.
func TestServeScannerHangBounded(t *testing.T) {
	cfg, data, _ := verifyEnv(t)
	write(t, filepath.Join(data, "a.txt"), "alpha")
	before := runtime.NumGoroutine()
	oldGrace, oldRun := shutdownGrace, runScanner
	shutdownGrace = 200 * time.Millisecond
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseScanner := func() { releaseOnce.Do(func() { close(release) }) }
	runScanner = func(_ context.Context, _ *scanner.Scanner) {
		entered <- struct{}{}
		<-release // a scanner stuck in a syscall ignores ctx
	}
	t.Cleanup(func() {
		releaseScanner()
		shutdownGrace, runScanner = oldGrace, oldRun
	})
	addrCh := make(chan net.Addr, 1)
	listenOverride = "127.0.0.1:0"
	listenHook = func(a net.Addr) { addrCh <- a }
	t.Cleanup(func() { listenOverride = ""; listenHook = nil })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out, errb bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, []string{"-config", cfg}, &out, &errb) }()
	select {
	case <-entered:
	case code := <-done:
		t.Fatalf("serve exited early: %d %q", code, errb.String())
	case <-time.After(10 * time.Second):
		t.Fatal("scanner never started")
	}
	<-addrCh
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("code = %d, stderr=%q", code, errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not return with a hung scanner")
	}
	if !strings.Contains(errb.String(), `"msg":"scanner did not stop; exiting without closing roots"`) {
		t.Fatalf("log lacks the hang message: %q", errb.String())
	}
	// Releasing the hung scanner must not leave goroutines behind.
	releaseScanner()
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before+2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > before+2 {
		t.Fatalf("goroutines: %d before, %d after release (tolerance 2)", before, got)
	}
}

func TestVersionText(t *testing.T) {
	old := readBuildInfo
	t.Cleanup(func() { readBuildInfo = old })
	readBuildInfo = func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{
			GoVersion: "go1.99.1",
			Settings:  []debug.BuildSetting{{Key: "vcs", Value: "git"}, {Key: "vcs.revision", Value: "0123456789abcdef"}},
		}, true
	}
	if got, want := versionText(), "safeftp dev\nbuilt with go1.99.1\nrevision 0123456789abcdef\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	readBuildInfo = func() (*debug.BuildInfo, bool) { return &debug.BuildInfo{GoVersion: "go1.99.1"}, true }
	if got, want := versionText(), "safeftp dev\nbuilt with go1.99.1\n"; got != want {
		t.Fatalf("no vcs: got %q, want %q", got, want)
	}
	readBuildInfo = func() (*debug.BuildInfo, bool) { return nil, false }
	if got, want := versionText(), "safeftp dev\n"; got != want {
		t.Fatalf("no build info: got %q, want %q", got, want)
	}
}
