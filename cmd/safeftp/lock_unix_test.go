//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/saddemu/safeftp/internal/integrity"
)

const (
	lockMsg      = "cache in use by a running server; stop it first"
	serveLockMsg = "cache in use (another server or verify -update); stop it first"
)

func startServe(t *testing.T, cfgPath string) (stop func() int, errb *bytes.Buffer) {
	t.Helper()
	addrCh := make(chan net.Addr, 1)
	listenOverride = "127.0.0.1:0"
	listenHook = func(a net.Addr) { addrCh <- a }
	t.Cleanup(func() { listenOverride = ""; listenHook = nil })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	var out bytes.Buffer
	errb = &bytes.Buffer{}
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, []string{"-config", cfgPath}, &out, errb) }()
	select {
	case <-addrCh:
	case code := <-done:
		t.Fatalf("serve exited early: %d stderr=%q", code, errb.String())
	case <-time.After(10 * time.Second):
		t.Fatal("no listen address")
	}
	return func() int {
		cancel()
		select {
		case code := <-done:
			return code
		case <-time.After(10 * time.Second):
			t.Fatal("serve did not stop")
			return -1
		}
	}, errb
}

func TestVerifyUpdateRefusedWhileServing(t *testing.T) {
	cfg, data, cache := verifyEnv(t)
	write(t, filepath.Join(data, "a.txt"), "alpha")
	stop, _ := startServe(t, cfg)

	code, out, errb := verify(t, "-config", cfg, "-update")
	if code != 2 || !strings.Contains(errb, lockMsg) || out != "" {
		t.Fatalf("code=%d out=%q err=%q, want 2 and %q", code, out, errb, lockMsg)
	}
	// Read-only verify never locks.
	if code, _, errb := verify(t, "-config", cfg); code != 0 && code != 1 {
		t.Fatalf("read-only verify while serving: code=%d err=%q", code, errb)
	}
	if code := stop(); code != 0 {
		t.Fatalf("serve code = %d", code)
	}
	// Released at shutdown.
	if code, out, errb := verify(t, "-config", cfg, "-update"); code != 0 {
		t.Fatalf("after stop: code=%d out=%q err=%q", code, out, errb)
	}
	_ = cache
}

func TestServeRefusedWhileVerifyUpdating(t *testing.T) {
	cfg, _, cache := verifyEnv(t)
	if err := os.MkdirAll(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	release, err := integrity.LockCacheDir(cache) // what verify -update holds
	if err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	code := runServe(context.Background(), []string{"-config", cfg}, &out, &errb)
	release()
	if code != 1 || !strings.Contains(errb.String(), serveLockMsg) {
		t.Fatalf("code=%d err=%q, want 1 and %q", code, errb.String(), serveLockMsg)
	}
}

func TestVerifyUpdateLockRefusedByOtherHolder(t *testing.T) {
	cfg, _, cache := verifyEnv(t)
	if err := os.MkdirAll(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	release, err := integrity.LockCacheDir(cache)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if code, _, errb := verify(t, "-config", cfg, "-update"); code != 2 || !strings.Contains(errb, lockMsg) {
		t.Fatalf("code=%d err=%q", code, errb)
	}
}

func TestServeStartupHousekeepingAndWarnings(t *testing.T) {
	cfg, _, cache := verifyEnv(t)
	if err := os.MkdirAll(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(cache, "hashes.json.tmp-123")
	write(t, old, "x")
	past := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	fresh := filepath.Join(cache, "hashes.json.tmp-456")
	write(t, fresh, "x")
	keyPath := filepath.Join(filepath.Dir(cfg), "signing.key")
	keyBytes, err := os.ReadFile("../../internal/minisign/testdata/test.key")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyBytes, 0o640); err != nil { //nolint:gosec // G306: the test needs a lax mode
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0o640); err != nil { //nolint:gosec // G302: umask may have cleared bits
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	write(t, cfg, string(raw)+"signing:\n  key_file: "+keyPath+"\n")
	stop, errb := startServe(t, cfg)
	if _, err := os.Lstat(old); !os.IsNotExist(err) {
		t.Errorf("stale temp file kept: %v", err)
	}
	if _, err := os.Lstat(fresh); err != nil {
		t.Errorf("fresh temp file removed: %v", err)
	}
	if code := stop(); code != 0 {
		t.Fatalf("code = %d", code)
	}
	want := `"msg":"signing.key_file is readable by group or others; chmod 0400"`
	if !strings.Contains(errb.String(), want) || strings.Contains(errb.String(), keyPath) {
		t.Fatalf("log = %q, want %s without the path", errb.String(), want)
	}
}
