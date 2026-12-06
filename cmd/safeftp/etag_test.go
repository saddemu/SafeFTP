package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// serveOnce starts serve with cfgPath, HEADs path and stops; it returns the
// ETag.
func serveOnce(t *testing.T, cfgPath, path string) string {
	t.Helper()
	addrCh := make(chan net.Addr, 1)
	listenOverride = "127.0.0.1:0"
	listenHook = func(a net.Addr) { addrCh <- a }
	t.Cleanup(func() { listenOverride = ""; listenHook = nil })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out, errb bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, []string{"-config", cfgPath}, &out, &errb) }()
	var addr net.Addr
	select {
	case addr = <-addrCh:
	case code := <-done:
		t.Fatalf("serve exited early: %d stderr=%q", code, errb.String())
	case <-time.After(10 * time.Second):
		t.Fatal("no listen address")
	}
	req, err := http.NewRequest(http.MethodHead, "http://"+addr.String()+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("HEAD %s: %d", path, resp.StatusCode)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("serve exit %d: %s", code, errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop")
	}
	return resp.Header.Get("Etag")
}

// TestServeETagStableAcrossRestarts (L-01): the ETag key lives in
// <cache_dir>/etag.key (0600), so a restart with the same cache dir keeps
// every download ETag (If-Range resumes keep working) and another cache
// dir gives other ETags.
func TestServeETagStableAcrossRestarts(t *testing.T) {
	cfgPath := writeConfig(t)
	dir := filepath.Dir(cfgPath)
	if err := os.WriteFile(filepath.Join(dir, "data", "f.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first := serveOnce(t, cfgPath, "/docs/main/f.txt")
	if first == "" {
		t.Fatal("no ETag")
	}
	fi, err := os.Lstat(filepath.Join(dir, "cache", "etag.key"))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("etag.key mode %v, want 0600", fi.Mode().Perm())
	}
	if second := serveOnce(t, cfgPath, "/docs/main/f.txt"); second != first {
		t.Fatalf("ETag changed across a restart: %s -> %s", first, second)
	}
	// Same data, another cache dir: another key.
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "config2.yaml")
	cfg2 := strings.Replace(string(raw), filepath.Join(dir, "cache"), filepath.Join(dir, "cache2"), 1)
	if err := os.WriteFile(other, []byte(cfg2), 0o600); err != nil { //nolint:gosec // G703: other is a test temp file
		t.Fatal(err)
	}
	if third := serveOnce(t, other, "/docs/main/f.txt"); third == first {
		t.Fatalf("another cache dir kept the ETag %s", first)
	}
}
