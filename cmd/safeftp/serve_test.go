package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	if err := os.Mkdir(data, 0o750); err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf(`site_name: Test
base_url: https://files.example.com
listen: 127.0.0.1:5803
sections:
  - name: docs
    sources:
      - name: main
        path: %s
`, data)
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestServeBadConfig(t *testing.T) {
	var out, errb bytes.Buffer
	missing := filepath.Join(t.TempDir(), "missing.yaml")
	if code := runServe(context.Background(), []string{"-config", missing}, &out, &errb); code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if !strings.HasPrefix(errb.String(), "safeftp: ") {
		t.Fatalf("stderr = %q", errb.String())
	}
}

func TestServeBadFlag(t *testing.T) {
	var out, errb bytes.Buffer
	if code := runServe(context.Background(), []string{"-unknown"}, &out, &errb); code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "unknown") {
		t.Fatalf("stderr = %q", errb.String())
	}
}

func TestServeStartsAndStops(t *testing.T) {
	cfgPath := writeConfig(t)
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
	case <-time.After(5 * time.Second):
		t.Fatal("no listen address")
	}
	resp, err := http.Get("http://" + addr.String() + "/-/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("healthz status = %d", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q", got)
	}

	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("code = %d, stderr=%q", code, errb.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not stop")
	}
	log := errb.String()
	for _, want := range []string{`"msg":"starting"`, `"msg":"stopped"`} {
		if !strings.Contains(log, want) {
			t.Fatalf("log missing %s: %q", want, log)
		}
	}
	if strings.Contains(log, "/data") {
		t.Fatalf("log leaks path: %q", log)
	}
}

func TestHealthcheck(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer ok.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(500)
	}))
	defer bad.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, ok.URL, http.StatusFound)
	}))
	defer redir.Close()
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()

	for _, c := range []struct {
		name, url string
		code      int
	}{{"200", ok.URL, 0}, {"500", bad.URL, 1}, {"redirect", redir.URL, 1}, {"unreachable", deadURL, 1}} {
		var out, errb bytes.Buffer
		code := run([]string{"healthcheck", "-url", c.url}, &out, &errb)
		if code != c.code {
			t.Fatalf("%s: code = %d, want %d", c.name, code, c.code)
		}
		want := ""
		if c.code != 0 {
			want = "healthcheck: unhealthy\n"
		}
		if errb.String() != want || out.Len() != 0 {
			t.Fatalf("%s: out=%q err=%q", c.name, out.String(), errb.String())
		}
	}
	var out, errb bytes.Buffer
	if code := run([]string{"healthcheck", "-bogus"}, &out, &errb); code != 2 {
		t.Fatalf("bad flag code = %d", code)
	}
}
