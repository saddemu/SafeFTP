package server

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/saddemu/safeftp/internal/config"
	"github.com/saddemu/safeftp/internal/resolve"
	"github.com/saddemu/safeftp/internal/web"
	webdist "github.com/saddemu/safeftp/web"
)

// BenchmarkListing1000 serves the HTML listing of a 1,000-entry directory
// through the full handler stack (middleware, limiter, resolver, rendering).
// The listing paginates at 500 entries, so one request renders the first page.
func BenchmarkListing1000(b *testing.B) {
	root := b.TempDir()
	dir := filepath.Join(root, "big")
	if err := os.Mkdir(dir, 0o750); err != nil {
		b.Fatal(err)
	}
	for i := range 1000 {
		p := filepath.Join(dir, fmt.Sprintf("file-%04d-Café.tar.gz", i))
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			b.Fatal(err)
		}
	}
	yml := "site_name: Bench\nbase_url: https://files.example.com/\nsections:\n" +
		"  - name: iso\n    sources:\n      - name: big\n        path: " + strconv.Quote(root) + "\n"
	cfg, err := config.Parse(strings.NewReader(yml))
	if err != nil {
		b.Fatal(err)
	}
	cfg.Limits.HTMLBurst = 1 << 30 // the limiter must not shed the benchmark's own requests
	res, err := resolve.New(cfg.Sections, resolve.Options{HiddenPatterns: cfg.HiddenPatterns, FollowSymlinks: cfg.FollowSymlinks})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = res.Close() })
	assets, err := web.LoadAssets(webdist.Dist, "dist")
	if err != nil {
		b.Fatalf("assets (run make web): %v", err)
	}
	s, err := newServer(Options{
		Config: cfg, Resolver: res, Version: testVersion, Assets: assets,
		Logger: slog.New(slog.NewJSONHandler(io.Discard, nil)),
	})
	if err != nil {
		b.Fatal(err)
	}
	h := s.handler()

	probe := httptest.NewRecorder()
	pr := httptest.NewRequest("GET", "/iso/big/big/", nil)
	pr.RemoteAddr = net.JoinHostPort(testIP, "40000")
	h.ServeHTTP(probe, pr)
	if !strings.Contains(probe.Body.String(), "file-0499") || !strings.Contains(probe.Body.String(), "Page 1 of 2") {
		b.Fatalf("unexpected listing (status %d, %d bytes)", probe.Code, probe.Body.Len())
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		r := httptest.NewRequest("GET", "/iso/big/big/", nil)
		r.RemoteAddr = net.JoinHostPort(testIP, "40000")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != 200 {
			b.Fatalf("status %d", rec.Code)
		}
	}
}
