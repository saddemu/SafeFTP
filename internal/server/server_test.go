package server

import (
	"bytes"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/saddemu/safeftp/internal/config"
	"github.com/saddemu/safeftp/internal/i18n"
	"github.com/saddemu/safeftp/internal/resolve"
	"github.com/saddemu/safeftp/internal/web"
	webdist "github.com/saddemu/safeftp/web"
)

const (
	testIP      = "192.0.2.10"
	testVersion = "test-version"
	hstsValue   = "max-age=63072000; includeSubDomains"
)

// bigData is the content of linux/big.bin: deterministic, not repetitive
// at small periods, so a wrong range offset shows.
var bigData = func() []byte {
	b := make([]byte, 100000)
	for i := range b {
		b[i] = byte((i*7 + i/251) % 251)
	}
	return b
}()

// fixedMtime is a whole second so If-Range dates compare exactly.
var fixedMtime = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type fixture struct {
	root string
	cfg  *config.Config
	res  *resolve.Resolver
	s    *server
	h    http.Handler
	logs *syncBuffer
}

func writeFile(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, fixedMtime, fixedMtime); err != nil {
		t.Fatal(err)
	}
}

// newFixture builds a temp tree, a parsed config and a server. Each mut
// runs on the config before the server is built.
func newFixture(t *testing.T, mut ...func(*config.Config)) *fixture {
	t.Helper()
	return newFixtureWith(t, nil, mut...)
}

// newFixtureWith is newFixture with a hook that completes the server
// Options (for example the integrity wiring) once the resolver exists.
func newFixtureWith(t *testing.T, opt func(*Options), mut ...func(*config.Config)) *fixture {
	t.Helper()
	root := t.TempDir()
	linux := filepath.Join(root, "linux")
	files := map[string][]byte{
		"linux/hello.txt":       []byte("hello, world\n"),
		"linux/big.bin":         bigData,
		"linux/a b/inner.txt":   []byte("inner\n"),
		"linux/sub/x.txt":       []byte("x\n"),
		"linux/ü.iso":           []byte("u"),
		"linux/.hidden":         []byte("secret"),
		"linux/a\nb":            []byte("bad name"),
		"bsd/readme.txt":        []byte("bsd\n"),
		"manual/guide.txt":      []byte("guide\n"),
		"linux/many/f1.txt":     []byte("1"),
		"linux/many/f2.txt":     []byte("2"),
		"linux/many/f3.txt":     []byte("3"),
		"linux/many/f4.txt":     []byte("4"),
		"linux/many/f5.txt":     []byte("5"),
		"linux/many/.f0.txt":    []byte("0"),
		"linux/sub/deeper/y.md": []byte("y\n"),
	}
	for name, data := range files {
		writeFile(t, filepath.Join(root, filepath.FromSlash(name)), data)
	}
	for _, d := range []string{"ü", "100%", "empty"} {
		if err := os.Mkdir(filepath.Join(linux, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	q := strconv.Quote
	yml := `site_name: Test Mirror
base_url: https://files.example.com/
sections:
  - name: iso
    sources:
      - name: linux
        path: ` + q(linux) + `
      - name: bsd
        path: ` + q(filepath.Join(root, "bsd")) + `
  - name: docs
    sources:
      - name: manual
        path: ` + q(filepath.Join(root, "manual")) + `
`
	cfg, err := config.Parse(strings.NewReader(yml))
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	// Most tests send many HTML requests from one address; the limiter
	// tests set their own values.
	cfg.Limits.HTMLBurst = 1000
	for _, m := range mut {
		m(cfg)
	}
	res, err := resolve.New(cfg.Sections, resolve.Options{HiddenPatterns: cfg.HiddenPatterns, FollowSymlinks: cfg.FollowSymlinks})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Close() })
	logs := &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	so := Options{Config: cfg, Resolver: res, Logger: logger, Version: testVersion, Assets: testAssets(t)}
	if opt != nil {
		opt(&so)
	}
	s, err := newServer(so)
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{root: root, cfg: cfg, res: res, s: s, h: s.handler(), logs: logs}
}

// do serves one request from testIP through a ResponseRecorder.
// hdr is a list of key, value pairs.
func (f *fixture) do(method, target string, hdr ...string) *httptest.ResponseRecorder {
	return f.doFrom(testIP, method, target, hdr...)
}

func (f *fixture) doFrom(ip, method, target string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	r.RemoteAddr = net.JoinHostPort(ip, "40000")
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Add(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, r)
	return rec
}

// errorPage renders the generic page the server must send for status.
// testAssets loads the real built assets; every test server uses it.
func testAssets(t *testing.T) *web.Assets {
	t.Helper()
	a, err := web.LoadAssets(webdist.Dist, "dist")
	if err != nil {
		t.Fatalf("assets (run make web): %v", err)
	}
	return a
}

func errorPage(t *testing.T, status int) string {
	t.Helper()
	rd, err := web.NewRenderer(testAssets(t))
	if err != nil {
		t.Fatal(err)
	}
	c := web.Chrome{SiteName: "Test Mirror", L: i18n.For(i18n.En), Loc: time.UTC, TZ: "UTC"}
	var b bytes.Buffer
	if err := rd.Error(&b, web.ErrorData{Chrome: c, Status: status}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

var titles = map[int]string{
	404: "Not found", 405: "Method not allowed", 416: "Range not satisfiable",
	429: "Too many requests", 500: "Internal server error", 503: "Service unavailable",
}

func checkErrorResponse(t *testing.T, name string, rec *httptest.ResponseRecorder, status int) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("%s: status %d, want %d", name, rec.Code, status)
	}
	want := errorPage(t, status)
	if h1 := "<h1>" + strconv.Itoa(status) + " " + titles[status] + "</h1>"; !strings.Contains(want, h1) {
		t.Errorf("%s: generic page lacks %q", name, h1)
	}
	if got := rec.Body.String(); got != want {
		t.Errorf("%s: body = %q, want generic page %q", name, got, want)
	}
	if got := rec.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Errorf("%s: Content-Type = %q", name, got)
	}
	if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(len(want)) {
		t.Errorf("%s: Content-Length = %q, want %d", name, got, len(want))
	}
	for _, h := range []string{"Content-Disposition", "Etag", "Last-Modified", "Accept-Ranges", "Content-Encoding"} {
		if v := rec.Header().Values(h); len(v) != 0 {
			t.Errorf("%s: unexpected %s: %q", name, h, v)
		}
	}
}

func TestHealthz(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.Limits.HTMLBurst = 1 })
	f.s.html.now = func() time.Time { return fixedMtime }
	for i := range 5 { // exempt from the HTML limiter
		for _, m := range []string{"GET", "HEAD"} {
			rec := f.do(m, "/-/healthz?x=1")
			if rec.Code != 200 {
				t.Fatalf("%s #%d: %d", m, i, rec.Code)
			}
			wantBody := "ok\n"
			if m == "HEAD" {
				wantBody = ""
			}
			if rec.Body.String() != wantBody {
				t.Errorf("%s body = %q", m, rec.Body.String())
			}
			h := rec.Header()
			if h.Get("Content-Type") != "text/plain; charset=utf-8" || h.Get("Cache-Control") != "no-store" || h.Get("Content-Length") != "3" {
				t.Errorf("%s headers = %v", m, h)
			}
		}
	}
	for i, p := range []string{"/-/healthz/", "/-/healthz/x", "/-/Healthz", "/-/healthz%2F", "/-/"} {
		checkErrorResponse(t, p, f.doFrom("203.0.113."+strconv.Itoa(i+1), "GET", p), 404)
	}
}

func TestNewHTTPServer(t *testing.T) {
	h := http.NewServeMux()
	s := NewHTTPServer(":5803", h)
	if s.Addr != ":5803" || s.Handler != h {
		t.Errorf("Addr/Handler not set: %q %v", s.Addr, s.Handler)
	}
	if s.ReadHeaderTimeout != 10*time.Second || s.ReadTimeout != 30*time.Second || s.IdleTimeout != 120*time.Second {
		t.Errorf("timeouts = %v %v %v", s.ReadHeaderTimeout, s.ReadTimeout, s.IdleTimeout)
	}
	if s.WriteTimeout != 0 {
		t.Errorf("WriteTimeout = %v, want 0", s.WriteTimeout)
	}
	if s.MaxHeaderBytes != 16384 {
		t.Errorf("MaxHeaderBytes = %d", s.MaxHeaderBytes)
	}
	if !s.DisableGeneralOptionsHandler {
		t.Error("DisableGeneralOptionsHandler is false: OPTIONS * would bypass the handler")
	}
	if s.ErrorLog == nil {
		t.Error("ErrorLog is nil")
	}
}

func TestNewValidates(t *testing.T) {
	f := newFixture(t)
	if _, err := New(Options{Resolver: f.res, Assets: testAssets(t)}); err == nil {
		t.Error("New without Config succeeded")
	}
	if _, err := New(Options{Config: f.cfg, Assets: testAssets(t)}); err == nil {
		t.Error("New without Resolver succeeded")
	}
	bad := *f.cfg
	bad.TrustedProxies = []string{"not-a-cidr"}
	if _, err := New(Options{Config: &bad, Resolver: f.res, Assets: testAssets(t)}); err == nil {
		t.Error("New with bad trusted_proxies succeeded")
	}
	h, err := New(Options{Config: f.cfg, Resolver: f.res, Assets: testAssets(t)}) // nil Logger is allowed
	if err != nil || h == nil {
		t.Fatalf("New: %v", err)
	}
}

func TestNoHostUsage(t *testing.T) {
	f := newFixture(t)
	for _, target := range []string{"/", "/iso/", "/iso/linux/", "/iso/linux/a%20b/", "/iso/linux/sub", "/nope"} {
		base := f.doFrom("198.51.100.1", "GET", target)
		evil := f.doFrom("198.51.100.2", "GET", target, "X-Forwarded-Host", "evil.example")
		r := httptest.NewRequest("GET", target, nil)
		r.Host = "evil.example"
		r.RemoteAddr = "198.51.100.3:1"
		hostRec := httptest.NewRecorder()
		f.h.ServeHTTP(hostRec, r)
		for _, rec := range []*httptest.ResponseRecorder{evil, hostRec} {
			if rec.Code != base.Code || rec.Body.String() != base.Body.String() || rec.Header().Get("Location") != base.Header().Get("Location") {
				t.Errorf("%s: Host changed the response", target)
			}
			if strings.Contains(rec.Body.String(), "evil") || strings.Contains(rec.Header().Get("Location"), "evil") {
				t.Errorf("%s: Host leaked into the response", target)
			}
		}
	}
}
