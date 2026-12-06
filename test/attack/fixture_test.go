//go:build unix

// Package attack is the malicious request corpus: real HTTP servers built
// with server.New and server.NewHTTPServer, attacked with hand-written
// request bytes over raw TCP so no client library can normalise them.
package attack

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/saddemu/safeftp/internal/config"
	"github.com/saddemu/safeftp/internal/i18n"
	"github.com/saddemu/safeftp/internal/integrity"
	"github.com/saddemu/safeftp/internal/resolve"
	"github.com/saddemu/safeftp/internal/scanner"
	"github.com/saddemu/safeftp/internal/server"
	"github.com/saddemu/safeftp/internal/web"
	webdist "github.com/saddemu/safeftp/web"
)

const (
	sentinelOutside = "SAFEFTP-SENTINEL-OUTSIDE"
	sentinelHidden  = "SAFEFTP-SENTINEL-HIDDEN"
	siteName        = "Attack Mirror"
	baseURL         = "https://files.example.com"
	testHost        = "files.example.com"

	// bigSize is the sparse file used to hold a download slot: far larger
	// than any socket buffer, so the handler stays inside ServeContent.
	bigSize = 256 << 20

	defaultTimeout = 5 * time.Second
	fastTimeout    = time.Second
)

// Active content that a browser would execute if served inline.
const (
	evilHTML = "<!doctype html><script>alert(document.domain)</script>\n"
	evilSVG  = `<svg xmlns="http://www.w3.org/2000/svg" onload="alert(document.domain)"><script>alert(1)</script></svg>` + "\n"
)

// aISO is the content of a.iso: 4096 bytes, so range offsets are checkable.
var aISO = bytes.Repeat([]byte("0123456789abcdef"), 256)

// securityHeaders must appear verbatim, exactly once, on every response
// the handler produces (hsts is enabled in every instance).
var securityHeaders = [...][2]string{
	{"Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'"},
	{"X-Content-Type-Options", "nosniff"},
	{"Referrer-Policy", "no-referrer"},
	{"Permissions-Policy", "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=(), interest-cohort=(), clipboard-read=(), clipboard-write=(self)"},
	{"Cross-Origin-Opener-Policy", "same-origin"},
	{"Cross-Origin-Resource-Policy", "same-origin"},
	{"Strict-Transport-Security", "max-age=63072000; includeSubDomains"},
}

// errorTitles are the generic page titles of internal/server.
var errorTitles = map[int]string{
	http.StatusNotFound:                     "Not found",
	http.StatusMethodNotAllowed:             "Method not allowed",
	http.StatusRequestedRangeNotSatisfiable: "Range not satisfiable",
	http.StatusTooManyRequests:              "Too many requests",
}

// fixture is the on-disk tree shared by every instance of one test:
//
//	<tmp>/outside/secret.txt         sentinelOutside
//	<tmp>/root                       source iso/linux
//	  a.iso, sub/b.iso, empty.iso, big.iso   served files (big.iso sparse)
//	  evil.html, evil.svg            active content, must stay a download
//	  .env, sub/.env, x.part, Thumbs.db, .git/config   sentinelHidden
//	  link-out -> ../outside/secret.txt, abs-out -> <tmp>/outside,
//	  link-up -> .., link-in -> a.iso, link-sub -> sub, pipe-link -> pipe
//	  pipe (FIFO), sock (unix socket), hostile names
//	/dev                             source dev/dev, when present
type fixture struct {
	tmp     string
	root    string
	has     map[string]bool // optional entries that could be created
	leaks   []string        // must never appear in any response
	devPath string          // "" when /dev/null is missing
}

func mustWrite(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	tmp := t.TempDir()
	fx := &fixture{tmp: tmp, root: filepath.Join(tmp, "root"), has: map[string]bool{}}
	outside := filepath.Join(tmp, "outside")
	mustWrite(t, filepath.Join(outside, "secret.txt"), []byte(sentinelOutside+"\n"))
	mustWrite(t, filepath.Join(fx.root, "a.iso"), aISO)
	mustWrite(t, filepath.Join(fx.root, "sub", "b.iso"), []byte("b-iso\n"))
	mustWrite(t, filepath.Join(fx.root, "empty.iso"), nil)
	mustWrite(t, filepath.Join(fx.root, "evil.html"), []byte(evilHTML))
	mustWrite(t, filepath.Join(fx.root, "evil.svg"), []byte(evilSVG))
	for _, n := range []string{".env", "sub/.env", "x.part", "Thumbs.db", ".git/config"} {
		mustWrite(t, filepath.Join(fx.root, filepath.FromSlash(n)), []byte(sentinelHidden+"\n"))
	}
	big, err := os.Create(filepath.Join(fx.root, "big.iso"))
	if err != nil {
		t.Fatal(err)
	}
	if err := big.Truncate(bigSize); err != nil {
		t.Fatal(err)
	}
	if err := big.Close(); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, filepath.Join("..", "outside", "secret.txt"), filepath.Join(fx.root, "link-out"))
	mustSymlink(t, outside, filepath.Join(fx.root, "abs-out"))
	mustSymlink(t, "..", filepath.Join(fx.root, "link-up"))
	mustSymlink(t, "a.iso", filepath.Join(fx.root, "link-in"))
	mustSymlink(t, "sub", filepath.Join(fx.root, "link-sub"))

	if err := syscall.Mkfifo(filepath.Join(fx.root, "pipe"), 0o600); err == nil {
		fx.has["pipe"] = true
		mustSymlink(t, "pipe", filepath.Join(fx.root, "pipe-link"))
		fx.has["pipe-link"] = true
	}
	// A unix socket path is limited to ~104 bytes; deep temp dirs skip it.
	if ln, err := net.Listen("unix", filepath.Join(fx.root, "sock")); err == nil {
		t.Cleanup(func() { _ = ln.Close() })
		fx.has["sock"] = true
	}
	for _, n := range []string{nameQuote, nameScript, nameSVG, nameBidi, nameCRLF, nameApos, namePct, nameTab, nameBack, nameBadUTF} {
		if err := os.WriteFile(filepath.Join(fx.root, n), []byte("hostile\n"), 0o600); err == nil {
			fx.has[n] = true
		}
	}
	if fi, err := os.Stat("/dev/null"); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		fx.devPath = "/dev"
		fx.has["dev"] = true
	}

	fx.leaks = []string{sentinelOutside, sentinelHidden, tmp, "/data", "goroutine", "panic", "runtime."}
	if resolved, err := filepath.EvalSymlinks(tmp); err == nil && resolved != tmp {
		fx.leaks = append(fx.leaks, resolved)
	}
	return fx
}

// instanceOpts selects the knobs that differ between instances.
type instanceOpts struct {
	follow    bool
	trusted   []string
	htmlRPS   int // 0: effectively unlimited
	htmlBurst int
	perIP     int // 0: default
}

type instance struct {
	fx     *fixture
	addr   string
	hasher *integrity.Hasher
	pages  map[i18n.Lang]map[int][]byte // generic error pages, rendered independently
}

// start builds config, resolver and handler and serves them on a loopback
// listener with the production http.Server settings.
func (fx *fixture) start(t *testing.T, o instanceOpts) *instance {
	t.Helper()
	q := strconv.Quote
	if o.htmlRPS == 0 {
		o.htmlRPS, o.htmlBurst = 100000, 100000
	}
	if o.perIP == 0 {
		o.perIP = 16
	}
	trusted := make([]string, len(o.trusted))
	for i, p := range o.trusted {
		trusted[i] = q(p)
	}
	var y strings.Builder
	y.WriteString("site_name: " + q(siteName) + "\n")
	y.WriteString("base_url: " + q(baseURL) + "\n")
	y.WriteString("hsts: true\n")
	y.WriteString("follow_symlinks: " + strconv.FormatBool(o.follow) + "\n")
	y.WriteString(`hidden_patterns: [".*", "*.part", "Thumbs.db"]` + "\n")
	y.WriteString("trusted_proxies: [" + strings.Join(trusted, ", ") + "]\n")
	y.WriteString("limits:\n")
	y.WriteString("  html_rps: " + strconv.Itoa(o.htmlRPS) + "\n")
	y.WriteString("  html_burst: " + strconv.Itoa(o.htmlBurst) + "\n")
	y.WriteString("  downloads_per_ip: " + strconv.Itoa(o.perIP) + "\n")
	y.WriteString("sections:\n  - name: iso\n    sources:\n      - name: linux\n        path: " + q(fx.root) + "\n")
	if fx.devPath != "" {
		y.WriteString("  - name: dev\n    sources:\n      - name: dev\n        path: " + q(fx.devPath) + "\n")
	}
	cfg, err := config.Parse(strings.NewReader(y.String()))
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	res, err := resolve.New(cfg.Sections, resolve.Options{HiddenPatterns: cfg.HiddenPatterns, FollowSymlinks: cfg.FollowSymlinks})
	if err != nil {
		t.Fatalf("resolver: %v", err)
	}
	assets, err := web.LoadAssets(webdist.Dist, "dist")
	if err != nil {
		t.Fatalf("assets (run make web): %v", err)
	}
	// The index comes from a real scan of the fixture, so search rows see
	// exactly what the scanner's eligibility rules let through.
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	cache, err := integrity.OpenCache(t.TempDir(), quiet)
	if err != nil {
		t.Fatalf("cache: %v", err)
	}
	hasher := integrity.NewHasher(res, cache, integrity.HasherOptions{Wall: func() time.Time { return time.Now().Add(24 * time.Hour) }}, quiet)
	sc := scanner.New(res, time.Hour, quiet, scanner.Options{Hasher: hasher, Cache: cache})
	if _, err := sc.ScanOnce(context.Background()); err != nil {
		t.Fatalf("scan: %v", err)
	}
	h, err := server.New(server.Options{
		Cache:    cache,
		Hasher:   hasher,
		Search:   sc.Current,
		Config:   cfg,
		Resolver: res,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Version:  "attack",
		Assets:   assets,
	})
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := server.NewHTTPServer(ln.Addr().String(), h)
	srv.ErrorLog = log.New(io.Discard, "", 0) // expected protocol errors are noise here
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), defaultTimeout)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			_ = srv.Close()
		}
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve: %v", err)
		}
		sctx, scancel := context.WithTimeout(context.Background(), defaultTimeout)
		defer scancel()
		_ = hasher.Stop(sctx)
		_ = res.Close()
	})

	rd, err := web.NewRenderer(assets)
	if err != nil {
		t.Fatal(err)
	}
	pages := map[i18n.Lang]map[int][]byte{}
	for _, lang := range []i18n.Lang{i18n.En, i18n.It} {
		pages[lang] = make(map[int][]byte, len(errorTitles))
		for status, title := range errorTitles {
			var b bytes.Buffer
			chrome := web.Chrome{SiteName: siteName, L: i18n.For(lang), Loc: time.UTC, TZ: "UTC"}
			if err := rd.Error(&b, web.ErrorData{Chrome: chrome, Status: status}); err != nil {
				t.Fatal(err)
			}
			if h1 := "<h1>" + strconv.Itoa(status) + " " + title + "</h1>"; lang == i18n.En && !strings.Contains(b.String(), h1) {
				t.Fatalf("generic page %d lacks %q", status, h1)
			}
			pages[lang][status] = b.Bytes()
		}
	}
	return &instance{fx: fx, addr: ln.Addr().String(), pages: pages, hasher: hasher}
}

// request is one hand-written HTTP/1.x request.
type request struct {
	method, target string
	proto          string   // default HTTP/1.1
	headers        []string // key, value pairs in wire order
	noHost         bool     // omit the default Host header
	body           string
	raw            string // sent verbatim when set
}

func (r request) bytes() []byte {
	if r.raw != "" {
		return []byte(r.raw)
	}
	proto := r.proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	var b bytes.Buffer
	b.WriteString(r.method + " " + r.target + " " + proto + "\r\n")
	if !r.noHost {
		b.WriteString("Host: " + testHost + "\r\n")
	}
	b.WriteString("Connection: close\r\n")
	for i := 0; i+1 < len(r.headers); i += 2 {
		b.WriteString(r.headers[i] + ": " + r.headers[i+1] + "\r\n")
	}
	b.WriteString("\r\n")
	b.WriteString(r.body)
	return b.Bytes()
}

// requestMethod is the method http.ReadResponse needs to frame the body.
func (r request) requestMethod() string {
	if r.raw != "" {
		m, _, _ := strings.Cut(r.raw, " ")
		return m
	}
	return r.method
}

type response struct {
	raw     []byte // every byte received, for the leak scan
	method  string // request method, for body expectations
	status  int
	header  http.Header
	body    []byte
	elapsed time.Duration
}

// send writes req on a fresh connection and reads until the server closes
// it. No response within timeout fails the test.
func (in *instance) send(t *testing.T, req request, timeout time.Duration) response {
	t.Helper()
	start := time.Now()
	conn, err := net.DialTimeout("tcp", in.addr, timeout)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(start.Add(timeout)); err != nil {
		t.Fatal(err)
	}
	// The server may answer (431, 400) and close before reading the whole
	// request, so writing must not block reading.
	wrote := make(chan error, 1)
	go func() {
		_, err := conn.Write(req.bytes())
		wrote <- err
	}()
	raw, rerr := io.ReadAll(conn)
	elapsed := time.Since(start)
	werr := <-wrote
	if errors.Is(rerr, os.ErrDeadlineExceeded) {
		t.Fatalf("no complete response within %v (got %d bytes)", timeout, len(raw))
	}
	if len(raw) == 0 {
		t.Fatalf("empty response: read %v, write %v", rerr, werr)
	}
	return parseResponse(t, raw, req.requestMethod(), elapsed)
}

func parseResponse(t *testing.T, raw []byte, method string, elapsed time.Duration) response {
	t.Helper()
	br := bufio.NewReader(bytes.NewReader(raw))
	resp, err := http.ReadResponse(br, &http.Request{Method: method})
	if err != nil {
		t.Fatalf("unparseable response %q: %v", truncateBytes(raw, 512), err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	// Every request asks for Connection: close (or is one pipelined
	// attack), so exactly one response may arrive before the close.
	if rest, _ := io.ReadAll(br); len(rest) != 0 {
		t.Errorf("%d bytes after the response: %q", len(rest), truncateBytes(rest, 300))
	}
	return response{raw: raw, method: method, status: resp.StatusCode, header: resp.Header, body: body, elapsed: elapsed}
}

func truncateBytes(b []byte, n int) []byte {
	if len(b) > n {
		return b[:n]
	}
	return b
}

// row is one attack: the request, the acceptable statuses and extra checks.
type row struct {
	name       string
	req        request
	want       []int // acceptable statuses
	wantFollow []int // overrides want on the follow_symlinks: true instance
	// preHandler marks statuses produced by net/http before the handler
	// (400, 414, 431, 501): those carry no security headers.
	preHandler bool
	fast       bool     // the response must arrive within 1 s (FIFO, devices)
	hashed     bool     // wait until the hasher has drained before sending
	needs      string   // fixture entry that must exist, else the row is skipped
	forbid     []string // extra strings that must not appear in the response
	check      func(t *testing.T, r response, follow bool)
}

// runTable runs every row against a follow_symlinks false and a true
// instance. The peer (127.0.0.1) is not a trusted proxy here.
func runTable(t *testing.T, rows []row) {
	t.Helper()
	runTableFx(t, func(*fixture) []row { return rows })
}

// runTableFx is runTable for rows whose checks need the fixture.
func runTableFx(t *testing.T, mk func(*fixture) []row) {
	t.Helper()
	fx := newFixture(t)
	rows := mk(fx)
	for _, mode := range []struct {
		name   string
		follow bool
	}{{"nofollow", false}, {"follow", true}} {
		in := fx.start(t, instanceOpts{follow: mode.follow, trusted: []string{"172.30.53.1/32"}})
		for _, rw := range rows {
			t.Run(mode.name+"/"+rw.name, func(t *testing.T) {
				if rw.needs != "" && !fx.has[rw.needs] {
					t.Skipf("fixture entry %q could not be created on this filesystem", rw.needs)
				}
				if rw.hashed {
					in.waitHashed(t)
				}
				timeout := defaultTimeout
				if rw.fast {
					timeout = fastTimeout
				}
				r := in.send(t, rw.req, timeout)
				wantStatus := rw.want
				if mode.follow && rw.wantFollow != nil {
					wantStatus = rw.wantFollow
				}
				in.check(t, rw, r, wantStatus)
				if rw.fast && r.elapsed >= fastTimeout {
					t.Errorf("response took %v, want < %v", r.elapsed, fastTimeout)
				}
				if rw.check != nil {
					rw.check(t, r, mode.follow)
				}
			})
		}
	}
}

// check applies the assertions every row shares: (a) status, (b) no leak
// anywhere in the raw response, (c) security headers, plus the generic
// error page for every handler-produced 404/405/416/429.
func (in *instance) check(t *testing.T, rw row, r response, wantStatus []int) {
	t.Helper()
	if !slices.Contains(wantStatus, r.status) {
		t.Errorf("status %d, want one of %v; response %q", r.status, wantStatus, truncateBytes(r.raw, 300))
	}
	lower := bytes.ToLower(r.raw)
	if slices.Contains(r.header.Values("Content-Encoding"), "gzip") {
		// The raw bytes are compressed; scan the decoded body too.
		plain, err := gunzipBody(r.body)
		if err != nil {
			t.Errorf("gunzip response body: %v", err)
		}
		lower = append(lower, bytes.ToLower(plain)...)
	}
	for _, s := range append(slices.Clone(in.fx.leaks), rw.forbid...) {
		if bytes.Contains(lower, []byte(strings.ToLower(s))) {
			t.Errorf("response leaks %q", s)
		}
	}
	if rw.preHandler {
		// Proves net/http answered before the handler: its plain-text
		// error, without the handler's security headers.
		if got := r.header.Get("Content-Type"); got != "text/plain; charset=utf-8" {
			t.Errorf("pre-handler Content-Type = %q", got)
		}
		if v := r.header.Values("Content-Security-Policy"); len(v) != 0 {
			t.Errorf("pre-handler response carries CSP %q", v)
		}
		return
	}
	checkSecurityHeaders(t, r.header)
	if v := r.header.Values("Server"); len(v) != 0 {
		t.Errorf("Server header %q", v)
	}
	lang := i18n.En
	if hdrs := rw.req.headers; len(hdrs) >= 2 {
		for i := 0; i+1 < len(hdrs); i += 2 {
			if strings.EqualFold(hdrs[i], "Accept-Language") && strings.HasPrefix(hdrs[i+1], "it") {
				lang = i18n.It
			}
		}
	}
	page, generic := in.pages[lang][r.status]
	if !generic {
		return
	}
	wantBody := page
	if rw.req.requestMethod() == http.MethodHead {
		wantBody = nil
	}
	if !bytes.Equal(r.body, wantBody) {
		t.Errorf("status %d body is not the generic page: %q", r.status, truncateBytes(r.body, 300))
	}
	if got := r.header.Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Errorf("error Content-Type = %q", got)
	}
	// A generic page carries nothing request- or file-specific: only the
	// headers below may appear.
	allowed := map[string]bool{
		"Cache-Control": true, "Content-Length": true, "Content-Type": true,
		"Connection": true, "Date": true,
		"Allow":         r.status == http.StatusMethodNotAllowed,
		"Retry-After":   r.status == http.StatusTooManyRequests,
		"Content-Range": r.status == http.StatusRequestedRangeNotSatisfiable,
	}
	for _, kv := range securityHeaders {
		allowed[kv[0]] = true
	}
	for k, v := range r.header {
		if !allowed[k] && k != "Vary" {
			t.Errorf("error response carries %s %q", k, v)
		}
	}
	for _, v := range r.header.Values("Vary") {
		for p := range strings.SplitSeq(v, ",") {
			if p = strings.TrimSpace(p); p != "Accept-Language" && p != "Accept-Encoding" {
				t.Errorf("error response Vary carries %q (in %q)", p, v)
			}
		}
	}
	if got := r.header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("error Cache-Control = %q, want no-store", got)
	}
	if r.status == http.StatusMethodNotAllowed {
		if got := r.header.Values("Allow"); len(got) != 1 || got[0] != "GET, HEAD" {
			t.Errorf("Allow = %q, want [GET, HEAD]", got)
		}
	}
	if r.status == http.StatusTooManyRequests {
		if ra := r.header.Get("Retry-After"); ra == "" || strings.Trim(ra, "0123456789") != "" {
			t.Errorf("Retry-After = %q", ra)
		}
	}
}

func checkSecurityHeaders(t *testing.T, h http.Header) {
	t.Helper()
	for _, kv := range securityHeaders {
		if got := h.Values(kv[0]); len(got) != 1 || got[0] != kv[1] {
			t.Errorf("%s = %q, want [%q]", kv[0], got, kv[1])
		}
	}
}

// --- client identity spoofing (threat model 5.3, 5.4) --------------------

// spoofCase sends consecutive requests whose spoofable headers vary and
// expects the limiter to see one client. HTML cases use html_rps 1 and
// html_burst 2 on /iso/linux/; slot cases hold one big.iso download open
// (downloads_per_ip 1) and send a HEAD for the second.
type spoofCase struct {
	name    string
	trusted bool // the instance trusts 127.0.0.1/32 (the test peer)
	slot    bool
	hdr     func(i int) []string
	want    []int // status of request i
}

func ip4(prefix string, i int) string { return prefix + strconv.Itoa(i+1) }

var spoofCases = []spoofCase{
	{
		name: "untrusted peer rotating xff", want: []int{200, 200, 429},
		hdr: func(i int) []string { return []string{"X-Forwarded-For", ip4("203.0.113.", i)} },
	},
	{
		name: "untrusted peer rotating cf-connecting-ip", want: []int{200, 200, 429},
		hdr: func(i int) []string { return []string{"CF-Connecting-IP", ip4("203.0.113.", i)} },
	},
	{
		name: "untrusted peer rotating other client headers", want: []int{200, 200, 429},
		hdr: func(i int) []string {
			a := ip4("203.0.113.", i)
			return []string{
				"X-Real-IP", a, "True-Client-IP", a, "X-Client-IP", a, "Fastly-Client-IP", a,
				"Forwarded", "for=" + a, "X-Forwarded-For", a + ", " + a,
			}
		},
	},
	{
		name: "trusted peer spoofed left-most xff", trusted: true, want: []int{200, 200, 429},
		hdr: func(i int) []string { return []string{"X-Forwarded-For", ip4("198.51.100.", i) + ", 203.0.113.7"} },
	},
	{
		name: "trusted peer spoofed xff on separate lines", trusted: true, want: []int{200, 200, 429},
		hdr: func(i int) []string {
			return []string{"X-Forwarded-For", ip4("198.51.100.", i), "X-Forwarded-For", "203.0.113.7"}
		},
	},
	{
		name: "trusted peer rotating cf-connecting-ip", trusted: true, want: []int{200, 200, 429},
		hdr: func(i int) []string {
			return []string{"X-Forwarded-For", "203.0.113.8", "CF-Connecting-IP", ip4("198.51.100.", i)}
		},
	},
	{
		name: "trusted peer malformed right-most xff", trusted: true, want: []int{200, 200, 429},
		hdr: func(i int) []string { return []string{"X-Forwarded-For", ip4("198.51.100.", i) + ", unknown"} },
	},
	{
		name: "trusted peer xff of trusted hops only", trusted: true, want: []int{200, 200, 429},
		hdr: func(i int) []string {
			return []string{"X-Forwarded-For", "172.30.53.1", "CF-Connecting-IP", ip4("198.51.100.", i)}
		},
	},
	{
		name: "trusted peer ipv6 clients share a /64", trusted: true, want: []int{200, 200, 429},
		hdr: func(i int) []string { return []string{"X-Forwarded-For", "2001:db8::" + strconv.Itoa(i+1)} },
	},
	{
		// Control: without it the cases above could pass because trust is
		// ignored altogether.
		name: "trusted peer distinct clients are distinct", trusted: true, want: []int{200, 200, 200, 200},
		hdr: func(i int) []string { return []string{"X-Forwarded-For", ip4("203.0.113.", i)} },
	},
	{
		name: "untrusted peer download slot rotating xff", slot: true, want: []int{200, 429},
		hdr: func(i int) []string { return []string{"X-Forwarded-For", ip4("203.0.113.", i)} },
	},
	{
		name: "trusted peer download slot spoofed left-most xff", trusted: true, slot: true, want: []int{200, 429},
		hdr: func(i int) []string { return []string{"X-Forwarded-For", ip4("198.51.100.", i) + ", 203.0.113.20"} },
	},
	{
		name: "trusted peer download slot distinct clients", trusted: true, slot: true, want: []int{200, 200},
		hdr: func(i int) []string { return []string{"X-Forwarded-For", ip4("203.0.113.", i)} },
	},
}

// runSpoof runs each case on its own instance, so every case starts with
// a fresh limiter.
func runSpoof(t *testing.T, cases []spoofCase) {
	t.Helper()
	fx := newFixture(t)
	for _, c := range cases {
		t.Run("spoof/"+c.name, func(t *testing.T) {
			o := instanceOpts{trusted: []string{"172.30.53.1/32"}}
			if c.trusted {
				o.trusted = append(o.trusted, "127.0.0.1/32")
			}
			if c.slot {
				o.perIP = 1
			} else {
				o.htmlRPS, o.htmlBurst = 1, 2
			}
			in := fx.start(t, o)
			if c.slot {
				runSlotCase(t, in, c)
				return
			}
			rows := make([]row, len(c.want))
			resps := make([]response, len(c.want))
			start := time.Now()
			for i := range c.want {
				rows[i] = row{name: c.name, req: get("/iso/linux/", c.hdr(i)...)}
				resps[i] = in.send(t, rows[i].req, defaultTimeout)
			}
			// html_rps 1 refills a token per second: a run this slow could
			// legitimately see no 429.
			if el := time.Since(start); el >= 900*time.Millisecond {
				t.Skipf("requests took %v, too slow for a 1 rps limiter", el)
			}
			for i, st := range c.want {
				in.check(t, rows[i], resps[i], []int{st})
			}
		})
	}
}

// runSlotCase holds a big.iso download open (headers read, body not) so
// its slot stays taken, then sends a HEAD that needs a second slot.
func runSlotCase(t *testing.T, in *instance, c spoofCase) {
	t.Helper()
	held := get("/iso/linux/big.iso", c.hdr(0)...)
	conn, err := net.DialTimeout("tcp", in.addr, defaultTimeout)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(defaultTimeout)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(held.bytes()); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("held download: %v", err)
	}
	// The body is deliberately left unread: the handler stays blocked in
	// ServeContent with the slot taken until conn is closed. Closing conn
	// first makes Body.Close return at once instead of draining 256 MiB.
	defer func() {
		_ = conn.Close()
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != c.want[0] || resp.ContentLength != bigSize {
		t.Fatalf("held download: status %d length %d, want %d %d", resp.StatusCode, resp.ContentLength, c.want[0], bigSize)
	}
	checkSecurityHeaders(t, resp.Header)

	rw := row{name: c.name, req: head("/iso/linux/big.iso", c.hdr(1)...)}
	r := in.send(t, rw.req, defaultTimeout)
	in.check(t, rw, r, c.want[1:2])
	if r.status == http.StatusTooManyRequests {
		if got := r.header.Get("Retry-After"); got != "5" {
			t.Errorf("Retry-After = %q, want 5 (download 429)", got)
		}
	}
}

// waitHashed blocks until the background hasher has drained its queue.
func (in *instance) waitHashed(t *testing.T) {
	t.Helper()
	select {
	case <-in.hasher.Idle():
	case <-time.After(60 * time.Second):
		t.Fatal("hasher did not go idle")
	}
}
