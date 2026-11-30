package server

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/saddemu/safeftp/internal/config"
)

var wantSecurity = map[string]string{
	"Content-Security-Policy":      "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'",
	"X-Content-Type-Options":       "nosniff",
	"Referrer-Policy":              "no-referrer",
	"Permissions-Policy":           "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=(), interest-cohort=(), clipboard-read=(), clipboard-write=(self)",
	"Cross-Origin-Opener-Policy":   "same-origin",
	"Cross-Origin-Resource-Policy": "same-origin",
}

func checkSecurityHeaders(t *testing.T, name string, h http.Header, hsts bool) {
	t.Helper()
	for k, want := range wantSecurity {
		if got := h.Values(k); len(got) != 1 || got[0] != want {
			t.Errorf("%s: %s = %q, want exactly [%q]", name, k, got, want)
		}
	}
	got := h.Values("Strict-Transport-Security")
	switch {
	case hsts && (len(got) != 1 || got[0] != hstsValue):
		t.Errorf("%s: HSTS = %q, want [%q]", name, got, hstsValue)
	case !hsts && len(got) != 0:
		t.Errorf("%s: HSTS present without cfg.HSTS: %q", name, got)
	}
}

// panicRoute registers a test-only route that panics after setting
// download headers, to prove they are dropped from the 500 page.
func panicRoute(s *server) {
	s.testRoutes = map[string]http.HandlerFunc{
		"/-/panic": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Disposition", "attachment")
			w.Header().Set("Content-Type", "application/octet-stream")
			panic("boom /data/secret/path")
		},
	}
}

func TestSecurityHeaders(t *testing.T) {
	for _, hsts := range []bool{false, true} {
		t.Run("hsts="+strconv.FormatBool(hsts), func(t *testing.T) {
			f := newFixture(t, func(c *config.Config) {
				c.HSTS = hsts
				c.Limits.HTMLBurst = 1
				c.Limits.HTMLRPS = 1
			})
			panicRoute(f.s)
			// Fixed clock: the HTML bucket never refills during the test.
			f.s.html.now = func() time.Time { return fixedMtime }

			ok := f.doFrom("198.51.100.1", "GET", "/iso/linux/")
			if ok.Code != 200 {
				t.Fatalf("listing: %d", ok.Code)
			}
			etag := ok.Header().Get("Etag")
			cases := []struct {
				name   string
				rec    *httptest.ResponseRecorder
				status int
			}{
				{"200 listing", ok, 200},
				{"200 download", f.do("GET", "/iso/linux/hello.txt"), 200},
				{"404", f.doFrom("198.51.100.2", "GET", "/nope/"), 404},
				{"404 reserved", f.doFrom("198.51.100.3", "GET", "/-/nope"), 404},
				{"405", f.do("POST", "/"), 405},
				{"429", f.doFrom("198.51.100.1", "GET", "/iso/linux/"), 429},
				{"416", f.do("GET", "/iso/linux/big.bin", "Range", many("0-0", 9)), 416},
				{"304", f.doFrom("198.51.100.4", "GET", "/iso/linux/", "If-None-Match", etag), 304},
				{"301", f.doFrom("198.51.100.5", "GET", "/iso"), 301},
				{"500", f.do("GET", "/-/panic"), 500},
				{"healthz", f.do("GET", "/-/healthz"), 200},
			}
			for _, c := range cases {
				if c.rec.Code != c.status {
					t.Errorf("%s: status %d, want %d", c.name, c.rec.Code, c.status)
				}
				checkSecurityHeaders(t, c.name, c.rec.Header(), hsts)
			}
		})
	}
}

func TestPanicRecovered(t *testing.T) {
	f := newFixture(t)
	panicRoute(f.s)
	rec := f.do("GET", "/-/panic")
	checkErrorResponse(t, "panic", rec, 500)
	if strings.Contains(rec.Body.String(), "boom") || strings.Contains(rec.Body.String(), "/data") {
		t.Error("panic text reached the client")
	}
	recs := logRecords(t, f.logs.String())
	var found bool
	for _, r := range recs {
		if r["msg"] == "panic" {
			found = true
			if r["level"] != "ERROR" {
				t.Errorf("panic level = %v", r["level"])
			}
			if s, _ := r["stack"].(string); !strings.Contains(s, "goroutine") {
				t.Errorf("panic record has no stack: %q", s)
			}
		}
	}
	if !found {
		t.Fatal("no panic record logged")
	}
}

func TestPanicAfterWriteAborts(t *testing.T) {
	f := newFixture(t)
	f.s.testRoutes = map[string]http.HandlerFunc{
		"/-/late": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "partial")
			panic("late")
		},
	}
	defer func() {
		if p := recover(); p != http.ErrAbortHandler { //nolint:errorlint // sentinel identity is the contract
			t.Fatalf("recovered %v, want http.ErrAbortHandler", p)
		}
	}()
	f.do("GET", "/-/late")
	t.Fatal("handler returned normally after a late panic")
}

func TestTimeoutPage(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.Limits.HandlerTimeout = time.Millisecond })
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	f.s.testRoutes = map[string]http.HandlerFunc{
		"/-/slow": f.s.withTimeout(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			<-release
			_, _ = io.WriteString(w, "late")
		})).ServeHTTP,
	}
	rec := f.do("GET", "/-/slow")
	if rec.Code != 503 {
		t.Fatalf("status %d", rec.Code)
	}
	want := errorPage(t, 503, "Service unavailable")
	if rec.Body.String() != want {
		t.Errorf("body = %q, want %q", rec.Body.String(), want)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
	checkSecurityHeaders(t, "503", rec.Header(), false)
}

func TestMethods(t *testing.T) {
	f := newFixture(t)
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT", "PROPFIND"} {
		for _, target := range []string{"/", "/iso/linux/hello.txt", "/-/healthz"} {
			rec := f.do(m, target)
			name := m + " " + target
			checkErrorResponse(t, name, rec, 405)
			if got := rec.Header().Values("Allow"); len(got) != 1 || got[0] != "GET, HEAD" {
				t.Errorf("%s: Allow = %q", name, got)
			}
			checkSecurityHeaders(t, name, rec.Header(), false)
		}
	}

	bodies := []struct {
		name string
		mk   func() *http.Request
	}{
		{"content-length", func() *http.Request {
			return httptest.NewRequest("GET", "/", strings.NewReader("x"))
		}},
		{"chunked", func() *http.Request {
			r := httptest.NewRequest("GET", "/iso/linux/hello.txt", strings.NewReader("x"))
			r.ContentLength = -1
			r.TransferEncoding = []string{"chunked"}
			return r
		}},
		{"identity te", func() *http.Request {
			r := httptest.NewRequest("HEAD", "/", nil)
			r.TransferEncoding = []string{"identity"}
			return r
		}},
	}
	for _, b := range bodies {
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, b.mk())
		if rec.Code != 405 || rec.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("GET with body (%s): %d Allow=%q", b.name, rec.Code, rec.Header().Get("Allow"))
		}
	}
	if rec := f.do("GET", "/", "Content-Length", "0"); rec.Code != 200 {
		t.Errorf("GET with Content-Length: 0 = %d, want 200", rec.Code)
	}

	// "OPTIONS *" must reach our handler, not net/http's built-in 200.
	srv := NewHTTPServer("", f.h)
	ts := httptest.NewUnstartedServer(f.h)
	ts.Config = srv
	ts.Start()
	defer ts.Close()
	conn, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, "OPTIONS * HTTP/1.1\r\nHost: files.example.com\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 405 || resp.Header.Get("Allow") != "GET, HEAD" {
		t.Errorf("OPTIONS *: %d Allow=%q", resp.StatusCode, resp.Header.Get("Allow"))
	}
	checkSecurityHeaders(t, "OPTIONS *", resp.Header, false)
}

// TestBodyRejectClosesConnection: a refused request body (here Content-
// Length plus chunked, a smuggling pattern) must end the connection after
// the 405 (RFC 9112 6.1), so a pipelined second request is never read.
func TestBodyRejectClosesConnection(t *testing.T) {
	f := newFixture(t)
	ts := httptest.NewUnstartedServer(f.h)
	ts.Config = NewHTTPServer("", f.h)
	ts.Start()
	defer ts.Close()
	for _, first := range []string{
		"GET /iso/linux/hello.txt HTTP/1.1\r\nHost: files.example.com\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: files.example.com\r\nContent-Length: 1\r\n\r\nx",
	} {
		conn, err := net.Dial("tcp", ts.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		second := "GET /iso/linux/hello.txt HTTP/1.1\r\nHost: files.example.com\r\n\r\n"
		if _, err := io.WriteString(conn, first+second); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 405 || !resp.Close {
			t.Errorf("%.40q: status %d, close %v; want 405 and Connection: close", first, resp.StatusCode, resp.Close)
		}
		if rest, err := io.ReadAll(br); err != nil || len(rest) != 0 {
			t.Errorf("%.40q: pipelined request answered: %d bytes, err %v", first, len(rest), err)
		}
		_ = conn.Close()
	}
}

func logRecords(t *testing.T, out string) []map[string]any {
	t.Helper()
	var recs []map[string]any
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("log line is not JSON: %q", sc.Text())
		}
		recs = append(recs, m)
	}
	return recs
}

func requestRecords(t *testing.T, out string) []map[string]any {
	t.Helper()
	var recs []map[string]any
	for _, r := range logRecords(t, out) {
		if r["msg"] == "request" {
			recs = append(recs, r)
		}
	}
	return recs
}

func TestAccessLog(t *testing.T) {
	f := newFixture(t)
	long := "/iso/" + strings.Repeat("a", 600)
	reqs := []struct {
		method, target string
		hdr            []string
		status         int
		path           string
		bytes          float64
		level          string
		rng            bool
		page           string
	}{
		{"GET", "/iso/linux/hello.txt", nil, 200, "/iso/linux/hello.txt", 13, "INFO", false, ""},
		{"GET", "/iso/linux/hello.txt", []string{"Range", "bytes=0-4"}, 206, "/iso/linux/hello.txt", 5, "INFO", true, ""},
		{"GET", "/iso/linux/a%0Ab?q=secretquery", nil, 404, "/iso/linux/a%0Ab", -1, "INFO", false, ""},
		{"GET", "/-/healthz", nil, 200, "/-/healthz", 3, "DEBUG", false, ""},
		{"POST", "/x", nil, 405, "/x", -1, "INFO", false, ""},
		{"HEAD", "/iso/linux/hello.txt", nil, 200, "/iso/linux/hello.txt", 0, "INFO", false, ""},
		{"GET", "/iso/linux/?q=secretquery&page=1", nil, 200, "/iso/linux/", -1, "INFO", false, "1"},
		{"GET", "/iso/linux/?page=" + strings.Repeat("9", 40), nil, 404, "/iso/linux/", -1, "INFO", false, strings.Repeat("9", 16)},
		{"GET", long, nil, 404, long[:512], -1, "INFO", false, ""},
		// Not a valid encoding: RequestPath refuses it, so nothing is logged as path.
		{"GET", `/iso/linux/a"b`, nil, 404, "", -1, "INFO", false, ""},
	}
	for _, r := range reqs {
		f.do(r.method, r.target, r.hdr...)
	}
	out := f.logs.String()
	recs := requestRecords(t, out)
	if len(recs) != len(reqs) {
		t.Fatalf("%d request records, want %d:\n%s", len(recs), len(reqs), out)
	}
	for i, r := range reqs {
		got := recs[i]
		if got["method"] != r.method || got["path"] != r.path || got["status"] != float64(r.status) ||
			got["level"] != r.level || got["range"] != r.rng || got["ip"] != testIP {
			t.Errorf("record %d = %v", i, got)
		}
		if r.bytes >= 0 && got["bytes"] != r.bytes {
			t.Errorf("record %d bytes = %v, want %v", i, got["bytes"], r.bytes)
		}
		if _, ok := got["bytes"].(float64); !ok {
			t.Errorf("record %d: bytes missing", i)
		}
		if _, ok := got["dur_ms"].(float64); !ok {
			t.Errorf("record %d: dur_ms missing", i)
		}
		if p, ok := got["page"]; (r.page == "") == ok || (ok && p != r.page) {
			t.Errorf("record %d page = %v, want %q", i, p, r.page)
		}
	}
	for _, leak := range []string{f.root, "secretquery", "\"q\""} {
		if strings.Contains(out, leak) {
			t.Errorf("log contains %q:\n%s", leak, out)
		}
	}
	// The 404 also emits a debug record with the resolver's reason.
	var reasons int
	for _, r := range logRecords(t, out) {
		if r["msg"] == "not found" {
			reasons++
			if r["level"] != "DEBUG" || r["reason"] == nil || r["reason"] == "" {
				t.Errorf("not-found record = %v", r)
			}
		}
	}
	if reasons == 0 {
		t.Error("no debug not-found record with a reason")
	}
}

func TestAccessLogAnonymized(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.Log.AnonymizeIP = true })
	f.doFrom("192.0.2.77", "GET", "/-/healthz")
	f.doFrom("2001:db8:1:2:3::1", "GET", "/-/healthz")
	recs := requestRecords(t, f.logs.String())
	if len(recs) != 2 || recs[0]["ip"] != "192.0.2.0" || recs[1]["ip"] != "2001:db8:1::" {
		t.Errorf("anonymised ips = %v", recs)
	}
}

func TestRateLimitHTML(t *testing.T) {
	f := newFixture(t, func(c *config.Config) {
		c.Limits.HTMLRPS = 1
		c.Limits.HTMLBurst = 2
	})
	now := fixedMtime
	f.s.html.now = func() time.Time { return now }

	// Downloads do not consume HTML tokens.
	for range 5 {
		if rec := f.do("GET", "/iso/linux/hello.txt"); rec.Code != 200 {
			t.Fatalf("download: %d", rec.Code)
		}
	}
	for i := range 2 {
		if rec := f.do("GET", "/iso/linux/"); rec.Code != 200 {
			t.Fatalf("listing %d: %d", i, rec.Code)
		}
	}
	rec := f.do("GET", "/iso/linux/")
	checkErrorResponse(t, "3rd listing", rec, 429)
	if got := rec.Header().Values("Retry-After"); len(got) != 1 || got[0] != "1" {
		t.Errorf("Retry-After = %q, want [1]", got)
	}
	// Redirects and 404s are HTML too; downloads still pass.
	if got := f.do("GET", "/iso").Code; got != 429 {
		t.Errorf("redirect while limited: %d", got)
	}
	if got := f.do("GET", "/nope").Code; got != 429 {
		t.Errorf("404 while limited: %d", got)
	}
	if got := f.do("GET", "/iso/linux/hello.txt").Code; got != 200 {
		t.Errorf("download while limited: %d", got)
	}
	// Another address has its own bucket.
	if got := f.doFrom("198.51.100.7", "GET", "/iso/linux/").Code; got != 200 {
		t.Errorf("other IP: %d", got)
	}
	// IPv6 addresses aggregate per /64; a 4in6 address is its IPv4 key.
	for i, ip := range []string{"2001:db8:a:b::1", "2001:db8:a:b::2"} {
		if got := f.doFrom(ip, "GET", "/").Code; got != 200 {
			t.Errorf("v6 #%d: %d", i, got)
		}
	}
	if got := f.doFrom("2001:db8:a:b:ffff::9", "GET", "/").Code; got != 429 {
		t.Errorf("same /64 third request: %d, want 429", got)
	}
	if got := f.doFrom("2001:db8:a:c::1", "GET", "/").Code; got != 200 {
		t.Errorf("other /64: %d", got)
	}
	if got := f.doFrom("::ffff:"+testIP, "GET", "/").Code; got != 429 {
		t.Errorf("4in6 of a limited IPv4: %d, want 429", got)
	}

	// Retry-After is the ceiling in whole seconds.
	f2 := newFixture(t, func(c *config.Config) {
		c.Limits.HTMLRPS = 1
		c.Limits.HTMLBurst = 1
	})
	f2.s.html.now = func() time.Time { return now }
	f2.do("GET", "/")
	now = now.Add(100 * time.Millisecond)
	if got := f2.do("GET", "/").Header().Get("Retry-After"); got != "1" {
		t.Errorf("Retry-After after 100ms = %q, want 1", got)
	}
	f3 := newFixture(t, func(c *config.Config) {
		c.Limits.HTMLRPS = 1
		c.Limits.HTMLBurst = 1
	})
	f3.s.html.rps = 0.4 // 2.5 s per token
	f3.s.html.now = func() time.Time { return now }
	f3.do("GET", "/")
	if got := f3.do("GET", "/").Header().Get("Retry-After"); got != "3" {
		t.Errorf("Retry-After for 2.5s = %q, want 3", got)
	}
}

func TestHTMLLimiterIPv6Prefix(t *testing.T) {
	f := newFixture(t, func(c *config.Config) {
		c.Limits.HTMLRPS = 1
		c.Limits.HTMLBurst = 1
	})
	f.s.html.now = func() time.Time { return fixedMtime }
	if got := f.doFrom("2001:db8:a:b::1", "GET", "/iso/").Code; got != 200 {
		t.Fatalf("first: %d", got)
	}
	rec := f.doFrom("2001:db8:a:b::2", "GET", "/iso/")
	checkErrorResponse(t, "same /64", rec, 429)
	if got := rec.Header().Get("Retry-After"); got != "1" {
		t.Errorf("Retry-After = %q", got)
	}
	if got := f.doFrom("2001:db8:a:c::1", "GET", "/iso/").Code; got != 200 {
		t.Errorf("other /64: %d, want 200", got)
	}
}

func TestLimiterKey(t *testing.T) {
	cases := []struct{ in, want string }{
		{"192.0.2.1", "192.0.2.1"},
		{"::ffff:192.0.2.1", "192.0.2.1"},
		{"2001:db8:1:2:3:4:5:6", "2001:db8:1:2::"},
		{"2001:db8:1:2::", "2001:db8:1:2::"},
	}
	for _, c := range cases {
		if got := limiterKey(netip.MustParseAddr(c.in)); got != netip.MustParseAddr(c.want) {
			t.Errorf("limiterKey(%s) = %s, want %s", c.in, got, c.want)
		}
	}
	if got := limiterKey(netip.Addr{}); got.IsValid() {
		t.Errorf("zero addr key = %v", got)
	}
}

func TestRetryAfterSeconds(t *testing.T) {
	cases := []struct {
		d    time.Duration
		want string
	}{
		{0, "1"}, {time.Millisecond, "1"}, {time.Second, "1"}, {1001 * time.Millisecond, "2"}, {2500 * time.Millisecond, "3"},
	}
	for _, c := range cases {
		if got := retryAfter(c.d); got != c.want {
			t.Errorf("retryAfter(%v) = %q, want %q", c.d, got, c.want)
		}
	}
}
