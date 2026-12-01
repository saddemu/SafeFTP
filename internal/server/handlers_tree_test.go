package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/saddemu/safeftp/internal/config"
)

func TestTreeRedirect(t *testing.T) {
	f := newFixture(t)
	redirects := []struct{ target, location string }{
		{"/iso", "/iso/"},
		{"/docs", "/docs/"},
		{"/iso/linux", "/iso/linux/"},
		{"/iso/linux/sub", "/iso/linux/sub/"},
		{"/iso/linux/sub/deeper", "/iso/linux/sub/deeper/"},
		{"/iso/linux/a%20b", "/iso/linux/a%20b/"},
		{"/iso/linux/%C3%BC", "/iso/linux/%C3%BC/"},
		{"/iso/linux/sub?page=2", "/iso/linux/sub/"},
		// Rebuilt from the validated, re-escaped segments, not the raw path.
		{"/iso/linux/100%25", "/iso/linux/100%25/"},
		{"/iso/linux/%73ub", "/iso/linux/sub/"},
		{"/iso/linux/%c3%bc", "/iso/linux/%C3%BC/"},
		{"/iso/%6Cinux", "/iso/linux/"},
	}
	for _, c := range redirects {
		rec := f.do("GET", c.target)
		if rec.Code != http.StatusMovedPermanently {
			t.Errorf("%s: status %d, want 301", c.target, rec.Code)
			continue
		}
		if got := rec.Header().Values("Location"); len(got) != 1 || got[0] != c.location {
			t.Errorf("%s: Location = %q, want %q", c.target, got, c.location)
		}
		if rec.Body.Len() != 0 {
			t.Errorf("%s: redirect has a body: %q", c.target, rec.Body.String())
		}
		// Following the redirect lands on a listing.
		if got := f.do("GET", c.location); got.Code != 200 {
			t.Errorf("%s: following %s = %d", c.target, c.location, got.Code)
		}
	}

	notFound := []string{
		"/iso/linux/hello.txt/",     // file with a trailing slash
		"/iso/linux/missing",        // no redirect before resolving
		"/iso/linux/missing/",       //
		"/iso/linux/../linux",       // traversal is 404, never a cleaning 301
		"/iso/linux/./sub",          //
		"/iso/linux/%2e%2e/linux",   //
		"/iso/linux/sub%2F",         // encoded slash is not a separator
		"/iso/linux/.hidden",        //
		"//iso",                     // empty segment
		"/iso//linux",               //
		"/nope",                     // unknown section
		"/iso/nope",                 // unknown source
		"/iso/linux/a%0Ab",          // control char
		"/iso/linux/sub/x.txt/",     //
		"/iso/linux/many/.f0.txt",   //
		"/iso/linux/%252e%252e/sub", // double encoding stays literal
	}
	for _, p := range notFound {
		checkErrorResponse(t, p, f.doFrom("203.0.113.1", "GET", p), 404)
	}
}

func TestListingPage(t *testing.T) {
	f := newFixture(t)
	rec := f.do("GET", "/iso/linux/")
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	h := rec.Header()
	if h.Get("Content-Type") != "text/html; charset=utf-8" || h.Get("Cache-Control") != "no-cache" {
		t.Errorf("headers = %v", h)
	}
	if h.Get("Content-Length") != strconv.Itoa(rec.Body.Len()) {
		t.Errorf("Content-Length = %q, body %d", h.Get("Content-Length"), rec.Body.Len())
	}
	etag := h.Get("Etag")
	if !strings.HasPrefix(etag, `W/"`) {
		t.Fatalf("ETag = %q, want weak", etag)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`href="./a%20b/"`,
		`href="./many/"`,
		`href="./sub/"`,
		`href="./%C3%BC/"`,
		`href="./hello.txt"`,
		`href="./%C3%BC.iso"`,
		`href="https://files.example.com/iso/linux/hello.txt"`,
		`href="https://files.example.com/iso/linux/%C3%BC.iso"`,
		`href="https://files.example.com/iso/linux/big.bin"`,
		`<span aria-hidden="true">/</span></a> <a href="/iso/"><bdi>iso</bdi></a> <span class="sep" aria-hidden="true">/</span> <a href="/iso/linux/"><bdi>linux</bdi></a> <span class="sep" aria-hidden="true">/</span></h1>`,
		"<title>/ \u2068iso\u2069 / \u2068linux\u2069 / — ",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("listing lacks %s", want)
		}
	}
	for _, bad := range []string{".hidden", "a\nb", f.root, "bad name"} {
		if strings.Contains(body, bad) {
			t.Errorf("listing contains %q", bad)
		}
	}
	// Directories never get a copy link.
	if strings.Contains(body, "https://files.example.com/iso/linux/sub") {
		t.Error("directory row has a copy URL")
	}

	nested := f.do("GET", "/iso/linux/a%20b/").Body.String()
	for _, want := range []string{
		`href="./inner.txt"`,
		`href="https://files.example.com/iso/linux/a%20b/inner.txt"`,
		`<a href="/iso/linux/a%20b/"><bdi>a b</bdi></a>`,
		"<title>/ \u2068iso\u2069 / \u2068linux\u2069 / \u2068a b\u2069 / — ",
	} {
		if !strings.Contains(nested, want) {
			t.Errorf("nested listing lacks %s", want)
		}
	}
	root := f.do("GET", "/").Body.String()
	for _, want := range []string{`href="./iso/"`, `href="./docs/"`, `<span aria-hidden="true">/</span></a></h1>`} {
		if !strings.Contains(root, want) {
			t.Errorf("root listing lacks %s", want)
		}
	}
	section := f.do("GET", "/iso/").Body.String()
	for _, want := range []string{`href="./linux/"`, `href="./bsd/"`, `aria-current="page"`} {
		if !strings.Contains(section, want) {
			t.Errorf("section listing lacks %s", want)
		}
	}
	if strings.Contains(root+section, "https://files.example.com") {
		t.Error("virtual levels must not carry copy URLs")
	}

	for _, inm := range []string{etag, strings.TrimPrefix(etag, "W/"), `"x", ` + etag, "*"} {
		nm := f.do("GET", "/iso/linux/", "If-None-Match", inm)
		if nm.Code != http.StatusNotModified || nm.Body.Len() != 0 {
			t.Errorf("If-None-Match %q: %d body %q", inm, nm.Code, nm.Body.String())
		}
		if nm.Header().Get("Etag") != etag || nm.Header().Get("Cache-Control") != "no-cache" {
			t.Errorf("304 headers = %v", nm.Header())
		}
	}
	if got := f.do("GET", "/iso/linux/", "If-None-Match", `W/"other"`); got.Code != 200 {
		t.Errorf("stale If-None-Match: %d", got.Code)
	}
}

func TestListingPagination(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.PageSize = 2 })
	ok := []struct {
		query      string
		has, lacks []string
	}{
		{"", []string{"f1.txt", "f2.txt", `href="?page=2" rel="next"`, "Page 1 of 3"}, []string{"f3.txt", `rel="prev"`}},
		{"?page=1", []string{"f1.txt", "f2.txt"}, []string{"f3.txt"}},
		{"?page=2", []string{"f3.txt", "f4.txt", `href="?page=1" rel="prev"`, `href="?page=3" rel="next"`}, []string{"f2.txt", "f5.txt"}},
		{"?page=3", []string{"f5.txt", `href="?page=2" rel="prev"`}, []string{"f4.txt", `rel="next"`}},
		{"?foo=bar&page=2", []string{"f3.txt"}, nil},
		{"?q=x", []string{"f1.txt"}, nil},
		{"?pag%65=2", []string{"f3.txt"}, nil}, // the key is decoded like url.ParseQuery does
	}
	for _, c := range ok {
		rec := f.do("GET", "/iso/linux/many/"+c.query)
		if rec.Code != 200 {
			t.Errorf("%q: status %d", c.query, rec.Code)
			continue
		}
		for _, s := range c.has {
			if !strings.Contains(rec.Body.String(), s) {
				t.Errorf("%q: lacks %s", c.query, s)
			}
		}
		for _, s := range c.lacks {
			if strings.Contains(rec.Body.String(), s) {
				t.Errorf("%q: contains %s", c.query, s)
			}
		}
	}
	bad := []string{
		"?page=4", "?page=999999", "?page=0", "?page=01", "?page=-1", "?page=+1", "?page=abc",
		"?page=", "?page", "?page=1&page=1", "?page=2&pag%65=2", "?page=1000000", "?page=%32",
		"?page=2;x", "?page=2%00", "?page=1.0", "?page=%201",
	}
	for _, q := range bad {
		checkErrorResponse(t, q, f.do("GET", "/iso/linux/many/"+q), 404)
	}
}

func TestListingEmptyAndSinglePage(t *testing.T) {
	f := newFixture(t)
	rec := f.do("GET", "/iso/linux/empty/")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `<p class="count">0 items</p>`) {
		t.Errorf("empty dir: %d, body %q", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `rel="next"`) || strings.Contains(rec.Body.String(), `rel="prev"`) {
		t.Error("empty dir has pagination links")
	}
	if got := f.do("GET", "/iso/linux/empty/?page=1").Code; got != 200 {
		t.Errorf("empty dir ?page=1: %d", got)
	}
	for _, dir := range []string{"/iso/linux/empty/", "/iso/linux/", "/iso/linux/sub/"} {
		for _, q := range []string{"?page=2", "?page=0", "?page=-1", "?page=abc", "?page=1&page=2"} {
			checkErrorResponse(t, dir+q, f.do("GET", dir+q), 404)
		}
	}
}

func TestListingTimeout(t *testing.T) {
	// An already-expired deadline: the listing stops and answers 503.
	f := newFixture(t, func(c *config.Config) { c.Limits.HandlerTimeout = time.Nanosecond })
	for _, m := range []string{"GET", "HEAD"} {
		rec := f.do(m, "/iso/linux/")
		if rec.Code != 503 {
			t.Fatalf("%s: status %d, want 503", m, rec.Code)
		}
		want := errorPage(t, 503)
		if m == "HEAD" {
			if rec.Body.Len() != 0 {
				t.Errorf("HEAD: body %q", rec.Body.String())
			}
		} else if rec.Body.String() != want {
			t.Errorf("%s: body = %q, want %q", m, rec.Body.String(), want)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
			t.Errorf("%s: Content-Type = %q", m, ct)
		}
		if v := rec.Header().Get("Etag"); v != "" {
			t.Errorf("%s: listing ETag leaked into the 503: %q", m, v)
		}
		if v := rec.Header().Get("Content-Length"); v != strconv.Itoa(len(want)) {
			t.Errorf("%s: Content-Length = %q, want %d", m, v, len(want))
		}
		if strings.Contains(rec.Body.String(), "hello.txt") {
			t.Errorf("%s: partial listing in the 503", m)
		}
		checkSecurityHeaders(t, m+" 503", rec.Header(), false)
	}
	ts := httptest.NewServer(f.h)
	defer ts.Close()
	if head := mustDo(t, ts, "HEAD", "/iso/linux/"); head.status != 503 || len(head.body) != 0 {
		t.Errorf("HEAD over the wire: %d body %q", head.status, head.body)
	}
	f2 := newFixture(t, func(c *config.Config) {
		c.Limits.HandlerTimeout = time.Nanosecond
		c.HSTS = true
	})
	checkSecurityHeaders(t, "503 hsts", f2.do("GET", "/iso/linux/").Header(), true)
	// Downloads and healthz are never under the timeout.
	if got := f.do("GET", "/iso/linux/big.bin").Code; got != 200 {
		t.Errorf("download under 1ns handler timeout: %d", got)
	}
	if got := f.do("GET", "/-/healthz").Code; got != 200 {
		t.Errorf("healthz under 1ns handler timeout: %d", got)
	}
}

func TestPageParam(t *testing.T) {
	cases := []struct {
		raw  string
		page int
		ok   bool
	}{
		{"", 1, true},
		{"page=1", 1, true},
		{"page=999999", 999999, true},
		{"a=1&page=7&b=2", 7, true},
		{"&&page=3&", 3, true},
		{"page=1000000", 0, false},
		{"page=0", 0, false},
		{"page=1&page=2", 0, false},
		{"page", 0, false},
		{"page=", 0, false},
		{"page=%31", 0, false},
		{"page=1%", 0, false},
		{"page%=1", 1, true}, // an undecodable key is another param
	}
	for _, c := range cases {
		page, ok := pageParam(c.raw)
		if page != c.page || ok != c.ok {
			t.Errorf("pageParam(%q) = %d, %v; want %d, %v", c.raw, page, ok, c.page, c.ok)
		}
	}
}

func TestListingHEAD(t *testing.T) {
	f := newFixture(t)
	ts := httptest.NewServer(f.h)
	defer ts.Close()
	for _, p := range []string{"/", "/iso/", "/iso/linux/", "/iso/linux/a%20b/"} {
		get := mustDo(t, ts, "GET", p)
		head := mustDo(t, ts, "HEAD", p)
		if get.status != 200 || head.status != 200 {
			t.Fatalf("%s: GET %d HEAD %d", p, get.status, head.status)
		}
		if len(head.body) != 0 {
			t.Errorf("%s: HEAD body %q", p, head.body)
		}
		for _, k := range []string{"Content-Type", "Content-Length", "Etag", "Cache-Control", "Content-Security-Policy"} {
			if get.hdr.Get(k) == "" || get.hdr.Get(k) != head.hdr.Get(k) {
				t.Errorf("%s: %s GET %q HEAD %q", p, k, get.hdr.Get(k), head.hdr.Get(k))
			}
		}
		if get.hdr.Get("Content-Length") != strconv.Itoa(len(get.body)) {
			t.Errorf("%s: Content-Length %q, body %d", p, get.hdr.Get("Content-Length"), len(get.body))
		}
	}
	// HEAD on an error keeps the status and headers, without a body.
	head := mustDo(t, ts, "HEAD", "/nope")
	if head.status != 404 || len(head.body) != 0 || head.hdr.Get("Content-Length") != strconv.Itoa(len(errorPage(t, 404))) {
		t.Errorf("HEAD 404: %d %q %v", head.status, head.body, head.hdr)
	}
}

type result struct {
	status int
	hdr    http.Header
	body   []byte
}

func mustDo(t *testing.T, ts *httptest.Server, method, path string, hdr ...string) result {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Without an explicit value the transport would add gzip and hide
	// Content-Length; tests compare raw bytes.
	req.Header.Set("Accept-Encoding", "identity")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return result{resp.StatusCode, resp.Header, b}
}
