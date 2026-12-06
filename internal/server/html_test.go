package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/saddemu/safeftp/internal/config"
	"github.com/saddemu/safeftp/internal/listing"
	"github.com/saddemu/safeftp/internal/resolve"
)

// hasVary reports whether any Vary line of h lists token.
func hasVary(h http.Header, token string) bool {
	for _, v := range h.Values("Vary") {
		for p := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(p), token) {
				return true
			}
		}
	}
	return false
}

func gunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	return out
}

func TestHTMLGzip(t *testing.T) {
	f := newFixture(t)
	plain := f.do("GET", "/iso/linux/")
	if plain.Code != 200 || plain.Body.Len() < 1024 {
		t.Fatalf("identity listing: %d, %d bytes (want >= 1024)", plain.Code, plain.Body.Len())
	}
	if plain.Header().Get("Content-Encoding") != "" || !hasVary(plain.Header(), "Accept-Encoding") {
		t.Errorf("identity listing: CE=%q Vary=%q", plain.Header().Get("Content-Encoding"), plain.Header().Values("Vary"))
	}

	t.Run("gzip", func(t *testing.T) {
		rec := f.do("GET", "/iso/linux/", "Accept-Encoding", "gzip")
		h := rec.Header()
		if h.Get("Content-Encoding") != "gzip" || !hasVary(h, "Accept-Encoding") || !hasVary(h, "Accept-Language") {
			t.Fatalf("CE=%q Vary=%q", h.Get("Content-Encoding"), h.Values("Vary"))
		}
		if got := h.Get("Content-Length"); got != strconv.Itoa(rec.Body.Len()) {
			t.Errorf("Content-Length = %q, body is %d bytes", got, rec.Body.Len())
		}
		if rec.Body.Len() >= plain.Body.Len() {
			t.Errorf("compressed %d >= identity %d", rec.Body.Len(), plain.Body.Len())
		}
		if !bytes.Equal(gunzip(t, rec.Body.Bytes()), plain.Body.Bytes()) {
			t.Error("decompressed body differs from identity body")
		}
		if h.Get("Content-Type") != "text/html; charset=utf-8" {
			t.Errorf("Content-Type = %q", h.Get("Content-Type"))
		}
	})
	t.Run("refused", func(t *testing.T) {
		rec := f.do("GET", "/iso/linux/", "Accept-Encoding", "gzip;q=0")
		if rec.Header().Get("Content-Encoding") != "" || !bytes.Equal(rec.Body.Bytes(), plain.Body.Bytes()) {
			t.Errorf("gzip;q=0 got CE=%q", rec.Header().Get("Content-Encoding"))
		}
		if !hasVary(rec.Header(), "Accept-Encoding") {
			t.Error("identity response lacks Vary: Accept-Encoding")
		}
	})
	t.Run("split header lines", func(t *testing.T) {
		rec := f.do("GET", "/iso/linux/", "Accept-Encoding", "br", "Accept-Encoding", "gzip")
		if rec.Header().Get("Content-Encoding") != "gzip" {
			t.Errorf("CE = %q", rec.Header().Get("Content-Encoding"))
		}
	})
	t.Run("threshold", func(t *testing.T) {
		// Every generic page is already over 1 KiB, so the boundary is
		// pinned with synthetic bodies of 1023 and 1024 bytes.
		f.s.testRoutes = map[string]http.HandlerFunc{
			"/-/small": func(w http.ResponseWriter, r *http.Request) {
				f.s.writeHTML(w, r, bytes.Repeat([]byte("a"), 1023))
			},
			"/-/exact": func(w http.ResponseWriter, r *http.Request) {
				f.s.writeHTML(w, r, bytes.Repeat([]byte("a"), 1024))
			},
		}
		small := f.do("GET", "/-/small", "Accept-Encoding", "gzip")
		if small.Header().Get("Content-Encoding") != "" || small.Body.Len() != 1023 ||
			small.Header().Get("Content-Length") != "1023" || !hasVary(small.Header(), "Accept-Encoding") {
			t.Errorf("1023 bytes: CE=%q len=%d CL=%q", small.Header().Get("Content-Encoding"), small.Body.Len(), small.Header().Get("Content-Length"))
		}
		exact := f.do("GET", "/-/exact", "Accept-Encoding", "gzip")
		if exact.Header().Get("Content-Encoding") != "gzip" || !bytes.Equal(gunzip(t, exact.Body.Bytes()), bytes.Repeat([]byte("a"), 1024)) {
			t.Errorf("1024 bytes: CE=%q", exact.Header().Get("Content-Encoding"))
		}
	})
	t.Run("error page", func(t *testing.T) {
		rec := f.do("GET", "/nope/", "Accept-Encoding", "gzip")
		if rec.Code != 404 || rec.Header().Get("Content-Encoding") != "gzip" {
			t.Fatalf("status %d CE=%q", rec.Code, rec.Header().Get("Content-Encoding"))
		}
		if string(gunzip(t, rec.Body.Bytes())) != errorPage(t, 404) {
			t.Error("decompressed 404 is not the generic page")
		}
		if rec.Header().Get("Content-Length") != strconv.Itoa(rec.Body.Len()) || !hasVary(rec.Header(), "Accept-Encoding") {
			t.Errorf("CL=%q Vary=%q", rec.Header().Get("Content-Length"), rec.Header().Values("Vary"))
		}
	})
	t.Run("head", func(t *testing.T) {
		get := f.do("GET", "/iso/linux/", "Accept-Encoding", "gzip")
		head := f.do("HEAD", "/iso/linux/", "Accept-Encoding", "gzip")
		if head.Body.Len() != 0 {
			t.Errorf("HEAD body %d bytes", head.Body.Len())
		}
		if head.Header().Get("Content-Encoding") != "gzip" {
			t.Errorf("HEAD CE = %q", head.Header().Get("Content-Encoding"))
		}
		if head.Header().Get("Content-Length") != strconv.Itoa(get.Body.Len()) {
			t.Errorf("HEAD CL = %q, GET body %d", head.Header().Get("Content-Length"), get.Body.Len())
		}
	})
}

func TestDownloadNeverCompressed(t *testing.T) {
	f := newFixture(t)
	body := bytes.Repeat([]byte("compressible text\n"), 256)[:4096]
	writeFile(t, filepath.Join(f.root, "linux", "text4k.txt"), body)
	rec := f.do("GET", "/iso/linux/text4k.txt", "Accept-Encoding", "gzip, br")
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	if ce := rec.Header().Values("Content-Encoding"); len(ce) != 0 {
		t.Errorf("Content-Encoding = %q", ce)
	}
	if got := rec.Header().Get("Content-Length"); got != "4096" {
		t.Errorf("Content-Length = %q, want 4096", got)
	}
	if !bytes.Equal(rec.Body.Bytes(), body) {
		t.Error("body differs from file")
	}
}

func TestListingDeadline(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.Limits.HandlerTimeout = time.Nanosecond })
	dir := filepath.Join(f.root, "linux", "two-hundred")
	for i := range 200 {
		writeFile(t, filepath.Join(dir, "f"+strconv.Itoa(i)), nil)
	}
	rec := f.do("GET", "/iso/linux/two-hundred/")
	checkErrorResponse(t, "deadline", rec, 503)
	checkSecurityHeaders(t, "deadline", rec.Header(), false)
	if got := rec.Header().Values("Retry-After"); len(got) != 1 || got[0] != workRetryAfter {
		t.Errorf("Retry-After = %q, want [%s]", got, workRetryAfter)
	}
	var logged bool
	for _, r := range logRecords(t, f.logs.String()) {
		if r["msg"] == "listing deadline exceeded" {
			logged = true
		}
	}
	if !logged {
		t.Error("deadline not logged")
	}
}

func TestListingCanceledClient(t *testing.T) {
	f := newFixture(t)
	f.s.list = func(context.Context, *resolve.Resolver, resolve.Target, int, int, string) (listing.Page, error) {
		return listing.Page{}, context.Canceled
	}
	rec := f.do("GET", "/iso/linux/")
	checkErrorResponse(t, "canceled", rec, 503)
	var found bool
	for _, r := range logRecords(t, f.logs.String()) {
		if r["msg"] == "listing canceled" {
			found = true
			if r["level"] != "DEBUG" {
				t.Errorf("canceled logged at %v, want DEBUG", r["level"])
			}
		}
	}
	if !found {
		t.Error("no \"listing canceled\" record")
	}
}

func TestListingPanicKeepsStack(t *testing.T) {
	f := newFixture(t)
	f.s.list = func(context.Context, *resolve.Resolver, resolve.Target, int, int, string) (listing.Page, error) {
		panic("listing boom")
	}
	rec := f.do("GET", "/iso/linux/")
	checkErrorResponse(t, "panic", rec, 500)
	var found bool
	for _, r := range logRecords(t, f.logs.String()) {
		if r["msg"] == "panic" {
			found = true
			s, _ := r["stack"].(string)
			if !strings.Contains(s, "goroutine") || !strings.Contains(s, "listing") {
				t.Errorf("stack lacks goroutine/listing frames: %q", s)
			}
		}
	}
	if !found {
		t.Fatal("no panic record")
	}
}

func TestListingNotModifiedHeaders(t *testing.T) {
	f := newFixture(t)
	etag := f.do("GET", "/iso/linux/").Header().Get("Etag")
	if etag == "" {
		t.Fatal("no ETag")
	}
	for _, ae := range []string{"", "gzip"} {
		rec := f.do("GET", "/iso/linux/", "If-None-Match", etag, "Accept-Encoding", ae)
		h := rec.Header()
		if rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
			t.Fatalf("AE %q: %d, %d body bytes", ae, rec.Code, rec.Body.Len())
		}
		if !hasVary(h, "Accept-Encoding") {
			t.Errorf("AE %q: 304 Vary = %q, want Accept-Encoding", ae, h.Values("Vary"))
		}
		if v := h.Values("Content-Encoding"); len(v) != 0 {
			t.Errorf("AE %q: 304 carries Content-Encoding %q", ae, v)
		}
		if v := h.Values("Content-Length"); len(v) != 0 {
			t.Errorf("AE %q: 304 carries Content-Length %q", ae, v)
		}
		checkSecurityHeaders(t, "304", h, false)
	}
}
