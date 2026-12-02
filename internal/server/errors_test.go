package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

// discardWriter is a ResponseWriter that keeps nothing, so the allocation
// count covers writeError itself.
type discardWriter struct{ h http.Header }

func (d *discardWriter) Header() http.Header         { return d.h }
func (d *discardWriter) Write(p []byte) (int, error) { return len(p), nil }
func (d *discardWriter) WriteHeader(int)             {}

// TestErrorPagesPrecompressed pins that the generic pages are compressed
// once at startup: serving one allocates a small constant (headers), never
// a gzip buffer, and every language and status serves identical bytes that
// decode to the identity page.
func TestErrorPagesPrecompressed(t *testing.T) {
	f := newFixture(t)
	for _, lang := range []string{"en", "it"} {
		for _, status := range errorStatuses {
			if status == http.StatusTooManyRequests {
				continue // not reachable with the default test limits
			}
			plain := httptest.NewRecorder()
			r := httptest.NewRequest("GET", "/x", nil)
			r.Header.Set("Accept-Language", lang)
			f.s.writeError(plain, r, status)
			if plain.Header().Get("Content-Encoding") != "" {
				t.Fatalf("%s %d: identity request got a Content-Encoding", lang, status)
			}
			var first []byte
			for range 2 {
				rec := httptest.NewRecorder()
				r := httptest.NewRequest("GET", "/x", nil)
				r.Header.Set("Accept-Language", lang)
				r.Header.Set("Accept-Encoding", "gzip")
				f.s.writeError(rec, r, status)
				if rec.Header().Get("Content-Encoding") != "gzip" ||
					rec.Header().Get("Content-Length") != strconv.Itoa(rec.Body.Len()) {
					t.Fatalf("%s %d: CE=%q CL=%q body=%d", lang, status, rec.Header().Get("Content-Encoding"), rec.Header().Get("Content-Length"), rec.Body.Len())
				}
				if first == nil {
					first = rec.Body.Bytes()
				} else if !bytes.Equal(first, rec.Body.Bytes()) {
					t.Errorf("%s %d: gzip bytes differ between requests", lang, status)
				}
				if !bytes.Equal(gunzip(t, rec.Body.Bytes()), plain.Body.Bytes()) {
					t.Errorf("%s %d: decoded gzip differs from identity page", lang, status)
				}
			}
		}
	}

	req := httptest.NewRequest("GET", "/x", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	w := &discardWriter{h: http.Header{}}
	res := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			clear(w.h)
			f.s.writeError(w, req, http.StatusNotFound)
		}
	})
	t.Logf("gzip error page: %d allocs, %d B per request", res.AllocsPerOp(), res.AllocedBytesPerOp())
	// Header bookkeeping only. A per-request gzip allocates the output
	// buffer and its growth steps, several times this bound.
	if got := res.AllocedBytesPerOp(); got > 1024 {
		t.Errorf("writeError allocated %d B per request, want <= 1024", got)
	}
}
