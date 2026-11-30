package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// rfWriter is a ResponseWriter that, like net/http's *response, implements
// io.ReaderFrom (the sendfile path).
type rfWriter struct {
	*httptest.ResponseRecorder
	calls int
	got   strings.Builder
}

func (w *rfWriter) ReadFrom(r io.Reader) (int64, error) {
	w.calls++
	n, err := io.Copy(&w.got, r)
	return n, err
}

// plainWriter hides every optional interface of the recorder.
type plainWriter struct{ rec *httptest.ResponseRecorder }

func (p plainWriter) Header() http.Header         { return p.rec.Header() }
func (p plainWriter) Write(b []byte) (int, error) { return p.rec.Write(b) }
func (p plainWriter) WriteHeader(c int)           { p.rec.WriteHeader(c) }

func TestSendfilePreserved(t *testing.T) {
	var (
		_ io.ReaderFrom = (*logWriter)(nil)
		_ http.Flusher  = (*logWriter)(nil)
		_ io.ReaderFrom = (*contentWriter)(nil)
		_ http.Flusher  = (*contentWriter)(nil)
	)
	under := &rfWriter{ResponseRecorder: httptest.NewRecorder()}
	lw := &logWriter{ResponseWriter: under}
	if lw.Unwrap() != http.ResponseWriter(under) {
		t.Error("logWriter.Unwrap does not return the underlying writer")
	}
	// io.Copy (as used by http.ServeContent via io.CopyN) must reach the
	// underlying ReadFrom, through both wrappers.
	cw := &contentWriter{ResponseWriter: lw}
	if cw.Unwrap() != http.ResponseWriter(lw) {
		t.Error("contentWriter.Unwrap does not return the underlying writer")
	}
	n, err := io.CopyN(cw, strings.NewReader("abcdefgh"), 5)
	if err != nil || n != 5 {
		t.Fatalf("CopyN = %d, %v", n, err)
	}
	if under.calls != 1 || under.got.String() != "abcde" {
		t.Errorf("underlying ReadFrom calls = %d, got %q", under.calls, under.got.String())
	}
	if lw.status != 200 || lw.bytes != 5 {
		t.Errorf("recorded status %d bytes %d", lw.status, lw.bytes)
	}

	// Flush reaches the underlying writer through ResponseController.
	rec := httptest.NewRecorder()
	lw2 := &logWriter{ResponseWriter: rec}
	if err := http.NewResponseController(&contentWriter{ResponseWriter: lw2}).Flush(); err != nil {
		t.Fatal(err)
	}
	if !rec.Flushed || lw2.status != 200 {
		t.Errorf("flush: flushed=%v status=%d", rec.Flushed, lw2.status)
	}
}

func TestLogWriterFallback(t *testing.T) {
	rec := httptest.NewRecorder()
	lw := &logWriter{ResponseWriter: plainWriter{rec}}
	lw.WriteHeader(206)
	lw.WriteHeader(500) // superfluous: the first status is what was sent
	n, err := lw.ReadFrom(strings.NewReader("xyz"))
	if err != nil || n != 3 || rec.Body.String() != "xyz" {
		t.Fatalf("ReadFrom = %d, %v, body %q", n, err, rec.Body.String())
	}
	if _, err := lw.Write([]byte("12")); err != nil {
		t.Fatal(err)
	}
	if lw.status != 206 || lw.bytes != 5 {
		t.Errorf("status %d bytes %d", lw.status, lw.bytes)
	}
	// Flush on a writer without Flusher is a no-op, not a panic.
	lw.Flush()
}

func TestContentWriterReplacesErrors(t *testing.T) {
	f := newFixture(t)
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	cw := &contentWriter{ResponseWriter: rec, s: f.s, r: r}
	cw.Header().Set("Content-Disposition", "attachment")
	cw.Header().Set("Etag", `"x"`)
	cw.Header().Set("Content-Range", "bytes */10")
	http.Error(cw, "invalid range: failed to overlap", http.StatusRequestedRangeNotSatisfiable)
	if _, err := cw.ReadFrom(strings.NewReader("more")); err != nil {
		t.Fatal(err)
	}
	checkErrorResponse(t, "contentWriter 416", rec, 416)
	if rec.Header().Get("Content-Range") != "bytes */10" {
		t.Errorf("Content-Range dropped: %v", rec.Header())
	}
	checkSecurityHeaders(t, "contentWriter 416", rec.Header(), false)

	// A status without a generic page (412) gets an empty body.
	rec = httptest.NewRecorder()
	cw = &contentWriter{ResponseWriter: rec, s: f.s, r: r}
	cw.Header().Set("Content-Type", "application/octet-stream")
	cw.WriteHeader(http.StatusPreconditionFailed)
	_, _ = cw.Write([]byte("go text"))
	if rec.Code != 412 || rec.Body.Len() != 0 || rec.Header().Get("Content-Length") != "0" {
		t.Errorf("412: %d %q %v", rec.Code, rec.Body.String(), rec.Header())
	}
	// Success statuses pass through untouched.
	rec = httptest.NewRecorder()
	cw = &contentWriter{ResponseWriter: rec, s: f.s, r: r}
	cw.WriteHeader(206)
	_, _ = cw.Write([]byte("abc"))
	if rec.Code != 206 || rec.Body.String() != "abc" {
		t.Errorf("206: %d %q", rec.Code, rec.Body.String())
	}
}
