package server

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// gzipMin is the smallest body worth compressing.
const gzipMin = 1024

var gzipPool = sync.Pool{New: func() any {
	zw, _ := gzip.NewWriterLevel(nil, gzip.DefaultCompression) // level is valid, no error
	return zw
}}

// writeHTML sends a dynamic 200 HTML body; see writeBody.
func (s *server) writeHTML(w http.ResponseWriter, r *http.Request, body []byte) {
	s.writeBody(w, r, http.StatusOK, htmlType, body)
}

// writeBody sends a dynamic body. It sets the content type and
// Vary: Accept-Encoding, gzips bodies of at least gzipMin bytes when the
// client accepts it, and sets Content-Length to the bytes actually sent.
// HEAD gets the same headers and no body. Downloads never come here.
func (s *server) writeBody(w http.ResponseWriter, r *http.Request, status int, contentType string, body []byte) {
	var gz []byte
	if len(body) >= gzipMin && acceptsGzip(r) {
		gz = compressGzip(body)
	}
	send(w, r, status, contentType, body, gz)
}

// acceptsGzip reports whether the client accepts gzip, negotiating over
// every Accept-Encoding line.
func acceptsGzip(r *http.Request) bool {
	return negotiateEncoding(strings.Join(r.Header.Values("Accept-Encoding"), ","), "gzip") == "gzip"
}

// compressGzip returns body gzipped, or nil when compression fails (a
// bytes.Buffer never fails; identity is the fallback if it somehow does).
func compressGzip(body []byte) []byte {
	var buf bytes.Buffer
	zw := gzipPool.Get().(*gzip.Writer) //nolint:forcetypeassert // the pool only holds *gzip.Writer
	zw.Reset(&buf)
	_, werr := zw.Write(body)
	cerr := zw.Close()
	gzipPool.Put(zw)
	if werr != nil || cerr != nil {
		return nil
	}
	return buf.Bytes()
}

// send writes the response headers and body. A non-nil gz is the
// already-compressed form of body and is sent in its place; the caller has
// checked that the client accepts gzip.
func send(w http.ResponseWriter, r *http.Request, status int, contentType string, body, gz []byte) {
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Add("Vary", "Accept-Encoding")
	if gz != nil {
		body = gz
		h.Set("Content-Encoding", "gzip")
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}
