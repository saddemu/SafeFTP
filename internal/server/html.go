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

// writeHTML sends a dynamic HTML body. It sets the content type and
// Vary: Accept-Encoding, gzips bodies of at least gzipMin bytes when the
// client accepts it, and sets Content-Length to the bytes actually sent.
// HEAD gets the same headers and no body. Downloads never come here.
func (s *server) writeHTML(w http.ResponseWriter, r *http.Request, status int, body []byte) {
	h := w.Header()
	h.Set("Content-Type", htmlType)
	h.Add("Vary", "Accept-Encoding")
	if len(body) >= gzipMin && negotiateEncoding(strings.Join(r.Header.Values("Accept-Encoding"), ","), "gzip") == "gzip" {
		var buf bytes.Buffer
		zw := gzipPool.Get().(*gzip.Writer) //nolint:forcetypeassert // the pool only holds *gzip.Writer
		zw.Reset(&buf)
		_, werr := zw.Write(body)
		cerr := zw.Close()
		gzipPool.Put(zw)
		if werr == nil && cerr == nil { // a bytes.Buffer never fails; keep identity if it somehow does
			body = buf.Bytes()
			h.Set("Content-Encoding", "gzip")
		}
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}
