package server

import (
	"bytes"
	"fmt"
	"net/http"
	"strconv"

	"github.com/saddemu/safeftp/internal/web"
)

const htmlType = "text/html; charset=utf-8"

// errorTitles are the only titles a client ever sees on an error page.
var errorTitles = map[int]string{
	http.StatusNotFound:                     "Not found",
	http.StatusMethodNotAllowed:             "Method not allowed",
	http.StatusRequestedRangeNotSatisfiable: "Range not satisfiable",
	http.StatusTooManyRequests:              "Too many requests",
	http.StatusInternalServerError:          "Internal server error",
	http.StatusServiceUnavailable:           "Service unavailable",
}

// renderErrorPages renders every generic page once at startup.
func renderErrorPages(rd *web.Renderer, siteName string) (map[int][]byte, error) {
	pages := make(map[int][]byte, len(errorTitles))
	for status, title := range errorTitles {
		var b bytes.Buffer
		if err := rd.Error(&b, web.ErrorData{SiteName: siteName, Status: status, Title: title}); err != nil {
			return nil, fmt.Errorf("render %d page: %w", status, err)
		}
		pages[status] = b.Bytes()
	}
	return pages, nil
}

// writeError sends the generic page for status. Every header a handler may
// have set (Content-Disposition, ETag, ...) is dropped first; then the
// security headers and the extra key/value pairs (empty values skipped)
// are set. A status without a generic page gets an empty body.
func (s *server) writeError(w http.ResponseWriter, r *http.Request, status int, kv ...string) {
	h := w.Header()
	clear(h)
	s.setSecurityHeaders(h)
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			h.Set(kv[i], kv[i+1])
		}
	}
	body := s.pages[status]
	if body != nil {
		h.Set("Content-Type", htmlType)
	}
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if r.Method != http.MethodHead && len(body) > 0 {
		_, _ = w.Write(body)
	}
}
