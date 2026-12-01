package server

import (
	"bytes"
	"fmt"
	"net/http"

	"github.com/saddemu/safeftp/internal/web"
)

const htmlType = "text/html; charset=utf-8"

// errorStatuses are the statuses that have a generic page; their titles
// come from the i18n catalog.
var errorStatuses = []int{
	http.StatusNotFound,
	http.StatusMethodNotAllowed,
	http.StatusRequestedRangeNotSatisfiable,
	http.StatusTooManyRequests,
	http.StatusInternalServerError,
	http.StatusServiceUnavailable,
}

// renderErrorPages renders every generic page once at startup, in the
// language of c.
func renderErrorPages(rd *web.Renderer, c web.Chrome) (map[int][]byte, error) {
	pages := make(map[int][]byte, len(errorStatuses))
	for _, status := range errorStatuses {
		var b bytes.Buffer
		if err := rd.Error(&b, web.ErrorData{Chrome: c, Status: status}); err != nil {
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
	body := s.pages[s.lang(r)][status]
	h.Set("Cache-Control", "no-store")
	if body != nil {
		s.vary(h)
		s.writeHTML(w, r, status, body)
		return
	}
	h.Set("Content-Length", "0")
	w.WriteHeader(status)
}
