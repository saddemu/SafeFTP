package server

import (
	"bytes"
	"fmt"
	"net/http"

	"github.com/saddemu/safeftp/internal/i18n"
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

// genericPage is a generic page in both forms: identity, and gzip bytes made
// once at startup so no request ever compresses one.
type genericPage struct{ identity, gz []byte }

// renderErrorPages renders and compresses every generic page once at
// startup, in the language of c.
func renderErrorPages(rd *web.Renderer, c web.Chrome) (map[int]genericPage, error) {
	pages := make(map[int]genericPage, len(errorStatuses))
	for _, status := range errorStatuses {
		var b bytes.Buffer
		if err := rd.Error(&b, web.ErrorData{Chrome: c, Status: status}); err != nil {
			return nil, fmt.Errorf("render %d page: %w", status, err)
		}
		p := genericPage{identity: b.Bytes()}
		if len(p.identity) >= gzipMin {
			p.gz = compressGzip(p.identity)
		}
		pages[status] = p
	}
	return pages, nil
}

// renderSumsPage renders the 503 shown while SHA256SUMS is incomplete: the
// generic 503 page plus the fixed "being computed" sentence.
func renderSumsPage(rd *web.Renderer, c web.Chrome) (genericPage, error) {
	var b bytes.Buffer
	d := web.ErrorData{Chrome: c, Status: http.StatusServiceUnavailable, Message: c.L.T("sums.progress")}
	if err := rd.Error(&b, d); err != nil {
		return genericPage{}, fmt.Errorf("render sums page: %w", err)
	}
	p := genericPage{identity: b.Bytes()}
	if len(p.identity) >= gzipMin {
		p.gz = compressGzip(p.identity)
	}
	return p, nil
}

// writeError sends the generic page for status in the language negotiated
// from the request; see writeErrorLang.
func (s *server) writeError(w http.ResponseWriter, r *http.Request, status int, kv ...string) {
	s.writeErrorLang(w, r, s.lang(r), status, kv...)
}

// writeErrorLang sends the generic page for status in lang, which the
// caller has already negotiated. Every header a handler may have set
// (Content-Disposition, ETag, ...) is dropped first; then the security
// headers and the extra key/value pairs (empty values skipped) are set. A
// status without a generic page gets an empty body.
func (s *server) writeErrorLang(w http.ResponseWriter, r *http.Request, lang i18n.Lang, status int, kv ...string) {
	page, ok := s.pages[lang][status]
	if !ok {
		page = genericPage{}
	}
	s.writePage(w, r, status, page, kv...)
}

// writePage is writeErrorLang with the page given; an empty page sends an
// empty body.
func (s *server) writePage(w http.ResponseWriter, r *http.Request, status int, page genericPage, kv ...string) {
	h := w.Header()
	clear(h)
	s.setSecurityHeaders(h)
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			h.Set(kv[i], kv[i+1])
		}
	}
	h.Set("Cache-Control", "no-store")
	if page.identity != nil {
		s.vary(h)
		var gz []byte
		if page.gz != nil && acceptsGzip(r) {
			gz = page.gz
		}
		send(w, r, status, htmlType, page.identity, gz)
		return
	}
	h.Set("Content-Length", "0")
	w.WriteHeader(status)
}
