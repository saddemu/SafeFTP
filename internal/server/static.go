package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/saddemu/safeftp/internal/resolve"
)

const staticPrefix = "/-/static/"

// static serves a fingerprinted asset from memory. Anything that is not an
// exact hashed file name answers the generic, rate-limited 404. Range is
// ignored on purpose: assets are small and always sent whole.
func (s *server) static(w http.ResponseWriter, r *http.Request, raw string) {
	name := strings.TrimPrefix(raw, staticPrefix)
	if !resolve.ValidSegment(name) {
		s.treeNotFound(w, r, raw, nil)
		return
	}
	as, ok := s.assets.Lookup(name)
	if !ok {
		s.treeNotFound(w, r, raw, nil)
		return
	}
	body, enc := as.Identity, ""
	var offers []string
	if as.Brotli != nil {
		offers = append(offers, "br")
	}
	if as.Gzip != nil {
		offers = append(offers, "gzip")
	}
	switch negotiateEncoding(strings.Join(r.Header.Values("Accept-Encoding"), ","), offers...) {
	case "br":
		body, enc = as.Brotli, "br"
	case "gzip":
		body, enc = as.Gzip, "gzip"
	}
	h := w.Header()
	h.Set("Content-Type", as.ContentType)
	h.Set("Cache-Control", "public, max-age=31536000, immutable")
	h.Set("Vary", "Accept-Encoding")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	if enc != "" {
		h.Set("Content-Encoding", enc)
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}
