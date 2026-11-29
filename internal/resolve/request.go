package resolve

import "net/http"

// RequestPath returns the raw escaped path of r for SplitEscaped and
// Resolve. The HTTP layer must use it, never r.URL.Path (already decoded)
// nor r.URL.EscapedPath() directly.
//
// When the request target is not a valid encoding (for example it holds a
// raw '"' or a byte >= 0x80), net/url keeps it in RawPath but EscapedPath
// re-escapes the decoded Path instead, and that does not escape '/': an
// encoded %2F would turn into a real separator. Such requests are
// ErrNotFound.
func RequestPath(r *http.Request) (string, error) {
	if r == nil || r.URL == nil || r.URL.Opaque != "" {
		return "", notFound("no request path")
	}
	p := r.URL.EscapedPath()
	if r.URL.RawPath != "" && p != r.URL.RawPath {
		return "", notFound("request path not validly encoded")
	}
	return p, nil
}
