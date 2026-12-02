package server

import (
	"io"
	"net/http"
	"strconv"
)

// logWriter records the status and body bytes of a response for the access
// log. It keeps the sendfile path: ReadFrom delegates to the underlying
// writer's ReadFrom (net/http's *response uses sendfile for an *os.File),
// and Unwrap exposes the writer to http.ResponseController.
type logWriter struct {
	http.ResponseWriter
	status      int
	bytes       int64
	wroteHeader bool
}

func (l *logWriter) WriteHeader(code int) {
	if !l.wroteHeader && code >= 200 {
		l.status = code
		l.wroteHeader = true
	}
	l.ResponseWriter.WriteHeader(code)
}

func (l *logWriter) markWritten() {
	if !l.wroteHeader {
		l.status = http.StatusOK
		l.wroteHeader = true
	}
}

func (l *logWriter) Write(p []byte) (int, error) {
	l.markWritten()
	n, err := l.ResponseWriter.Write(p)
	l.bytes += int64(n)
	return n, err
}

// ReadFrom must not fall back to io.Copy(l, src): that would call
// l.ReadFrom again. Without a ReaderFrom underneath it copies to the
// underlying writer directly.
func (l *logWriter) ReadFrom(src io.Reader) (int64, error) {
	l.markWritten()
	var n int64
	var err error
	if rf, ok := l.ResponseWriter.(io.ReaderFrom); ok {
		n, err = rf.ReadFrom(src)
	} else {
		n, err = io.Copy(writerOnly{l.ResponseWriter}, src)
	}
	l.bytes += n
	return n, err
}

func (l *logWriter) Flush() {
	l.markWritten()
	if f, ok := l.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (l *logWriter) Unwrap() http.ResponseWriter { return l.ResponseWriter }

func (l *logWriter) statusOrOK() int {
	if !l.wroteHeader {
		return http.StatusOK // net/http sends 200 for a handler that wrote nothing
	}
	return l.status
}

// writerOnly hides every method but Write, so io.Copy cannot recurse into
// a ReadFrom.
type writerOnly struct{ io.Writer }

// contentWriter wraps the writer handed to http.ServeContent. ServeContent
// answers some failures (416, 500) with http.Error and Go's own error text;
// contentWriter replaces any status >= 400 with the generic page and
// discards the body that follows. Successful responses pass through, with
// ReadFrom delegated so sendfile is kept.
type contentWriter struct {
	http.ResponseWriter
	s      *server
	r      *http.Request
	size   int64 // file size, for the Content-Range of a 416
	failed bool
}

func (c *contentWriter) WriteHeader(code int) {
	if code >= 400 {
		if c.failed {
			return
		}
		c.failed = true
		cr := c.Header().Get("Content-Range") // "bytes */size" on a 416
		if code == http.StatusRequestedRangeNotSatisfiable && cr == "" {
			// ServeContent omits it for some rejected specs (e.g. "5-2").
			cr = "bytes */" + strconv.FormatInt(c.size, 10)
		}
		c.s.writeError(c.ResponseWriter, c.r, code, "Content-Range", cr)
		return
	}
	if code == http.StatusNotModified {
		// The digest describes a body this response does not carry.
		c.Header().Del("Repr-Digest")
	}
	c.ResponseWriter.WriteHeader(code)
}

func (c *contentWriter) Write(p []byte) (int, error) {
	if c.failed {
		return len(p), nil
	}
	return c.ResponseWriter.Write(p)
}

func (c *contentWriter) ReadFrom(src io.Reader) (int64, error) {
	if c.failed {
		return 0, nil
	}
	if rf, ok := c.ResponseWriter.(io.ReaderFrom); ok {
		return rf.ReadFrom(src)
	}
	return io.Copy(writerOnly{c.ResponseWriter}, src)
}

func (c *contentWriter) Flush() {
	if f, ok := c.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (c *contentWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }
