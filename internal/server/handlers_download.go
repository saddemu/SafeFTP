package server

import (
	"log/slog"
	"net/http"
	"strconv"

	"github.com/saddemu/safeftp/internal/resolve"
)

// download serves a resolved regular file with http.ServeContent, which
// brings Range, If-Range, HEAD, 304 and sendfile.
func (s *server) download(w http.ResponseWriter, r *http.Request, t resolve.Target) {
	release, ok := s.dl.Acquire(stateFrom(r).key)
	if !ok {
		s.writeError(w, r, http.StatusTooManyRequests, "Retry-After", "1")
		return
	}
	// Released on every exit path, panics included.
	defer release()

	f, err := s.res.Open(t)
	if err != nil {
		s.log.LogAttrs(r.Context(), slog.LevelDebug, "open failed", slog.String("reason", err.Error()))
		s.writeError(w, r, http.StatusNotFound)
		return
	}
	defer func() { _ = f.Close() }()
	// f.Name() and *PathError text hold the host path: never rendered.
	fi, err := f.Stat()
	if err != nil {
		s.log.LogAttrs(r.Context(), slog.LevelDebug, "stat failed")
		s.writeError(w, r, http.StatusNotFound)
		return
	}
	if !RangesAcceptable(r.Header.Get("Range"), s.cfg.Limits.MaxRanges) {
		s.writeError(w, r, http.StatusRequestedRangeNotSatisfiable,
			"Content-Range", "bytes */"+strconv.FormatInt(fi.Size(), 10))
		return
	}
	if fi.Size() == 0 && r.Header.Get("Range") != "" {
		// ServeContent answers a suffix range on an empty file with 206 and
		// the invalid "Content-Range: bytes 0--1/0". A server may ignore
		// Range, so the empty representation is sent whole.
		r = r.Clone(r.Context())
		r.Header.Del("Range")
	}
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream") // set first: stops sniffing
	h.Set("Content-Disposition", ContentDisposition(t.Rel[len(t.Rel)-1]))
	h.Set("Etag", StrongETag(fi))
	h.Set("Cache-Control", "no-cache")
	// The empty name avoids extension-based Content-Type detection.
	http.ServeContent(&contentWriter{ResponseWriter: w, s: s, r: r}, r, "", fi.ModTime(), f)
}
