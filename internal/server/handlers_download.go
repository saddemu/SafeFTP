package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/saddemu/safeftp/internal/fsid"
	"github.com/saddemu/safeftp/internal/resolve"
)

// downloadRetryAfter is the Retry-After (seconds) of a download 429.
const downloadRetryAfter = "5"

// download serves a resolved regular file with http.ServeContent, which
// brings Range, If-Range, HEAD, 304 and sendfile.
func (s *server) download(w http.ResponseWriter, r *http.Request, t resolve.Target) {
	release, ok := s.dl.Acquire(stateFrom(r).key)
	if !ok {
		// A slot frees only when a transfer ends: a longer Retry-After keeps
		// download managers from retrying in a tight loop.
		s.writeError(w, r, http.StatusTooManyRequests, "Retry-After", downloadRetryAfter)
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
	h.Set("Etag", StrongETag(s.etagKey, fi))
	h.Set("Cache-Control", "no-cache")
	if s.cache != nil {
		// Only for the exact stat tuple of the opened file (Lookup, never
		// Get): a changed file has no digest rather than a stale one.
		key := t.Section + "/" + t.Source + "/" + strings.Join(t.Rel, "/")
		if sha, ok := s.cache.Lookup(key, fsid.Of(fi)); ok {
			if raw, err := hex.DecodeString(sha); err == nil && len(raw) == sha256.Size {
				h.Set("Repr-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(raw)+":")
			}
		}
	}
	// Download code must never depend on r.Context(): a download ends on
	// completion or a write error, not on context cancellation.
	// The empty name avoids extension-based Content-Type detection.
	http.ServeContent(&contentWriter{ResponseWriter: w, s: s, r: r, size: fi.Size()}, r, "", fi.ModTime(), f)
}
