package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"

	"github.com/saddemu/safeftp/internal/i18n"
	"github.com/saddemu/safeftp/internal/resolve"
)

const (
	sumsPrefix = "/-/sums/"
	sumsName   = "SHA256SUMS"
	// sumsRetryAfter is the Retry-After (seconds) while hashing is unfinished.
	sumsRetryAfter = "30"
)

// sumsEnabled reports whether the integrity wiring is present.
func (s *server) sumsEnabled() bool { return s.cache != nil }

// sumsHref is the absolute URL path of the SHA256SUMS of the directory t,
// built from escaped segments; "" outside a source or without integrity.
func (s *server) sumsHref(t resolve.Target) string {
	if !s.sumsEnabled() || t.Source == "" || !s.symlinkFree(t) {
		return ""
	}
	return sumsPrefix + strings.Join(escapedSegments(t), "/") + "/" + sumsName
}

// symlinkFree reports whether no component of t's path below the source is a
// symlink. The scanner hashes files under their real path only (it never
// descends links), so a directory reached through a symlink would have no
// cache entries and its SHA256SUMS would stay 503 forever: such directories
// have no SHA256SUMS (404, and no footer link).
func (s *server) symlinkFree(t resolve.Target) bool {
	root, ok := s.res.Root(t.Section, t.Source)
	if !ok {
		return false
	}
	for i := range t.Rel {
		fi, err := root.Lstat(strings.Join(t.Rel[:i+1], "/"))
		if err != nil || fi.Mode()&fs.ModeSymlink != 0 {
			return false
		}
	}
	return true
}

// sums serves /-/sums/<section>/<source>/<rel...>/SHA256SUMS. The directory
// part goes through the resolver exactly like a tree path (hidden names,
// symlinks, ...), so nothing is reachable here that a listing could not
// show. Every refusal is the generic 404.
func (s *server) sums(w http.ResponseWriter, r *http.Request, raw string) {
	inner := strings.TrimPrefix(raw, sumsPrefix)
	sig := false
	if s.signKey != nil && strings.HasSuffix(inner, sumsName+minisigSuffix) {
		inner = strings.TrimSuffix(inner, minisigSuffix)
		sig = true
	}
	if inner != sumsName && !strings.HasSuffix(inner, "/"+sumsName) {
		s.treeNotFound(w, r, raw, nil)
		return
	}
	t, err := s.res.Resolve("/" + strings.TrimSuffix(inner, sumsName))
	if err != nil {
		s.treeNotFound(w, r, raw, err)
		return
	}
	if !t.Dir || t.Source == "" || !s.symlinkFree(t) {
		s.treeNotFound(w, r, raw, nil)
		return
	}
	if !s.allowHTML(w, r) {
		return
	}
	lang := s.lang(r)
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Limits.HandlerTimeout)
	defer cancel()
	release, ok := s.acquireWork(ctx, w, r, lang)
	if !ok {
		return
	}
	defer release()
	res, err := s.buildSums(ctx, s.res, s.cache, s.hasher, t.Section, t.Source, t.Rel)
	if err != nil {
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			s.log.LogAttrs(r.Context(), slog.LevelWarn, "sums deadline exceeded")
			s.writeErrorLang(w, r, lang, http.StatusServiceUnavailable, "Retry-After", workRetryAfter)
			return
		case errors.Is(err, context.Canceled):
			s.log.LogAttrs(r.Context(), slog.LevelDebug, "sums canceled")
			s.writeErrorLang(w, r, lang, http.StatusServiceUnavailable)
			return
		}
		s.log.LogAttrs(r.Context(), slog.LevelDebug, "sums failed", slog.String("reason", err.Error()))
		s.writeErrorLang(w, r, lang, http.StatusNotFound)
		return
	}
	if !res.Complete {
		// Hash the missing files now rather than waiting for the next
		// rescan, so Retry-After is honest. Enqueue deduplicates, and the
		// HTML rate limiter above already bounds how often this runs.
		if s.hasher != nil {
			s.hasher.Enqueue(res.MissingJobs...)
		}
		s.writeSumsProgress(w, r, lang)
		return
	}
	if sig {
		s.sendMinisig(w, r, lang, t, res.Body)
		return
	}
	sum := sha256.Sum256(res.Body)
	etag := `"` + hex.EncodeToString(sum[:])[:32] + `"`
	h := w.Header()
	h.Set("Etag", etag)
	h.Set("Cache-Control", "no-cache")
	if inm := strings.Join(r.Header.Values("If-None-Match"), ","); inm != "" && etagMatch(inm, etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Disposition", `attachment; filename="`+sumsName+`"`)
	send(w, r, http.StatusOK, "text/plain; charset=utf-8", res.Body, nil)
}

// writeSumsProgress sends the localized 503 shown while files of the
// directory are still being hashed.
func (s *server) writeSumsProgress(w http.ResponseWriter, r *http.Request, lang i18n.Lang) {
	s.writePage(w, r, http.StatusServiceUnavailable, s.sumsPages[lang], "Retry-After", sumsRetryAfter)
}

// sendMinisig answers SHA256SUMS.minisig for the complete body.
func (s *server) sendMinisig(w http.ResponseWriter, r *http.Request, lang i18n.Lang, t resolve.Target, body []byte) {
	sig, ok := s.signSums(t, body)
	if !ok {
		s.log.LogAttrs(r.Context(), slog.LevelWarn, "sums signature impossible: trusted comment too long")
		s.writeErrorLang(w, r, lang, http.StatusNotFound)
		return
	}
	h := w.Header()
	h.Set("Cache-Control", "no-cache")
	h.Set("Content-Disposition", `attachment; filename="`+sumsName+minisigSuffix+`"`)
	send(w, r, http.StatusOK, "text/plain; charset=utf-8", sig, nil)
}
