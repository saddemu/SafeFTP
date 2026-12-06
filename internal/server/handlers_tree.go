package server

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/saddemu/safeftp/internal/i18n"
	"github.com/saddemu/safeftp/internal/listing"
	"github.com/saddemu/safeftp/internal/resolve"
	"github.com/saddemu/safeftp/internal/web"
)

var pageRE = regexp.MustCompile(`^[1-9][0-9]{0,5}$`)

// tree serves everything outside /-/: a file download, a directory
// redirect or a listing (rule 4).
func (s *server) tree(w http.ResponseWriter, r *http.Request, raw string) {
	t, err := s.res.Resolve(raw)
	if err == nil && !t.Dir {
		s.download(w, r, t)
		return
	}
	// Everything else is HTML and pays the per-IP HTML rate limit.
	if err != nil {
		s.treeNotFound(w, r, raw, err)
		return
	}
	if !s.allowHTML(w, r) {
		return
	}
	if !t.TrailingSlash {
		s.redirectDir(w, t)
		return
	}
	page, ok := pageParam(r.URL.RawQuery)
	if !ok {
		s.writeError(w, r, http.StatusNotFound)
		return
	}
	s.listing(w, r, t, page, s.lang(r))
}

// treeNotFound answers 404 under the HTML rate limit. The resolver's
// reason (never containing input bytes or paths) is logged at debug.
func (s *server) treeNotFound(w http.ResponseWriter, r *http.Request, raw string, err error) {
	if err != nil {
		s.log.LogAttrs(r.Context(), slog.LevelDebug, "not found",
			slog.String("path", truncate(raw, maxLogPath)),
			slog.String("reason", err.Error()))
	}
	if !s.allowHTML(w, r) {
		return
	}
	s.writeError(w, r, http.StatusNotFound)
}

// escapedSegments returns the URL path segments of t, each path-escaped.
func escapedSegments(t resolve.Target) []string {
	var segs []string
	for _, s := range append([]string{t.Section, t.Source}, t.Rel...) {
		if s != "" {
			segs = append(segs, url.PathEscape(s))
		}
	}
	return segs
}

// redirectDir sends a directory requested without its trailing slash to
// the slash form. Location is an absolute path rebuilt from the validated
// segments, never from Host or the raw request.
func (s *server) redirectDir(w http.ResponseWriter, t resolve.Target) {
	h := w.Header()
	h.Set("Location", "/"+strings.Join(escapedSegments(t), "/")+"/")
	h.Set("Cache-Control", "no-cache")
	h.Set("Content-Length", "0")
	w.WriteHeader(http.StatusMovedPermanently)
}

// pageValues returns the raw values of every "page" query parameter.
// Keys are decoded like url.ParseQuery does; an undecodable key is some
// other parameter. Values stay raw.
func pageValues(rawQuery string) []string { return queryValues(rawQuery, "page") }

// queryValues returns the raw values of every parameter named name.
func queryValues(rawQuery, name string) []string {
	var vals []string
	for kv := range strings.SplitSeq(rawQuery, "&") {
		k, v, _ := strings.Cut(kv, "=")
		if key, err := url.QueryUnescape(k); err == nil && key == name {
			vals = append(vals, v)
		}
	}
	return vals
}

// pageParam validates the listing page: absent means 1; otherwise it must
// appear once and match ^[1-9][0-9]{0,5}$.
func pageParam(rawQuery string) (int, bool) {
	vals := pageValues(rawQuery)
	switch {
	case len(vals) == 0:
		return 1, true
	case len(vals) > 1 || !pageRE.MatchString(vals[0]):
		return 0, false
	}
	n, err := strconv.Atoi(vals[0])
	return n, err == nil
}

// etagMatch implements the weak comparison of If-None-Match.
func etagMatch(header, etag string) bool {
	opaque := strings.TrimPrefix(etag, "W/")
	for part := range strings.SplitSeq(header, ",") {
		p := strings.TrimSpace(part)
		if p == "*" || (p != "" && strings.TrimPrefix(p, "W/") == opaque) {
			return true
		}
	}
	return false
}

// listing renders one page of directory t in lang. The listing work runs
// under the handler deadline, which also bounds the wait for a global work
// slot; a panic propagates to recoverPanic.
func (s *server) listing(w http.ResponseWriter, r *http.Request, t resolve.Target, page int, lang i18n.Lang) {
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Limits.HandlerTimeout)
	defer cancel()
	release, ok := s.acquireWork(ctx, w, r, lang)
	if !ok {
		return
	}
	// Deferred at once, so a panic in list or render returns the slot too.
	// Held through rendering: the page's buffers are part of the bounded work.
	defer release()
	pg, err := s.list(ctx, s.res, t, page, s.cfg.PageSize, s.renderKey+"|"+string(lang))
	if err != nil {
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			s.log.LogAttrs(r.Context(), slog.LevelWarn, "listing deadline exceeded")
			s.writeErrorLang(w, r, lang, http.StatusServiceUnavailable, "Retry-After", workRetryAfter)
		case errors.Is(err, context.Canceled):
			s.log.LogAttrs(r.Context(), slog.LevelDebug, "listing canceled")
			s.writeErrorLang(w, r, lang, http.StatusServiceUnavailable)
		default:
			s.log.LogAttrs(r.Context(), slog.LevelDebug, "listing failed", slog.String("reason", err.Error()))
			s.writeErrorLang(w, r, lang, http.StatusNotFound)
		}
		return
	}
	h := w.Header()
	s.vary(h)
	h.Set("Etag", pg.ETag)
	h.Set("Cache-Control", "no-cache")
	if inm := strings.Join(r.Header.Values("If-None-Match"), ","); inm != "" && etagMatch(inm, pg.ETag) {
		h.Add("Vary", "Accept-Encoding")
		w.WriteHeader(http.StatusNotModified)
		return
	}
	var buf bytes.Buffer
	if err := s.render.Index(&buf, s.indexData(t, pg, lang)); err != nil {
		s.log.LogAttrs(r.Context(), slog.LevelError, "render failed", slog.String("err", err.Error()))
		s.writeErrorLang(w, r, lang, http.StatusInternalServerError)
		return
	}
	s.writeHTML(w, r, buf.Bytes())
}

func (s *server) indexData(t resolve.Target, pg listing.Page, lang i18n.Lang) web.IndexData {
	segs := escapedSegments(t)
	names := append([]string{t.Section, t.Source}, t.Rel...)
	crumbs := []web.Crumb{{Name: "/", Href: "/"}}
	for i := range segs {
		crumbs = append(crumbs, web.Crumb{Name: names[i], Href: "/" + strings.Join(segs[:i+1], "/") + "/"})
	}
	rows := make([]web.Row, 0, len(pg.Entries))
	for _, e := range pg.Entries {
		esc := url.PathEscape(e.Name)
		row := web.Row{Name: e.Name, Dir: e.Dir, Size: e.Size, ModTime: e.ModTime}
		if e.Dir {
			row.Href = "./" + esc + "/"
		} else {
			row.Href = "./" + esc
			row.CopyURL = s.cfg.BaseURL + "/" + strings.Join(append(segs[:len(segs):len(segs)], esc), "/")
		}
		rows = append(rows, row)
	}
	c := s.chromeFor(lang)
	c.Sections = s.res.Sections()
	c.Active = t.Section
	c.Title = humanTitle(names[:len(segs)])
	c.SumsHref = s.sumsHref(t)
	d := web.IndexData{
		Chrome:  c,
		Crumbs:  crumbs,
		Rows:    rows,
		Total:   pg.Total,
		PageNum: pg.Page,
		Pages:   pg.Pages,
	}
	if pg.Page > 1 {
		d.PrevHref = "?page=" + strconv.Itoa(pg.Page-1)
	}
	if pg.Page < pg.Pages {
		d.NextHref = "?page=" + strconv.Itoa(pg.Page+1)
	}
	return d
}

// humanTitle renders path segments as "/ a / b /"; no segments yield "".
// Embedding/override/isolate controls are stripped from each segment
// first, then it is wrapped in FSI...PDI, so a name (even one containing
// a PDI) cannot reorder or escape out of its isolate.
func humanTitle(names []string) string {
	if len(names) == 0 {
		return ""
	}
	iso := make([]string, len(names))
	for i, n := range names {
		iso[i] = "\u2068" + stripBidi(n) + "\u2069"
	}
	return "/ " + strings.Join(iso, " / ") + " /"
}

// stripBidi removes the explicit bidi formatting controls; see web.StripBidi.
func stripBidi(s string) string { return web.StripBidi(s) }
