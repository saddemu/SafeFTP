package server

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/saddemu/safeftp/internal/i18n"
	"github.com/saddemu/safeftp/internal/search"
	"github.com/saddemu/safeftp/internal/web"
)

const (
	searchPath    = "/-/search"
	searchAPIPath = "/-/api/search"
	jsonType      = "application/json; charset=utf-8"

	// searchLimit is the number of hits a response carries at most.
	searchLimit = 200
	// maxEchoRunes bounds the query text echoed back (input value, JSON q).
	maxEchoRunes = 100
)

func isSearchPath(p string) bool { return p == searchPath || p == searchAPIPath }

// truncateRunes cuts s to at most n runes and makes it valid UTF-8.
func truncateRunes(s string, n int) string {
	s = strings.ToValidUTF8(s, "�")
	if len(s) <= n { // n runes need at least n bytes
		return s
	}
	i := 0
	for pos := range s {
		if i == n {
			return s[:pos]
		}
		i++
	}
	return s
}

// searchQueryParam extracts the q parameter. A single, URL-decodable value
// is returned; anything else (repeated q, bad escape) is search.ErrInvalid.
// An absent q is the empty query.
func searchQueryParam(rawQuery string) (string, search.QueryError) {
	vals := queryValues(rawQuery, "q")
	switch len(vals) {
	case 0:
		return "", ""
	case 1:
		q, err := url.QueryUnescape(vals[0])
		if err != nil {
			return "", search.ErrInvalid
		}
		return q, ""
	}
	return "", search.ErrInvalid
}

// logQuery is the q attribute of the access record: the decoded query when
// it decodes, else the raw value, cut to maxLogQuery runes; false when
// the request has no q.
func logQuery(rawQuery string) (string, bool) {
	vals := queryValues(rawQuery, "q")
	if len(vals) == 0 {
		return "", false
	}
	if q, err := url.QueryUnescape(vals[0]); err == nil {
		return truncateRunes(q, maxLogQuery), true
	}
	return truncateRunes(vals[0], maxLogQuery), true
}

// messageKey is the i18n key explaining a rejected query.
func messageKey(qe search.QueryError) string {
	switch qe {
	case search.ErrEmpty, search.ErrTooShort:
		return "search.short"
	case search.ErrTooLong:
		return "search.long"
	}
	return "search.invalid"
}

// searchOutcome is everything the two renderers need.
type searchOutcome struct {
	q       string // echoed query ("" when rejected before parsing)
	ready   bool
	message string // i18n text; "" when results exist
	result  search.Result
}

func (s *server) runSearch(rawQuery string, lang i18n.Lang) searchOutcome {
	cat := i18n.For(lang)
	raw, qe := searchQueryParam(rawQuery)
	out := searchOutcome{q: truncateRunes(raw, maxEchoRunes), ready: true}
	ix, ok := s.search()
	if !ok || ix == nil {
		out.ready = false
		out.message = cat.T("search.building")
		return out
	}
	var q search.Query
	if qe == "" {
		q, qe = search.ParseQuery(raw)
	}
	if qe != "" {
		out.message = cat.T(messageKey(qe))
		return out
	}
	out.q = q.Raw
	out.result = ix.Search(q, searchLimit)
	if out.result.Total == 0 {
		out.message = cat.T("search.none")
	}
	return out
}

// searchRoute serves /-/search (HTML) and /-/api/search (JSON). Every
// outcome of a bad query is a 200 with a message.
func (s *server) searchRoute(w http.ResponseWriter, r *http.Request, api bool) {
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
	out := s.runSearch(r.URL.RawQuery, lang)
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	s.vary(h)
	if api {
		s.searchJSON(w, r, lang, out)
		return
	}
	var buf bytes.Buffer
	if err := s.render.Search(&buf, s.searchData(out, lang)); err != nil {
		s.log.LogAttrs(r.Context(), slog.LevelError, "render failed", slog.String("err", err.Error()))
		s.writeErrorLang(w, r, lang, http.StatusInternalServerError)
		return
	}
	s.writeHTML(w, r, buf.Bytes())
}

// hitHref is the absolute path of a hit, every segment path-escaped.
func hitHref(d search.Doc) string {
	segs := []string{url.PathEscape(d.Section), url.PathEscape(d.Source)}
	for p := range strings.SplitSeq(d.Rel, "/") {
		segs = append(segs, url.PathEscape(p))
	}
	return "/" + strings.Join(segs, "/")
}

func hitPrefix(d search.Doc) string { return "/" + d.Section + "/" + d.Source + "/" }

func (s *server) searchData(out searchOutcome, lang i18n.Lang) web.SearchData {
	c := s.chromeFor(lang)
	c.Sections = s.res.Sections()
	c.Query = out.q
	d := web.SearchData{
		Chrome:    c,
		Message:   out.message,
		Total:     out.result.Total,
		Limit:     searchLimit,
		Truncated: out.result.Truncated,
	}
	for _, g := range out.result.Groups {
		grp := web.SearchGroup{Section: g.Section}
		for _, h := range g.Hits {
			href := hitHref(h.Doc)
			segs := make([]web.Segment, len(h.Segments))
			for i, sg := range h.Segments {
				segs[i] = web.Segment{Text: sg.Text, Hit: sg.Hit}
			}
			grp.Hits = append(grp.Hits, web.SearchHit{
				Row:      web.Row{Name: h.Doc.Name, Href: href, Size: h.Doc.Size, ModTime: h.Doc.ModTime, CopyURL: s.cfg.BaseURL + href},
				Prefix:   hitPrefix(h.Doc),
				Segments: segs,
			})
		}
		d.Groups = append(d.Groups, grp)
	}
	return d
}

type jsonSegment struct {
	Text string `json:"text"`
	Hit  bool   `json:"hit"`
}

type jsonItem struct {
	Name     string        `json:"name"`
	Path     string        `json:"path"`
	Href     string        `json:"href"`
	Size     int64         `json:"size"`
	Mtime    string        `json:"mtime"`
	Segments []jsonSegment `json:"segments"`
}

type jsonGroup struct {
	Section string     `json:"section"`
	Items   []jsonItem `json:"items"`
}

type jsonResult struct {
	Q         string      `json:"q"`
	Total     int         `json:"total"`
	Truncated bool        `json:"truncated"`
	Groups    []jsonGroup `json:"groups"`
	Ready     bool        `json:"ready"`
	Message   string      `json:"message"`
}

func (s *server) searchJSON(w http.ResponseWriter, r *http.Request, lang i18n.Lang, out searchOutcome) {
	res := jsonResult{
		Q:         out.q,
		Total:     out.result.Total,
		Truncated: out.result.Truncated,
		Groups:    []jsonGroup{},
		Ready:     out.ready,
		Message:   out.message,
	}
	for _, g := range out.result.Groups {
		jg := jsonGroup{Section: g.Section, Items: make([]jsonItem, 0, len(g.Hits))}
		for _, h := range g.Hits {
			segs := make([]jsonSegment, len(h.Segments))
			for i, sg := range h.Segments {
				segs[i] = jsonSegment{Text: sg.Text, Hit: sg.Hit}
			}
			mtime := ""
			if !h.Doc.ModTime.IsZero() {
				mtime = h.Doc.ModTime.In(s.loc).Format(time.RFC3339)
			}
			jg.Items = append(jg.Items, jsonItem{
				Name: h.Doc.Name, Path: hitPrefix(h.Doc) + h.Doc.Rel, Href: hitHref(h.Doc),
				Size: h.Doc.Size, Mtime: mtime, Segments: segs,
			})
		}
		res.Groups = append(res.Groups, jg)
	}
	body, err := s.marshalJSON(res)
	if err != nil { // unreachable: plain strings and numbers
		s.log.LogAttrs(r.Context(), slog.LevelError, "json failed", slog.String("err", err.Error()))
		s.writeErrorLang(w, r, lang, http.StatusInternalServerError)
		return
	}
	s.writeBody(w, r, http.StatusOK, jsonType, body)
}
