// Package web renders the minimal, accessible server-side HTML pages.
// Templates use html/template only, so every value is contextually escaped.
// Pages carry no inline scripts or styles (CSP forbids them); presentation
// and behaviour come from the fingerprinted /-/static assets.
package web

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/saddemu/safeftp/internal/i18n"
)

//go:embed templates/*.html
var templateFS embed.FS

// Crumb is one breadcrumb element.
type Crumb struct{ Name, Href string }

// Row is one listing row. Href and CopyURL must already be percent-escaped.
type Row struct {
	Name string // display name
	// Href is relative and percent-escaped; dirs end with "/". Callers emit
	// "./"+name (dirs "./name/") so a name containing ':' is never parsed
	// as a URL scheme.
	Href    string
	Dir     bool
	Size    int64
	ModTime time.Time
	CopyURL string // absolute: BaseURL + escaped path (files only)
}

// Chrome is the page frame shared by every page: site identity, language
// catalog, time zone and navigation.
type Chrome struct {
	SiteName string
	// Title is the human path such as "/ media / film /", or "" on home.
	Title string
	L     *i18n.Catalog
	Loc   *time.Location
	// TZ is the zone label shown in the Modified column header.
	TZ       string
	Sections []string // nav
	Active   string   // active section or ""
	// Query is the current search text for the header form's input; ""
	// everywhere except the search page. Untrusted: escaped by the template.
	Query string
	// SumsHref is the absolute path of the directory's SHA256SUMS, or ""
	// where there is none (home, sections, search, errors). It links the
	// word SHA256SUMS in the footer.
	SumsHref string
	// PubKey is the configured minisign public key, or "".
	PubKey string
}

// Segment is a run of a hit's relative path, flagged when it matched.
type Segment struct {
	Text string
	Hit  bool
}

// SearchHit is one search result. Row.Href is an absolute, escaped path and
// Row.CopyURL its base_url form; Prefix is the muted "/section/source/" and
// the segments concatenate to the path relative to the source.
type SearchHit struct {
	Row
	Prefix   string
	Segments []Segment
}

// SearchGroup holds the hits of one section.
type SearchGroup struct {
	Section string
	Hits    []SearchHit
}

// SearchData is the view model of the search page. Message, when set,
// replaces the result count (rejected query, nothing found, index building).
type SearchData struct {
	Chrome
	Message   string
	Total     int
	Limit     int // the result cap, named in the truncation note
	Truncated bool
	Groups    []SearchGroup
}

// IndexData is the view model of a directory/section listing.
type IndexData struct {
	Chrome
	Crumbs             []Crumb
	Rows               []Row
	Total, PageNum     int
	Pages              int
	PrevHref, NextHref string // "" when absent; "?page=N"
}

// ErrorData is the view model of the generic error page. The title is the
// fixed catalog string for Status, never request or filesystem data.
type ErrorData struct {
	Chrome
	Status int
	// Message, when set, is a fixed catalog sentence shown under the title
	// (never request or filesystem data).
	Message string
}

// ErrorTitle is the catalog title of the status.
func (e ErrorData) ErrorTitle() string { return e.L.T("error." + strconv.Itoa(e.Status)) }

// Renderer holds the templates, parsed once at startup.
type Renderer struct {
	index  *template.Template
	search *template.Template
	err    *template.Template
	assets *Assets
}

// StripBidi removes the bidi controls of isBidiControl (marks, embeddings,
// overrides and isolates), which would reorder surrounding text such as a
// tab title.
func StripBidi(s string) string {
	return strings.Map(func(r rune) rune {
		if isBidiControl(r) {
			return -1
		}
		return r
	}, s)
}

// isBidiControl reports the invisible bidi controls that can reorder a name
// from inside its <bdi> isolate: LRM, RLM, ALM, the embeddings and overrides
// U+202A-U+202E and the isolates U+2066-U+2069.
func isBidiControl(r rune) bool {
	return r == 0x200E || r == 0x200F || r == 0x061C ||
		(r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

// ShowBidi makes the bidi controls in a displayed name visible as
// "⟨U+202E⟩", so "invoice\u202efdp.exe" cannot pass for "invoiceexe.pdf"
// (L-02). <bdi> only stops a name from reordering the text around it. Use
// it for text, never for hrefs, which keep the real name.
func ShowBidi(s string) string {
	if strings.IndexFunc(s, isBidiControl) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if isBidiControl(r) {
			fmt.Fprintf(&b, "⟨U+%04X⟩", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (r *Renderer) funcs() template.FuncMap {
	return template.FuncMap{
		"asset": func(name string) (string, error) {
			u := r.assets.URL(name)
			if u == "" {
				return "", fmt.Errorf("unknown asset %q", name)
			}
			return u, nil
		},
		"stripBidi":    StripBidi,
		"showBidi":     ShowBidi,
		"humanSize":    HumanSize,
		"isoTime":      isoTime,
		"pathEscape":   url.PathEscape,
		"footerVerify": footerVerify,
		"rowCtx":       func(row Row, c Chrome) rowContext { return rowContext{Row: row, L: c.L, Loc: c.Loc} },
	}
}

func (r *Renderer) parse(page string) (*template.Template, error) {
	return template.New("layout.html").Funcs(r.funcs()).ParseFS(templateFS,
		"templates/layout.html", "templates/icons.html", "templates/rows.html", "templates/"+page)
}

// NewRenderer parses the embedded templates; a is the asset set whose
// hashed URLs the pages link to.
func NewRenderer(a *Assets) (*Renderer, error) {
	if a == nil {
		return nil, errors.New("web: assets are required")
	}
	r := &Renderer{assets: a}
	var err error
	if r.index, err = r.parse("index.html"); err != nil {
		return nil, fmt.Errorf("web: parse index: %w", err)
	}
	if r.search, err = r.parse("search.html"); err != nil {
		return nil, fmt.Errorf("web: parse search: %w", err)
	}
	if r.err, err = r.parse("error.html"); err != nil {
		return nil, fmt.Errorf("web: parse error: %w", err)
	}
	return r, nil
}

// Index renders a listing page. Nothing is written to w on error.
func (r *Renderer) Index(w io.Writer, d IndexData) error { return exec(w, r.index, d) }

// Search renders the search page. Nothing is written to w on error.
func (r *Renderer) Search(w io.Writer, d SearchData) error { return exec(w, r.search, d) }

// rowContext is what the shared row partials need besides the row itself.
type rowContext struct {
	Row
	L   *i18n.Catalog
	Loc *time.Location
}

// Error renders the generic error page. Nothing is written to w on error.
func (r *Renderer) Error(w io.Writer, d ErrorData) error { return exec(w, r.err, d) }

func exec(w io.Writer, t *template.Template, data any) error {
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout.html", data); err != nil {
		return fmt.Errorf("web: render: %w", err)
	}
	_, err := w.Write(buf.Bytes())
	return err
}

// HumanSize formats n with base-1024 units; negative values yield "0 B".
func HumanSize(n int64) string {
	if n < 1024 {
		if n < 0 {
			n = 0
		}
		return fmt.Sprintf("%d B", n)
	}
	v := float64(n)
	units := []string{"KiB", "MiB", "GiB", "TiB"}
	i := 0
	v /= 1024
	// Promote when the value rounded to one decimal reaches 1024.
	for i < len(units)-1 && math.Round(v*10)/10 >= 1024 {
		v /= 1024
		i++
	}
	return fmt.Sprintf("%.1f %s", v, units[i])
}

func isoTime(t time.Time, loc *time.Location) string { return t.In(loc).Format(time.RFC3339) }

// footerVerify renders the catalog text "verify integrity with SHA256SUMS".
// The text is escaped; with a non-empty href the word SHA256SUMS becomes a
// link to it. href is a path built from escaped segments.
func footerVerify(l *i18n.Catalog, href string) template.HTML {
	text := html.EscapeString(l.T("footer.verify"))
	if href != "" {
		link := `<a href="` + html.EscapeString(href) + `">SHA256SUMS</a>`
		text = strings.Replace(text, "SHA256SUMS", link, 1)
	}
	return template.HTML(text) //nolint:gosec // G203: escaped above; the only markup is the link built here
}
