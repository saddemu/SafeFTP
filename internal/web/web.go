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
	"html/template"
	"io"
	"math"
	"net/url"
	"strconv"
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
}

// ErrorTitle is the catalog title of the status.
func (e ErrorData) ErrorTitle() string { return e.L.T("error." + strconv.Itoa(e.Status)) }

// Renderer holds the templates, parsed once at startup.
type Renderer struct {
	index  *template.Template
	err    *template.Template
	assets *Assets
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
		"humanSize":  HumanSize,
		"isoTime":    isoTime,
		"pathEscape": url.PathEscape,
	}
}

func (r *Renderer) parse(page string) (*template.Template, error) {
	return template.New("layout.html").Funcs(r.funcs()).ParseFS(templateFS,
		"templates/layout.html", "templates/icons.html", "templates/"+page)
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
	if r.err, err = r.parse("error.html"); err != nil {
		return nil, fmt.Errorf("web: parse error: %w", err)
	}
	return r, nil
}

// Index renders a listing page. Nothing is written to w on error.
func (r *Renderer) Index(w io.Writer, d IndexData) error { return exec(w, r.index, d) }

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
