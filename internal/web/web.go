// Package web renders the minimal, accessible server-side HTML pages.
// Templates use html/template only, so every value is contextually escaped.
// Pages contain no scripts, styles or external resources (CSP forbids them);
// presentation arrives with M3.
package web

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"io"
	"math"
	"net/url"
	"time"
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

// IndexData is the view model of a directory/section listing.
type IndexData struct {
	SiteName           string
	Sections           []string // nav
	Active             string   // active section or ""
	Crumbs             []Crumb
	Rows               []Row
	Total, Page, Pages int
	PrevHref, NextHref string // "" when absent; "?page=N"
}

// ErrorData is the view model of the generic error page.
type ErrorData struct {
	SiteName string
	Status   int
	// Title must be a fixed, generic string; never derived from request or
	// filesystem data.
	Title string
}

// Renderer holds the templates, parsed once at startup.
type Renderer struct {
	index *template.Template
	err   *template.Template
}

var funcs = template.FuncMap{
	"humanSize":   HumanSize,
	"isoTime":     isoTime,
	"pathEscape":  url.PathEscape,
	"displayTime": displayTime,
}

func parse(page string) (*template.Template, error) {
	return template.New("layout.html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/"+page)
}

// NewRenderer parses the embedded templates.
func NewRenderer() (*Renderer, error) {
	idx, err := parse("index.html")
	if err != nil {
		return nil, fmt.Errorf("web: parse index: %w", err)
	}
	er, err := parse("error.html")
	if err != nil {
		return nil, fmt.Errorf("web: parse error: %w", err)
	}
	return &Renderer{index: idx, err: er}, nil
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

func displayTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

func isoTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }
