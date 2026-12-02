package server

import (
	"bytes"
	"io/fs"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/saddemu/safeftp/internal/config"
	webdist "github.com/saddemu/safeftp/web"
)

func TestStaticServe(t *testing.T) {
	f := newFixture(t)
	css := f.s.assets.URL("app.css")
	if css == "" {
		t.Fatal("no app.css URL")
	}
	name := css[len("/-/static/"):]
	read := func(p string) []byte {
		b, err := fs.ReadFile(webdist.Dist, "dist/"+p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	tests := []struct {
		name, ae, encoding, file string
	}{
		{"br", "br, gzip", "br", name + ".br"},
		{"gzip", "gzip", "gzip", name + ".gz"},
		{"identity", "", "", name},
		{"refused", "br;q=0, gzip;q=0", "", name},
	}
	for _, tc := range tests {
		for _, method := range []string{"GET", "HEAD"} {
			t.Run(tc.name+"/"+method, func(t *testing.T) {
				rec := f.do(method, css, "Accept-Encoding", tc.ae, "Range", "bytes=0-0")
				want := read(tc.file)
				if rec.Code != 200 {
					t.Fatalf("status %d", rec.Code)
				}
				h := rec.Header()
				checkSecurityHeaders(t, "static "+tc.name+" "+method, h, false)
				exp := map[string]string{
					"Cache-Control":    "public, max-age=31536000, immutable",
					"Vary":             "Accept-Encoding",
					"Content-Type":     "text/css; charset=utf-8",
					"Content-Length":   strconv.Itoa(len(want)),
					"Content-Encoding": tc.encoding,
					"Etag":             "",
					"Accept-Ranges":    "",
					"Content-Range":    "",
				}
				for k, v := range exp {
					if got := h.Get(k); got != v {
						t.Errorf("%s = %q, want %q", k, got, v)
					}
				}
				if method == "HEAD" {
					if rec.Body.Len() != 0 {
						t.Errorf("HEAD body %d bytes", rec.Body.Len())
					}
				} else if !bytes.Equal(rec.Body.Bytes(), want) {
					t.Error("body differs from dist file")
				}
			})
		}
	}
	t.Run("repeated Accept-Encoding lines", func(t *testing.T) {
		for _, tc := range []struct {
			lines []string
			enc   string
			file  string
		}{
			{[]string{"*", "br;q=0"}, "gzip", name + ".gz"},
			{[]string{"gzip", "gzip;q=0"}, "", name},
			{[]string{"gzip;q=0", "gzip"}, "", name},
			{[]string{"br;q=0", "gzip;q=0"}, "", name},
		} {
			r := httptest.NewRequest("GET", css, nil)
			r.RemoteAddr = "192.0.2.10:40000"
			for _, l := range tc.lines {
				r.Header.Add("Accept-Encoding", l)
			}
			rec := httptest.NewRecorder()
			f.h.ServeHTTP(rec, r)
			if got := rec.Header().Get("Content-Encoding"); got != tc.enc {
				t.Errorf("%q: Content-Encoding %q, want %q", tc.lines, got, tc.enc)
			}
			if !bytes.Equal(rec.Body.Bytes(), read(tc.file)) {
				t.Errorf("%q: wrong body", tc.lines)
			}
		}
	})
	t.Run("types", func(t *testing.T) {
		for logical, ct := range map[string]string{
			"app.js": "text/javascript; charset=utf-8", "favicon.svg": "image/svg+xml",
			"jetbrains-mono-400.woff2": "font/woff2",
		} {
			rec := f.do("GET", f.s.assets.URL(logical))
			if rec.Code != 200 || rec.Header().Get("Content-Type") != ct {
				t.Errorf("%s: %d %q", logical, rec.Code, rec.Header().Get("Content-Type"))
			}
		}
	})
	t.Run("not rate limited", func(t *testing.T) {
		g := newFixture(t, func(c *config.Config) { c.Limits.HTMLRPS = 1; c.Limits.HTMLBurst = 1 })
		for i := 0; i < 300; i++ {
			if rec := g.do("GET", css); rec.Code != 200 {
				t.Fatalf("request %d: %d", i, rec.Code)
			}
		}
	})
}

func TestStaticMiss(t *testing.T) {
	f := newFixture(t)
	css := f.s.assets.URL("app.css")
	for _, target := range []string{
		"/-/static/manifest.json",
		"/-/static/app.css",
		"/-/static/x/../" + css[len("/-/static/"):],
		"/-/static/%2e%2e/go.mod",
		"/-/static/..%2fgo.mod",
		"/-/static/",
		"/-/static",
		css + ".br",
		css + ".gz",
		"/-/static/sub/" + css[len("/-/static/"):],
	} {
		checkErrorResponse(t, target, f.do("GET", target), 404)
	}
}

func TestStaticMissRateLimited(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.Limits.HTMLRPS = 1; c.Limits.HTMLBurst = 1 })
	f.do("GET", "/-/static/nope")
	checkErrorResponse(t, "second miss", f.do("GET", "/-/static/nope"), 429)
}

func TestNewRequiresAssets(t *testing.T) {
	f := newFixture(t)
	if _, err := New(Options{Config: f.cfg, Resolver: f.res}); err == nil {
		t.Error("New without Assets succeeded")
	}
}
