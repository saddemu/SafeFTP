package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"testing/fstest"
)

const testManifest = `{
  "app.css": "app.ABCDEFGH.css",
  "app.js": "app.IJKLMNOP.js",
  "favicon.svg": "favicon.QRSTUVWX.svg",
  "jetbrains-mono-400.woff2": "jetbrains-mono-400.YZ234567.woff2"
}`

func testAssetFS() fstest.MapFS {
	return fstest.MapFS{
		"dist/manifest.json":                     {Data: []byte(testManifest)},
		"dist/app.ABCDEFGH.css":                  {Data: []byte("body{}")},
		"dist/app.ABCDEFGH.css.br":               {Data: []byte("br-css")},
		"dist/app.ABCDEFGH.css.gz":               {Data: []byte("gz-css")},
		"dist/app.IJKLMNOP.js":                   {Data: []byte("js")},
		"dist/favicon.QRSTUVWX.svg":              {Data: []byte("<svg/>")},
		"dist/jetbrains-mono-400.YZ234567.woff2": {Data: []byte("font")},
	}
}

func TestLoadAssets(t *testing.T) {
	t.Run("ok", func(t *testing.T) {
		a, err := LoadAssets(testAssetFS(), "dist")
		if err != nil {
			t.Fatal(err)
		}
		if got := a.URL("app.css"); got != "/-/static/app.ABCDEFGH.css" {
			t.Errorf("URL(app.css) = %q", got)
		}
		if got := a.URL("nope.css"); got != "" {
			t.Errorf("URL(unknown) = %q, want empty", got)
		}
		as, ok := a.Lookup("app.ABCDEFGH.css")
		if !ok {
			t.Fatal("Lookup(app.ABCDEFGH.css) false")
		}
		if as.ContentType != "text/css; charset=utf-8" ||
			!bytes.Equal(as.Identity, []byte("body{}")) ||
			!bytes.Equal(as.Brotli, []byte("br-css")) ||
			!bytes.Equal(as.Gzip, []byte("gz-css")) {
			t.Errorf("asset = %+v", as)
		}
		js, _ := a.Lookup("app.IJKLMNOP.js")
		if js.ContentType != "text/javascript; charset=utf-8" || js.Brotli != nil || js.Gzip != nil {
			t.Errorf("js asset = %+v", js)
		}
		svg, _ := a.Lookup("favicon.QRSTUVWX.svg")
		font, _ := a.Lookup("jetbrains-mono-400.YZ234567.woff2")
		if svg.ContentType != "image/svg+xml" || font.ContentType != "font/woff2" {
			t.Errorf("types: %q %q", svg.ContentType, font.ContentType)
		}
		for _, n := range []string{"manifest.json", "app.ABCDEFGH.css.br", "app.ABCDEFGH.css.gz", "app.css", "", "../go.mod"} {
			if _, ok := a.Lookup(n); ok {
				t.Errorf("Lookup(%q) = true", n)
			}
		}
		sum := sha256.Sum256([]byte(testManifest))
		if d := a.Digest(); d != hex.EncodeToString(sum[:]) {
			t.Errorf("Digest() = %q", d)
		}
	})

	errCases := map[string]func(fstest.MapFS){
		"missing manifest": func(m fstest.MapFS) { delete(m, "dist/manifest.json") },
		"bad json":         func(m fstest.MapFS) { m["dist/manifest.json"] = &fstest.MapFile{Data: []byte("{")} },
		"missing required key": func(m fstest.MapFS) {
			m["dist/manifest.json"] = &fstest.MapFile{Data: []byte(`{"app.css":"app.ABCDEFGH.css","app.js":"app.IJKLMNOP.js","favicon.svg":"favicon.QRSTUVWX.svg"}`)}
		},
		"absent listed file": func(m fstest.MapFS) { delete(m, "dist/app.IJKLMNOP.js") },
		"unknown extension": func(m fstest.MapFS) {
			m["dist/manifest.json"] = &fstest.MapFile{Data: []byte(`{"app.css":"app.ABCDEFGH.css","app.js":"app.IJKLMNOP.js","favicon.svg":"favicon.QRSTUVWX.svg","jetbrains-mono-400.woff2":"jetbrains-mono-400.YZ234567.woff2","x.exe":"x.AAAAAAAA.exe"}`)}
			m["dist/x.AAAAAAAA.exe"] = &fstest.MapFile{Data: []byte("x")}
		},
		"path in value": func(m fstest.MapFS) {
			m["dist/manifest.json"] = &fstest.MapFile{Data: []byte(`{"app.css":"../app.css","app.js":"app.IJKLMNOP.js","favicon.svg":"favicon.QRSTUVWX.svg","jetbrains-mono-400.woff2":"jetbrains-mono-400.YZ234567.woff2"}`)}
		},
	}
	for name, mut := range errCases {
		t.Run(name, func(t *testing.T) {
			m := testAssetFS()
			mut(m)
			if _, err := LoadAssets(m, "dist"); err == nil {
				t.Error("LoadAssets succeeded")
			}
		})
	}
}
