package web

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"io/fs"
	"path"
	"regexp"
	"testing"
)

// esbuild's [hash] is 8 characters of uppercase base32.
var assetName = regexp.MustCompile(`^[a-z0-9-]+\.[A-Z2-7]{8}\.(css|js|svg|woff2)$`)

func TestDistManifest(t *testing.T) {
	raw, err := fs.ReadFile(Dist, "dist/manifest.json")
	if err != nil {
		t.Fatalf("read manifest (run `make web`): %v", err)
	}
	var manifest map[string]string
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	for _, key := range []string{"app.css", "app.js", "favicon.svg"} {
		if _, ok := manifest[key]; !ok {
			t.Errorf("manifest lacks key %q", key)
		}
	}
	for logical, file := range manifest {
		if !assetName.MatchString(file) {
			t.Errorf("%s -> %q does not match the fingerprint pattern", logical, file)
		}
		identity, err := fs.ReadFile(Dist, path.Join("dist", file))
		if err != nil {
			t.Errorf("%s -> %s missing from Dist: %v", logical, file, err)
			continue
		}
		switch path.Ext(file) {
		case ".css", ".js", ".svg":
		default:
			for _, ext := range []string{".br", ".gz"} {
				if _, err := fs.Stat(Dist, path.Join("dist", file+ext)); err == nil {
					t.Errorf("%s%s exists but only css, js and svg are precompressed", file, ext)
				}
			}
			continue
		}
		br, err := fs.ReadFile(Dist, path.Join("dist", file+".br"))
		if err != nil || len(br) == 0 {
			t.Errorf("%s.br missing or empty: %v", file, err)
		}
		gz, err := fs.ReadFile(Dist, path.Join("dist", file+".gz"))
		if err != nil {
			t.Errorf("%s.gz missing: %v", file, err)
			continue
		}
		zr, err := gzip.NewReader(bytes.NewReader(gz))
		if err != nil {
			t.Errorf("%s.gz: %v", file, err)
			continue
		}
		got, err := io.ReadAll(zr)
		if err != nil {
			t.Errorf("%s.gz decompress: %v", file, err)
			continue
		}
		if !bytes.Equal(got, identity) {
			t.Errorf("%s.gz does not decompress to the identity bytes", file)
		}
	}
}

func TestFontsInManifest(t *testing.T) {
	raw, err := fs.ReadFile(Dist, "dist/manifest.json")
	if err != nil {
		t.Fatalf("read manifest (run `make web`): %v", err)
	}
	var manifest map[string]string
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	for _, weight := range []string{"400", "500", "700"} {
		logical := "jetbrains-mono-" + weight + ".woff2"
		file, ok := manifest[logical]
		if !ok {
			t.Errorf("manifest lacks key %q", logical)
			continue
		}
		data, err := fs.ReadFile(Dist, path.Join("dist", file))
		if err != nil {
			t.Errorf("%s -> %s missing from Dist: %v", logical, file, err)
			continue
		}
		if !bytes.HasPrefix(data, []byte("wOF2")) {
			t.Errorf("%s does not start with the wOF2 magic", file)
		}
		if len(data) > 40*1024 {
			t.Errorf("%s is %d bytes, over the 40 KiB budget", file, len(data))
		}
		for _, ext := range []string{".br", ".gz"} {
			if _, err := fs.Stat(Dist, path.Join("dist", file+ext)); err == nil {
				t.Errorf("%s%s exists; fonts are already compressed", file, ext)
			}
		}
	}
}

// TestDistFullyAccounted checks both directions: every file under dist is the manifest, a manifest entry,
// or the .br/.gz sibling of a css, js or svg entry (plus the .keep placeholder), and every manifest entry
// exists. A stray or stale file would otherwise be embedded and served without anyone noticing.
func TestDistFullyAccounted(t *testing.T) {
	raw, err := fs.ReadFile(Dist, "dist/manifest.json")
	if err != nil {
		t.Fatalf("read manifest (run `make web`): %v", err)
	}
	var manifest map[string]string
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	expected := map[string]bool{"manifest.json": true, ".keep": true}
	for logical, file := range manifest {
		expected[file] = true
		switch path.Ext(file) {
		case ".css", ".js", ".svg":
			expected[file+".br"] = true
			expected[file+".gz"] = true
		}
		if _, err := fs.Stat(Dist, path.Join("dist", file)); err != nil {
			t.Errorf("manifest entry %s -> %s does not exist: %v", logical, file, err)
		}
	}
	seen := map[string]bool{}
	err = fs.WalkDir(Dist, "dist", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != "dist" {
				t.Errorf("unexpected directory %s under dist", p)
			}
			return nil
		}
		name := path.Base(p)
		seen[name] = true
		if !expected[name] {
			t.Errorf("dist/%s is not referenced by the manifest", name)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk dist: %v", err)
	}
	for name := range expected {
		if name != ".keep" && !seen[name] {
			t.Errorf("expected dist/%s (from the manifest) is missing", name)
		}
	}
}
