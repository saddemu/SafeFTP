package web

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
)

// Asset is one fingerprinted static file held in memory. Gzip and Brotli
// are nil when no precompressed sibling exists (fonts are already
// compressed).
type Asset struct {
	ContentType string
	Identity    []byte
	Gzip        []byte
	Brotli      []byte
}

// Assets is the immutable, in-memory set of built front-end files.
type Assets struct {
	byLogical map[string]string // logical name -> hashed file name
	byFile    map[string]Asset  // hashed file name -> content
	digest    string
}

var assetTypes = map[string]string{
	".css":   "text/css; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".svg":   "image/svg+xml",
	".woff2": "font/woff2",
}

var requiredAssets = []string{"app.css", "app.js", "favicon.svg", "jetbrains-mono-400.woff2"}

// LoadAssets reads <dir>/manifest.json and every file it lists, together
// with the optional .br and .gz siblings.
func LoadAssets(fsys fs.FS, dir string) (*Assets, error) {
	raw, err := fs.ReadFile(fsys, path.Join(dir, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("assets: manifest: %w", err)
	}
	var manifest map[string]string
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("assets: manifest: %w", err)
	}
	for _, k := range requiredAssets {
		if manifest[k] == "" {
			return nil, fmt.Errorf("assets: manifest lacks %q", k)
		}
	}
	sum := sha256.Sum256(raw)
	a := &Assets{
		byLogical: make(map[string]string, len(manifest)),
		byFile:    make(map[string]Asset, len(manifest)),
		digest:    hex.EncodeToString(sum[:]),
	}
	for logical, file := range manifest {
		if file != path.Base(file) || !fs.ValidPath(file) || file == "." {
			return nil, fmt.Errorf("assets: bad file name for %q", logical)
		}
		ct, ok := assetTypes[path.Ext(file)]
		if !ok {
			return nil, fmt.Errorf("assets: unsupported type for %q", file)
		}
		as := Asset{ContentType: ct}
		if as.Identity, err = fs.ReadFile(fsys, path.Join(dir, file)); err != nil {
			return nil, fmt.Errorf("assets: %w", err)
		}
		if as.Brotli, err = readOptional(fsys, path.Join(dir, file+".br")); err != nil {
			return nil, err
		}
		if as.Gzip, err = readOptional(fsys, path.Join(dir, file+".gz")); err != nil {
			return nil, err
		}
		a.byLogical[logical] = file
		a.byFile[file] = as
	}
	return a, nil
}

func readOptional(fsys fs.FS, name string) ([]byte, error) {
	b, err := fs.ReadFile(fsys, name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("assets: %w", err)
	}
	return b, nil
}

// URL returns the public path of a logical asset, or "" when unknown.
func (a *Assets) URL(logical string) string {
	f, ok := a.byLogical[logical]
	if !ok {
		return ""
	}
	return "/-/static/" + f
}

// Lookup finds an asset by its hashed file name only.
func (a *Assets) Lookup(file string) (Asset, bool) {
	as, ok := a.byFile[file]
	return as, ok
}

// Digest is the hex sha256 of the manifest bytes; it changes whenever any
// asset changes.
func (a *Assets) Digest() string { return a.digest }
