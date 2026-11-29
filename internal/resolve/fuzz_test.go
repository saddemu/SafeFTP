package resolve

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzSplitEscaped(f *testing.F) {
	for _, tc := range splitCases {
		f.Add(tc.in)
	}
	f.Fuzz(func(t *testing.T, in string) {
		segs, slash, err := SplitEscaped(in)
		if err != nil {
			if !errors.Is(err, ErrNotFound) {
				t.Fatalf("error is not ErrNotFound: %v", err)
			}
			if segs != nil || slash {
				t.Fatalf("partial result on error: %q %v", segs, slash)
			}
			return
		}
		total := 0
		for _, s := range segs {
			if s == "." || s == ".." {
				t.Fatalf("dot segment returned: %q", s)
			}
			if !ValidSegment(s) {
				t.Fatalf("invalid segment returned: %q", s)
			}
			if strings.ContainsAny(s, "/\\\x00") {
				t.Fatalf("separator or NUL in segment: %q", s)
			}
			if !utf8.ValidString(s) {
				t.Fatalf("invalid UTF-8 segment: %q", s)
			}
			if len(s) > 255 {
				t.Fatalf("segment too long: %d", len(s))
			}
			total += len(s)
		}
		if total > 4096 {
			t.Fatalf("decoded total %d > 4096", total)
		}
	})
}

// FuzzResolve checks that whatever Resolve accepts, Open only ever yields a
// file or directory that exists inside the source root, and never the
// sentinel stored outside it.
func FuzzResolve(f *testing.F) {
	for _, tc := range treeCases {
		f.Add(tc.path)
	}
	for _, tc := range splitCases {
		f.Add(tc.in)
	}
	fx := newFixture(f)
	resolvers := []*Resolver{fx.resolver(f, false), fx.resolver(f, true)}

	// Every entry of the source tree, collected without following links.
	var inside []fs.FileInfo
	err := filepath.WalkDir(fx.src, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		inside = append(inside, fi)
		return nil
	})
	if err != nil {
		f.Fatal(err)
	}
	isInside := func(fi fs.FileInfo) bool {
		for _, in := range inside {
			if os.SameFile(fi, in) {
				return true
			}
		}
		return false
	}

	f.Fuzz(func(t *testing.T, in string) {
		for _, r := range resolvers {
			tgt, err := r.Resolve(in)
			if err != nil {
				if !errors.Is(err, ErrNotFound) {
					t.Fatalf("Resolve error is not ErrNotFound: %v", err)
				}
				if strings.Contains(err.Error(), fx.dir) {
					t.Fatalf("Resolve error leaks the fixture path: %q", err.Error())
				}
				continue
			}
			for _, s := range tgt.Rel {
				if !SafeName(s) || r.Hidden(s) {
					t.Fatalf("unsafe or hidden segment accepted: %q", s)
				}
			}
			if tgt.Source == "" {
				continue
			}
			file, err := r.Open(tgt)
			if err != nil {
				if !errors.Is(err, ErrNotFound) {
					t.Fatalf("Open error is not ErrNotFound: %v", err)
				}
				continue
			}
			fi, err := file.Stat()
			if err != nil {
				_ = file.Close()
				t.Fatal(err)
			}
			if !isInside(fi) {
				_ = file.Close()
				t.Fatalf("opened an inode outside the source tree for %q", in)
			}
			if !tgt.Dir {
				b, err := io.ReadAll(io.LimitReader(file, 1<<16))
				if err != nil {
					_ = file.Close()
					t.Fatal(err)
				}
				if bytes.Contains(b, []byte(sentinel)) {
					_ = file.Close()
					t.Fatalf("sentinel served for %q", in)
				}
			}
			_ = file.Close()
		}
	})
}
