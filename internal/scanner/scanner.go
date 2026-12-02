// Package scanner builds the search index with one periodic walk of every
// source root and publishes it atomically.
//
// It indexes exactly what listings would show, files only: names must be
// resolve.Eligible, directories are walked through os.Root (so nothing
// escapes the source), and symlinks are never descended.
package scanner

import (
	"context"
	"io/fs"
	"log/slog"
	"path"
	"sync/atomic"
	"time"

	"github.com/saddemu/safeftp/internal/resolve"
	"github.com/saddemu/safeftp/internal/search"
)

// maxFiles caps the index size; a scan stops there and keeps what it has.
const maxFiles = 200_000

// ctxCheckEvery is how many walked entries pass between context checks.
const ctxCheckEvery = 256

// Scanner owns the current index.
type Scanner struct {
	res      *resolve.Resolver
	interval time.Duration
	log      *slog.Logger
	cur      atomic.Pointer[search.Index]

	// Test seams.
	maxFiles   int
	afterEntry func(n int)
}

// New returns a Scanner that rescans every interval once Run is started.
func New(res *resolve.Resolver, interval time.Duration, log *slog.Logger) *Scanner {
	if log == nil {
		log = slog.Default()
	}
	return &Scanner{res: res, interval: interval, log: log, maxFiles: maxFiles}
}

// Current returns the latest published index, or (nil, false) until the
// first scan has completed.
func (s *Scanner) Current() (*search.Index, bool) {
	ix := s.cur.Load()
	return ix, ix != nil
}

// Run scans once immediately, then on every tick until ctx is done. The
// ticker is the process's only periodic timer.
func (s *Scanner) Run(ctx context.Context) {
	s.scan(ctx)
	if s.interval <= 0 {
		<-ctx.Done()
		return
	}
	t := time.NewTicker(s.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.scan(ctx)
		}
	}
}

func (s *Scanner) scan(ctx context.Context) {
	if _, err := s.ScanOnce(ctx); err != nil && ctx.Err() == nil {
		s.log.Error("scan failed", "err", err)
	}
}

// ScanOnce walks every source and publishes the new index. On error the
// previous index stays in place.
func (s *Scanner) ScanOnce(ctx context.Context) (*search.Index, error) {
	start := time.Now()
	docs, err := s.collect(ctx)
	if err != nil {
		return nil, err
	}
	ix := search.NewIndex(docs, s.res.Sections())
	s.cur.Store(ix)
	s.log.Info("scan complete", "files", ix.Len(), "dur_ms", time.Since(start).Milliseconds())
	return ix, nil
}

func (s *Scanner) collect(ctx context.Context) ([]search.Doc, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var (
		docs      []search.Doc
		entries   int
		truncated bool
	)
	for _, section := range s.res.Sections() {
		for _, source := range s.res.Sources(section) {
			if truncated {
				break
			}
			root, ok := s.res.Root(section, source)
			if !ok {
				continue
			}
			walk := func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					s.log.Debug("scan: skipping subtree", "section", section, "source", source, "err", err)
					if d != nil && d.IsDir() {
						return fs.SkipDir
					}
					return nil
				}
				entries++
				if s.afterEntry != nil {
					s.afterEntry(entries)
				}
				if entries%ctxCheckEvery == 0 {
					if err := ctx.Err(); err != nil {
						return err
					}
				}
				if p == "." {
					return nil
				}
				name := d.Name()
				mode := d.Type()
				if !s.res.Eligible(name, mode) {
					if d.IsDir() {
						return fs.SkipDir
					}
					return nil
				}
				if d.IsDir() {
					return nil
				}
				var fi fs.FileInfo
				if mode.Type() == fs.ModeSymlink {
					// Eligible only when following: the target must be a
					// regular file inside the root. Never descended.
					fi, err = root.Stat(p)
				} else {
					fi, err = d.Info()
				}
				if err != nil || !fi.Mode().IsRegular() {
					return nil
				}
				if len(docs) >= s.maxFiles {
					truncated = true
					s.log.Warn("scan truncated", "count", len(docs))
					return fs.SkipAll
				}
				docs = append(docs, search.Doc{
					Section: section, Source: source, Rel: p, Name: path.Base(p),
					Size: fi.Size(), ModTime: fi.ModTime(),
				})
				return nil
			}
			if err := fs.WalkDir(root.FS(), ".", walk); err != nil {
				return nil, err
			}
		}
	}
	return docs, nil
}
