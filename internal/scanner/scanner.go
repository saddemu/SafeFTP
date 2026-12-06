// Package scanner builds the search index with one periodic walk of every
// source root and publishes it atomically.
//
// It indexes exactly what listings would show, files only: names must be
// resolve.Eligible, directories are walked through os.Root (so nothing
// escapes the source), and symlinks are never descended.
package scanner

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"math"
	"os"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/saddemu/safeftp/internal/errkind"
	"github.com/saddemu/safeftp/internal/fsid"
	"github.com/saddemu/safeftp/internal/integrity"
	"github.com/saddemu/safeftp/internal/resolve"
	"github.com/saddemu/safeftp/internal/search"
)

// maxFiles caps the index size; a scan stops there and keeps what it has.
const maxFiles = 200_000

// ctxCheckEvery is how many walked entries pass between context checks.
const ctxCheckEvery = 256

// Options wires the integrity pieces into a Scanner. The zero value (nil
// Hasher and Cache) keeps the plain M4 behaviour.
//
// With both set, every rescan enqueues, misses first and then re-checks:
//   - files whose cache Lookup misses (new or changed);
//   - files whose ctime differs from the previous scan, or that the previous
//     scan did not see. chmod/chown move the ctime but not the mtime, so this
//     is what notices a hashed file that became unreadable (or readable
//     again) without opening every file on every tick;
//   - files the hasher marked unreadable (one retry per rescan, R3).
//
// Unchanged files cost the scan nothing beyond the walk it already does. A
// rescan then also:
//   - deletes cache entries of files that are gone (only after a complete
//     walk, and never for a configured source that walked empty: an
//     unmounted source must not cost a full rehash) and saves the cache;
//   - leaves files the hasher found unreadable out of the index (R13). The
//     hasher learns this asynchronously, so a change shows in the index one
//     rescan after the hasher has seen it.
type Options struct {
	Hasher *integrity.Hasher
	Cache  *integrity.Cache
}

// Scanner owns the current index.
type Scanner struct {
	res      *resolve.Resolver
	interval time.Duration
	log      *slog.Logger
	cur      atomic.Pointer[search.Index]
	opt      Options

	// prev maps key -> last recorded ctime. Incomplete walks merge into it
	// and keys still pending are not recorded. warnedEmpty holds sources
	// already reported as empty.
	prev        map[string]int64
	warnedEmpty map[string]bool
	// onEnqueue is a test seam called with every non-empty batch.
	onEnqueue func([]integrity.Job)

	// Test seams.
	maxFiles   int
	afterEntry func(n int)
}

// New returns a Scanner that rescans every interval once Run is started.
func New(res *resolve.Resolver, interval time.Duration, log *slog.Logger, o Options) *Scanner {
	if log == nil {
		log = slog.Default()
	}
	return &Scanner{res: res, interval: interval, log: log, opt: o, maxFiles: maxFiles}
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
		s.log.Error("scan failed", "err", errkind.Kind(err))
	}
}

// ScanOnce walks every source and publishes the new index. On error the
// previous index stays in place.
func (s *Scanner) ScanOnce(ctx context.Context) (*search.Index, error) {
	start := time.Now()
	w, err := s.walk(ctx)
	if err != nil {
		return nil, err
	}
	docs := w.docs
	if s.opt.Hasher != nil && s.opt.Cache != nil {
		docs = s.integrate(w)
	}
	ix := search.NewIndex(docs, s.res.Sections())
	s.cur.Store(ix)
	s.log.Info("scan complete", "files", ix.Len(), "dur_ms", time.Since(start).Milliseconds())
	return ix, nil
}

// walked is the outcome of one walk. complete is false when the index was
// truncated or a subtree could not be read: absent files are then unproven,
// so nothing may be pruned.
type walked struct {
	docs     []search.Doc
	ids      []fsid.ID // parallel to docs
	ctimes   []int64   // parallel to docs
	complete bool
}

func key(d search.Doc) string { return d.Section + "/" + d.Source + "/" + d.Rel }

// integrate enqueues what needs (re)checking, prunes cache entries of
// vanished files and returns the docs without the files the hasher found
// unreadable.
func (s *Scanner) integrate(w walked) []search.Doc {
	var misses, rechecks []integrity.Job
	present := make(map[string]struct{}, len(w.docs))
	perSource := map[string]int{}
	next := make(map[string]int64, len(w.docs))
	for i, d := range w.docs {
		k := key(d)
		present[k] = struct{}{}
		perSource[d.Section+"/"+d.Source]++
		// A key queued or running right now may have been opened before a
		// chmod this scan saw: Enqueue drops a duplicate of a running job and
		// the running one will store an entry for the old state. Leave its
		// ctime unrecorded so the next scan counts it as unseen and rechecks.
		if !s.opt.Hasher.Pending(k) {
			next[k] = w.ctimes[i]
		}
		j := integrity.Job{Section: d.Section, Source: d.Source, Rel: d.Rel}
		if _, hit := s.opt.Cache.Lookup(k, w.ids[i]); !hit {
			misses = append(misses, j)
			continue
		}
		// Unreadable files need no clause: the hasher deletes their entry, so
		// they are Lookup misses (the R3 retry) above.
		if old, seen := s.prev[k]; !seen || old != w.ctimes[i] {
			rechecks = append(rechecks, j)
		}
	}
	if w.complete {
		s.prune(present, perSource)
		s.opt.Hasher.PruneUnreadable(present)
		// Like prune, never act on a source that walked empty (unmounted, or
		// its mount not ready): a checkpoint is the resume point of a huge
		// hash. Checkpoint names are sha256(key), so this cannot be done per
		// source: any empty source defers all checkpoint pruning. Unreadable
		// marks need no such guard: they are memory only and a lost mark just
		// costs one reopen per file.
		if !s.anySourceEmpty(perSource) {
			s.opt.Hasher.PruneCheckpoints(present)
		}
		s.prev = next
	} else {
		// An incomplete walk (over the cap, or an unreadable subtree such as
		// lost+found) still records what it saw; replacing wholesale would
		// forget the rest and re-check every hashed file on every tick.
		// Pending keys are absent from next and must become unseen.
		if s.prev == nil {
			s.prev = map[string]int64{}
		}
		for _, d := range w.docs {
			k := key(d)
			if c, ok := next[k]; ok {
				s.prev[k] = c
			} else {
				delete(s.prev, k)
			}
		}
	}
	for _, batch := range [][]integrity.Job{misses, rechecks} {
		if len(batch) == 0 {
			continue
		}
		if s.onEnqueue != nil {
			s.onEnqueue(batch)
		}
		s.opt.Hasher.Enqueue(batch...)
	}
	if s.opt.Cache.Dirty() {
		if err := s.opt.Cache.Save(); err != nil {
			s.log.Warn("hash cache save failed", "err", errkind.Kind(err))
		}
	}
	docs := make([]search.Doc, 0, len(w.docs))
	for _, d := range w.docs {
		if !s.opt.Hasher.Unreadable(key(d)) {
			docs = append(docs, d)
		}
	}
	return docs
}

// anySourceEmpty reports whether a configured source walked zero eligible files.
func (s *Scanner) anySourceEmpty(perSource map[string]int) bool {
	for _, sec := range s.res.Sections() {
		for _, src := range s.res.Sources(sec) {
			if perSource[sec+"/"+src] == 0 {
				return true
			}
		}
	}
	return false
}

// prune deletes cache keys that were not seen by a complete walk. Keys of a
// configured source that walked empty are kept: an unmounted or emptied
// source would otherwise cost a full rehash of everything on remount.
func (s *Scanner) prune(present map[string]struct{}, perSource map[string]int) {
	configured := map[string]bool{}
	for _, sec := range s.res.Sections() {
		for _, src := range s.res.Sources(sec) {
			configured[sec+"/"+src] = true
		}
	}
	for src := range s.warnedEmpty {
		if perSource[src] > 0 {
			delete(s.warnedEmpty, src)
		}
	}
	for _, k := range s.opt.Cache.Keys() {
		if _, ok := present[k]; ok {
			continue
		}
		sec, rest, _ := strings.Cut(k, "/")
		src, _, _ := strings.Cut(rest, "/")
		sk := sec + "/" + src
		if configured[sk] && perSource[sk] == 0 {
			if s.warnedEmpty == nil {
				s.warnedEmpty = map[string]bool{}
			}
			if !s.warnedEmpty[sk] {
				s.warnedEmpty[sk] = true
				s.log.Warn("source empty, keeping hashes", "section", sec, "source", src)
			}
			continue
		}
		s.opt.Cache.Delete(k)
	}
}

// Files returns every file the scanner would index, with exactly its
// eligibility rules (resolve.Eligible names, regular files only, symlinks
// only when followed and never descended). Unlike a scan it has no cap on
// the count. `safeftp verify` uses it so both see the same set. complete is
// false when a subtree could not be read: absent files are then unproven.
func Files(ctx context.Context, res *resolve.Resolver) (docs []search.Doc, complete bool, err error) {
	w, err := walkTree(ctx, res, slog.New(slog.DiscardHandler), math.MaxInt, nil)
	return w.docs, w.complete, err
}

func (s *Scanner) collect(ctx context.Context) ([]search.Doc, error) {
	w, err := s.walk(ctx)
	return w.docs, err
}

func (s *Scanner) walk(ctx context.Context) (walked, error) {
	return walkTree(ctx, s.res, s.log, s.maxFiles, s.afterEntry)
}

// statEntry stats a walked entry: a symlink (eligible only when following)
// through the root, anything else with d.Info. A test seam (the tests in this
// package inject stat errors); production code never sets it.
var statEntry = func(root *os.Root, d fs.DirEntry, p string) (fs.FileInfo, error) {
	if d.Type().Type() == fs.ModeSymlink {
		// The target must be a regular file inside the root. Never descended.
		return root.Stat(p)
	}
	return d.Info()
}

// errPathEscapes is os.Root's "path escapes from parent" sentinel. The os
// package does not export it, so it is taken once from a refused lookup and
// then compared by identity; nil when the probe fails (nothing then matches).
var errPathEscapes = sync.OnceValue(probeEscape)

// probeEscape provokes the sentinel with a lexical ".." lookup on "/", which
// needs no particular directory (and so no $TMPDIR) to exist.
func probeEscape() error {
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil
	}
	defer func() { _ = root.Close() }()
	_, err = root.Stat("..")
	return errors.Unwrap(err)
}

// permanentStatErr reports errors that are deterministic for the entry
// itself: it does not exist (dangling link, or vanished since ReadDir), it
// is below a non-directory, or it is a symlink os.Root refuses (escapes the
// root, or loops). Classification is by error identity, never by message.
func permanentStatErr(err error) bool {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
		return true
	}
	esc := errPathEscapes()
	return esc != nil && errors.Is(err, esc)
}

// walkTree is the one walk shared by the scanner and Files.
func walkTree(ctx context.Context, res *resolve.Resolver, log *slog.Logger, maxFiles int, afterEntry func(n int)) (walked, error) {
	if err := ctx.Err(); err != nil {
		return walked{}, err
	}
	var (
		docs      []search.Doc
		ids       []fsid.ID
		ctimes    []int64
		entries   int
		truncated bool
		partial   bool
	)
	for _, section := range res.Sections() {
		for _, source := range res.Sources(section) {
			if truncated {
				break
			}
			root, ok := res.Root(section, source)
			if !ok {
				continue
			}
			walk := func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					log.Debug("scan: skipping subtree", "section", section, "source", source, "err", errkind.Kind(err))
					partial = true
					if d != nil && d.IsDir() {
						return fs.SkipDir
					}
					return nil
				}
				entries++
				if afterEntry != nil {
					afterEntry(entries)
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
				if !res.Eligible(name, mode) {
					if d.IsDir() {
						return fs.SkipDir
					}
					return nil
				}
				if d.IsDir() {
					return nil
				}
				fi, err := statEntry(root, d, p)
				if err != nil {
					if permanentStatErr(err) {
						// Dangling or vanished (so pruning is right), or a
						// link that escapes the root or loops (ineligible
						// by design): not an incomplete walk.
						log.Debug("scan: skipping entry", "section", section, "source", source, "err", errkind.Kind(err))
						return nil
					}
					// Anything else (EIO, EACCES, ESTALE, ...) may be
					// transient: the walk is not complete, so nothing is
					// pruned on its account.
					log.Debug("scan: cannot stat entry", "section", section, "source", source, "err", errkind.Kind(err))
					partial = true
					return nil
				}
				if !fi.Mode().IsRegular() {
					return nil
				}
				if len(docs) >= maxFiles {
					truncated = true
					log.Warn("scan truncated", "count", len(docs))
					return fs.SkipAll
				}
				docs = append(docs, search.Doc{
					Section: section, Source: source, Rel: p, Name: path.Base(p),
					Size: fi.Size(), ModTime: fi.ModTime(),
				})
				ids = append(ids, fsid.Of(fi))
				ctimes = append(ctimes, fsid.CtimeNS(fi))
				return nil
			}
			if err := fs.WalkDir(root.FS(), ".", walk); err != nil {
				return walked{}, err
			}
		}
	}
	return walked{docs: docs, ids: ids, ctimes: ctimes, complete: !truncated && !partial}, nil
}
