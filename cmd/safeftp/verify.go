package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"sort"

	"github.com/saddemu/safeftp/internal/config"
	"github.com/saddemu/safeftp/internal/fsid"
	"github.com/saddemu/safeftp/internal/integrity"
	"github.com/saddemu/safeftp/internal/resolve"
	"github.com/saddemu/safeftp/internal/scanner"
)

// scanFiles is the walk verify runs; tests replace it to simulate an
// incomplete walk (the scanner's own stat handling is tested in its package).
var scanFiles = scanner.Files

// ctxReader aborts a long read when ctx is cancelled.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// hashFile returns the SHA-256 and stat tuple of an opened file, or ok=false
// when the file changed while it was read.
func hashFile(ctx context.Context, f *os.File) (sum string, id fsid.ID, ok bool, err error) {
	fi, err := f.Stat()
	if err != nil {
		return "", fsid.ID{}, false, err
	}
	before := fsid.Of(fi)
	h := sha256.New()
	n, err := io.Copy(h, ctxReader{ctx, f})
	if err != nil {
		return "", fsid.ID{}, false, err
	}
	fi, err = f.Stat()
	if err != nil {
		return "", fsid.ID{}, false, err
	}
	if !fsid.Of(fi).Equal(before) || n != before.Size {
		return "", before, false, nil
	}
	return hex.EncodeToString(h.Sum(nil)), before, true, nil
}

// beforeOpen is a test seam called with each key just before it is opened.
var beforeOpen func(key string)

type verifyLine struct{ key, text string }

// runVerify re-hashes every eligible file and compares it with the cache.
// Without -update nothing on disk is modified.
func runVerify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("verify", flag.ContinueOnError)
	fl.SetOutput(stderr)
	cfgPath := fl.String("config", defaultConfigPath, "path to the configuration file")
	update := fl.Bool("update", false, "write the fresh hashes to the cache")
	fl.Usage = func() {
		_, _ = fmt.Fprintln(stderr, "usage: safeftp verify [-config path] [-update]")
		_, _ = fmt.Fprintln(stderr, "Re-hashes every eligible file and compares it with the cache.")
		_, _ = fmt.Fprintln(stderr, "Exit codes (CHANGED, MISSING and GONE are informational):")
		_, _ = fmt.Fprintln(stderr, "  exit 0: clean")
		_, _ = fmt.Fprintln(stderr, "  exit 1: any MISMATCH (read-only), or a configuration or cache error")
		_, _ = fmt.Fprintln(stderr, "  exit 2: any UNREADABLE file with no MISMATCH, -update refused (see below), or a usage error")
		_, _ = fmt.Fprintln(stderr, "With -update the exit is 0 unless the lock is refused or an error occurs.")
		_, _ = fmt.Fprintln(stderr, "-update refuses to run while a server holds the cache (exit 2): stop the server first.")
		_, _ = fmt.Fprintln(stderr, "If the walk is incomplete (unreadable subtree), GONE lines are marked \"walk incomplete, not pruned\"")
		_, _ = fmt.Fprintln(stderr, "and -update deletes no cache entries.")
		fl.PrintDefaults()
	}
	if err := fl.Parse(args); err != nil {
		return 2
	}
	fail := func(err error) int {
		_, _ = fmt.Fprintf(stderr, "safeftp: %v\n", err)
		return 1
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return fail(err)
	}
	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: parseLevel(cfg.Log.Level)}))
	res, err := resolve.New(cfg.Sections, resolve.Options{
		HiddenPatterns: cfg.HiddenPatterns,
		FollowSymlinks: cfg.FollowSymlinks,
	})
	if err != nil {
		return fail(err)
	}
	defer func() { _ = res.Close() }()

	var cache *integrity.Cache
	if *update {
		if err := config.CheckCacheDir(cfg); err != nil {
			return fail(err)
		}
		unlock, lerr := integrity.LockCacheDir(cfg.CacheDir)
		if lerr != nil {
			if errors.Is(lerr, integrity.ErrCacheLocked) {
				_, _ = fmt.Fprintf(stderr, "safeftp: %s\n", cacheLockedMsg)
				return 2
			}
			return fail(lerr)
		}
		defer unlock()
		cache, err = integrity.OpenCache(cfg.CacheDir, logger)
	} else {
		cache, err = integrity.OpenCacheReadOnly(cfg.CacheDir, logger)
	}
	if err != nil {
		return fail(err)
	}

	docs, complete, err := scanFiles(ctx, res)
	if err != nil {
		return fail(err)
	}

	if !complete {
		_, _ = fmt.Fprintln(stderr, "walk incomplete: GONE results unreliable")
	}
	var (
		lines                                          []verifyLine
		verified, mismatch, changed, missing, gone, un int
	)
	present := make(map[string]struct{}, len(docs))
	perSource := map[string]int{}
	add := func(key, text string) { lines = append(lines, verifyLine{key, text}) }
	for _, d := range docs {
		key := d.Section + "/" + d.Source + "/" + d.Rel
		present[key] = struct{}{}
		perSource[d.Section+"/"+d.Source]++
		if beforeOpen != nil {
			beforeOpen(key)
		}
		f, err := integrity.OpenRegular(res, d.Section, d.Source, d.Rel)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				delete(present, key) // vanished since the walk: reported as GONE below
				continue
			}
			un++
			add(key, "UNREADABLE "+key)
			continue
		}
		sum, id, ok, err := hashFile(ctx, f)
		_ = f.Close()
		if ctx.Err() != nil {
			return fail(ctx.Err())
		}
		if err != nil || !ok {
			un++
			add(key, "UNREADABLE "+key)
			continue
		}
		verified++
		old, had := cache.Get(key)
		mismatchHere := false
		switch {
		case !had:
			missing++
			add(key, "MISSING "+key+" (not in cache)")
		case old.Dev != id.Dev || old.Ino != id.Ino || old.Size != id.Size || old.MtimeNS != id.MtimeNS:
			changed++
			add(key, "CHANGED "+key+" (stat differs, cache stale)")
		case old.SHA256 != sum:
			mismatch++
			mismatchHere = true
			add(key, "MISMATCH "+key+" cache="+old.SHA256+" actual="+sum)
		}
		if *update {
			if mismatchHere {
				_, _ = fmt.Fprintf(stderr, "warning: overwriting baseline for %s (content changed without a stat change; possible bit rot)\n", key)
			}
			cache.Put(key, integrity.Entry{Dev: id.Dev, Ino: id.Ino, Size: id.Size, MtimeNS: id.MtimeNS, SHA256: sum})
		}
	}
	for _, k := range cache.Keys() {
		if _, ok := present[k]; ok {
			continue
		}
		gone++
		if !complete {
			add(k, "GONE "+k+" (in cache, file absent; walk incomplete, not pruned)")
			continue
		}
		add(k, "GONE "+k+" (in cache, file absent)")
		// Like a scan, never prune a source that walked empty (unmounted).
		if *update && perSource[sourceOf(k)] > 0 {
			cache.Delete(k)
		}
	}
	sort.SliceStable(lines, func(i, j int) bool { return lines[i].key < lines[j].key })
	for _, l := range lines {
		_, _ = fmt.Fprintln(stdout, l.text)
	}
	_, _ = fmt.Fprintf(stdout, "verified %d files: %d mismatches, %d changed, %d missing, %d gone, %d unreadable\n",
		verified, mismatch, changed, missing, gone, un)

	if *update {
		if err := cache.Save(); err != nil {
			return fail(err)
		}
		return 0
	}
	switch {
	case mismatch > 0:
		return 1
	case un > 0:
		return 2
	}
	return 0
}

// sourceOf returns "section/source" of a cache key.
func sourceOf(key string) string {
	n := 0
	for i := 0; i < len(key); i++ {
		if key[i] == '/' {
			if n++; n == 2 {
				return key[:i]
			}
		}
	}
	return key
}
