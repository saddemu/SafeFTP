package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/saddemu/safeftp/internal/fsid"
	"github.com/saddemu/safeftp/internal/integrity"
	"github.com/saddemu/safeftp/internal/resolve"
	"github.com/saddemu/safeftp/internal/search"
)

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// verifyEnv writes a config with one source and returns the config path,
// the data dir and the cache dir.
func verifyEnv(t *testing.T) (cfg, data, cache string) {
	t.Helper()
	cfg = writeConfig(t)
	root := filepath.Dir(cfg)
	return cfg, filepath.Join(root, "data"), filepath.Join(root, "cache")
}

// seed stores the true hash of data/<name> in the cache under docs/main/<name>.
func seed(t *testing.T, data, cacheDir, name string) {
	t.Helper()
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	c, err := integrity.OpenCache(cacheDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(data, name)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	id := fsid.Of(fi)
	c.Put("docs/main/"+name, integrity.Entry{Dev: id.Dev, Ino: id.Ino, Size: id.Size, MtimeNS: id.MtimeNS, SHA256: sha(b)})
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
}

func verify(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := runVerify(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil { //nolint:gosec // G703: test helper, p is under t.TempDir()
		t.Fatal(err)
	}
}

func TestVerifyClean(t *testing.T) {
	cfg, data, cache := verifyEnv(t)
	write(t, filepath.Join(data, "a.txt"), "alpha")
	write(t, filepath.Join(data, "b.txt"), "bravo")
	seed(t, data, cache, "a.txt")
	seed(t, data, cache, "b.txt")
	code, out, errb := verify(t, "-config", cfg)
	if code != 0 {
		t.Fatalf("code = %d out=%q err=%q", code, out, errb)
	}
	if out != "verified 2 files: 0 mismatches, 0 changed, 0 missing, 0 gone, 0 unreadable\n" {
		t.Fatalf("out = %q", out)
	}
}

func TestVerifyMismatch(t *testing.T) {
	cfg, data, cache := verifyEnv(t)
	p := filepath.Join(data, "a.txt")
	write(t, p, "alpha")
	seed(t, data, cache, "a.txt")
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	write(t, p, "alphb") // same size, bit rot
	if err := os.Chtimes(p, time.Now(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	code, out, _ := verify(t, "-config", cfg)
	if code != 1 {
		t.Fatalf("code = %d out=%q", code, out)
	}
	want := "MISMATCH docs/main/a.txt cache=" + sha([]byte("alpha")) + " actual=" + sha([]byte("alphb")) + "\n" +
		"verified 1 files: 1 mismatches, 0 changed, 0 missing, 0 gone, 0 unreadable\n"
	if out != want {
		t.Fatalf("out = %q\nwant %q", out, want)
	}
}

func TestVerifyChangedMissingGone(t *testing.T) {
	cfg, data, cache := verifyEnv(t)
	write(t, filepath.Join(data, "a.txt"), "alpha")
	write(t, filepath.Join(data, "gone.txt"), "x")
	write(t, filepath.Join(data, "chg.txt"), "one")
	seed(t, data, cache, "a.txt")
	seed(t, data, cache, "gone.txt")
	seed(t, data, cache, "chg.txt")
	if err := os.Remove(filepath.Join(data, "gone.txt")); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(data, "chg.txt"), "three") // size differs
	write(t, filepath.Join(data, "new.txt"), "fresh")
	code, out, _ := verify(t, "-config", cfg)
	if code != 0 {
		t.Fatalf("code = %d out=%q", code, out)
	}
	want := "CHANGED docs/main/chg.txt (stat differs, cache stale)\n" +
		"GONE docs/main/gone.txt (in cache, file absent)\n" +
		"MISSING docs/main/new.txt (not in cache)\n" +
		"verified 3 files: 0 mismatches, 1 changed, 1 missing, 1 gone, 0 unreadable\n"
	if out != want {
		t.Fatalf("out = %q\nwant %q", out, want)
	}
}

func TestVerifyUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads mode-000 files")
	}
	cfg, data, _ := verifyEnv(t)
	p := filepath.Join(data, "secret.txt")
	write(t, p, "x")
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(p, 0o600) })
	code, out, _ := verify(t, "-config", cfg)
	if code != 2 {
		t.Fatalf("code = %d, want 2 (UNREADABLE) out=%q", code, out)
	}
	want := "UNREADABLE docs/main/secret.txt\n" +
		"verified 0 files: 0 mismatches, 0 changed, 0 missing, 0 gone, 1 unreadable\n"
	if out != want {
		t.Fatalf("out = %q\nwant %q", out, want)
	}
}

// An UNREADABLE file with a MISMATCH elsewhere is a 1 (read-only); under
// -update nothing but a lock or I/O error makes the exit non-zero.
func TestVerifyExitCodePrecedence(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads mode-000 files")
	}
	cfg, data, cache := verifyEnv(t)
	write(t, filepath.Join(data, "bad.txt"), "alpha")
	seed(t, data, cache, "bad.txt")
	// Same size and mtime as the seeded stat tuple, different content.
	fi, err := os.Stat(filepath.Join(data, "bad.txt"))
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(data, "bad.txt"), "ALPHA")
	if err := os.Chtimes(filepath.Join(data, "bad.txt"), fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(data, "secret.txt")
	write(t, secret, "x")
	if err := os.Chmod(secret, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(secret, 0o600) })
	code, out, _ := verify(t, "-config", cfg)
	if code != 1 || !strings.Contains(out, "MISMATCH docs/main/bad.txt") || !strings.Contains(out, "UNREADABLE docs/main/secret.txt") {
		t.Fatalf("read-only: code=%d out=%q, want 1 with both lines", code, out)
	}
	code, out, _ = verify(t, "-config", cfg, "-update")
	if code != 0 {
		t.Fatalf("-update: code=%d out=%q, want 0", code, out)
	}
}

func TestVerifyUsageDocumentsExitCodes(t *testing.T) {
	_, _, errb := verify(t, "-h")
	for _, want := range []string{
		"exit 0: clean",
		"exit 1: any MISMATCH",
		"exit 2: any UNREADABLE",
		"or a usage error",
		"-update refuses to run while a server holds the cache",
	} {
		if !strings.Contains(errb, want) {
			t.Errorf("usage lacks %q:\n%s", want, errb)
		}
	}
}

func TestVerifyUpdate(t *testing.T) {
	cfg, data, cache := verifyEnv(t)
	p := filepath.Join(data, "a.txt")
	write(t, p, "alpha")
	write(t, filepath.Join(data, "gone.txt"), "x")
	seed(t, data, cache, "a.txt")
	seed(t, data, cache, "gone.txt")
	fi, _ := os.Stat(p)
	write(t, p, "alphb")
	if err := os.Chtimes(p, time.Now(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(data, "new.txt"), "fresh")
	if err := os.Remove(filepath.Join(data, "gone.txt")); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(cache, "hashes.json"))
	if err != nil {
		t.Fatal(err)
	}
	code, out, errb := verify(t, "-config", cfg, "-update")
	if code != 0 {
		t.Fatalf("update code = %d out=%q err=%q", code, out, errb)
	}
	after, err := os.ReadFile(filepath.Join(cache, "hashes.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(before, after) {
		t.Fatal("cache file not rewritten")
	}
	c, err := integrity.OpenCache(cache, nil)
	if err != nil {
		t.Fatal(err)
	}
	if e, ok := c.Get("docs/main/a.txt"); !ok || e.SHA256 != sha([]byte("alphb")) {
		t.Fatalf("a.txt entry = %+v %v", e, ok)
	}
	if _, ok := c.Get("docs/main/gone.txt"); ok {
		t.Fatal("gone entry kept")
	}
	code, out, _ = verify(t, "-config", cfg)
	if code != 0 || out != "verified 2 files: 0 mismatches, 0 changed, 0 missing, 0 gone, 0 unreadable\n" {
		t.Fatalf("second run code=%d out=%q", code, out)
	}
}

func TestVerifyReadOnly(t *testing.T) {
	cfg, data, cache := verifyEnv(t)
	write(t, filepath.Join(data, "a.txt"), "alpha")
	seed(t, data, cache, "a.txt")
	cp := filepath.Join(cache, "hashes.json")
	// Add an invalid entry: a writable open would move the file aside.
	raw, _ := os.ReadFile(cp)
	raw = append(bytes.TrimSuffix(raw, []byte("}")), []byte(`,"../evil":{"dev":1}}`)...)
	write(t, cp, string(raw))
	old := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(cp, old, old); err != nil {
		t.Fatal(err)
	}
	listBefore, _ := os.ReadDir(cache)
	code, out, _ := verify(t, "-config", cfg)
	if code != 0 {
		t.Fatalf("code = %d out=%q", code, out)
	}
	now, err := os.ReadFile(cp)
	if err != nil || string(now) != string(raw) {
		t.Fatalf("cache bytes changed: %v %q", err, now)
	}
	fi, _ := os.Stat(cp)
	if !fi.ModTime().Equal(old) {
		t.Fatalf("mtime changed: %v", fi.ModTime())
	}
	if list, _ := os.ReadDir(cache); len(list) != len(listBefore) {
		t.Fatalf("cache dir entries changed: %d -> %d", len(listBefore), len(list))
	}
}

func TestVerifyReadOnlyNoCacheDirCreated(t *testing.T) {
	cfg, data, cache := verifyEnv(t)
	write(t, filepath.Join(data, "a.txt"), "alpha")
	code, out, _ := verify(t, "-config", cfg)
	if code != 0 || !strings.HasPrefix(out, "MISSING docs/main/a.txt") {
		t.Fatalf("code=%d out=%q", code, out)
	}
	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Fatalf("cache dir created: %v", err)
	}
}

func TestVerifySymlinkSkipped(t *testing.T) {
	cfg, data, _ := verifyEnv(t)
	outside := filepath.Join(filepath.Dir(cfg), "outside.txt")
	write(t, outside, "secret")
	if err := os.Symlink(outside, filepath.Join(data, "link.txt")); err != nil {
		t.Skip("symlinks unavailable")
	}
	code, out, _ := verify(t, "-config", cfg)
	if code != 0 || out != "verified 0 files: 0 mismatches, 0 changed, 0 missing, 0 gone, 0 unreadable\n" {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestVerifyBadConfig(t *testing.T) {
	code, _, errb := verify(t, "-config", filepath.Join(t.TempDir(), "nope.yaml"))
	if code != 1 || !strings.HasPrefix(errb, "safeftp: ") {
		t.Fatalf("code=%d err=%q", code, errb)
	}
	if code, _, _ := verify(t, "-bogus"); code != 2 {
		t.Fatalf("bad flag code = %d", code)
	}
}

func TestVerifyChangedBeatsMismatch(t *testing.T) {
	cfg, data, cache := verifyEnv(t)
	p := filepath.Join(data, "a.txt")
	write(t, p, "alpha")
	seed(t, data, cache, "a.txt")
	write(t, p, "alphb") // same size, content differs
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(p, later, later); err != nil {
		t.Fatal(err)
	}
	code, out, _ := verify(t, "-config", cfg)
	want := "CHANGED docs/main/a.txt (stat differs, cache stale)\n" +
		"verified 1 files: 0 mismatches, 1 changed, 0 missing, 0 gone, 0 unreadable\n"
	if code != 0 || out != want {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestVerifyVanishedBetweenWalkAndOpen(t *testing.T) {
	cfg, data, cache := verifyEnv(t)
	write(t, filepath.Join(data, "cached.txt"), "c")
	write(t, filepath.Join(data, "uncached.txt"), "u")
	seed(t, data, cache, "cached.txt")
	beforeOpen = func(key string) { _ = os.Remove(filepath.Join(data, filepath.Base(key))) }
	t.Cleanup(func() { beforeOpen = nil })
	code, out, _ := verify(t, "-config", cfg)
	want := "GONE docs/main/cached.txt (in cache, file absent)\n" +
		"verified 0 files: 0 mismatches, 0 changed, 0 missing, 1 gone, 0 unreadable\n"
	if code != 0 || out != want {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestVerifyUpdateKeepsEntriesOfEmptySource(t *testing.T) {
	cfg, data, cache := verifyEnv(t)
	write(t, filepath.Join(data, "a.txt"), "alpha")
	seed(t, data, cache, "a.txt")
	if err := os.Remove(filepath.Join(data, "a.txt")); err != nil {
		t.Fatal(err)
	}
	code, out, _ := verify(t, "-config", cfg, "-update")
	if code != 0 || !strings.HasPrefix(out, "GONE docs/main/a.txt") {
		t.Fatalf("code=%d out=%q", code, out)
	}
	c, err := integrity.OpenCache(cache, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Get("docs/main/a.txt"); !ok {
		t.Fatal("entry of an empty source was deleted")
	}
}

func TestVerifyIncompleteWalkDoesNotPrune(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads mode-000 directories")
	}
	cfg, data, cache := verifyEnv(t)
	write(t, filepath.Join(data, "a.txt"), "alpha")
	sub := filepath.Join(data, "lost")
	if err := os.Mkdir(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(sub, "x.txt"), "x")
	seed(t, data, cache, "a.txt")
	seed(t, data, cache, "lost/x.txt")
	if err := os.Chmod(sub, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sub, 0o700) }) //nolint:gosec // G302: directory needs the x bit so TempDir cleanup can remove it
	code, out, errb := verify(t, "-config", cfg, "-update")
	want := "GONE docs/main/lost/x.txt (in cache, file absent; walk incomplete, not pruned)\n" +
		"verified 1 files: 0 mismatches, 0 changed, 0 missing, 1 gone, 0 unreadable\n"
	if code != 0 || out != want {
		t.Fatalf("code=%d out=%q", code, out)
	}
	if !strings.Contains(errb, "walk incomplete: GONE results unreliable") {
		t.Fatalf("stderr = %q", errb)
	}
	c, err := integrity.OpenCache(cache, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Get("docs/main/lost/x.txt"); !ok {
		t.Fatal("baseline under unreadable subtree was deleted")
	}
	// Read-only run warns too.
	_, _, errb = verify(t, "-config", cfg)
	if !strings.Contains(errb, "walk incomplete: GONE results unreliable") {
		t.Fatalf("read-only stderr = %q", errb)
	}
}

func TestVerifyUpdateWarnsOnMismatch(t *testing.T) {
	cfg, data, cache := verifyEnv(t)
	p := filepath.Join(data, "a.txt")
	write(t, p, "alpha")
	seed(t, data, cache, "a.txt")
	fi, _ := os.Stat(p)
	write(t, p, "alphb")
	if err := os.Chtimes(p, time.Now(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	code, _, errb := verify(t, "-config", cfg, "-update")
	want := "warning: overwriting baseline for docs/main/a.txt (content changed without a stat change; possible bit rot)\n"
	if code != 0 || !strings.Contains(errb, want) {
		t.Fatalf("code=%d stderr=%q", code, errb)
	}
}

// An incomplete walk (here: b.txt missing from it) reports its baseline GONE
// as unreliable and -update keeps it. The scanner's own handling of stat
// errors is covered in internal/scanner.
func TestVerifyIncompleteWalk(t *testing.T) {
	cfg, data, cache := verifyEnv(t)
	write(t, filepath.Join(data, "a.txt"), "alpha")
	write(t, filepath.Join(data, "b.txt"), "beta")
	seed(t, data, cache, "a.txt")
	seed(t, data, cache, "b.txt")
	old := scanFiles
	t.Cleanup(func() { scanFiles = old })
	scanFiles = func(ctx context.Context, res *resolve.Resolver) ([]search.Doc, bool, error) {
		docs, _, err := old(ctx, res)
		kept := docs[:0]
		for _, d := range docs {
			if d.Rel != "b.txt" {
				kept = append(kept, d)
			}
		}
		return kept, false, err
	}
	code, out, errb := verify(t, "-config", cfg, "-update")
	want := "GONE docs/main/b.txt (in cache, file absent; walk incomplete, not pruned)\n" +
		"verified 1 files: 0 mismatches, 0 changed, 0 missing, 1 gone, 0 unreadable\n"
	if code != 0 || out != want {
		t.Fatalf("code=%d out=%q", code, out)
	}
	if !strings.Contains(errb, "walk incomplete: GONE results unreliable") {
		t.Fatalf("stderr = %q", errb)
	}
	c, err := integrity.OpenCache(cache, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Get("docs/main/b.txt"); !ok {
		t.Fatal("baseline of the entry with a stat error was deleted")
	}
}
