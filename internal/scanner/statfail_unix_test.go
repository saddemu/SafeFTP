//go:build unix

package scanner

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func walkComplete(t *testing.T, follow bool, src string) (rels []string, complete bool) {
	t.Helper()
	docs, complete, err := Files(t.Context(), newResolver(t, follow, src))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range docs {
		rels = append(rels, d.Rel)
	}
	return rels, complete
}

// Deterministic conditions do not make a walk incomplete: a dangling followed
// symlink (or a file that vanished), a link escaping the root, and a loop.
func TestWalkCompleteOnPermanentStatFailure(t *testing.T) {
	src := t.TempDir()
	write(t, filepath.Join(src, "a.txt"), "a")
	for name, target := range map[string]string{
		"dangling.txt": "missing.txt",
		"escape.txt":   "../../../../etc/passwd",
		"abs.txt":      "/etc/passwd",
		"loop.txt":     "loop.txt",
	} {
		if err := os.Symlink(target, filepath.Join(src, name)); err != nil {
			t.Fatal(err)
		}
	}
	rels, complete := walkComplete(t, true, src)
	if !complete {
		t.Fatal("permanent stat failures made the walk incomplete")
	}
	if len(rels) != 1 || rels[0] != "a.txt" {
		t.Fatalf("docs = %v, want only a.txt", rels)
	}
}

// A vanished key is still pruned: with a dangling link the walk is complete.
func TestScannerPrunesVanishedWithDanglingLink(t *testing.T) {
	f := newIFixFollow(t)
	write(t, filepath.Join(f.src, "a.txt"), "a")
	write(t, filepath.Join(f.src, "b.txt"), "b")
	if err := os.Symlink("missing.txt", filepath.Join(f.src, "dangling.txt")); err != nil {
		t.Fatal(err)
	}
	f.scan()
	if err := os.Remove(filepath.Join(f.src, "b.txt")); err != nil {
		t.Fatal(err)
	}
	f.scan()
	if got := f.cache.Keys(); len(got) != 1 || got[0] != "iso/s0/a.txt" {
		t.Fatalf("keys = %v, want only iso/s0/a.txt", got)
	}
}

// Any other error (EIO here) keeps the walk incomplete.
func TestWalkIncompleteOnGenuineStatFailure(t *testing.T) {
	src := t.TempDir()
	write(t, filepath.Join(src, "a.txt"), "a")
	write(t, filepath.Join(src, "b.txt"), "b")
	old := StatEntry
	t.Cleanup(func() { StatEntry = old })
	StatEntry = func(root *os.Root, d fs.DirEntry, p string) (fs.FileInfo, error) {
		if p == "b.txt" {
			return nil, &fs.PathError{Op: "lstat", Path: p, Err: syscall.EIO}
		}
		return old(root, d, p)
	}
	rels, complete := walkComplete(t, false, src)
	if complete {
		t.Fatal("an EIO stat failure was reported complete")
	}
	if len(rels) != 1 || rels[0] != "a.txt" {
		t.Fatalf("docs = %v, want only a.txt", rels)
	}
	if !permanentStatErr(&fs.PathError{Err: fs.ErrNotExist}) || permanentStatErr(errors.New("x")) {
		t.Fatal("permanentStatErr classification")
	}
}
