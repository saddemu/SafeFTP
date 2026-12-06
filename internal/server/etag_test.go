package server

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/saddemu/safeftp/internal/fsid"
)

// TestDownloadETagKey (L-01): the download ETag is StrongETag with
// Options.ETagKey (another key gives another tag), and the tag never spells
// the file's inode or device number. Stability across restarts with the same
// cache dir is TestServeETagStableAcrossRestarts (cmd/safeftp).
func TestDownloadETagKey(t *testing.T) {
	keyed := func(key []byte) *fixture {
		return newFixtureWith(t, func(o *Options) { o.ETagKey = key })
	}
	a := keyed(testKeyA)
	tag := a.do("HEAD", "/iso/linux/hello.txt").Header().Get("Etag")
	if !etagRE.MatchString(tag) {
		t.Fatalf("ETag %q", tag)
	}
	p := filepath.Join(a.root, "linux", "hello.txt")
	if want := StrongETag(testKeyA, mustStat(t, p)); tag != want {
		t.Fatalf("ETag %q, want %q", tag, want)
	}
	id := fsid.Of(mustStat(t, p))
	for _, n := range []uint64{id.Ino, id.Dev} {
		if n == 0 {
			continue // platform without inode numbers
		}
		for _, form := range []string{strconv.FormatUint(n, 10), strconv.FormatUint(n, 16), strings.ToUpper(strconv.FormatUint(n, 16))} {
			if len(form) >= 4 && strings.Contains(tag, form) {
				t.Errorf("ETag %q contains %q (inode/device %d)", tag, form, n)
			}
		}
	}
	// Another server instance uses its configured key too (its fixture is a
	// different file, so only the derivation is compared, not the tags).
	b := keyed(testKeyA)
	bp := filepath.Join(b.root, "linux", "hello.txt")
	if got, want := b.do("HEAD", "/iso/linux/hello.txt").Header().Get("Etag"), StrongETag(testKeyA, mustStat(t, bp)); got != want {
		t.Fatalf("same key: %q, want %q", got, want)
	}
	if got := StrongETag(testKeyB, mustStat(t, p)); got == tag {
		t.Fatal("another key gave the same ETag")
	}
	// Without a key, the server draws a random one per instance.
	c := newFixture(t)
	if len(c.s.etagKey) != etagKeySize {
		t.Fatalf("default key length %d", len(c.s.etagKey))
	}
	if newFixture(t).s.etagKey == nil || string(newFixture(t).s.etagKey) == string(c.s.etagKey) {
		t.Fatal("default keys must be random per instance")
	}
}

// TestNewRejectsShortETagKey: a key of the wrong size is a programming error.
func TestNewRejectsShortETagKey(t *testing.T) {
	f := newFixture(t)
	so := Options{Config: f.cfg, Resolver: f.res, Assets: testAssets(t), ETagKey: []byte("short")}
	if _, err := newServer(so); err == nil {
		t.Fatal("short ETag key accepted")
	}
}

func mustStat(t *testing.T, p string) os.FileInfo {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi
}
