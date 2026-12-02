//go:build unix

package scanner

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestScanUnreadableSubdir covers the walk-error branch: a directory that
// cannot be read is skipped with a debug record and the rest is indexed.
func TestScanUnreadableSubdir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	src := t.TempDir()
	write(t, filepath.Join(src, "a.txt"), "a")
	write(t, filepath.Join(src, "locked", "x.txt"), "x")
	write(t, filepath.Join(src, "open", "b.txt"), "b")
	locked := filepath.Join(src, "locked")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(locked, 0o700) //nolint:gosec // a directory needs the execute bit; lets TempDir remove it
	})

	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	got := rels(t, New(newResolver(t, false, src), time.Minute, log, Options{}))
	if want := []string{"a.txt", "open/b.txt"}; !slices.Equal(got, want) {
		t.Fatalf("indexed %v, want %v", got, want)
	}
	if !strings.Contains(buf.String(), `msg="scan: skipping subtree"`) || !strings.Contains(buf.String(), "level=DEBUG") {
		t.Fatalf("no debug record for the skipped subtree:\n%s", buf.String())
	}
	if strings.Contains(buf.String(), "level=WARN") || strings.Contains(buf.String(), "level=ERROR") {
		t.Fatalf("unreadable subtree must not warn:\n%s", buf.String())
	}
}
