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

// TestScannerLogNoHostPath: the skipped-subtree record carries the relative
// context and the error kind, never the source's host path.
func TestScannerLogNoHostPath(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	src := t.TempDir()
	write(t, filepath.Join(src, "locked", "x.txt"), "x")
	locked := filepath.Join(src, "locked")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(locked, 0o700) //nolint:gosec // a directory needs the execute bit; lets TempDir remove it
	})
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	_ = rels(t, New(newResolver(t, false, src), time.Minute, log, Options{}))
	out := buf.String()
	if !strings.Contains(out, `msg="scan: skipping subtree"`) || !strings.Contains(out, "permission denied") {
		t.Fatalf("expected skipped-subtree record with the error kind:\n%s", out)
	}
	if strings.Contains(out, src) {
		t.Fatalf("host path leaked into the log:\n%s", out)
	}
}

// TestScannerSkipRecordIsOneRecord: level, message, error kind and context
// all sit on the same single log record, so a line cannot satisfy them by
// borrowing words from unrelated records.
func TestScannerSkipRecordIsOneRecord(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	src := t.TempDir()
	write(t, filepath.Join(src, "locked", "x.txt"), "x")
	locked := filepath.Join(src, "locked")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(locked, 0o700) //nolint:gosec // a directory needs the execute bit; lets TempDir remove it
	})
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	_ = rels(t, New(newResolver(t, false, src), time.Minute, log, Options{}))
	var records []string
	for line := range strings.SplitSeq(strings.TrimSpace(buf.String()), "\n") {
		if strings.Contains(line, `msg="scan: skipping subtree"`) {
			records = append(records, line)
		}
	}
	if len(records) != 1 {
		t.Fatalf("skip records = %d, want 1:\n%s", len(records), buf.String())
	}
	for _, want := range []string{"level=DEBUG", "section=", "source=", `err="permission denied"`} {
		if !strings.Contains(records[0], want) {
			t.Errorf("record lacks %q: %s", want, records[0])
		}
	}
	if strings.Contains(records[0], src) {
		t.Errorf("record leaks the host path: %s", records[0])
	}
}
