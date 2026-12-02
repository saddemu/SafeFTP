package scanner

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/saddemu/safeftp/internal/config"
	"github.com/saddemu/safeftp/internal/resolve"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)) }

func write(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func newResolver(t *testing.T, follow bool, srcs ...string) *resolve.Resolver {
	t.Helper()
	var sources []config.Source
	for i, p := range srcs {
		sources = append(sources, config.Source{Name: fmt.Sprintf("s%d", i), Path: p})
	}
	res, err := resolve.New([]config.Section{{Name: "iso", Sources: sources}},
		resolve.Options{HiddenPatterns: []string{".*", "*.part"}, FollowSymlinks: follow})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Close() })
	return res
}

func rels(t *testing.T, s *Scanner) []string {
	t.Helper()
	docs, err := s.collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, d := range docs {
		if d.Section != "iso" || d.Name != d.Rel[strings.LastIndex(d.Rel, "/")+1:] {
			t.Fatalf("bad doc %+v", d)
		}
		out = append(out, d.Rel)
	}
	slices.Sort(out)
	return out
}

func eligibilityFixture(t *testing.T) string {
	src := t.TempDir()
	write(t, filepath.Join(src, "a.txt"), "a")
	write(t, filepath.Join(src, ".hidden.txt"), "h")
	write(t, filepath.Join(src, ".git", "x"), "x")
	write(t, filepath.Join(src, "x.part"), "p")
	write(t, filepath.Join(src, "sub", "b.txt"), "bb")
	write(t, filepath.Join(src, "sub", "deep", "c.txt"), "ccc")
	write(t, filepath.Join(src, "sub", ".secret"), "s")
	mkfifo(t, filepath.Join(src, "fifo"))
	for name, target := range map[string]string{
		"link-out": "/etc/hosts",
		"link-in":  "a.txt",
		"loopdir":  ".",
		"dirlink":  "sub",
	} {
		if err := os.Symlink(target, filepath.Join(src, name)); err != nil {
			t.Fatal(err)
		}
	}
	return src
}

func TestScanEligibility(t *testing.T) {
	src := eligibilityFixture(t)
	base := []string{"a.txt", "sub/b.txt", "sub/deep/c.txt"}

	got := rels(t, New(newResolver(t, false, src), time.Minute, quiet(), Options{}))
	if !slices.Equal(got, base) {
		t.Fatalf("follow=false: %v, want %v", got, base)
	}
	got = rels(t, New(newResolver(t, true, src), time.Minute, quiet(), Options{}))
	want := append(slices.Clone(base), "link-in")
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("follow=true: %v, want %v", got, want)
	}
}

func TestScanDocFields(t *testing.T) {
	src := t.TempDir()
	write(t, filepath.Join(src, "d", "f.bin"), "12345")
	s := New(newResolver(t, false, src), time.Minute, quiet(), Options{})
	docs, err := s.collect(context.Background())
	if err != nil || len(docs) != 1 {
		t.Fatalf("docs=%v err=%v", docs, err)
	}
	d := docs[0]
	if d.Section != "iso" || d.Source != "s0" || d.Rel != "d/f.bin" || d.Name != "f.bin" || d.Size != 5 || d.ModTime.IsZero() {
		t.Fatalf("doc = %+v", d)
	}
}

func poll(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		runtime.Gosched()
	}
}

func TestScannerReady(t *testing.T) {
	src := t.TempDir()
	write(t, filepath.Join(src, "a.txt"), "a")
	s := New(newResolver(t, false, src), time.Hour, quiet(), Options{})
	if ix, ok := s.Current(); ok || ix != nil {
		t.Fatal("ready before Run")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	poll(t, "first scan", func() bool { _, ok := s.Current(); return ok })
	if ix, _ := s.Current(); ix.Len() != 1 {
		t.Fatalf("Len = %d", ix.Len())
	}
	cancel()
	<-done
}

func TestScannerRescan(t *testing.T) {
	src := t.TempDir()
	write(t, filepath.Join(src, "a.txt"), "a")
	s := New(newResolver(t, false, src), 10*time.Millisecond, quiet(), Options{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	n := func() int {
		ix, ok := s.Current()
		if !ok {
			return -1
		}
		return ix.Len()
	}
	poll(t, "initial", func() bool { return n() == 1 })
	write(t, filepath.Join(src, "new.txt"), "n")
	poll(t, "added", func() bool { return n() == 2 })
	if err := os.Remove(filepath.Join(src, "new.txt")); err != nil {
		t.Fatal(err)
	}
	poll(t, "removed", func() bool { return n() == 1 })
}

func TestScanCap(t *testing.T) {
	src := t.TempDir()
	for i := range 10 {
		write(t, filepath.Join(src, fmt.Sprintf("f%d.txt", i)), "x")
	}
	var buf bytes.Buffer
	s := New(newResolver(t, false, src), time.Minute, slog.New(slog.NewTextHandler(&buf, nil)), Options{})
	s.maxFiles = 5
	ix, err := s.ScanOnce(context.Background())
	if err != nil || ix.Len() != 5 {
		t.Fatalf("ix=%v err=%v", ix, err)
	}
	if got := strings.Count(buf.String(), "level=WARN"); got != 1 || strings.Count(buf.String(), "scan truncated") != 1 {
		t.Fatalf("log:\n%s", buf.String())
	}
}

func TestScanCapAcrossSources(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	for i := range 3 {
		write(t, filepath.Join(a, fmt.Sprintf("a%d", i)), "x")
		write(t, filepath.Join(b, fmt.Sprintf("b%d", i)), "x")
	}
	s := New(newResolver(t, false, a, b), time.Minute, quiet(), Options{})
	s.maxFiles = 4
	if ix, err := s.ScanOnce(context.Background()); err != nil || ix.Len() != 4 {
		t.Fatalf("ix=%v err=%v", ix, err)
	}
}

// TestScanCapBreaksSources pins that a cap hit inside the first source stops
// the scan: one warning, nothing from later sources, and they are not even
// walked.
func TestScanCapBreaksSources(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	for i := range 3 {
		write(t, filepath.Join(a, fmt.Sprintf("a%d", i)), "x")
		write(t, filepath.Join(b, fmt.Sprintf("b%d", i)), "x")
	}
	var buf bytes.Buffer
	s := New(newResolver(t, false, a, b), time.Minute, slog.New(slog.NewTextHandler(&buf, nil)), Options{})
	s.maxFiles = 2
	walked := 0
	s.afterEntry = func(n int) { walked = n }
	docs, err := s.collect(context.Background())
	if err != nil || len(docs) != 2 {
		t.Fatalf("docs=%d err=%v", len(docs), err)
	}
	for _, d := range docs {
		if d.Source != "s0" {
			t.Errorf("doc from %q, want only s0", d.Source)
		}
	}
	// "." plus three files of source a; the third file trips the cap. Any
	// entry of source b would push the counter higher.
	if walked != 4 {
		t.Errorf("walked %d entries, want 4 (source b must not be walked)", walked)
	}
	if got := strings.Count(buf.String(), "scan truncated"); got != 1 || strings.Count(buf.String(), "level=WARN") != 1 {
		t.Fatalf("want exactly one truncation warning:\n%s", buf.String())
	}
}

func TestScanContextCancel(t *testing.T) {
	src := t.TempDir()
	write(t, filepath.Join(src, "a.txt"), "a")
	s := New(newResolver(t, false, src), time.Minute, quiet(), Options{})
	if _, err := s.ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	prev, _ := s.Current()
	write(t, filepath.Join(src, "b.txt"), "b")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if ix, err := s.ScanOnce(ctx); err == nil || ix != nil {
		t.Fatalf("ix=%v err=%v, want error", ix, err)
	}
	if cur, ok := s.Current(); !ok || cur != prev {
		t.Fatal("previous index not kept")
	}
}

func TestScanContextCancelMidWalk(t *testing.T) {
	src := t.TempDir()
	for i := range 600 {
		write(t, filepath.Join(src, fmt.Sprintf("f%03d", i)), "x")
	}
	s := New(newResolver(t, false, src), time.Minute, quiet(), Options{})
	ctx, cancel := context.WithCancel(context.Background())
	s.afterEntry = func(n int) {
		if n == 10 {
			cancel()
		}
	}
	if _, err := s.ScanOnce(ctx); err == nil {
		t.Fatal("want cancellation error")
	}
	if _, ok := s.Current(); ok {
		t.Fatal("index published by a cancelled scan")
	}
}

func TestRunStopsOnCancel(t *testing.T) {
	src := t.TempDir()
	write(t, filepath.Join(src, "a.txt"), "a")
	s := New(newResolver(t, false, src), 5*time.Millisecond, quiet(), Options{})
	base := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	poll(t, "ready", func() bool { _, ok := s.Current(); return ok })
	cancel()
	<-done
	poll(t, "goroutines to return to baseline", func() bool { return runtime.NumGoroutine() <= base })
}

func TestFilesMatchesScan(t *testing.T) {
	src := t.TempDir()
	for _, n := range []string{"a.txt", ".hidden", "sub/b.txt"} {
		p := filepath.Join(src, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := resolve.New([]config.Section{{Name: "s", Sources: []config.Source{{Name: "x", Path: src}}}}, resolve.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Close() }()
	docs, complete, err := Files(context.Background(), res)
	if err != nil || !complete {
		t.Fatal(err)
	}
	var got []string
	for _, d := range docs {
		got = append(got, d.Rel)
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, []string{"a.txt", "sub/b.txt"}) {
		t.Fatalf("Files = %v", got)
	}
	ix, err := New(res, time.Hour, nil, Options{}).ScanOnce(context.Background())
	if err != nil || ix.Len() != len(docs) {
		t.Fatalf("scan len = %v err=%v, want %d", ix, err, len(docs))
	}
}
