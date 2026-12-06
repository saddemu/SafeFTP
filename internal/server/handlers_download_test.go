package server

import (
	"bytes"
	"context"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/saddemu/safeftp/internal/config"
)

func (f *fixture) etagOf(t *testing.T, p string) string {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return StrongETag(f.s.etagKey, fi)
}

func TestDownload(t *testing.T) {
	f := newFixture(t)
	ts := httptest.NewServer(f.h)
	defer ts.Close()
	cases := []struct {
		path, file, disposition string
		data                    []byte
	}{
		{"/iso/linux/hello.txt", "linux/hello.txt", `attachment; filename="hello.txt"; filename*=UTF-8''hello.txt`, []byte("hello, world\n")},
		{"/iso/linux/%C3%BC.iso", "linux/ü.iso", `attachment; filename="_.iso"; filename*=UTF-8''%C3%BC.iso`, []byte("u")},
		{"/iso/linux/a%20b/inner.txt", "linux/a b/inner.txt", `attachment; filename="inner.txt"; filename*=UTF-8''inner.txt`, []byte("inner\n")},
		{"/iso/linux/big.bin", "linux/big.bin", `attachment; filename="big.bin"; filename*=UTF-8''big.bin`, bigData},
	}
	for _, c := range cases {
		// An explicit Accept-Encoding disables the client's transparent gunzip.
		r := mustDo(t, ts, "GET", c.path, "Accept-Encoding", "gzip, br")
		if r.status != 200 {
			t.Fatalf("%s: %d", c.path, r.status)
		}
		if !bytes.Equal(r.body, c.data) {
			t.Errorf("%s: body differs (%d bytes, want %d)", c.path, len(r.body), len(c.data))
		}
		want := map[string]string{
			"Content-Type":        "application/octet-stream",
			"Content-Disposition": c.disposition,
			"Accept-Ranges":       "bytes",
			"Last-Modified":       fixedMtime.Format(http.TimeFormat),
			"Etag":                f.etagOf(t, filepath.Join(f.root, filepath.FromSlash(c.file))),
			"Cache-Control":       "no-cache",
			"Content-Length":      strconv.Itoa(len(c.data)),
		}
		for k, v := range want {
			if got := r.hdr.Values(k); len(got) != 1 || got[0] != v {
				t.Errorf("%s: %s = %q, want %q", c.path, k, got, v)
			}
		}
		if et := r.hdr.Get("Etag"); strings.HasPrefix(et, "W/") || !etagRE.MatchString(et) {
			t.Errorf("%s: ETag %q is not strong", c.path, et)
		}
		if ce := r.hdr.Values("Content-Encoding"); len(ce) != 0 {
			t.Errorf("%s: Content-Encoding %q", c.path, ce)
		}
		checkSecurityHeaders(t, c.path, r.hdr, false)
	}
	// A strong If-None-Match on a download is a 304 from ServeContent.
	et := f.etagOf(t, filepath.Join(f.root, "linux", "hello.txt"))
	if rec := f.do("GET", "/iso/linux/hello.txt", "If-None-Match", et); rec.Code != 304 || rec.Body.Len() != 0 {
		t.Errorf("If-None-Match download: %d %q", rec.Code, rec.Body.String())
	}
}

func TestDownloadHEAD(t *testing.T) {
	f := newFixture(t)
	ts := httptest.NewServer(f.h)
	defer ts.Close()
	get := mustDo(t, ts, "GET", "/iso/linux/big.bin")
	head := mustDo(t, ts, "HEAD", "/iso/linux/big.bin")
	if head.status != 200 || len(head.body) != 0 {
		t.Fatalf("HEAD: %d body %d", head.status, len(head.body))
	}
	for _, k := range []string{"Content-Length", "Content-Type", "Content-Disposition", "Etag", "Last-Modified", "Accept-Ranges", "Cache-Control", "Content-Security-Policy"} {
		if get.hdr.Get(k) == "" || head.hdr.Get(k) != get.hdr.Get(k) {
			t.Errorf("%s: GET %q HEAD %q", k, get.hdr.Get(k), head.hdr.Get(k))
		}
	}
	if head.hdr.Get("Content-Length") != "100000" {
		t.Errorf("HEAD Content-Length = %q", head.hdr.Get("Content-Length"))
	}
	rng := mustDo(t, ts, "HEAD", "/iso/linux/big.bin", "Range", "bytes=0-9")
	if rng.status != 206 || rng.hdr.Get("Content-Length") != "10" || rng.hdr.Get("Content-Range") != "bytes 0-9/100000" || len(rng.body) != 0 {
		t.Errorf("HEAD Range: %d %v", rng.status, rng.hdr)
	}
}

func TestDownloadResume(t *testing.T) {
	f := newFixture(t)
	et := f.etagOf(t, filepath.Join(f.root, "linux", "big.bin"))
	lm := fixedMtime.Format(http.TimeFormat)
	partial := []struct {
		name  string
		hdr   []string
		start int
		end   int // inclusive
	}{
		{"open range", []string{"Range", "bytes=50000-"}, 50000, 99999},
		{"closed range", []string{"Range", "bytes=10-19"}, 10, 19},
		{"suffix", []string{"Range", "bytes=-10"}, 99990, 99999},
		{"last byte", []string{"Range", "bytes=99999-"}, 99999, 99999},
		{"end past size", []string{"Range", "bytes=99990-200000"}, 99990, 99999},
		{"If-Range etag", []string{"Range", "bytes=60000-", "If-Range", et}, 60000, 99999},
		{"If-Range date", []string{"Range", "bytes=60000-", "If-Range", lm}, 60000, 99999},
	}
	for _, c := range partial {
		rec := f.do("GET", "/iso/linux/big.bin", c.hdr...)
		if rec.Code != 206 {
			t.Errorf("%s: %d", c.name, rec.Code)
			continue
		}
		wantCR := "bytes " + strconv.Itoa(c.start) + "-" + strconv.Itoa(c.end) + "/100000"
		if got := rec.Header().Get("Content-Range"); got != wantCR {
			t.Errorf("%s: Content-Range %q, want %q", c.name, got, wantCR)
		}
		if !bytes.Equal(rec.Body.Bytes(), bigData[c.start:c.end+1]) {
			t.Errorf("%s: wrong bytes", c.name)
		}
		if rec.Header().Get("Etag") != et {
			t.Errorf("%s: ETag changed", c.name)
		}
	}
	// A stale validator restarts the transfer from zero.
	for _, ir := range []string{`"stale"`, "Mon, 02 Jan 2006 15:04:05 GMT", "W/" + et} {
		rec := f.do("GET", "/iso/linux/big.bin", "Range", "bytes=60000-", "If-Range", ir)
		if rec.Code != 200 || !bytes.Equal(rec.Body.Bytes(), bigData) {
			t.Errorf("If-Range %q: %d (%d bytes)", ir, rec.Code, rec.Body.Len())
		}
	}
	// Resuming a complete file: 416 with the size, and the generic page
	// instead of Go's error text.
	for _, rng := range []string{"bytes=100000-", "bytes=200000-300000"} {
		rec := f.do("GET", "/iso/linux/big.bin", "Range", rng)
		checkErrorResponse(t, rng, rec, 416)
		if got := rec.Header().Get("Content-Range"); got != "bytes */100000" {
			t.Errorf("%s: Content-Range %q", rng, got)
		}
		if strings.Contains(rec.Body.String(), "invalid range") {
			t.Errorf("%s: Go error text reached the client", rng)
		}
		checkSecurityHeaders(t, rng, rec.Header(), false)
	}
}

func TestDownloadRanges(t *testing.T) {
	f := newFixture(t)
	rec := f.do("GET", "/iso/linux/big.bin", "Range", "bytes=0-9,20-29")
	if rec.Code != 206 {
		t.Fatalf("multi-range: %d", rec.Code)
	}
	mt, params, err := mime.ParseMediaType(rec.Header().Get("Content-Type"))
	if err != nil || mt != "multipart/byteranges" {
		t.Fatalf("Content-Type = %q", rec.Header().Get("Content-Type"))
	}
	mr := multipart.NewReader(rec.Body, params["boundary"])
	var parts [][]byte
	for {
		p, err := mr.NextPart()
		if err == io.EOF { //nolint:errorlint // multipart returns io.EOF unwrapped
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if p.Header.Get("Content-Type") != "application/octet-stream" {
			t.Errorf("part Content-Type = %q", p.Header.Get("Content-Type"))
		}
		b, err := io.ReadAll(p)
		if err != nil {
			t.Fatal(err)
		}
		parts = append(parts, b)
	}
	if len(parts) != 2 || !bytes.Equal(parts[0], bigData[0:10]) || !bytes.Equal(parts[1], bigData[20:30]) {
		t.Errorf("parts = %d", len(parts))
	}

	for _, rng := range []string{
		many("0-0", 9),
		"bytes=0-1,2-3,4-5,6-7,8-9,10-11,12-13,14-15,16-17",
		"bytes=0-10,5-15",
		"bytes=20-29,0-9",
		"bytes=0-,10-20",
		"bytes=-5,0-1",
	} {
		rec := f.do("GET", "/iso/linux/big.bin", "Range", rng)
		checkErrorResponse(t, rng, rec, 416)
		if got := rec.Header().Get("Content-Range"); got != "bytes */100000" {
			t.Errorf("%s: Content-Range %q", rng, got)
		}
	}
	if rec := f.do("GET", "/iso/linux/big.bin", "Range", "bytes=0-1,2-3,4-5,6-7,8-9,10-11,12-13,14-15"); rec.Code != 206 {
		t.Errorf("8 ranges: %d, want 206", rec.Code)
	}
}

// TestDownloadEmptyFileRange: Go's ServeContent answers a suffix range on
// an empty file with 206 and the invalid "Content-Range: bytes 0--1/0".
// An empty representation is sent whole; a zero suffix is still a 416.
func TestDownloadEmptyFileRange(t *testing.T) {
	f := newFixture(t)
	writeFile(t, filepath.Join(f.root, "linux", "empty.bin"), nil)
	for _, rng := range []string{"bytes=-5", "bytes=0-", "bytes=0-0", "bytes=0-0,2-3"} {
		rec := f.do("GET", "/iso/linux/empty.bin", "Range", rng)
		if rec.Code != 200 || rec.Body.Len() != 0 || rec.Header().Get("Content-Length") != "0" {
			t.Errorf("%s: %d, %d bytes, Content-Length %q; want 200 empty", rng, rec.Code, rec.Body.Len(), rec.Header().Get("Content-Length"))
		}
		if cr := rec.Header().Values("Content-Range"); len(cr) != 0 {
			t.Errorf("%s: Content-Range %q", rng, cr)
		}
		if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="empty.bin"; filename*=UTF-8''empty.bin` {
			t.Errorf("%s: Content-Disposition %q", rng, cd)
		}
	}
	rec := f.do("GET", "/iso/linux/empty.bin", "Range", "bytes=-0")
	checkErrorResponse(t, "empty zero suffix", rec, 416)
	if got := rec.Header().Get("Content-Range"); got != "bytes */0" {
		t.Errorf("empty zero suffix: Content-Range %q", got)
	}
	rec = f.do("GET", "/iso/linux/big.bin", "Range", "bytes=-0")
	checkErrorResponse(t, "zero suffix", rec, 416)
	if got := rec.Header().Get("Content-Range"); got != "bytes */100000" {
		t.Errorf("zero suffix: Content-Range %q", got)
	}
}

// blockingWriter stands in for a slow client: the first body write
// signals started and blocks until release is closed.
type blockingWriter struct {
	*httptest.ResponseRecorder
	once    sync.Once
	started chan struct{}
	release chan struct{}
}

func (b *blockingWriter) Write(p []byte) (int, error) {
	b.once.Do(func() {
		close(b.started)
		<-b.release
	})
	return b.ResponseRecorder.Write(p)
}

func TestDownloadSlots(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.Limits.DownloadsPerIP = 1 })
	bw := &blockingWriter{ResponseRecorder: httptest.NewRecorder(), started: make(chan struct{}), release: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		r := httptest.NewRequest("GET", "/iso/linux/big.bin", nil)
		r.RemoteAddr = testIP + ":1"
		f.h.ServeHTTP(bw, r)
	}()
	<-bw.started

	rec := f.do("GET", "/iso/linux/hello.txt")
	checkErrorResponse(t, "second download", rec, 429)
	if got := rec.Header().Values("Retry-After"); len(got) != 1 || got[0] != "5" {
		t.Errorf("Retry-After = %q, want [5]", got)
	}
	// The 4in6 form of the same address shares the slot.
	if got := f.doFrom("::ffff:"+testIP, "GET", "/iso/linux/hello.txt").Code; got != 429 {
		t.Errorf("4in6 same IP: %d", got)
	}
	// Listings are not download slots.
	if got := f.do("GET", "/iso/linux/").Code; got != 200 {
		t.Errorf("listing while downloading: %d", got)
	}
	if got := f.doFrom("198.51.100.20", "GET", "/iso/linux/hello.txt").Code; got != 200 {
		t.Errorf("other IP: %d", got)
	}
	close(bw.release)
	<-done
	if bw.Code != 200 || !bytes.Equal(bw.Body.Bytes(), bigData) {
		t.Errorf("slow download: %d (%d bytes)", bw.Code, bw.Body.Len())
	}

	// Every exit path releases the slot: success, 416, 304, HEAD and the
	// 429 itself. With one slot, a leak shows as a 429 on the next request.
	paths := []struct {
		name string
		hdr  []string
		code int
	}{
		{"ok", nil, 200},
		{"416", []string{"Range", "bytes=0-1,0-1"}, 416},
		{"416 no overlap", []string{"Range", "bytes=999999-"}, 416},
		{"304", []string{"If-None-Match", f.etagOf(t, filepath.Join(f.root, "linux", "big.bin"))}, 304},
		{"206", []string{"Range", "bytes=0-0"}, 206},
	}
	for _, p := range paths {
		for i := range 2 {
			if got := f.do("GET", "/iso/linux/big.bin", p.hdr...).Code; got != p.code {
				t.Errorf("%s #%d: %d, want %d", p.name, i, got, p.code)
			}
		}
	}
	for range 2 {
		if got := f.do("HEAD", "/iso/linux/big.bin").Code; got != 200 {
			t.Errorf("HEAD: %d", got)
		}
	}
	// A 404 never takes a slot, and neither does a missing file.
	if got := f.do("GET", "/iso/linux/missing.bin").Code; got != 404 {
		t.Errorf("missing: %d", got)
	}
	if got := f.do("GET", "/iso/linux/hello.txt").Code; got != 200 {
		t.Errorf("after all paths: %d (slot leaked)", got)
	}
}

func TestDownloadSlotReleasedOnPanic(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.Limits.DownloadsPerIP = 1 })
	pw := &panicWriter{ResponseRecorder: httptest.NewRecorder()}
	func() {
		defer func() { _ = recover() }()
		r := httptest.NewRequest("GET", "/iso/linux/big.bin", nil)
		r.RemoteAddr = testIP + ":1"
		f.h.ServeHTTP(pw, r)
	}()
	if !pw.panicked {
		t.Fatal("writer did not panic")
	}
	if got := f.do("GET", "/iso/linux/hello.txt").Code; got != 200 {
		t.Errorf("after panic mid-download: %d (slot leaked)", got)
	}
}

type panicWriter struct {
	*httptest.ResponseRecorder
	panicked bool
}

func (p *panicWriter) Write([]byte) (int, error) {
	p.panicked = true
	panic("client write failed")
}

// holdSlot starts a download from ip that blocks after its first write;
// the returned func lets it finish and waits for it.
func holdSlot(t *testing.T, f *fixture, ip string) (finish func()) {
	t.Helper()
	bw := &blockingWriter{ResponseRecorder: httptest.NewRecorder(), started: make(chan struct{}), release: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		r := httptest.NewRequest("GET", "/iso/linux/big.bin", nil)
		r.RemoteAddr = net.JoinHostPort(ip, "1")
		f.h.ServeHTTP(bw, r)
	}()
	<-bw.started
	return func() {
		close(bw.release)
		<-done
	}
}

// TestDownloadSlotsIPv6Aggregate48: /64s of one /48 share 2 x
// downloads_per_ip slots; the next one gets 429 with Retry-After 5 (M-01).
func TestDownloadSlotsIPv6Aggregate48(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.Limits.DownloadsPerIP = 1 })
	finishA := holdSlot(t, f, "2001:db8:a:1::1")
	finishB := holdSlot(t, f, "2001:db8:a:2::1")
	rec := f.doFrom("2001:db8:a:3::1", "GET", "/iso/linux/hello.txt")
	checkErrorResponse(t, "third /64 of the /48", rec, 429)
	if got := rec.Header().Values("Retry-After"); len(got) != 1 || got[0] != "5" {
		t.Errorf("Retry-After = %q, want [5]", got)
	}
	if got := f.doFrom("2001:db8:b:1::1", "GET", "/iso/linux/hello.txt").Code; got != 200 {
		t.Errorf("other /48: %d, want 200", got)
	}
	finishA()
	if got := f.doFrom("2001:db8:a:3::1", "GET", "/iso/linux/hello.txt").Code; got != 200 {
		t.Errorf("after release: %d, want 200", got)
	}
	finishB()
}

func TestDownloadSlotsIPv6Prefix(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.Limits.DownloadsPerIP = 1 })
	finish := holdSlot(t, f, "2001:db8:a:b::1")
	rec := f.doFrom("2001:db8:a:b::2", "GET", "/iso/linux/hello.txt")
	checkErrorResponse(t, "same /64", rec, 429)
	if got := rec.Header().Values("Retry-After"); len(got) != 1 || got[0] != "5" {
		t.Errorf("Retry-After = %q, want [5]", got)
	}
	if got := f.doFrom("2001:db8:a:b:ffff:ffff:ffff:ffff", "GET", "/iso/linux/hello.txt").Code; got != 429 {
		t.Errorf("same /64, last address: %d, want 429", got)
	}
	if got := f.doFrom("2001:db8:a:c::1", "GET", "/iso/linux/hello.txt").Code; got != 200 {
		t.Errorf("other /64: %d, want 200", got)
	}
	finish()
	if got := f.doFrom("2001:db8:a:b::2", "GET", "/iso/linux/hello.txt").Code; got != 200 {
		t.Errorf("same /64 after release: %d, want 200", got)
	}
}

func TestDownloadTotalSlots(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.Limits.DownloadsTotal = 1 })
	bw := &blockingWriter{ResponseRecorder: httptest.NewRecorder(), started: make(chan struct{}), release: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		r := httptest.NewRequest("GET", "/iso/linux/big.bin", nil)
		r.RemoteAddr = testIP + ":1"
		f.h.ServeHTTP(bw, r)
	}()
	<-bw.started
	rec := f.doFrom("198.51.100.20", "GET", "/iso/linux/hello.txt")
	checkErrorResponse(t, "total cap", rec, 429)
	close(bw.release)
	<-done
}

// Every 416 from the download path carries Content-Range: bytes */size,
// including the specs Go's ServeContent rejects itself.
func Test416HasContentRange(t *testing.T) {
	f := newFixture(t)
	for _, rng := range []string{"bytes=999999-", "bytes=5-2", "bytes=100000-", "bytes=-0"} {
		rec := f.do("GET", "/iso/linux/big.bin", "Range", rng)
		checkErrorResponse(t, rng, rec, 416)
		if got := rec.Header().Get("Content-Range"); got != "bytes */100000" {
			t.Errorf("%s: Content-Range %q", rng, got)
		}
	}
}

// HEAD on an unsatisfiable range answers 416 with the same Content-Range
// as GET and, being HEAD, no body at all.
func TestHeadUnsatisfiableRange(t *testing.T) {
	f := newFixture(t)
	for _, rng := range []string{"bytes=999999-", "bytes=100000-", "bytes=-0"} {
		rec := f.do("HEAD", "/iso/linux/big.bin", "Range", rng)
		if rec.Code != 416 {
			t.Errorf("%s: status %d, want 416", rng, rec.Code)
		}
		if got := rec.Header().Get("Content-Range"); got != "bytes */100000" {
			t.Errorf("%s: Content-Range %q", rng, got)
		}
		if rec.Body.Len() != 0 {
			t.Errorf("%s: HEAD 416 has a %d-byte body", rng, rec.Body.Len())
		}
	}
}

// cancelWriter cancels the request context on the first body write, as a
// client disconnect would.
type cancelWriter struct {
	*httptest.ResponseRecorder
	cancel context.CancelFunc
	once   sync.Once
}

func (c *cancelWriter) Write(p []byte) (int, error) {
	c.once.Do(c.cancel)
	return c.ResponseRecorder.Write(p)
}

// Downloads never depend on r.Context(): cancelling it mid-response does
// not truncate the body.
func TestDownloadIgnoresRequestContext(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cw := &cancelWriter{ResponseRecorder: httptest.NewRecorder(), cancel: cancel}
	r := httptest.NewRequest("GET", "/iso/linux/big.bin", nil).WithContext(ctx)
	r.RemoteAddr = testIP + ":1"
	f.h.ServeHTTP(cw, r)
	if ctx.Err() == nil {
		t.Fatal("context was not cancelled")
	}
	if cw.Code != 200 || !bytes.Equal(cw.Body.Bytes(), bigData) {
		t.Fatalf("status %d, %d bytes", cw.Code, cw.Body.Len())
	}
}
