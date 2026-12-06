package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/saddemu/safeftp/internal/config"
	"github.com/saddemu/safeftp/internal/i18n"
	"github.com/saddemu/safeftp/internal/integrity"
	"github.com/saddemu/safeftp/internal/minisign"
	"github.com/saddemu/safeftp/internal/resolve"
	"github.com/saddemu/safeftp/internal/scanner"
	"github.com/saddemu/safeftp/internal/web"
)

// testPubKey is the public key of the minisign manual's example; public by
// design, shown in the footer only.
const testPubKey = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"

type ifixture struct {
	*fixture
	cache  *integrity.Cache
	hasher *integrity.Hasher
}

// newIntegrityFixture is newFixture with a cache and an unthrottled hasher
// wired into the server.
func newIntegrityFixture(t *testing.T, mut ...func(*config.Config)) *ifixture {
	t.Helper()
	return newIntegrityFixtureWith(t, nil, mut...)
}

// newIntegrityFixtureWith also lets the caller adjust the server Options.
func newIntegrityFixtureWith(t *testing.T, opt func(*Options), mut ...func(*config.Config)) *ifixture {
	t.Helper()
	return newIntegrityFixtureHasher(t, integrity.HasherOptions{Wall: farFuture}, opt, mut...)
}

// newIntegrityFixtureHasher is newIntegrityFixtureWith with explicit hasher
// options.
func newIntegrityFixtureHasher(t *testing.T, ho integrity.HasherOptions, opt func(*Options), mut ...func(*config.Config)) *ifixture {
	t.Helper()
	f := &ifixture{}
	f.fixture = newFixtureWith(t, func(o *Options) {
		if opt != nil {
			opt(o)
		}
		var err error
		if f.cache, err = integrity.OpenCache(t.TempDir(), o.Logger); err != nil {
			t.Fatal(err)
		}
		f.hasher = integrity.NewHasher(o.Resolver, f.cache, ho, o.Logger)
		t.Cleanup(func() { _ = f.hasher.Stop(t.Context()) })
		o.Cache, o.Hasher = f.cache, f.hasher
	}, mut...)
	return f
}

// hash hashes the given linux-relative files and waits for the hasher.
func (f *ifixture) hash(t *testing.T, rels ...string) {
	t.Helper()
	jobs := make([]integrity.Job, len(rels))
	for i, r := range rels {
		jobs[i] = integrity.Job{Section: "iso", Source: "linux", Rel: r}
	}
	f.hasher.Enqueue(jobs...)
	f.idle(t)
}

func (f *ifixture) idle(t *testing.T) {
	t.Helper()
	select {
	case <-f.hasher.Idle():
	case <-time.After(30 * time.Second):
		t.Fatal("hasher did not go idle")
	}
}

func hexSum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func reprDigest(s string) string {
	h := sha256.Sum256([]byte(s))
	return "sha-256=:" + base64.StdEncoding.EncodeToString(h[:]) + ":"
}

// sums503Page renders the page the server must send while hashing is
// still in progress.
func sums503Page(t *testing.T, lang i18n.Lang) string {
	t.Helper()
	rd, err := web.NewRenderer(testAssets(t))
	if err != nil {
		t.Fatal(err)
	}
	c := web.Chrome{SiteName: "Test Mirror", L: i18n.For(lang), Loc: time.UTC, TZ: "UTC"}
	var b bytes.Buffer
	if err := rd.Error(&b, web.ErrorData{Chrome: c, Status: 503, Message: i18n.For(lang).T("sums.progress")}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestSumsEndpoint(t *testing.T) {
	// A 503 enqueues the missing files. Once stalled is set the hasher
	// crawls at 1 B/s, so the later 503 checks cannot race with it.
	var stalled atomic.Bool
	f := newIntegrityFixtureHasher(t, integrity.HasherOptions{
		Wall: farFuture, Busy: stalled.Load, BusyBytesPerSec: 1,
	}, nil)
	f.hash(t, "sub/x.txt")
	stalled.Store(true)
	const path = "/-/sums/iso/linux/sub/SHA256SUMS"
	body := hexSum("x\n") + "  x.txt\n"
	etag := `"` + hexSum(body)[:32] + `"`

	rec := f.do("GET", path)
	if rec.Code != 200 || rec.Body.String() != body {
		t.Fatalf("GET: %d %q, want 200 %q", rec.Code, rec.Body.String(), body)
	}
	want := map[string]string{
		"Content-Type":        "text/plain; charset=utf-8",
		"Cache-Control":       "no-cache",
		"Etag":                etag,
		"Content-Disposition": `attachment; filename="SHA256SUMS"`,
		"Content-Length":      "72", // 64 hex + 2 spaces + "x.txt" + LF
	}
	for k, v := range want {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	checkSecurityHeaders(t, "sums", rec.Header(), false)

	head := f.do("HEAD", path)
	if head.Code != 200 || head.Body.Len() != 0 || head.Header().Get("Etag") != etag || head.Header().Get("Content-Length") != "72" {
		t.Errorf("HEAD: %d len=%d etag=%q cl=%q", head.Code, head.Body.Len(), head.Header().Get("Etag"), head.Header().Get("Content-Length"))
	}
	for _, inm := range []string{etag, `W/` + etag, `"nope", ` + etag, "*"} {
		nm := f.do("GET", path, "If-None-Match", inm)
		if nm.Code != 304 || nm.Body.Len() != 0 || nm.Header().Get("Etag") != etag {
			t.Errorf("If-None-Match %q: %d body=%q etag=%q", inm, nm.Code, nm.Body.String(), nm.Header().Get("Etag"))
		}
	}
	if other := f.do("GET", path, "If-None-Match", `"zzz"`); other.Code != 200 {
		t.Errorf("non-matching If-None-Match: %d", other.Code)
	}

	// Incomplete: many/ has five files and none is hashed.
	inc := f.do("GET", "/-/sums/iso/linux/many/SHA256SUMS")
	if inc.Code != 503 || inc.Header().Get("Retry-After") != "30" || inc.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("incomplete: %d retry=%q cc=%q", inc.Code, inc.Header().Get("Retry-After"), inc.Header().Get("Cache-Control"))
	}
	if got := inc.Body.String(); got != sums503Page(t, i18n.En) || !strings.Contains(got, "Checksums are being computed. Try again shortly.") {
		t.Errorf("incomplete body = %q", got)
	}
	if inc.Header().Get("Content-Type") != "text/html; charset=utf-8" || inc.Header().Get("Etag") != "" || inc.Header().Get("Content-Disposition") != "" {
		t.Errorf("incomplete headers = %v", inc.Header())
	}
	it := f.do("GET", "/-/sums/iso/linux/many/SHA256SUMS", "Accept-Language", "it")
	if it.Code != 503 || it.Body.String() != sums503Page(t, i18n.It) || !strings.Contains(it.Body.String(), "Calcolo dei checksum in corso. Riprova tra poco.") {
		t.Errorf("italian 503 = %d %q", it.Code, it.Body.String())
	}

	if err := os.Mkdir(filepath.Join(f.root, "linux", ".priv"), 0o750); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		"/-/sums/SHA256SUMS",
		"/-/sums/iso/SHA256SUMS",
		"/-/sums/nope/linux/SHA256SUMS",
		"/-/sums/iso/linux/.priv/SHA256SUMS",
		"/-/sums/iso/linux/.hidden/SHA256SUMS",
		"/-/sums/iso/linux/missing/SHA256SUMS",
		"/-/sums/iso/linux/hello.txt/SHA256SUMS",
		"/-/sums/iso/linux/sub/SHA256SUMS/",
		"/-/sums/iso/linux/sub/sha256sums",
		"/-/sums/iso/linux/sub/",
		"/-/sums/iso/linux/sub",
		"/-/sums/../x",
		"/-/sums/iso/linux/../SHA256SUMS",
		"/-/sums/iso/linux/%2e%2e/SHA256SUMS",
		"/-/sums/iso/linux/sub%2FSHA256SUMS",
		"/-/sums/iso/linux/SHA256SUMS.minisig", // no key configured
	} {
		checkErrorResponse(t, p, f.do("GET", p), 404)
	}
	for _, m := range []string{"POST", "PUT", "DELETE"} {
		if rec := f.do(m, path); rec.Code != 405 {
			t.Errorf("%s: %d, want 405", m, rec.Code)
		}
	}
}

// TestSumsOnDemandEnqueue: a 503 enqueues the directory's missing files, so
// the next request is served without any rescan (no scanner is wired).
func TestSumsOnDemandEnqueue(t *testing.T) {
	f := newIntegrityFixture(t)
	const path = "/-/sums/iso/linux/many/SHA256SUMS"
	if rec := f.do("GET", path); rec.Code != 503 {
		t.Fatalf("first request: %d, want 503", rec.Code)
	}
	f.idle(t)
	rec := f.do("GET", path)
	if rec.Code != 200 {
		t.Fatalf("after hashing: %d %q, want 200", rec.Code, rec.Body.String())
	}
	if n := strings.Count(rec.Body.String(), "\n"); n != 5 {
		t.Fatalf("lines = %d in %q, want 5", n, rec.Body.String())
	}
}

func TestSumsRateLimited(t *testing.T) {
	f := newIntegrityFixture(t, func(c *config.Config) { c.Limits.HTMLBurst = 1 })
	f.s.html.now = func() time.Time { return fixedMtime }
	if rec := f.do("GET", "/-/sums/iso/linux/sub/SHA256SUMS"); rec.Code == 429 {
		t.Fatal("first request limited")
	}
	if rec := f.do("GET", "/-/sums/iso/linux/sub/SHA256SUMS"); rec.Code != 429 {
		t.Fatalf("second request: %d, want 429 (sums share the HTML limiter)", rec.Code)
	}
}

func TestSumsDisabledWithoutIntegrity(t *testing.T) {
	f := newFixture(t)
	checkErrorResponse(t, "sums", f.do("GET", "/-/sums/iso/linux/sub/SHA256SUMS"), 404)
	if body := f.do("GET", "/iso/linux/sub/").Body.String(); strings.Contains(body, "/-/sums/") {
		t.Error("footer links SHA256SUMS although integrity is off")
	}
}

func TestReprDigestOnlyWhenFresh(t *testing.T) {
	f := newIntegrityFixture(t)
	f.hash(t, "hello.txt")
	const path = "/iso/linux/hello.txt"
	want := reprDigest("hello, world\n")

	rec := f.do("GET", path)
	if rec.Code != 200 || rec.Header().Get("Repr-Digest") != want {
		t.Fatalf("GET: %d Repr-Digest=%q, want %q", rec.Code, rec.Header().Get("Repr-Digest"), want)
	}
	if rec := f.do("GET", path, "Range", "bytes=0-3"); rec.Code != 206 || rec.Header().Get("Repr-Digest") != want {
		t.Errorf("206: %d Repr-Digest=%q", rec.Code, rec.Header().Get("Repr-Digest"))
	}
	if rec := f.do("HEAD", path); rec.Code != 200 || rec.Header().Get("Repr-Digest") != want {
		t.Errorf("HEAD: %d Repr-Digest=%q", rec.Code, rec.Header().Get("Repr-Digest"))
	}
	etag := f.etagOf(t, filepath.Join(f.root, "linux", "hello.txt"))
	if rec := f.do("GET", path, "If-None-Match", etag); rec.Code != 304 || rec.Header().Get("Repr-Digest") != "" {
		t.Errorf("304: %d Repr-Digest=%q", rec.Code, rec.Header().Get("Repr-Digest"))
	}
	if rec := f.do("GET", path, "Range", "bytes=100-"); rec.Code != 416 || rec.Header().Get("Repr-Digest") != "" {
		t.Errorf("416: %d Repr-Digest=%q", rec.Code, rec.Header().Get("Repr-Digest"))
	}

	// No entry: big.bin was never hashed.
	if rec := f.do("GET", "/iso/linux/big.bin"); rec.Code != 200 || rec.Header().Get("Repr-Digest") != "" {
		t.Errorf("unhashed: %d Repr-Digest=%q", rec.Code, rec.Header().Get("Repr-Digest"))
	}

	// Changed file, same name: the entry no longer matches the stat tuple.
	p := filepath.Join(f.root, "linux", "hello.txt")
	if err := os.WriteFile(p, []byte("hello, world\n"), 0o600); err != nil { // same bytes
		t.Fatal(err)
	}
	later := fixedMtime.Add(time.Hour)
	if err := os.Chtimes(p, later, later); err != nil {
		t.Fatal(err)
	}
	if rec := f.do("GET", path); rec.Code != 200 || rec.Header().Get("Repr-Digest") != "" {
		t.Errorf("new mtime: %d Repr-Digest=%q, want none", rec.Code, rec.Header().Get("Repr-Digest"))
	}
}

func TestUnreadableHidden(t *testing.T) {
	f := &ifixture{}
	var sc *scanner.Scanner
	f.fixture = newFixtureWith(t, func(o *Options) {
		var err error
		if f.cache, err = integrity.OpenCache(t.TempDir(), o.Logger); err != nil {
			t.Fatal(err)
		}
		f.hasher = integrity.NewHasher(o.Resolver, f.cache, integrity.HasherOptions{Wall: farFuture}, o.Logger)
		t.Cleanup(func() { _ = f.hasher.Stop(t.Context()) })
		sc = scanner.New(o.Resolver, time.Hour, o.Logger, scanner.Options{Hasher: f.hasher, Cache: f.cache})
		o.Cache, o.Hasher, o.Search = f.cache, f.hasher, sc.Current
	})
	scan := func() {
		t.Helper()
		if _, err := sc.ScanOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
		f.idle(t)
	}
	secret := filepath.Join(f.root, "linux", "many", "f3.txt")
	listed := func() bool { return strings.Contains(f.do("GET", "/iso/linux/many/").Body.String(), "f3.txt") }
	found := func() bool {
		return strings.Contains(f.do("GET", "/-/search?q=f3").Body.String(), "f3.txt")
	}
	sums := func() (int, string) {
		rec := f.do("GET", "/-/sums/iso/linux/many/SHA256SUMS")
		return rec.Code, rec.Body.String()
	}
	line := func(n string) string { return hexSum(n) + "  f" + n + ".txt\n" }
	all := line("1") + line("2") + line("3") + line("4") + line("5")

	scan() // hashes everything
	scan() // index sees everything
	if !listed() || !found() {
		t.Fatalf("precondition: listed=%v found=%v", listed(), found())
	}
	if code, body := sums(); code != 200 || body != all {
		t.Fatalf("sums before chmod: %d %q", code, body)
	}

	if err := os.Chmod(secret, 0); err != nil {
		t.Fatal(err)
	}
	if fh, err := os.Open(secret); err == nil {
		_ = fh.Close()
		t.Skip("file stays readable (root?)")
	}
	// Listed until the hasher has tried to open it.
	if !listed() {
		t.Fatal("file hidden before the hasher noticed")
	}
	scan() // the hasher marks it unreadable
	scan() // the index is rebuilt without it
	if listed() || found() {
		t.Fatalf("unreadable file still visible: listed=%v found=%v", listed(), found())
	}
	if code, body := sums(); code != 200 || body != line("1")+line("2")+line("4")+line("5") {
		t.Fatalf("sums with unreadable file: %d %q", code, body)
	}
	if rec := f.do("GET", "/iso/linux/many/f3.txt"); rec.Code != 404 {
		t.Errorf("download of the unreadable file: %d", rec.Code)
	}

	if err := os.Chmod(secret, 0o600); err != nil {
		t.Fatal(err)
	}
	scan() // hashed again
	scan() // indexed again
	if !listed() || !found() {
		t.Fatalf("restored file not visible: listed=%v found=%v", listed(), found())
	}
	if code, body := sums(); code != 200 || body != all {
		t.Fatalf("sums after chmod back: %d %q", code, body)
	}
}

func TestFooterSumsLink(t *testing.T) {
	f := newIntegrityFixture(t, func(c *config.Config) { c.Signing.PublicKey = testPubKey })
	cases := map[string]string{}
	cases["/iso/linux/"] = `<a href="/-/sums/iso/linux/SHA256SUMS">SHA256SUMS</a>`
	cases["/iso/linux/sub/"] = `<a href="/-/sums/iso/linux/sub/SHA256SUMS">SHA256SUMS</a>`
	cases["/iso/linux/a%20b/"] = `<a href="/-/sums/iso/linux/a%20b/SHA256SUMS">SHA256SUMS</a>`
	cases["/iso/linux/%C3%BC/"] = `<a href="/-/sums/iso/linux/%C3%BC/SHA256SUMS">SHA256SUMS</a>`
	for p, link := range cases {
		body := f.do("GET", p).Body.String()
		if !strings.Contains(body, "<p>verify integrity with "+link+"</p>") {
			t.Errorf("%s: no footer link %s in %s", p, link, footerOf(body))
		}
	}
	for _, p := range []string{"/", "/iso/", "/-/search?q=hello", "/nope"} {
		body := f.do("GET", p).Body.String()
		if strings.Contains(body, "/-/sums/") || !strings.Contains(body, "<p>verify integrity with SHA256SUMS</p>") {
			t.Errorf("%s: footer = %s, want plain text", p, footerOf(body))
		}
	}
	for _, p := range []string{"/", "/iso/linux/sub/", "/nope"} {
		body := f.do("GET", p).Body.String()
		if !strings.Contains(body, "<p>minisign public key: <code>"+testPubKey+"</code></p>") {
			t.Errorf("%s: no public key line in %s", p, footerOf(body))
		}
	}
	it := f.do("GET", "/iso/", "Accept-Language", "it").Body.String()
	if !strings.Contains(it, "<p>chiave pubblica minisign: <code>"+testPubKey+"</code></p>") {
		t.Errorf("italian footer = %s", footerOf(it))
	}

	plain := newIntegrityFixture(t)
	if body := plain.do("GET", "/iso/linux/sub/").Body.String(); strings.Contains(body, "minisign") || strings.Contains(body, "<code>") {
		t.Errorf("public key line without a configured key: %s", footerOf(body))
	}
}

func footerOf(body string) string {
	_, after, ok := strings.Cut(body, "<footer")
	if !ok {
		return "(no footer)"
	}
	return "<footer" + after
}

func TestSumsSymlinkedDirectory(t *testing.T) {
	f := newIntegrityFixture(t, func(c *config.Config) { c.FollowSymlinks = true })
	if err := os.Symlink("sub", filepath.Join(f.root, "linux", "lnk")); err != nil {
		t.Fatal(err)
	}
	f.hash(t, "sub/x.txt")
	if rec := f.do("GET", "/-/sums/iso/linux/sub/SHA256SUMS"); rec.Code != 200 {
		t.Fatalf("real dir: %d", rec.Code)
	}
	if rec := f.do("GET", "/iso/linux/lnk/"); rec.Code != 200 || strings.Contains(rec.Body.String(), "/-/sums/") {
		t.Errorf("listing of the linked dir: %d, footer %s", rec.Code, footerOf(rec.Body.String()))
	}
	checkErrorResponse(t, "linked dir", f.do("GET", "/-/sums/iso/linux/lnk/SHA256SUMS"), 404)
}

// signedFixture is an integrity fixture with the committed test key (TEST
// KEY, not secret) and a fixed clock.
func signedFixture(t *testing.T, mut ...func(*config.Config)) (*ifixture, minisign.PublicKey) {
	t.Helper()
	b, err := os.ReadFile("../minisign/testdata/test.key")
	if err != nil {
		t.Fatal(err)
	}
	k, err := minisign.ParsePrivateKeyFile(b)
	if err != nil {
		t.Fatal(err)
	}
	f := newIntegrityFixtureWith(t, func(o *Options) { o.SigningKey = &k }, mut...)
	f.s.now = func() time.Time { return time.Unix(1700000000, 0) }
	return f, k.Public()
}

func TestMinisigEndpoint(t *testing.T) {
	f, pub := signedFixture(t)
	f.hash(t, "sub/x.txt")
	const path = "/-/sums/iso/linux/sub/SHA256SUMS"
	body := hexSum("x\n") + "  x.txt\n"
	wantTC := "timestamp:1700000000\tfile:SHA256SUMS\turl:https://files.example.com/-/sums/iso/linux/sub/SHA256SUMS"

	rec := f.do("GET", path+".minisig")
	if rec.Code != 200 {
		t.Fatalf("status %d: %q", rec.Code, rec.Body.String())
	}
	for k, v := range map[string]string{
		"Content-Type":        "text/plain; charset=utf-8",
		"Cache-Control":       "no-cache",
		"Content-Disposition": `attachment; filename="SHA256SUMS.minisig"`,
	} {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	checkSecurityHeaders(t, "minisig", rec.Header(), false)
	tc, err := minisign.Verify(pub, []byte(body), rec.Body.Bytes())
	if err != nil || tc != wantTC {
		t.Fatalf("Verify: tc=%q err=%v, want %q", tc, err, wantTC)
	}
	if !strings.HasPrefix(rec.Body.String(), "untrusted comment: signature from safeftp\n") {
		t.Errorf("untrusted comment: %q", rec.Body.String())
	}

	// Second request: from the cache, identical bytes even when the clock moved.
	f.s.now = func() time.Time { return time.Unix(1800000000, 0) }
	again := f.do("GET", path+".minisig")
	if again.Code != 200 || again.Body.String() != rec.Body.String() {
		t.Fatalf("cached response differs: %d %q", again.Code, again.Body.String())
	}
	if n := f.s.sigs.len(); n != 1 {
		t.Errorf("cache entries = %d, want 1", n)
	}
	head := f.do("HEAD", path+".minisig")
	if head.Code != 200 || head.Body.Len() != 0 {
		t.Errorf("HEAD: %d len=%d", head.Code, head.Body.Len())
	}

	// A directory with identical SUMS but another URL must not reuse the signature.
	writeFile(t, filepath.Join(f.root, "linux", "twin", "x.txt"), []byte("x\n"))
	f.hash(t, "twin/x.txt")
	twin := f.do("GET", "/-/sums/iso/linux/twin/SHA256SUMS.minisig")
	wantTwin := "timestamp:1800000000\tfile:SHA256SUMS\turl:https://files.example.com/-/sums/iso/linux/twin/SHA256SUMS"
	if tc, err := minisign.Verify(pub, []byte(body), twin.Body.Bytes()); twin.Code != 200 || err != nil || tc != wantTwin {
		t.Fatalf("twin: %d tc=%q err=%v", twin.Code, tc, err)
	}

	// Incomplete: the same 503 as SUMS.
	inc := f.do("GET", "/-/sums/iso/linux/many/SHA256SUMS.minisig")
	if inc.Code != 503 || inc.Header().Get("Retry-After") != "30" || inc.Body.String() != sums503Page(t, i18n.En) {
		t.Errorf("incomplete: %d retry=%q", inc.Code, inc.Header().Get("Retry-After"))
	}
	for _, p := range []string{
		"/-/sums/iso/linux/missing/SHA256SUMS.minisig",
		"/-/sums/iso/linux/sub/SHA256SUMS.minisig/",
		"/-/sums/iso/linux/sub/sha256sums.minisig",
	} {
		checkErrorResponse(t, p, f.do("GET", p), 404)
	}
}

func TestMinisigNoKey(t *testing.T) {
	f := newIntegrityFixture(t)
	f.hash(t, "sub/x.txt")
	p := "/-/sums/iso/linux/sub/SHA256SUMS.minisig"
	checkErrorResponse(t, p, f.do("GET", p), 404)
}

func TestMinisigTrustedCommentTooLong(t *testing.T) {
	f, _ := signedFixture(t, func(c *config.Config) { c.BaseURL = "https://" + strings.Repeat("a", 8200) + ".example.com" })
	f.hash(t, "sub/x.txt")
	p := "/-/sums/iso/linux/sub/SHA256SUMS.minisig"
	checkErrorResponse(t, p, f.do("GET", p), 404)
	if !strings.Contains(f.logs.String(), `"level":"WARN"`) || !strings.Contains(f.logs.String(), "signature impossible") {
		t.Errorf("no warn log: %s", f.logs.String())
	}
	if rec := f.do("GET", "/-/sums/iso/linux/sub/SHA256SUMS"); rec.Code != 200 {
		t.Errorf("SUMS itself: %d", rec.Code)
	}
}

func TestSigCacheBounded(t *testing.T) {
	c := newSigCache(3)
	for i := range 5 {
		c.put(sigKey{url: string(rune('a' + i))}, []byte{byte(i)})
	}
	if c.len() != 3 {
		t.Fatalf("len = %d, want 3", c.len())
	}
	if _, ok := c.get(sigKey{url: "a"}); ok {
		t.Error("oldest entry not evicted")
	}
	if v, ok := c.get(sigKey{url: "e"}); !ok || v[0] != 4 {
		t.Error("newest entry missing")
	}
}

// farFuture is a wall clock a day ahead so freshly written test files are not
// racily clean for the hasher.
func farFuture() time.Time { return time.Now().Add(24 * time.Hour) }

// TestSumsHandlerDeadline: a slow tree makes SHA256SUMS answer the generic
// 503 with Retry-After once the handler deadline passes, and log a warning.
func TestSumsHandlerDeadline(t *testing.T) {
	f := newIntegrityFixture(t, func(c *config.Config) { c.Limits.HandlerTimeout = 100 * time.Millisecond })
	f.s.buildSums = func(ctx context.Context, _ *resolve.Resolver, _ *integrity.Cache, _ *integrity.Hasher, _, _ string, _ []string) (integrity.SumsResult, error) {
		<-ctx.Done()
		return integrity.SumsResult{}, ctx.Err()
	}
	start := time.Now()
	rec := f.do("GET", "/-/sums/iso/linux/many/SHA256SUMS")
	if el := time.Since(start); el > 100*time.Millisecond+time.Second {
		t.Fatalf("took %v, want within HandlerTimeout + 1s", el)
	}
	checkErrorResponse(t, "sums deadline", rec, 503)
	if got := rec.Header().Values("Retry-After"); len(got) != 1 || got[0] != workRetryAfter {
		t.Errorf("Retry-After = %q, want [%s]", got, workRetryAfter)
	}
	var logged bool
	for _, r := range logRecords(t, f.logs.String()) {
		if r["msg"] == "sums deadline exceeded" && r["level"] == "WARN" {
			logged = true
		}
	}
	if !logged {
		t.Error("deadline not logged at WARN")
	}
}

// TestSumsCanceledClient: a canceled request is a DEBUG record and a 503.
func TestSumsCanceledClient(t *testing.T) {
	f := newIntegrityFixture(t)
	f.s.buildSums = func(context.Context, *resolve.Resolver, *integrity.Cache, *integrity.Hasher, string, string, []string) (integrity.SumsResult, error) {
		return integrity.SumsResult{}, context.Canceled
	}
	rec := f.do("GET", "/-/sums/iso/linux/many/SHA256SUMS")
	if rec.Code != 503 {
		t.Fatalf("got %d, want 503", rec.Code)
	}
	var found bool
	for _, r := range logRecords(t, f.logs.String()) {
		if r["msg"] == "sums canceled" {
			found = true
			if r["level"] != "DEBUG" {
				t.Errorf("canceled logged at %v, want DEBUG", r["level"])
			}
		}
	}
	if !found {
		t.Error("no \"sums canceled\" record")
	}
}
