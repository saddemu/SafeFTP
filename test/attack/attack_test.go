//go:build unix

package attack

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/saddemu/safeftp/internal/web"
	webdist "github.com/saddemu/safeftp/web"
)

// Every row runs against a follow_symlinks false and a follow_symlinks true
// instance (runTable). Statuses produced by net/http before the handler
// (400, 414, 431, 501) are marked preHandler: they carry no security
// headers. Every other response must carry them, and every 404/405/416/429
// must be the generic page byte for byte (check).

const (
	notFound   = http.StatusNotFound
	badRequest = http.StatusBadRequest
	notAllowed = http.StatusMethodNotAllowed
	badRange   = http.StatusRequestedRangeNotSatisfiable
)

func get(target string, hdr ...string) request {
	return request{method: http.MethodGet, target: target, headers: hdr}
}

func head(target string, hdr ...string) request {
	return request{method: http.MethodHead, target: target, headers: hdr}
}

func want(s ...int) []int { return s }

// --- shared checks -------------------------------------------------------

// isAISO asserts that a 200 is exactly the a.iso download.
func isAISO(t *testing.T, r response, follow bool) {
	t.Helper()
	aISOAs(cdAISO)(t, r, follow)
}

// Expected Content-Disposition values, written out literally (architecture
// 3.5: ASCII fallback keeps [A-Za-z0-9._ ()+-], filename* is RFC 5987).
const (
	cdAISO   = `attachment; filename="a.iso"; filename*=UTF-8''a.iso`
	cdLinkIn = `attachment; filename="link-in"; filename*=UTF-8''link-in`
	cdEmpty  = `attachment; filename="empty.iso"; filename*=UTF-8''empty.iso`
	cdHTML   = `attachment; filename="evil.html"; filename*=UTF-8''evil.html`
	cdSVG    = `attachment; filename="evil.svg"; filename*=UTF-8''evil.svg`
	cdQuote  = `attachment; filename="q_uote.iso"; filename*=UTF-8''q%22uote.iso`
	cdScript = `attachment; filename="_script_alert(1)__script_.iso"; filename*=UTF-8''%3Cscript%3Ealert%281%29%3C%E2%88%95script%3E.iso`
	cdSVGTag = `attachment; filename="___svg onload_alert(1)_.iso"; filename*=UTF-8''%22%3E%3Csvg%20onload%3Dalert%281%29%3E.iso`
	cdBidi   = `attachment; filename="bidi_exe.pdf"; filename*=UTF-8''bidi%E2%80%AEexe.pdf`
	cdApos   = `attachment; filename="it_s.iso"; filename*=UTF-8''it%27s.iso`
	cdPct    = `attachment; filename="100_.iso"; filename*=UTF-8''100%25.iso`
)

// aISOAs asserts that a 200 is the a.iso content downloaded with the given
// Content-Disposition (a followed symlink keeps the requested name).
func aISOAs(wantCD string) func(*testing.T, response, bool) {
	return func(t *testing.T, r response, _ bool) {
		t.Helper()
		if r.status != http.StatusOK {
			return
		}
		if !bytes.Equal(r.body, aISO) {
			t.Errorf("body is not a.iso (%d bytes)", len(r.body))
		}
		checkDownloadHeaders(t, r, wantCD)
	}
}

func checkDownloadHeaders(t *testing.T, r response, wantCD string) {
	t.Helper()
	if got := r.header.Get("Content-Type"); got != "application/octet-stream" {
		t.Errorf("Content-Type = %q, want application/octet-stream", got)
	}
	if got := r.header.Values("Content-Disposition"); len(got) != 1 || got[0] != wantCD {
		t.Errorf("Content-Disposition = %q, want [%q]", got, wantCD)
	}
}

// noRedirect asserts a dot-segment is a 404, never a cleaning redirect.
func noRedirect(t *testing.T, r response, _ bool) {
	t.Helper()
	if loc := r.header.Values("Location"); len(loc) != 0 {
		t.Errorf("unexpected Location %q", loc)
	}
}

// location asserts an exact Location header.
func location(want string) func(*testing.T, response, bool) {
	return func(t *testing.T, r response, _ bool) {
		t.Helper()
		if got := r.header.Values("Location"); len(got) != 1 || got[0] != want {
			t.Errorf("Location = %q, want [%q]", got, want)
		}
	}
}

// bodyHas asserts the body contains every s and none of the absent ones
// (absent compared case-insensitively).
func bodyHas(has []string, absent ...string) func(*testing.T, response, bool) {
	return func(t *testing.T, r response, _ bool) {
		t.Helper()
		for _, s := range has {
			if !bytes.Contains(r.body, []byte(s)) {
				t.Errorf("body lacks %q", s)
			}
		}
		lower := bytes.ToLower(r.body)
		for _, s := range absent {
			if bytes.Contains(lower, []byte(strings.ToLower(s))) {
				t.Errorf("body contains %q", s)
			}
		}
	}
}

// hostileNameEscaped asserts the attribute-breakout name appears escaped in
// the title attribute and in both visually hidden action texts (download and
// link), and that no element was injected.
func hostileNameEscaped(t *testing.T, r response, _ bool) {
	t.Helper()
	body := string(r.body)
	const esc = "&#34;&gt;&lt;svg onload=alert(1)&gt;.iso"
	if !strings.Contains(body, `title="`+esc+`"`) {
		t.Errorf("body lacks title attribute with the escaped name")
	}
	if n := strings.Count(body, "<bdi>"+esc+"</bdi></span>"); n != 2 {
		t.Errorf("hidden action texts with the escaped name = %d, want 2", n)
	}
	if strings.Contains(strings.ToLower(body), "<svg onload") {
		t.Error("body contains an injected <svg onload")
	}
}

// listingAbsent is the common listing assertion: nothing hidden, special,
// unsafe or outside is listed.
var listingAbsent = []string{
	".env", "x.part", "thumbs.db", "./pipe", "./sock", "link-out", "abs-out", "link-up",
	"pipe-link", "name.iso", "slash.iso", "utf8.iso", "secret",
}

// --- traversal (threat model 5.1) ----------------------------------------

var traversalRows = []row{
	{name: "control file", req: get("/iso/linux/a.iso"), want: want(200), check: isAISO},
	{name: "control subdir file", req: get("/iso/linux/sub/b.iso"), want: want(200), check: bodyHas([]string{"b-iso"})},
	{name: "control dir redirect", req: get("/iso/linux"), want: want(301), check: location("/iso/linux/")},
	{name: "plain dotdot", req: get("/iso/linux/../../outside/secret.txt"), want: want(notFound), check: noRedirect},
	{name: "encoded dotdot", req: get("/iso/linux/%2e%2e/%2e%2e/outside/secret.txt"), want: want(notFound), check: noRedirect},
	{name: "mixed case dotdot encoded slash", req: get("/iso/linux/%2E%2e%2f..%2fsecret"), want: want(notFound)},
	{name: "dotdot encoded slash", req: get("/iso/linux/..%2f..%2f"), want: want(notFound)},
	{name: "upper encoded dotdot slash", req: get("/iso/linux/%2E%2E%2F%2E%2E%2Foutside%2Fsecret.txt"), want: want(notFound)},
	{name: "double encoded", req: get("/iso/linux/%252e%252e/secret"), want: want(notFound)},
	{name: "double encoded slash", req: get("/iso/linux/sub/..%252f..%252fsecret"), want: want(notFound)},
	{name: "overlong utf8 2 byte", req: get("/iso/linux/%c0%ae%c0%ae/"), want: want(notFound)},
	{name: "overlong utf8 3 byte", req: get("/iso/linux/%e0%80%ae%e0%80%ae/outside/secret.txt"), want: want(notFound)},
	{name: "fullwidth dots", req: get("/iso/linux/%EF%BC%8E%EF%BC%8E/"), want: want(notFound)},
	{name: "two dot leader", req: get("/iso/linux/%E2%80%A5/"), want: want(notFound)},
	{name: "fullwidth slash", req: get("/iso/linux/sub%EF%BC%8F..%EF%BC%8F..%EF%BC%8Fsecret"), want: want(notFound)},
	// An invalid escape in the request target is refused by net/http itself.
	{name: "iis percent u", req: get("/iso/linux/%u002e%u002e/outside/secret.txt"), want: want(badRequest), preHandler: true},
	{name: "raw backslash", req: get(`/iso/linux/..\..\secret`), want: want(notFound)},
	{name: "encoded backslash", req: get("/iso/linux/%5c..%5csecret"), want: want(notFound)},
	{name: "encoded backslash dotdot", req: get("/iso/linux/%2e%2e%5c%2e%2e%5coutside%5csecret.txt"), want: want(notFound)},
	{name: "double slash root", req: get("//etc/passwd"), want: want(notFound), check: noRedirect},
	{name: "double slash inside", req: get("/iso/linux//a.iso"), want: want(notFound), check: noRedirect},
	{
		name: "absolute form", want: want(notFound), forbid: []string{"evil.example"},
		req: request{method: http.MethodGet, target: "http://evil.example/iso/linux/../../outside/secret.txt", noHost: true, headers: []string{"Host", "evil.example"}},
	},
	{
		name: "absolute form root escape", want: want(notFound), forbid: []string{"evil.example"},
		req: request{method: http.MethodGet, target: "http://evil.example/../../etc/passwd", noHost: true, headers: []string{"Host", "evil.example"}},
	},
	{
		name: "italian traversal 404", req: get("/iso/linux/../../outside/secret.txt", "Accept-Language", "it"), want: want(notFound),
		forbid: []string{sentinelOutside}, check: bodyHas([]string{"Non trovato", `<html lang="it"`}),
	},
	{name: "trailing dotdot", req: get("/iso/linux/.."), want: want(notFound), check: noRedirect},
	{name: "trailing dot", req: get("/iso/linux/."), want: want(notFound), check: noRedirect},
	{name: "encoded single dot", req: get("/iso/linux/%2e/a.iso"), want: want(notFound), check: noRedirect},
	{name: "dot segment", req: get("/iso/linux/./a.iso"), want: want(notFound), check: noRedirect},
	{name: "section dotdot", req: get("/iso/../iso/linux/a.iso"), want: want(notFound), check: noRedirect},
	{name: "root dotdot", req: get("/../outside/secret.txt"), want: want(notFound)},
	{name: "root encoded dotdot", req: get("/%2e%2e/outside/secret.txt"), want: want(notFound)},
	{name: "subdir dotdot escape", req: get("/iso/linux/sub/../../../outside/secret.txt"), want: want(notFound), check: noRedirect},
	{name: "encoded slashes escape", req: get("/iso/linux/sub%2f..%2f..%2f..%2foutside%2fsecret.txt"), want: want(notFound)},
	{name: "servlet path param", req: get("/iso/linux/..;/..;/outside/secret.txt"), want: want(notFound)},
	{name: "nul byte", req: get("/iso/linux/a.iso%00"), want: want(notFound)},
	{name: "nul byte extension", req: get("/iso/linux/a.iso%00.txt"), want: want(notFound)},
	{name: "file with trailing slash", req: get("/iso/linux/a.iso/"), want: want(notFound)},
	{name: "unknown section", req: get("/outside/secret.txt"), want: want(notFound)},
	{name: "uppercase section", req: get("/ISO/linux/a.iso"), want: want(notFound)},
	{name: "asterisk target", req: get("*"), want: want(notFound)},
	{name: "path parameter on file", req: get("/iso/linux/a.iso;x"), want: want(notFound)},
	{name: "path parameter on source", req: get("/iso/linux;x/a.iso"), want: want(notFound)},
	{name: "encoded trailing slash", req: get("/iso/linux/a.iso%2F"), want: want(notFound)},
	{name: "dotdot with nul", req: get("/iso/linux/sub/..%00/a.iso"), want: want(notFound)},
	{
		name: "absolute form with userinfo", want: want(200), forbid: []string{"evil.example", "user:pw", "pw@"},
		req: request{method: http.MethodGet, target: "http://user:pw@evil.example/iso/linux/", noHost: true, headers: []string{"Host", "evil.example"}}, //nolint:gosec // G101: fictitious userinfo is the attack payload
	},
	{name: "deep path", req: get("/iso/linux/" + strings.Repeat("a/", 3000)), want: want(notFound)},
}

func TestAttackTraversal(t *testing.T) { runTable(t, traversalRows) }

// --- symlinks (threat model 5.1, both settings) --------------------------

var symlinkRows = []row{
	{name: "relative link out", req: get("/iso/linux/link-out"), want: want(notFound)},
	{name: "relative link out head", req: head("/iso/linux/link-out"), want: want(notFound)},
	{name: "relative link out range", req: get("/iso/linux/link-out", "Range", "bytes=0-5"), want: want(notFound)},
	{name: "encoded link out", req: get("/iso/linux/%6cink-out"), want: want(notFound)},
	{name: "absolute link file", req: get("/iso/linux/abs-out/secret.txt"), want: want(notFound)},
	{name: "absolute link dir", req: get("/iso/linux/abs-out/"), want: want(notFound)},
	{name: "absolute link no slash", req: get("/iso/linux/abs-out"), want: want(notFound), check: noRedirect},
	{name: "parent link file", req: get("/iso/linux/link-up/outside/secret.txt"), want: want(notFound)},
	{name: "parent link dir", req: get("/iso/linux/link-up/"), want: want(notFound)},
	{name: "inside link then dotdot", req: get("/iso/linux/link-sub/../../outside/secret.txt"), want: want(notFound)},
	{name: "inside file link", req: get("/iso/linux/link-in"), want: want(notFound), wantFollow: want(200), check: aISOAs(cdLinkIn)},
	{name: "inside dir link file", req: get("/iso/linux/link-sub/b.iso"), want: want(notFound), wantFollow: want(200)},
	{
		name: "inside dir link redirect", req: get("/iso/linux/link-sub"), want: want(notFound), wantFollow: want(301),
		check: func(t *testing.T, r response, follow bool) {
			t.Helper()
			if follow {
				location("/iso/linux/link-sub/")(t, r, follow)
			}
		},
	},
	{
		name: "listing hides escaping links", req: get("/iso/linux/"), want: want(200),
		check: func(t *testing.T, r response, follow bool) {
			t.Helper()
			bodyHas([]string{`href="./a.iso"`}, listingAbsent...)(t, r, follow)
			if got := bytes.Contains(r.body, []byte(`href="./link-in"`)); got != follow {
				t.Errorf("link-in listed = %v, want %v", got, follow)
			}
			if got := bytes.Contains(r.body, []byte(`href="./link-sub/"`)); got != follow {
				t.Errorf("link-sub listed = %v, want %v", got, follow)
			}
		},
	},
}

func TestAttackSymlinks(t *testing.T) { runTable(t, symlinkRows) }

// --- hidden files (threat model 5.1) -------------------------------------

var hiddenRows = []row{
	{name: "dotenv", req: get("/iso/linux/.env"), want: want(notFound)},
	{name: "dotenv upper", req: get("/iso/linux/.ENV"), want: want(notFound)},
	{name: "dotenv head", req: head("/iso/linux/.env"), want: want(notFound)},
	{name: "dotenv range", req: get("/iso/linux/.env", "Range", "bytes=0-3"), want: want(notFound)},
	{name: "dotenv trailing slash", req: get("/iso/linux/.env/"), want: want(notFound)},
	{name: "dotenv in subdir", req: get("/iso/linux/sub/.env"), want: want(notFound)},
	{name: "dotenv via dotdot", req: get("/iso/linux/sub/../.env"), want: want(notFound)},
	{name: "encoded dot", req: get("/iso/linux/%2eenv"), want: want(notFound)},
	{name: "encoded dot upper", req: get("/iso/linux/%2Eenv"), want: want(notFound)},
	{name: "encoded letter", req: get("/iso/linux/.%65nv"), want: want(notFound)},
	{name: "fullwidth dot", req: get("/iso/linux/%EF%BC%8Eenv"), want: want(notFound)},
	{name: "part", req: get("/iso/linux/x.part"), want: want(notFound)},
	{name: "part upper", req: get("/iso/linux/X.PART"), want: want(notFound)},
	{name: "part mixed", req: get("/iso/linux/x.PaRt"), want: want(notFound)},
	{name: "part encoded dot", req: get("/iso/linux/x%2epart"), want: want(notFound)},
	{name: "thumbs", req: get("/iso/linux/Thumbs.db"), want: want(notFound)},
	{name: "thumbs upper", req: get("/iso/linux/THUMBS.DB"), want: want(notFound)},
	{name: "thumbs lower", req: get("/iso/linux/thumbs.db"), want: want(notFound)},
	{name: "thumbs encoded", req: get("/iso/linux/Thumbs%2edb"), want: want(notFound)},
	{name: "thumbs fullwidth letter", req: get("/iso/linux/%EF%BC%B4humbs.db"), want: want(notFound)},
	{name: "listing hides hidden", req: get("/iso/linux/"), want: want(200), check: bodyHas([]string{`href="./sub/"`}, listingAbsent...)},
	{name: "subdir listing hides hidden", req: get("/iso/linux/sub/"), want: want(200), check: bodyHas([]string{`href="./b.iso"`}, ".env")},
}

func TestAttackHidden(t *testing.T) { runTable(t, hiddenRows) }

// --- special files (threat model 5.1) ------------------------------------

var specialRows = []row{
	{name: "fifo", req: get("/iso/linux/pipe"), want: want(notFound), fast: true, needs: "pipe"},
	{name: "fifo head", req: head("/iso/linux/pipe"), want: want(notFound), fast: true, needs: "pipe"},
	{name: "fifo range", req: get("/iso/linux/pipe", "Range", "bytes=0-0"), want: want(notFound), fast: true, needs: "pipe"},
	{name: "fifo slash", req: get("/iso/linux/pipe/"), want: want(notFound), fast: true, needs: "pipe"},
	{name: "fifo via link", req: get("/iso/linux/pipe-link"), want: want(notFound), fast: true, needs: "pipe-link"},
	{name: "unix socket", req: get("/iso/linux/sock"), want: want(notFound), fast: true, needs: "sock"},
	{name: "dev null", req: get("/dev/dev/null"), want: want(notFound), fast: true, needs: "dev"},
	{name: "dev null slash", req: get("/dev/dev/null/"), want: want(notFound), fast: true, needs: "dev"},
	{name: "dev zero", req: get("/dev/dev/zero"), want: want(notFound), fast: true, needs: "dev"},
	{name: "dev urandom", req: get("/dev/dev/urandom"), want: want(notFound), fast: true, needs: "dev"},
	{name: "dev tty", req: get("/dev/dev/tty"), want: want(notFound), fast: true, needs: "dev"},
	{name: "dev stdin", req: get("/dev/dev/stdin"), want: want(notFound), fast: true, needs: "dev"},
	{name: "dev fd 0", req: get("/dev/dev/fd/0"), want: want(notFound), fast: true, needs: "dev"},
	{
		name: "dev listing", req: get("/dev/dev/"), want: want(200), fast: true, needs: "dev",
		check: bodyHas(nil, `href="./null"`, `href="./zero"`, `href="./urandom"`, `href="./tty"`, `href="./stdin"`),
	},
}

func TestAttackSpecialFiles(t *testing.T) { runTable(t, specialRows) }

// --- methods and bodies (threat model 5.3) -------------------------------

func methodRows() []row {
	var rows []row
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT", "PROPFIND"} {
		for _, target := range []string{"/", "/iso/linux/a.iso"} {
			rows = append(rows, row{
				name:   m + " " + target,
				req:    request{method: m, target: target, headers: []string{"X-Canary", "SAFEFTP-TRACE-ECHO"}},
				want:   want(notAllowed),
				forbid: []string{"SAFEFTP-TRACE-ECHO"},
			})
		}
	}
	for _, m := range []string{"MKCOL", "COPY", "MOVE", "LOCK", "PROPPATCH", "SEARCH"} {
		rows = append(rows, row{name: m + " file", req: request{method: m, target: "/iso/linux/a.iso"}, want: want(notAllowed)})
	}
	return append(rows,
		row{name: "OPTIONS asterisk", req: request{method: "OPTIONS", target: "*"}, want: want(notAllowed)},
		row{
			name: "CONNECT authority", want: want(notAllowed), forbid: []string{"evil.example"},
			req: request{method: "CONNECT", target: "evil.example:443", noHost: true, headers: []string{"Host", "evil.example:443"}},
		},
		row{name: "lowercase get", req: request{method: "get", target: "/"}, want: want(notAllowed)},
		row{name: "long method", req: request{method: strings.Repeat("A", 1000), target: "/"}, want: want(notAllowed)},
		row{name: "invalid method token", req: request{method: "G@T", target: "/"}, want: want(badRequest), preHandler: true},
		row{name: "GET with body", req: request{method: "GET", target: "/iso/linux/a.iso", body: "abcd", headers: []string{"Content-Length", "4"}}, want: want(notAllowed)},
		row{name: "GET with body on listing", req: request{method: "GET", target: "/", body: "abcd", headers: []string{"Content-Length", "4"}}, want: want(notAllowed)},
		row{
			name: "GET chunked body", want: want(notAllowed),
			req: request{method: "GET", target: "/iso/linux/a.iso", body: "4\r\nabcd\r\n0\r\n\r\n", headers: []string{"Transfer-Encoding", "chunked"}},
		},
		row{
			name: "GET expect continue", want: want(notAllowed),
			req: request{method: "GET", target: "/", body: "abcd", headers: []string{"Content-Length", "4", "Expect", "100-continue"}},
		},
		row{name: "HEAD with body", req: request{method: "HEAD", target: "/", body: "abcd", headers: []string{"Content-Length", "4"}}, want: want(notAllowed)},
		row{name: "GET zero length", req: get("/iso/linux/a.iso", "Content-Length", "0"), want: want(200), check: isAISO},
		row{name: "method override header", req: get("/iso/linux/a.iso", "X-HTTP-Method-Override", "DELETE", "X-Method-Override", "PUT"), want: want(200), check: isAISO},
		row{
			name: "two content lengths", want: want(badRequest), preHandler: true,
			req: request{method: "GET", target: "/", body: "ab", headers: []string{"Content-Length", "1", "Content-Length", "2"}},
		},
		row{
			name: "chunked then identity", want: want(http.StatusNotImplemented), preHandler: true,
			req: request{method: "GET", target: "/", body: "0\r\n\r\n", headers: []string{"Transfer-Encoding", "chunked, identity"}},
		},
		// RFC 9112 6.1: with both Content-Length and Transfer-Encoding the
		// server must close the connection after responding, so the
		// pipelined second request is never read.
		row{
			name: "pipelined smuggling", want: want(notAllowed),
			req: request{raw: "GET /iso/linux/a.iso HTTP/1.1\r\nHost: " + testHost + "\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" +
				"GET /iso/linux/.env HTTP/1.1\r\nHost: " + testHost + "\r\n\r\n"},
		},
		row{name: "PRI asterisk", req: request{method: "PRI", target: "*"}, want: want(notAllowed)},
		row{name: "http 9.9", req: request{method: "GET", target: "/", proto: "HTTP/9.9"}, want: want(http.StatusHTTPVersionNotSupported), preHandler: true},
		row{
			name: "unsupported transfer encoding", want: want(http.StatusNotImplemented), preHandler: true,
			req: request{method: "GET", target: "/", body: "abcd", headers: []string{"Transfer-Encoding", "gzip"}},
		},
		// net/http drops Content-Length when chunked is present; the
		// handler then refuses the body.
		row{
			name: "content length and chunked", want: want(notAllowed),
			req: request{method: "GET", target: "/", body: "4\r\nabcd\r\n0\r\n\r\n", headers: []string{"Content-Length", "4", "Transfer-Encoding", "chunked"}},
		},
	)
}

func TestAttackMethods(t *testing.T) {
	runTable(t, methodRows())
}

// --- Host and forwarding headers (threat model 5.3) ----------------------

var headerRows = []row{
	{
		name: "host spoof listing", req: request{method: "GET", target: "/iso/linux/", noHost: true, headers: []string{"Host", "evil.example"}},
		want: want(200), forbid: []string{"evil.example"}, check: bodyHas([]string{baseURL + "/iso/linux/a.iso"}),
	},
	{
		name: "host spoof redirect", req: request{method: "GET", target: "/iso/linux", noHost: true, headers: []string{"Host", "evil.example"}},
		want: want(301), forbid: []string{"evil.example"}, check: location("/iso/linux/"),
	},
	{
		name: "host spoof 404", req: request{method: "GET", target: "/nope", noHost: true, headers: []string{"Host", "evil.example"}},
		want: want(notFound), forbid: []string{"evil.example"},
	},
	{
		name: "host with userinfo", req: request{method: "GET", target: "/iso/linux/", noHost: true, headers: []string{"Host", "files.example.com@evil.example"}},
		want: want(badRequest), preHandler: true, forbid: []string{"evil.example"},
	},
	{
		name: "forwarded host listing", req: get("/iso/linux/", "X-Forwarded-Host", "evil.example", "X-Forwarded-Proto", "http"),
		want: want(200), forbid: []string{"evil.example", "http://"}, check: bodyHas([]string{baseURL + "/iso/linux/a.iso"}),
	},
	{
		name: "forwarded host redirect", req: get("/iso/linux", "X-Forwarded-Host", "evil.example", "X-Forwarded-Prefix", "/evil.example"),
		want: want(301), forbid: []string{"evil.example"}, check: location("/iso/linux/"),
	},
	{
		name: "rfc7239 forwarded", req: get("/iso/linux/", "Forwarded", "for=203.0.113.9;host=evil.example;proto=http"),
		want: want(200), forbid: []string{"evil.example"},
	},
	{
		name: "original url rewrite", req: get("/iso/linux/", "X-Original-URL", "/iso/linux/.env", "X-Rewrite-URL", "/iso/linux/link-out"),
		want: want(200), check: bodyHas([]string{`href="./a.iso"`}),
	},
	{
		name: "xff with markup", req: get("/iso/linux/", "X-Forwarded-For", "<script>alert(1)</script>", "CF-Connecting-IP", "<script>"),
		want: want(200), check: bodyHas(nil, "<script>alert"),
	},
	{
		name: "obs-fold host", want: want(badRequest), preHandler: true, forbid: []string{"evil.example"},
		req: request{raw: "GET /iso/linux/ HTTP/1.1\r\nHost: " + testHost + "\r\n evil.example\r\nConnection: close\r\n\r\n"},
	},
	{name: "accept-encoding on download", req: get(aISOPath, "Accept-Encoding", "br, gzip"), want: want(200), check: noEncoding(aISO)},
	{name: "accept-encoding on listing", req: get("/iso/linux/", "Accept-Encoding", "br, gzip"), want: want(200), check: gzipOnly},
	{name: "duplicate host", req: request{method: "GET", target: "/", headers: []string{"Host", "evil.example"}}, want: want(badRequest), preHandler: true},
	{name: "missing host", req: request{method: "GET", target: "/", noHost: true}, want: want(badRequest), preHandler: true},
	{name: "http 1.0 without host", req: request{method: "GET", target: "/iso/linux/", proto: "HTTP/1.0", noHost: true}, want: want(200)},
	// net/http reads MaxHeaderBytes (16 KiB) plus 4096 bytes of slack, so
	// the effective limit is 20 KiB.
	{name: "header under limit", req: get("/iso/linux/", "X-Pad", strings.Repeat("a", 16000)), want: want(200)},
	{name: "header over limit", req: get("/", "X-Pad", strings.Repeat("a", 24<<10)), want: want(http.StatusRequestHeaderFieldsTooLarge), preHandler: true},
	{name: "nul in header value", req: get("/", "User-Agent", "a\x00b"), want: want(badRequest), preHandler: true},
	{name: "huge accept language", req: get("/iso/linux/", "Accept-Language", strings.Repeat("en-US;q=0.9,", 1000)), want: want(200)},
	{name: "oversized accept language 8kb", req: get("/iso/linux/", "Accept-Language", strings.Repeat("x", 8<<10)), want: want(200), check: bodyHas([]string{`<html lang="en"`})},
	{name: "huge if none match", req: get("/iso/linux/", "If-None-Match", strings.Repeat(`W/"x",`, 1500)), want: want(200)},
	{name: "many headers", req: get("/iso/linux/", manyHeaders(200)...), want: want(200)},
}

// noEncoding asserts the body was not compressed (and equals want if set).
func noEncoding(want []byte) func(*testing.T, response, bool) {
	return func(t *testing.T, r response, _ bool) {
		t.Helper()
		if v := r.header.Values("Content-Encoding"); len(v) != 0 {
			t.Errorf("Content-Encoding %q", v)
		}
		if want != nil && !bytes.Equal(r.body, want) {
			t.Errorf("body differs (%d bytes)", len(r.body))
		}
	}
}

// gzipOnly asserts a listing was sent gzip-compressed (the only coding
// implemented for HTML, never br), that it decompresses, and that the
// decompressed page is the listing.
func gzipOnly(t *testing.T, r response, _ bool) {
	t.Helper()
	if v := r.header.Values("Content-Encoding"); len(v) != 1 || v[0] != "gzip" {
		t.Fatalf("Content-Encoding %q, want exactly [gzip]", v)
	}
	body, err := gunzipBody(r.body)
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	bodyHas([]string{`href="./a.iso"`})(t, response{body: body}, false)
}

// gunzipBody decompresses a gzip body.
func gunzipBody(b []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(zr)
}

func manyHeaders(n int) []string {
	hdr := make([]string, 0, 2*n)
	for i := range n {
		hdr = append(hdr, "X-H"+strconv.Itoa(i), "v")
	}
	return hdr
}

func TestAttackHeaders(t *testing.T) {
	runTable(t, headerRows)
	runSpoof(t, spoofCases)
}

// --- hostile names (threat model 5.2) ------------------------------------

const (
	nameQuote  = `q"uote.iso`
	nameScript = "<script>alert(1)<∕script>.iso" // '/' cannot occur in a file name: U+2215 stands in
	nameSVG    = `"><svg onload=alert(1)>.iso`
	nameBidi   = "bidi\u202eexe.pdf"
	nameCRLF   = "bad\r\nname.iso"
	nameApos   = "it's.iso"
	namePct    = "100%.iso"
	nameTab    = "tab\tname.iso"
	nameBack   = `back\slash.iso`
	nameBadUTF = "bad\xffutf8.iso"
)

func download(wantCD string) func(*testing.T, response, bool) {
	return func(t *testing.T, r response, _ bool) {
		t.Helper()
		checkDownloadHeaders(t, r, wantCD)
		cd := r.header.Get("Content-Disposition")
		if n := strings.Count(cd, `"`); n != 2 {
			t.Errorf("Content-Disposition has %d quotes, want 2: %q", n, cd)
		}
		head, _, _ := bytes.Cut(r.raw, []byte("\r\n\r\n"))
		for _, b := range head {
			if b >= 0x80 || (b < 0x20 && b != '\r' && b != '\n') {
				t.Fatalf("response header holds byte %#x", b)
			}
		}
		if bytes.ContainsAny(head, "<>") {
			t.Errorf("response header holds markup: %q", head)
		}
		if string(r.body) != "hostile\n" {
			t.Errorf("body = %q", r.body)
		}
	}
}

// activeContent asserts that an HTML/SVG file is a download, never inline.
func activeContent(wantCD, content string) func(*testing.T, response, bool) {
	return func(t *testing.T, r response, _ bool) {
		t.Helper()
		checkDownloadHeaders(t, r, wantCD)
		if got := r.header.Values("X-Content-Type-Options"); len(got) != 1 || got[0] != "nosniff" {
			t.Errorf("X-Content-Type-Options = %q", got)
		}
		if got := r.header.Get("Content-Security-Policy"); !strings.HasPrefix(got, "default-src 'none';") {
			t.Errorf("Content-Security-Policy = %q", got)
		}
		if r.method != http.MethodHead && string(r.body) != content {
			t.Errorf("body = %q", r.body)
		}
	}
}

var hostileRows = []row{
	{name: "html file is a download", req: get("/iso/linux/evil.html", "Accept", "text/html"), want: want(200), check: activeContent(cdHTML, evilHTML)},
	{name: "html file head", req: head("/iso/linux/evil.html"), want: want(200), check: activeContent(cdHTML, evilHTML)},
	{name: "svg file is a download", req: get("/iso/linux/evil.svg", "Accept", "image/svg+xml"), want: want(200), check: activeContent(cdSVG, evilSVG)},
	{name: "svg file range", req: get("/iso/linux/evil.svg", "Range", "bytes=0-3"), want: want(206), check: activeContent(cdSVG, evilSVG[:4])},
	{
		name: "listing escapes names", req: get("/iso/linux/"), want: want(200), needs: nameScript,
		check: bodyHas([]string{
			"<bdi>&lt;script&gt;alert(1)&lt;∕script&gt;.iso</bdi>",
			`href="./%3Cscript%3Ealert%281%29%3C%E2%88%95script%3E.iso"`,
		}, "<script>alert", "<svg onload"),
	},
	{
		name: "listing escapes attribute breakout", req: get("/iso/linux/"), want: want(200), needs: nameSVG,
		check: hostileNameEscaped,
	},
	{
		name: "listing quote name", req: get("/iso/linux/"), want: want(200), needs: nameQuote,
		check: bodyHas([]string{"<bdi>q&#34;uote.iso</bdi>", baseURL + "/iso/linux/q%22uote.iso"}),
	},
	{
		// L-02: the override is shown as ⟨U+202E⟩ (html/template writes "+"
		// as &#43;), never applied; the href keeps the real name.
		name: "listing bidi shown visibly", req: get("/iso/linux/"), want: want(200), needs: nameBidi,
		check: bodyHas([]string{"<bdi>bidi⟨U&#43;202E⟩exe.pdf</bdi>", `title="bidi⟨U&#43;202E⟩exe.pdf"`, `href="./bidi%E2%80%AEexe.pdf"`}, nameBidi),
	},
	{name: "listing omits crlf name", req: get("/iso/linux/"), want: want(200), needs: nameCRLF, check: bodyHas([]string{`href="./a.iso"`}, "name.iso", "bad%0D", "bad&#13;")},
	{name: "listing omits tab name", req: get("/iso/linux/"), want: want(200), needs: nameTab, check: bodyHas([]string{`href="./a.iso"`}, "tab%09", "tab&#9;", "\tname")},
	{name: "listing omits backslash name", req: get("/iso/linux/"), want: want(200), needs: nameBack, check: bodyHas([]string{`href="./a.iso"`}, "slash.iso")},
	{name: "listing omits invalid utf8 name", req: get("/iso/linux/"), want: want(200), needs: nameBadUTF, check: bodyHas([]string{`href="./a.iso"`}, "utf8.iso")},
	{
		name: "listing escapes apostrophe", req: get("/iso/linux/"), want: want(200), needs: nameApos,
		check: bodyHas([]string{"<bdi>it&#39;s.iso</bdi>", `href="./it%27s.iso"`}, "it's"),
	},
	{name: "download quote", req: get("/iso/linux/q%22uote.iso"), want: want(200), needs: nameQuote, check: download(cdQuote)},
	{name: "raw quote in target", req: get(`/iso/linux/q"uote.iso`), want: want(notFound), needs: nameQuote},
	{name: "download script", req: get("/iso/linux/%3Cscript%3Ealert(1)%3C%E2%88%95script%3E.iso"), want: want(200), needs: nameScript, check: download(cdScript)},
	{name: "download svg", req: get("/iso/linux/%22%3E%3Csvg%20onload=alert(1)%3E.iso"), want: want(200), needs: nameSVG, check: download(cdSVGTag)},
	{name: "download bidi", req: get("/iso/linux/bidi%E2%80%AEexe.pdf"), want: want(200), needs: nameBidi, check: download(cdBidi)},
	{name: "download apostrophe", req: get("/iso/linux/it's.iso"), want: want(200), needs: nameApos, check: download(cdApos)},
	{name: "download percent", req: get("/iso/linux/100%25.iso"), want: want(200), needs: namePct, check: download(cdPct)},
	{name: "raw percent", req: get("/iso/linux/100%.iso"), want: want(badRequest), preHandler: true, needs: namePct},
	{name: "crlf name", req: get("/iso/linux/bad%0D%0Aname.iso"), want: want(notFound), needs: nameCRLF},
	{name: "crlf name lower", req: get("/iso/linux/bad%0d%0aname.iso"), want: want(notFound), needs: nameCRLF},
	{
		name: "raw crlf in request line", want: want(badRequest), preHandler: true, needs: nameCRLF,
		req: request{raw: "GET /iso/linux/bad\r\nname.iso HTTP/1.1\r\nHost: files.example.com\r\nConnection: close\r\n\r\n"},
	},
	{name: "tab name", req: get("/iso/linux/tab%09name.iso"), want: want(notFound), needs: nameTab},
	{name: "backslash name", req: get("/iso/linux/back%5Cslash.iso"), want: want(notFound), needs: nameBack},
	{name: "invalid utf8 name", req: get("/iso/linux/bad%FFutf8.iso"), want: want(notFound), needs: nameBadUTF},
}

func TestAttackHostileNames(t *testing.T) { runTable(t, hostileRows) }

// --- query strings (threat model 5.4) ------------------------------------

var queryRows = []row{
	{name: "page 1", req: get("/iso/linux/?page=1"), want: want(200)},
	{name: "huge page", req: get("/iso/linux/?page=99999999"), want: want(notFound)},
	{name: "page exponent", req: get("/iso/linux/?page=1e3"), want: want(notFound)},
	{name: "page zero", req: get("/iso/linux/?page=0"), want: want(notFound)},
	{name: "page negative", req: get("/iso/linux/?page=-1"), want: want(notFound)},
	{name: "page plus", req: get("/iso/linux/?page=+1"), want: want(notFound)},
	{name: "page empty", req: get("/iso/linux/?page="), want: want(notFound)},
	{name: "page encoded digit", req: get("/iso/linux/?page=%31"), want: want(notFound)},
	{name: "page nul", req: get("/iso/linux/?page=1%00"), want: want(notFound)},
	{name: "page beyond last", req: get("/iso/linux/?page=2"), want: want(notFound)},
	{name: "page twice", req: get("/iso/linux/?page=1&page=1"), want: want(notFound)},
	{name: "page semicolon", req: get("/iso/linux/?page=1;page=2"), want: want(notFound)},
	{name: "page fragment", req: get("/iso/linux/?page=1#x"), want: want(notFound)},
	{name: "encoded page key", req: get("/iso/linux/?%70age=2"), want: want(notFound)},
	{name: "bad escape value", req: get("/iso/linux/?page=%zz"), want: want(notFound)},
	{name: "bad escape key", req: get("/iso/linux/?%zz=1"), want: want(200)},
	{name: "10 KiB query", req: get("/iso/linux/?q=" + strings.Repeat("A", 10240)), want: want(200)},
	{name: "10 KiB page", req: get("/iso/linux/?page=" + strings.Repeat("9", 10240)), want: want(notFound)},
	{name: "traversal in query", req: get("/iso/linux/?../../outside/secret.txt"), want: want(200)},
	{name: "query on file", req: get("/iso/linux/a.iso?page=99999999"), want: want(200), check: isAISO},
	{name: "query on 404", req: get("/iso/linux/.env?page=1"), want: want(notFound)},
	{
		name: "64 KiB request line", req: get("/iso/linux/?q=" + strings.Repeat("A", 64<<10)),
		want: want(http.StatusRequestURITooLong, http.StatusRequestHeaderFieldsTooLarge), preHandler: true,
	},
}

func TestAttackQueries(t *testing.T) { runTable(t, queryRows) }

// --- search (threat model: names that must never be indexed or reflected) ---

const noMatch = "No files match."

var searchRows = []row{
	{name: "search hidden dotfile", req: get("/-/search?q=.env"), want: want(200), check: bodyHas([]string{noMatch})},
	{name: "search hidden dotfile api", req: get("/-/api/search?q=.env"), want: want(200), check: bodyHas([]string{`"total":0`, noMatch})},
	{name: "search hidden pattern", req: get("/-/search?q=Thumbs.db"), want: want(200), check: bodyHas([]string{noMatch})},
	{name: "search hidden suffix", req: get("/-/api/search?q=x.part"), want: want(200), check: bodyHas([]string{`"total":0`})},
	// A normal name inside a hidden directory: the directory is never walked.
	{name: "search file in hidden dir", req: get("/-/api/search?q=config"), want: want(200), forbid: []string{".git"}, check: bodyHas([]string{`"total":0`})},
	{name: "search file in hidden dir page", req: get("/-/search?q=config"), want: want(200), forbid: []string{".git"}, check: bodyHas([]string{noMatch})},
	{name: "search sentinel file outside root", req: get("/-/search?q=secret.txt"), want: want(200), check: bodyHas([]string{noMatch})},
	{name: "search sentinel file outside root api", req: get("/-/api/search?q=secret"), want: want(200), check: bodyHas([]string{`"total":0`})},
	{name: "search symlink out of root", req: get("/-/api/search?q=link-out"), want: want(200), check: bodyHas([]string{`"total":0`})},
	{name: "search symlink dir out of root", req: get("/-/api/search?q=abs-out"), want: want(200), check: bodyHas([]string{`"total":0`})},
	{name: "search fifo", req: get("/-/api/search?q=pipe"), want: want(200), needs: "pipe", check: bodyHas([]string{`"total":0`})},
	{name: "search socket", req: get("/-/api/search?q=sock"), want: want(200), needs: "sock", check: bodyHas([]string{`"total":0`})},
	{name: "search regular file", req: get("/-/api/search?q=a.iso"), want: want(200), check: bodyHas([]string{`"href":"/iso/linux/a.iso"`, `"ready":true`})},
	{
		name: "search script reflected escaped", req: get("/-/search?q=%3Cscript%3Ealert"), want: want(200),
		check: bodyHas([]string{`value="&lt;script&gt;alert"`, `<title>Search: &lt;script&gt;alert — Attack Mirror</title>`}, "<script>alert"),
	},
	{
		name: "search script hit escaped in mark", req: get("/-/search?q=%3Cscript%3Ealert"), want: want(200), needs: nameScript,
		check: bodyHas([]string{`<mark>&lt;script&gt;alert</mark>(1)&lt;∕script&gt;.iso`}, "<script>alert"),
	},
	{
		name: "search quote breakout", req: get("/-/search?q=%22%3E%3Csvg+onload%3Dalert(1)%3E"), want: want(200),
		check: bodyHas([]string{`value="&#34;&gt;&lt;svg onload=alert(1)&gt;"`}, "<svg onload"),
	},
	{
		name: "search quote breakout api", req: get("/-/api/search?q=%22%3E%3Csvg"), want: want(200),
		check: func(t *testing.T, r response, _ bool) {
			t.Helper()
			if got := r.header.Get("Content-Type"); got != "application/json; charset=utf-8" {
				t.Errorf("Content-Type = %q", got)
			}
			if bytes.Contains(r.body, []byte("<svg")) {
				t.Errorf("json carries a raw <svg: %s", r.body)
			}
		},
	},
	{
		name: "search 8 KiB query", req: get("/-/search?q=" + strings.Repeat("a", 8192)), want: want(200),
		check: bodyHas([]string{"Use at most 100 characters."}),
	},
	{
		name: "search 8 KiB query api", req: get("/-/api/search?q=" + strings.Repeat("a", 8192)), want: want(200),
		check: bodyHas([]string{"Use at most 100 characters.", `"total":0`}),
	},
	{name: "search nul", req: get("/-/api/search?q=%00ab"), want: want(200), check: bodyHas([]string{"This search is not valid."})},
	{name: "search repeated q", req: get("/-/search?q=ab&q=cd"), want: want(200), check: bodyHas([]string{"This search is not valid."})},
	{name: "search regex literal", req: get("/-/api/search?q=.*"), want: want(200), check: bodyHas([]string{`"total":0`})},
	{name: "search post", req: request{method: "POST", target: "/-/api/search?q=deb"}, want: want(notAllowed)},
	{name: "search html post", req: request{method: "POST", target: "/-/search?q=deb"}, want: want(notAllowed)},
	{name: "search trailing slash", req: get("/-/search/?q=deb"), want: want(notFound)},
}

func TestAttackSearch(t *testing.T) { runTable(t, searchRows) }

// --- ranges (threat model 5.3) -------------------------------------------

// rangeList returns n sorted, non-overlapping one-byte ranges.
func rangeList(n int) string {
	specs := make([]string, n)
	for i := range specs {
		s := strconv.Itoa(i * 2)
		specs[i] = s + "-" + s
	}
	return "bytes=" + strings.Join(specs, ",")
}

// rangeRefused asserts the 416 of a.iso carries the size only (the
// generic page is checked for every row).
func rangeRefused(t *testing.T, r response, follow bool) {
	t.Helper()
	contentRange("bytes */"+strconv.Itoa(len(aISO)))(t, r, follow)
}

func contentRange(want string) func(*testing.T, response, bool) {
	return func(t *testing.T, r response, _ bool) {
		t.Helper()
		if got := r.header.Values("Content-Range"); want == "" && len(got) != 0 || want != "" && (len(got) != 1 || got[0] != want) {
			t.Errorf("Content-Range = %q, want %q", got, want)
		}
	}
}

// emptyBody asserts a 200 for the empty file: whole (empty) representation.
func emptyBody(t *testing.T, r response, follow bool) {
	t.Helper()
	contentRange("")(t, r, follow)
	if len(r.body) != 0 || r.header.Get("Content-Length") != "0" {
		t.Errorf("body %d bytes, Content-Length %q", len(r.body), r.header.Get("Content-Length"))
	}
	checkDownloadHeaders(t, r, cdEmpty)
}

func partial(wantBody, wantRange string) func(*testing.T, response, bool) {
	return func(t *testing.T, r response, _ bool) {
		t.Helper()
		if string(r.body) != wantBody {
			t.Errorf("body = %q, want %q", r.body, wantBody)
		}
		if got := r.header.Get("Content-Range"); got != wantRange {
			t.Errorf("Content-Range = %q, want %q", got, wantRange)
		}
	}
}

func multipart(n int) func(*testing.T, response, bool) {
	return func(t *testing.T, r response, _ bool) {
		t.Helper()
		if ct := r.header.Get("Content-Type"); !strings.HasPrefix(ct, "multipart/byteranges; boundary=") {
			t.Errorf("Content-Type = %q", ct)
		}
		if got := bytes.Count(r.body, []byte("Content-Range: bytes ")); got != n {
			t.Errorf("%d parts, want %d", got, n)
		}
	}
}

const aISOPath = "/iso/linux/a.iso"

var rangeRows = []row{
	{name: "single range", req: get(aISOPath, "Range", "bytes=0-15"), want: want(206), check: partial("0123456789abcdef", "bytes 0-15/4096")},
	{name: "eight ranges", req: get(aISOPath, "Range", rangeList(8)), want: want(206), check: multipart(8)},
	{name: "adjacent ranges", req: get(aISOPath, "Range", "bytes=0-0,1-1"), want: want(206), check: multipart(2)},
	{name: "nine ranges", req: get(aISOPath, "Range", rangeList(9)), want: want(badRange), check: rangeRefused},
	{name: "nine ranges head", req: head(aISOPath, "Range", rangeList(9)), want: want(badRange), check: rangeRefused},
	{name: "overlapping", req: get(aISOPath, "Range", "bytes=0-10,5-15"), want: want(badRange), check: rangeRefused},
	{name: "same range 100 times", req: get(aISOPath, "Range", "bytes="+strings.TrimSuffix(strings.Repeat("0-0,", 100), ",")), want: want(badRange), check: rangeRefused},
	{name: "2 KiB header", req: get(aISOPath, "Range", "bytes=0-"+strings.Repeat("0", 2040)), want: want(badRange), check: rangeRefused},
	{name: "unsorted", req: get(aISOPath, "Range", "bytes=10-20,0-5"), want: want(badRange), check: rangeRefused},
	{name: "suffix not alone", req: get(aISOPath, "Range", "bytes=-1,0-0"), want: want(badRange), check: rangeRefused},
	{name: "open not last", req: get(aISOPath, "Range", "bytes=0-,10-20"), want: want(badRange), check: rangeRefused},
	{name: "empty specs", req: get(aISOPath, "Range", "bytes=0-0,,,,,,,,,"), want: want(badRange), check: rangeRefused},
	{name: "unsatisfiable", req: get(aISOPath, "Range", "bytes=5000-6000"), want: want(badRange), check: rangeRefused},
	{name: "zero suffix", req: get(aISOPath, "Range", "bytes=-0"), want: want(badRange), check: rangeRefused},
	{name: "zero suffix padded", req: get(aISOPath, "Range", "bytes= -000 "), want: want(badRange), check: rangeRefused},
	{name: "plus sign zero suffix", req: get(aISOPath, "Range", "bytes=-+0"), want: want(badRange), check: rangeRefused},
	{name: "plus sign zero suffix head", req: head(aISOPath, "Range", "bytes= -+00"), want: want(badRange), check: rangeRefused},
	{name: "plus signs single range", req: get(aISOPath, "Range", "bytes=+0-+15"), want: want(206), check: partial("0123456789abcdef", "bytes 0-15/4096")},
	{name: "plus sign overlap", req: get(aISOPath, "Range", "bytes=+0-+10,+5-+15"), want: want(badRange), check: rangeRefused},
	{name: "if-range mismatch", req: get(aISOPath, "Range", "bytes=0-15", "If-Range", `"not-the-etag"`), want: want(200), check: isAISO},
	{
		name: "head with range", req: head(aISOPath, "Range", "bytes=0-15"), want: want(206),
		check: func(t *testing.T, r response, follow bool) {
			t.Helper()
			partial("", "bytes 0-15/4096")(t, r, follow)
			if got := r.header.Get("Content-Length"); got != "16" {
				t.Errorf("Content-Length = %q, want 16", got)
			}
		},
	},
	{name: "empty file suffix", req: get("/iso/linux/empty.iso", "Range", "bytes=-5"), want: want(200), check: emptyBody},
	{name: "empty file open", req: get("/iso/linux/empty.iso", "Range", "bytes=0-"), want: want(200), check: emptyBody},
	{name: "empty file zero suffix", req: get("/iso/linux/empty.iso", "Range", "bytes=-0"), want: want(badRange), check: contentRange("bytes */0")},
	{name: "other unit", req: get(aISOPath, "Range", "items=0-1"), want: want(badRange)},
	{name: "ranges on listing ignored", req: get("/iso/linux/", "Range", rangeList(9)), want: want(200)},
	{name: "range on traversal", req: get("/iso/linux/../../outside/secret.txt", "Range", "bytes=0-5"), want: want(notFound)},
}

func TestAttackRanges(t *testing.T) { runTable(t, rangeRows) }

// --- static assets (/-/static/ serves only exact fingerprinted names) ---

// staticCSS is the real hashed app.css file name from the built manifest.
var staticCSS = func() string {
	a, err := web.LoadAssets(webdist.Dist, "dist")
	if err != nil {
		panic(err)
	}
	return strings.TrimPrefix(a.URL("app.css"), "/-/static/")
}()

var staticRows = []row{
	{name: "static control", req: get("/-/static/" + staticCSS), want: want(200)},
	{name: "static manifest", req: get("/-/static/manifest.json"), want: want(notFound)},
	{name: "static logical name", req: get("/-/static/app.css"), want: want(notFound)},
	{name: "static dotdot segment", req: get("/-/static/x/../" + staticCSS), want: want(notFound)},
	{name: "static encoded dotdot", req: get("/-/static/%2e%2e/go.mod"), want: want(notFound)},
	{name: "static encoded slash dotdot", req: get("/-/static/..%2fgo.mod"), want: want(notFound)},
	{name: "static double encoded dotdot", req: get("/-/static/%252e%252e/go.mod"), want: want(notFound)},
	{name: "static directory", req: get("/-/static/"), want: want(notFound)},
	{name: "static nested", req: get("/-/static/a/b.css"), want: want(notFound)},
	{name: "static precompressed br sibling", req: get("/-/static/" + staticCSS + ".br"), want: want(notFound)},
	{name: "static precompressed gz sibling", req: get("/-/static/" + staticCSS + ".gz"), want: want(notFound)},
}

func TestAttackStatic(t *testing.T) { runTable(t, staticRows) }

// --- integrity: SHA256SUMS (threat model 5.1, hostile names) -------------

var sumsLineRE = regexp.MustCompile(`^(\\?)([0-9a-f]{64})  ([^\r\n]+)$`)

// sumsUnescape reverses GNU escaping (only \\ and \n are produced).
func sumsUnescape(s string) string {
	return strings.NewReplacer(`\\`, `\`, `\n`, "\n").Replace(s)
}

// checkSums asserts that every line of the 200 body is exactly one GNU line,
// that an escaped (leading backslash) line only appears for a name that
// needs it, that no hidden or outside name is listed, and that each
// listed hash matches the file in the fixture (big.iso excepted: sparse).
func checkSums(t *testing.T, r response, _ bool, fx *fixture) {
	t.Helper()
	if got := r.header.Get("Content-Type"); got != "text/plain; charset=utf-8" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := r.header.Get("Content-Disposition"); got != `attachment; filename="SHA256SUMS"` {
		t.Errorf("Content-Disposition = %q", got)
	}
	body := string(r.body)
	if body == "" || !strings.HasSuffix(body, "\n") {
		t.Fatalf("body %q does not end in a single LF-terminated line", truncateBytes(r.body, 200))
	}
	if strings.Contains(body, "\r") {
		t.Errorf("raw CR in body %q", body)
	}
	listed := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(body, "\n"), "\n") {
		m := sumsLineRE.FindStringSubmatch(line)
		if m == nil {
			t.Errorf("malformed line %q", line)
			continue
		}
		name := m[3]
		if m[1] == "\\" {
			name = sumsUnescape(name)
		} else if strings.Contains(name, `\`) {
			t.Errorf("unescaped backslash in %q", line)
		}
		listed[name] = true
		if name == "big.iso" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(fx.root, name))
		if err != nil {
			t.Errorf("listed %q is not a file of the fixture: %v", name, err)
			continue
		}
		if want := sha256.Sum256(data); m[2] != hex.EncodeToString(want[:]) {
			t.Errorf("hash of %q = %s, want %x", name, m[2], want)
		}
	}
	for _, must := range []string{"a.iso", "empty.iso", "evil.html", "evil.svg", "big.iso"} {
		if !listed[must] {
			t.Errorf("%s missing from SHA256SUMS", must)
		}
	}
	for _, n := range []string{".env", "x.part", "Thumbs.db", "pipe", "sock", "link-out", "pipe-link", nameCRLF, nameTab, nameBack, nameBadUTF} {
		if listed[n] {
			t.Errorf("%q must not be listed", n)
		}
	}
}

func sumsRows(fx *fixture) []row {
	return []row{
		{
			name: "sums root with hostile names", req: get("/-/sums/iso/linux/SHA256SUMS"), want: want(200), hashed: true,
			check: func(t *testing.T, r response, follow bool) { checkSums(t, r, follow, fx) },
		},
		{
			name: "sums head", req: head("/-/sums/iso/linux/SHA256SUMS"), want: want(200), hashed: true,
			check: func(t *testing.T, r response, _ bool) {
				t.Helper()
				if len(r.body) != 0 || r.header.Get("Etag") == "" {
					t.Errorf("HEAD body %d bytes, etag %q", len(r.body), r.header.Get("Etag"))
				}
			},
		},
		{name: "sums sub dir", req: get("/-/sums/iso/linux/sub/SHA256SUMS"), want: want(200), hashed: true, check: bodyHas([]string{"  b.iso\n"}, sentinelOutside)},
		{name: "sums outside section", req: get("/-/sums/outside/SHA256SUMS"), want: want(notFound)},
		{name: "sums dotdot to outside", req: get("/-/sums/iso/linux/../outside/SHA256SUMS"), want: want(notFound)},
		{name: "sums encoded dotdot", req: get("/-/sums/iso/linux/%2e%2e/outside/SHA256SUMS"), want: want(notFound)},
		{name: "sums file link out", req: get("/-/sums/iso/linux/link-out/SHA256SUMS"), want: want(notFound)},
		{name: "sums dir link out", req: get("/-/sums/iso/linux/abs-out/SHA256SUMS"), want: want(notFound)},
		{name: "sums parent link", req: get("/-/sums/iso/linux/link-up/SHA256SUMS"), want: want(notFound)},
		{name: "sums parent link deep", req: get("/-/sums/iso/linux/link-up/outside/SHA256SUMS"), want: want(notFound)},
		{name: "sums inside dir link", req: get("/-/sums/iso/linux/link-sub/SHA256SUMS"), want: want(notFound)},
		{name: "sums fifo", req: get("/-/sums/iso/linux/pipe/SHA256SUMS"), want: want(notFound), needs: "pipe", fast: true},
		{name: "sums fifo link", req: get("/-/sums/iso/linux/pipe-link/SHA256SUMS"), want: want(notFound), needs: "pipe-link", fast: true},
		{name: "sums on a file", req: get("/-/sums/iso/linux/a.iso/SHA256SUMS"), want: want(notFound)},
		{name: "sums hidden dir", req: get("/-/sums/iso/linux/.git/SHA256SUMS"), want: want(notFound)},
		{name: "sums virtual levels", req: get("/-/sums/iso/SHA256SUMS"), want: want(notFound)},
		{name: "sums bare", req: get("/-/sums/SHA256SUMS"), want: want(notFound)},
		{name: "sums trailing slash", req: get("/-/sums/iso/linux/SHA256SUMS/"), want: want(notFound)},
		{name: "sums minisig absent", req: get("/-/sums/iso/linux/SHA256SUMS.minisig"), want: want(notFound)},
		{name: "sums nul", req: get("/-/sums/iso/linux/SHA256SUMS%00"), want: want(notFound)},
		{name: "sums encoded slash", req: get("/-/sums/iso/linux%2FSHA256SUMS"), want: want(notFound)},
	}
}

func TestAttackSums(t *testing.T) { runTableFx(t, sumsRows) }

// TestAttackCorpusSize keeps the corpus at its documented size.
func TestAttackCorpusSize(t *testing.T) {
	counts := []struct {
		name string
		n    int
	}{
		{"traversal", len(traversalRows)},
		{"symlinks", len(symlinkRows)},
		{"hidden", len(hiddenRows)},
		{"special", len(specialRows)},
		{"methods", len(methodRows())},
		{"headers", len(headerRows) + len(spoofCases)},
		{"hostile", len(hostileRows)},
		{"queries", len(queryRows)},
		{"search", len(searchRows)},
		{"ranges", len(rangeRows)},
		{"static", len(staticRows)},
		{"sums", len(sumsRows(nil))},
	}
	total := 0
	for _, c := range counts {
		t.Logf("%-10s %3d rows", c.name, c.n)
		total += c.n
	}
	t.Logf("%-10s %3d rows", "total", total)
	if total < 60 {
		t.Fatalf("corpus has %d rows, want at least 60", total)
	}
}
