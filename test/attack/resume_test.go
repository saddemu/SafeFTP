//go:build unix

package attack

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestResumedDownloadVerifies is the definition-of-done proof of the
// integrity milestone: a download interrupted after N bytes and resumed with
// a Range request, written next to the served SHA256SUMS, passes the real
// `sha256sum -c` (skipped when that binary is absent). The 206 response's
// Repr-Digest is the base64 of the same SHA-256 that the SUMS line carries in hex.
func TestResumedDownloadVerifies(t *testing.T) {
	tmp := t.TempDir()
	fx := &fixture{tmp: tmp, root: filepath.Join(tmp, "root"), has: map[string]bool{}}
	data := make([]byte, 3<<20)
	for i := range data {
		data[i] = byte(i % 251)
	}
	mustWrite(t, filepath.Join(fx.root, "big.bin"), data)
	mustWrite(t, filepath.Join(fx.root, "hello.txt"), []byte("hello\n"))
	in := fx.start(t, instanceOpts{})
	in.waitHashed(t)

	base := "http://" + in.addr
	client := &http.Client{Timeout: 30 * time.Second}
	type reply struct {
		status int
		hdr    http.Header
	}
	fetch := func(method, path string, hdr ...string) (reply, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		b, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return reply{res.StatusCode, res.Header}, b
	}

	res, sums := fetch(http.MethodGet, "/-/sums/iso/linux/SHA256SUMS")
	if res.status != http.StatusOK {
		t.Fatalf("SHA256SUMS status = %d", res.status)
	}
	sum := sha256.Sum256(data)
	hexSum := hex.EncodeToString(sum[:])
	if !strings.Contains(string(sums), hexSum+"  big.bin\n") {
		t.Fatalf("SHA256SUMS lacks the big.bin line:\n%s", sums)
	}

	// First request: read a little over 1 MiB of the body, then drop the
	// connection, as an interrupted download does.
	const cut = 1<<20 + 123
	req, err := http.NewRequest(http.MethodGet, base+"/iso/linux/big.bin", nil)
	if err != nil {
		t.Fatal(err)
	}
	first, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	part := make([]byte, cut)
	if _, err := io.ReadFull(first.Body, part); err != nil {
		t.Fatal(err)
	}
	_ = first.Body.Close()

	res, rest := fetch(http.MethodGet, "/iso/linux/big.bin", "Range", "bytes="+strconv.Itoa(cut)+"-")
	if res.status != http.StatusPartialContent {
		t.Fatalf("resume status = %d, want 206", res.status)
	}
	if want := "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"; res.hdr.Get("Repr-Digest") != want {
		t.Errorf("206 Repr-Digest = %q, want %q", res.hdr.Get("Repr-Digest"), want)
	}
	got := bytes.Join([][]byte{part, rest}, nil)
	if !bytes.Equal(got, data) {
		t.Fatal("interrupted + resumed body differs from the file")
	}

	dir := filepath.Join(tmp, "out")
	mustWrite(t, filepath.Join(dir, "big.bin"), got)
	_, hello := fetch(http.MethodGet, "/iso/linux/hello.txt")
	mustWrite(t, filepath.Join(dir, "hello.txt"), hello)
	mustWrite(t, filepath.Join(dir, "SHA256SUMS"), sums)

	bin, err := exec.LookPath("sha256sum")
	if err != nil {
		if os.Getenv("SAFEFTP_REQUIRE_MINISIGN") == "1" {
			t.Fatal("sha256sum not installed but SAFEFTP_REQUIRE_MINISIGN=1")
		}
		t.Skip("sha256sum not installed; the CI minisign job runs this check")
	}
	if v, err := exec.Command(bin, "--version").CombinedOutput(); err == nil { //nolint:gosec // G204: binary from LookPath
		t.Logf("using %s: %s", bin, strings.SplitN(string(v), "\n", 2)[0])
	}
	cmd := exec.Command(bin, "-c", "SHA256SUMS") //nolint:gosec // G204: binary from LookPath, fixed args
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sha256sum -c: %v\n%s", err, out)
	} else if !strings.Contains(string(out), "big.bin: OK") {
		t.Fatalf("sha256sum -c output lacks big.bin: OK:\n%s", out)
	}
	// A flipped byte must fail the same check.
	got[len(got)-1] ^= 1
	if err := os.WriteFile(filepath.Join(dir, "big.bin"), got, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command(bin, "-c", "SHA256SUMS") //nolint:gosec // G204: binary from LookPath, fixed args
	cmd.Dir = dir
	if err := cmd.Run(); err == nil {
		t.Fatal("sha256sum -c passed on a corrupted file")
	}
}
