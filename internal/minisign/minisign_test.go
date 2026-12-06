package minisign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/blake2b"
)

// secretKeyFile serializes a key in the unencrypted minisign secret key layout.
func secretKeyFile(id [8]byte, sk ed25519.PrivateKey, kdf string, mutate func([]byte)) []byte {
	b := []byte("Ed" + kdf + "B2")
	b = append(b, make([]byte, 32+8+8)...) // salt, opslimit, memlimit
	b = append(b, id[:]...)
	b = append(b, sk...)
	h, _ := blake2b.New256(nil)
	h.Write([]byte("Ed"))
	h.Write(id[:])
	h.Write(sk)
	b = h.Sum(b)
	if mutate != nil {
		mutate(b)
	}
	return []byte("untrusted comment: minisign encrypted secret key\n" +
		base64.StdEncoding.EncodeToString(b) + "\n")
}

func newTestKey(t *testing.T) PrivateKey {
	t.Helper()
	_, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	file := secretKeyFile(id, sk, "\x00\x00", nil)
	pk, err := ParsePrivateKeyFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

func TestSignVerifyRoundTrip(t *testing.T) {
	pk := newTestKey(t)
	msg := []byte("abc  file.bin\n")
	sig, err := pk.Sign(msg, "signature from safeftp", "timestamp:1 file:https://files.example.com/x/")
	if err != nil {
		t.Fatal(err)
	}
	tc, err := Verify(pk.Public(), msg, sig)
	if err != nil {
		t.Fatal(err)
	}
	if tc != "timestamp:1 file:https://files.example.com/x/" {
		t.Fatalf("trusted comment = %q", tc)
	}
	lines := strings.Split(string(sig), "\n")
	if len(lines) != 5 || lines[0] != "untrusted comment: signature from safeftp" ||
		!strings.HasPrefix(lines[2], "trusted comment: ") || lines[4] != "" {
		t.Fatalf("bad layout: %q", lines)
	}
	// Public key round trip, bare and as a .pub file.
	s := pk.Public().String()
	got, err := ParsePublicKey(s)
	if err != nil || got.ID != pk.ID || !bytes.Equal(got.Key, pk.Key.Public().(ed25519.PublicKey)) {
		t.Fatalf("ParsePublicKey bare: %v", err)
	}
	if _, err := ParsePublicKey("untrusted comment: minisign public key\n" + s + "\n"); err != nil {
		t.Fatalf("ParsePublicKey file: %v", err)
	}
}

func TestSignRejectsNewlines(t *testing.T) {
	pk := newTestKey(t)
	for _, c := range [][2]string{{"a\nb", "t"}, {"a\rb", "t"}, {"a", "t\nx"}, {"a", "t\rx"}} {
		if _, err := pk.Sign([]byte("m"), c[0], c[1]); err == nil {
			t.Errorf("Sign(%q,%q) accepted", c[0], c[1])
		}
	}
}

func TestSignCommentLimits(t *testing.T) {
	pk := newTestKey(t)
	ok := func(u, tc string) {
		t.Helper()
		sig, err := pk.Sign([]byte("m"), u, tc)
		if err != nil {
			t.Fatalf("Sign(%d,%d): %v", len(u), len(tc), err)
		}
		if _, err := Verify(pk.Public(), []byte("m"), sig); err != nil {
			t.Fatal(err)
		}
	}
	bad := func(u, tc string) {
		t.Helper()
		if _, err := pk.Sign([]byte("m"), u, tc); err == nil {
			t.Errorf("Sign(%d,%d) accepted", len(u), len(tc))
		}
	}
	ok(strings.Repeat("u", 1003), strings.Repeat("t", 8173))
	bad(strings.Repeat("u", 1004), "t")
	bad("u", strings.Repeat("t", 8174))
	bad("a\x00b", "t")
	bad("u", "a\x00b")
}

func TestPrivateKeyRedacted(t *testing.T) {
	pk := newTestKey(t)
	seed := pk.Key.Seed()
	var buf strings.Builder
	fmt.Fprintf(&buf, "%v|%+v|%#v|%s|%v|%+v", pk, pk, pk, pk, &pk, struct{ K PrivateKey }{pk})
	lg := slog.New(slog.NewJSONHandler(&buf, nil))
	lg.Info("k", "key", pk, "ptr", &pk, slog.Any("g", struct{ K PrivateKey }{pk}))
	out := buf.String()
	for _, enc := range []string{
		string(seed), fmt.Sprintf("%x", seed), fmt.Sprintf("%v", []byte(seed)),
		base64.StdEncoding.EncodeToString(seed), base64.StdEncoding.EncodeToString(pk.Key),
		fmt.Sprintf("%v", []byte(pk.Key)),
	} {
		if strings.Contains(out, enc) {
			t.Fatalf("output leaks key bytes: %q", out)
		}
	}
	if !strings.Contains(out, "REDACTED") {
		t.Fatalf("no redaction marker: %q", out)
	}
}

func TestVerifyRejects(t *testing.T) {
	pk := newTestKey(t)
	msg := []byte("hello\n")
	sig, err := pk.Sign(msg, "u", "tc one")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(sig), "\n")
	join := func(l []string) []byte { return []byte(strings.Join(l, "\n")) }

	flipped := append([]byte(nil), msg...)
	flipped[0] ^= 1

	badTC := append([]string(nil), lines...)
	badTC[2] = "trusted comment: tc two"

	raw, _ := base64.StdEncoding.DecodeString(lines[1])
	wrongID := append([]byte(nil), raw...)
	wrongID[2] ^= 0xff
	badID := append([]string(nil), lines...)
	badID[1] = base64.StdEncoding.EncodeToString(wrongID)

	legacy := append([]byte(nil), raw...)
	legacy[0], legacy[1] = 'E', 'd'
	legacySig := append([]string(nil), lines...)
	legacySig[1] = base64.StdEncoding.EncodeToString(legacy)

	trunc := append([]string(nil), lines...)
	trunc[1] = lines[1][:len(lines[1])-6]

	cases := []struct {
		name string
		msg  []byte
		sig  []byte
		want string // exact error
	}{
		{"flipped message", flipped, sig, "minisign: signature verification failed"},
		{"flipped trusted comment", msg, join(badTC), "minisign: trusted comment verification failed"},
		{"wrong key id", msg, join(badID), "minisign: signature was made with a different key"},
		{"legacy Ed", msg, join(legacySig), "minisign: signature is not prehashed (ED)"},
		{"truncated base64", msg, join(trunc), "minisign: malformed signature"},
		{"empty", msg, nil, "minisign: malformed signature file"},
	}
	for _, c := range cases {
		_, err := Verify(pk.Public(), c.msg, c.sig)
		if err == nil {
			t.Errorf("%s: accepted", c.name)
		} else if err.Error() != c.want {
			t.Errorf("%s: error %q, want %q", c.name, err, c.want)
		}
	}
	other := newTestKey(t)
	if _, err := Verify(other.Public(), msg, sig); err == nil || err.Error() != "minisign: signature verification failed" {
		t.Errorf("foreign key with same id: error %v, want a verification failure", err)
	}
}

func TestParsePrivateKey(t *testing.T) {
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	id := [8]byte{9}
	if _, err := ParsePrivateKeyFile(secretKeyFile(id, sk, "\x00\x00", nil)); err != nil {
		t.Fatalf("valid: %v", err)
	}
	if _, err := ParsePrivateKeyFile(secretKeyFile(id, sk, "\x00\x00", func(b []byte) { b[len(b)-1] ^= 1 })); err == nil {
		t.Error("bad checksum accepted")
	}
	// minisign -G -W leaves the checksum field all zero (real minisign 0.12).
	zero := func(b []byte) { clear(b[len(b)-32:]) }
	if _, err := ParsePrivateKeyFile(secretKeyFile(id, sk, "\x00\x00", zero)); err != nil {
		t.Errorf("all-zero checksum rejected: %v", err)
	}
	// Any other wrong value (even one nonzero byte) is still rejected.
	nz := func(b []byte) { clear(b[len(b)-32:]); b[len(b)-1] = 1 }
	if _, err := ParsePrivateKeyFile(secretKeyFile(id, sk, "\x00\x00", nz)); err == nil {
		t.Error("non-zero wrong checksum accepted")
	}
	if _, err := ParsePrivateKeyFile(secretKeyFile(id, sk, "Sc", nil)); !errors.Is(err, ErrEncryptedKey) {
		t.Errorf("Sc: %v", err)
	}
	short := secretKeyFile(id, sk, "\x00\x00", nil)
	lines := strings.Split(string(short), "\n")
	lines[1] = lines[1][:len(lines[1])-8]
	if _, err := ParsePrivateKeyFile([]byte(strings.Join(lines, "\n"))); err == nil {
		t.Error("wrong length accepted")
	}
	// Public half does not match the seed: recompute checksum so only the pk mismatch trips.
	bad := append(ed25519.PrivateKey(nil), sk...)
	bad[40] ^= 1
	if _, err := ParsePrivateKeyFile(secretKeyFile(id, bad, "\x00\x00", nil)); err == nil {
		t.Error("mismatched public half accepted")
	}
	if _, err := ParsePrivateKeyFile([]byte("garbage")); err == nil {
		t.Error("garbage accepted")
	}
}

func TestParsePublicKeyErrors(t *testing.T) {
	for _, s := range []string{"", "!!!", base64.StdEncoding.EncodeToString([]byte("Ed1234"))} {
		if _, err := ParsePublicKey(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

const goldenMessage = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  empty.bin\n"

func TestGoldenSignature(t *testing.T) {
	pubFile, err := os.ReadFile("testdata/test.pub")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParsePublicKey(string(pubFile))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := os.ReadFile("testdata/SHA256SUMS.minisig")
	if err != nil {
		t.Fatal(err)
	}
	tc, err := Verify(pub, []byte(goldenMessage), sig)
	if err != nil {
		t.Fatal(err)
	}
	if tc != "timestamp:1796169600 file:SHA256SUMS dir:https://files.example.com/pub/" {
		t.Fatalf("trusted comment = %q", tc)
	}
	if _, err := Verify(pub, []byte(goldenMessage+"x"), sig); err == nil {
		t.Fatal("modified message verified")
	}
	// The secret key parses and matches the public key.
	sec, err := os.ReadFile("testdata/test.key")
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ParsePrivateKeyFile(sec)
	if err != nil {
		t.Fatal(err)
	}
	if pk.Public().String() != pub.String() {
		t.Fatal("secret and public test keys differ")
	}
}

func TestInteropMinisignBinary(t *testing.T) {
	bin, err := exec.LookPath("minisign")
	if err != nil {
		if os.Getenv("SAFEFTP_REQUIRE_MINISIGN") == "1" {
			t.Fatal("minisign binary not installed but SAFEFTP_REQUIRE_MINISIGN=1")
		}
		t.Skip("minisign binary not installed")
	}
	requireMinisignVersion(t, bin)
	dir := t.TempDir()
	pubPath, secPath := filepath.Join(dir, "pub"), filepath.Join(dir, "sec")
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(bin, args...).CombinedOutput() //nolint:gosec // bin is the minisign found on PATH; args are test-controlled
		if err != nil {
			t.Fatalf("minisign %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	run("-G", "-W", "-p", pubPath, "-s", secPath)
	pubB, _ := os.ReadFile(pubPath)
	secB, _ := os.ReadFile(secPath)
	pub, err := ParsePublicKey(string(pubB))
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ParsePrivateKeyFile(secB)
	if err != nil {
		t.Fatal(err)
	}
	if priv.Public().String() != pub.String() {
		t.Fatal("key pair mismatch")
	}

	// (a) our signature verifies with the real tool.
	file := filepath.Join(dir, "SHA256SUMS")
	content := []byte(goldenMessage)
	if err := os.WriteFile(file, content, 0o600); err != nil {
		t.Fatal(err)
	}
	sig, err := priv.Sign(content, "signature from safeftp", "timestamp:1 file:SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file+".minisig", sig, 0o600); err != nil {
		t.Fatal(err)
	}
	if out := run("-V", "-m", file, "-p", pubPath); !strings.Contains(out, "timestamp:1 file:SHA256SUMS") {
		t.Fatalf("trusted comment not printed: %s", out)
	}

	// (a2) the longest trusted comment we allow is accepted by the real tool.
	long := strings.Repeat("t", maxTrustedComment)
	sig, err = priv.Sign(content, strings.Repeat("u", maxUntrustedComment), long)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file+".minisig", sig, 0o600); err != nil {
		t.Fatal(err)
	}
	if out := run("-V", "-m", file, "-p", pubPath); !strings.Contains(out, long) {
		t.Fatalf("max-length trusted comment not verified: %.200s", out)
	}

	// (b) the real tool's signature verifies with ours.
	file2 := filepath.Join(dir, "other")
	if err := os.WriteFile(file2, []byte("payload\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("-S", "-s", secPath, "-m", file2, "-t", "real tc")
	realSig, err := os.ReadFile(file2 + ".minisig")
	if err != nil {
		t.Fatal(err)
	}
	tc, err := Verify(pub, []byte("payload\n"), realSig)
	if err != nil || tc != "real tc" {
		t.Fatalf("Verify real signature: %q %v", tc, err)
	}
}

// requireMinisignVersion logs `minisign -v` and requires >= 0.10 (prehashed
// signatures by default).
func requireMinisignVersion(t *testing.T, bin string) {
	t.Helper()
	out, err := exec.Command(bin, "-v").CombinedOutput()
	if err != nil {
		t.Fatalf("minisign -v: %v\n%s", err, out)
	}
	t.Logf("minisign -v: %s", strings.TrimSpace(string(out)))
	m := regexp.MustCompile(`(\d+)\.(\d+)`).FindStringSubmatch(string(out))
	if m == nil {
		t.Fatalf("cannot parse minisign version from %q", out)
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	if major == 0 && minor < 10 {
		t.Fatalf("minisign %s is too old: need >= 0.10", m[0])
	}
}
