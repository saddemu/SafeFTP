package minisign

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// FuzzParsePublicKey (I-05): never panics; an accepted key round-trips
// through String.
func FuzzParsePublicKey(f *testing.F) {
	if pub, err := os.ReadFile("testdata/test.pub"); err == nil {
		f.Add(string(pub))
		f.Add(strings.TrimSpace(string(pub)))
	}
	f.Add("RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3")
	f.Add("untrusted comment: x\nRWQ=\n")
	f.Fuzz(func(t *testing.T, s string) {
		p, err := ParsePublicKey(s)
		if err != nil {
			return
		}
		q, err := ParsePublicKey(p.String())
		if err != nil || q.String() != p.String() {
			t.Fatalf("round trip of %q: %v", p.String(), err)
		}
	})
}

// FuzzParsePrivateKeyFile (I-05): never panics; an accepted key signs a
// message that verifies under its own public key.
func FuzzParsePrivateKeyFile(f *testing.F) {
	if sec, err := os.ReadFile("testdata/test.key"); err == nil {
		f.Add(sec)
		f.Add(bytes.ReplaceAll(sec, []byte("\n"), []byte("\r\n")))
	}
	f.Add([]byte("untrusted comment: x\nRWRTY0Iy\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		k, err := ParsePrivateKeyFile(b)
		if err != nil {
			return
		}
		sig, err := k.Sign([]byte("msg"), "u", "t")
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		if tc, err := Verify(k.Public(), []byte("msg"), sig); err != nil || tc != "t" {
			t.Fatalf("own signature: %q %v", tc, err)
		}
	})
}

// FuzzVerify (I-05): never panics; whatever verifies carries a single-line
// trusted comment and is bound to the message (one changed byte fails).
func FuzzVerify(f *testing.F) {
	pubFile, err := os.ReadFile("testdata/test.pub")
	if err != nil {
		f.Fatal(err)
	}
	pub, err := ParsePublicKey(string(pubFile))
	if err != nil {
		f.Fatal(err)
	}
	if sig, err := os.ReadFile("testdata/SHA256SUMS.minisig"); err == nil {
		f.Add([]byte(goldenMessage), sig)
		f.Add([]byte(goldenMessage+"x"), sig)
	}
	f.Add([]byte("m"), []byte("untrusted comment: x\nRWQ=\ntrusted comment: t\nAA==\n"))
	f.Fuzz(func(t *testing.T, msg, sig []byte) {
		tc, err := Verify(pub, msg, sig)
		if err != nil {
			return
		}
		if strings.ContainsAny(tc, "\r\n\x00") {
			t.Fatalf("trusted comment %q", tc)
		}
		other := append([]byte(nil), msg...)
		if len(other) == 0 {
			other = []byte{0}
		} else {
			other[0] ^= 1
		}
		if _, err := Verify(pub, other, sig); err == nil {
			t.Fatal("signature also verifies another message")
		}
	})
}
