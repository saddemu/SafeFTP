// Package minisign parses minisign keys and produces and verifies prehashed
// ("ED") signatures: Ed25519 over the BLAKE2b-512 digest of the message, in
// the file format of the minisign tool (0.11).
package minisign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// ErrEncryptedKey is returned for a password-protected secret key.
var ErrEncryptedKey = errors.New("minisign: secret key is encrypted (create it with minisign -G -W)")

const (
	untrustedPrefix = "untrusted comment: "
	trustedPrefix   = "trusted comment: "
	secretKeyLen    = 2 + 2 + 2 + 32 + 8 + 8 + 8 + 64 + 32

	// minisign.h sizes the fgets buffers COMMENTMAXBYTES (1024) and
	// TRUSTEDCOMMENTMAXBYTES (8192). Each buffer must also hold the line
	// prefix, the newline and the NUL terminator, so the text itself is capped
	// at limit - len(prefix) - 2 to be safe with the real minisign -V.
	maxUntrustedComment = 1024 - len(untrustedPrefix) - 2 // 1003
	maxTrustedComment   = 8192 - len(trustedPrefix) - 2   // 8173
)

// PublicKey is a minisign public key.
type PublicKey struct {
	ID  [8]byte
	Key ed25519.PublicKey
}

// PrivateKey is an unencrypted minisign secret key.
type PrivateKey struct {
	ID  [8]byte
	Key ed25519.PrivateKey
}

// String returns the base64 public key line.
func (p PublicKey) String() string {
	b := make([]byte, 0, 42)
	b = append(b, 'E', 'd')
	b = append(b, p.ID[:]...)
	b = append(b, p.Key...)
	return base64.StdEncoding.EncodeToString(b)
}

// ParsePublicKey accepts a bare base64 key or the contents of a .pub file.
func ParsePublicKey(s string) (PublicKey, error) {
	line := strings.TrimSpace(s)
	if strings.HasPrefix(line, untrustedPrefix) {
		parts := strings.Split(strings.ReplaceAll(line, "\r", ""), "\n")
		if len(parts) < 2 {
			return PublicKey{}, errors.New("minisign: public key file has no key line")
		}
		line = strings.TrimSpace(parts[1])
	}
	raw, err := base64.StdEncoding.DecodeString(line)
	if err != nil {
		return PublicKey{}, errors.New("minisign: public key is not valid base64")
	}
	if len(raw) != 2+8+ed25519.PublicKeySize || raw[0] != 'E' || raw[1] != 'd' {
		return PublicKey{}, errors.New("minisign: unsupported public key format")
	}
	var p PublicKey
	copy(p.ID[:], raw[2:10])
	p.Key = ed25519.PublicKey(append([]byte(nil), raw[10:]...))
	return p, nil
}

// String, GoString and LogValue redact the secret so that %v, %#v and slog
// never print the seed.
func (PrivateKey) String() string { return "minisign.PrivateKey{REDACTED}" }

// GoString implements fmt.GoStringer (%#v).
func (PrivateKey) GoString() string { return "minisign.PrivateKey{REDACTED}" }

// MarshalText keeps the secret out of JSON and other text encodings.
func (PrivateKey) MarshalText() ([]byte, error) { return []byte("REDACTED"), nil }

// LogValue implements slog.LogValuer.
func (PrivateKey) LogValue() slog.Value { return slog.StringValue("REDACTED") }

// ParsePrivateKeyFile parses an unencrypted minisign secret key file.
func ParsePrivateKeyFile(b []byte) (PrivateKey, error) {
	// Split aliases b (no copy of the secret is made); TrimSpace drops a CR.
	lines := bytes.Split(b, []byte("\n"))
	if len(lines) < 2 || !bytes.HasPrefix(lines[0], []byte(untrustedPrefix)) {
		return PrivateKey{}, errors.New("minisign: malformed secret key file")
	}
	line := bytes.TrimSpace(lines[1])
	raw := make([]byte, base64.StdEncoding.DecodedLen(len(line)))
	defer clear(raw)
	n, err := base64.StdEncoding.Decode(raw, line)
	if err != nil {
		return PrivateKey{}, errors.New("minisign: secret key is not valid base64")
	}
	raw = raw[:n]
	if len(raw) >= 4 && raw[0] == 'E' && raw[1] == 'd' && raw[2] == 'S' && raw[3] == 'c' {
		return PrivateKey{}, ErrEncryptedKey
	}
	if len(raw) != secretKeyLen || raw[0] != 'E' || raw[1] != 'd' || raw[4] != 'B' || raw[5] != '2' {
		return PrivateKey{}, errors.New("minisign: unsupported secret key format")
	}
	if raw[2] != 0 || raw[3] != 0 {
		return PrivateKey{}, ErrEncryptedKey
	}
	var k PrivateKey
	copy(k.ID[:], raw[54:62])
	sk := raw[62:126]
	sum := raw[126:]
	h, _ := blake2b.New256(nil)
	h.Write([]byte("Ed"))
	h.Write(k.ID[:])
	h.Write(sk)
	// minisign 0.12 `-G -W` memsets the key struct and never computes the
	// checksum, so an unencrypted key it generates carries 32 zero bytes there;
	// `-C -W` keeps the real BLAKE2b one. Accept either, nothing else. The
	// public-half check below is then the integrity check for zero-chk keys.
	var zeroSum [32]byte
	if subtle.ConstantTimeCompare(h.Sum(nil), sum) != 1 && subtle.ConstantTimeCompare(zeroSum[:], sum) != 1 {
		return PrivateKey{}, errors.New("minisign: secret key checksum mismatch")
	}
	k.Key = ed25519.PrivateKey(append([]byte(nil), sk...))
	if !bytes.Equal(ed25519.NewKeyFromSeed(k.Key.Seed()).Public().(ed25519.PublicKey), k.Key[32:]) {
		return PrivateKey{}, errors.New("minisign: secret key public half does not match its seed")
	}
	return k, nil
}

// Public returns the matching public key.
func (k PrivateKey) Public() PublicKey {
	return PublicKey{ID: k.ID, Key: append(ed25519.PublicKey(nil), k.Key[32:]...)}
}

func validComment(s string, limit int) bool {
	return len(s) <= limit && !strings.ContainsAny(s, "\r\n\x00")
}

func prehash(msg []byte) []byte {
	d := blake2b.Sum512(msg)
	return d[:]
}

// Sign returns a minisign signature file for msg.
func (k PrivateKey) Sign(msg []byte, untrustedComment, trustedComment string) ([]byte, error) {
	if !validComment(untrustedComment, maxUntrustedComment) || !validComment(trustedComment, maxTrustedComment) {
		return nil, errors.New("minisign: comment too long or contains CR, LF or NUL")
	}
	sig := ed25519.Sign(k.Key, prehash(msg))
	hdr := make([]byte, 0, 2+8+ed25519.SignatureSize)
	hdr = append(hdr, 'E', 'D')
	hdr = append(hdr, k.ID[:]...)
	hdr = append(hdr, sig...)
	global := ed25519.Sign(k.Key, append(append([]byte(nil), sig...), trustedComment...))
	var out strings.Builder
	out.WriteString(untrustedPrefix + untrustedComment + "\n")
	out.WriteString(base64.StdEncoding.EncodeToString(hdr) + "\n")
	out.WriteString(trustedPrefix + trustedComment + "\n")
	out.WriteString(base64.StdEncoding.EncodeToString(global) + "\n")
	return []byte(out.String()), nil
}

// Verify checks a prehashed signature file against msg and returns the
// verified trusted comment.
func Verify(pub PublicKey, msg, sigFile []byte) (string, error) {
	fail := func(why string) (string, error) { return "", fmt.Errorf("minisign: %s", why) }
	lines := strings.Split(strings.ReplaceAll(string(sigFile), "\r", ""), "\n")
	if len(lines) < 4 || !strings.HasPrefix(lines[0], untrustedPrefix) || !strings.HasPrefix(lines[2], trustedPrefix) {
		return fail("malformed signature file")
	}
	hdr, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[1]))
	if err != nil || len(hdr) != 2+8+ed25519.SignatureSize {
		return fail("malformed signature")
	}
	if hdr[0] != 'E' || hdr[1] != 'D' {
		return fail("signature is not prehashed (ED)")
	}
	if !bytes.Equal(hdr[2:10], pub.ID[:]) {
		return fail("signature was made with a different key")
	}
	global, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[3]))
	if err != nil || len(global) != ed25519.SignatureSize {
		return fail("malformed global signature")
	}
	if len(pub.Key) != ed25519.PublicKeySize {
		return fail("invalid public key")
	}
	sig := hdr[10:]
	if !ed25519.Verify(pub.Key, prehash(msg), sig) {
		return fail("signature verification failed")
	}
	tc := strings.TrimPrefix(lines[2], trustedPrefix)
	if !ed25519.Verify(pub.Key, append(append([]byte(nil), sig...), tc...), global) {
		return fail("trusted comment verification failed")
	}
	return tc, nil
}
