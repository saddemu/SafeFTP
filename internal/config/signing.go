package config

import (
	"errors"
	"io"
	"os"
	"runtime"

	"github.com/saddemu/safeftp/internal/minisign"
)

// maxKeyFileBytes bounds the secret key read; a real key file is ~200 bytes.
const maxKeyFileBytes = 64 << 10

// SigningKey is the result of CheckSigning.
type SigningKey struct {
	Private *minisign.PrivateKey // nil when only public_key is configured
	Public  minisign.PublicKey
	Derived bool // Public was derived from key_file (public_key unset)
	// Warnings are non-fatal findings, without paths or key bytes.
	Warnings []string
}

// CheckSigning performs the I/O part of the signing validation: it reads and
// parses signing.key_file and cross-checks signing.public_key. Like
// CheckCacheDir it is called from serve (Validate stays pure, and only parses
// signing.public_key). It returns nil when signing is not configured. Errors
// name the field and never include key bytes or the path.
func CheckSigning(c *Config) (*SigningKey, error) {
	var pub *minisign.PublicKey
	if c.Signing.PublicKey != "" {
		p, err := minisign.ParsePublicKey(c.Signing.PublicKey)
		if err != nil {
			return nil, errors.New("signing.public_key is not a valid minisign public key")
		}
		pub = &p
	}
	if c.Signing.KeyFile == "" {
		if pub == nil {
			return nil, nil
		}
		return &SigningKey{Public: *pub, Warnings: []string{
			"signing.public_key is set without signing.key_file: the server serves no SHA256SUMS.minisig",
		}}, nil
	}
	b, mode, err := readKeyFile(c.Signing.KeyFile)
	defer clear(b)
	if err != nil {
		return nil, errors.New("signing.key_file does not exist or is not readable")
	}
	priv, err := minisign.ParsePrivateKeyFile(b)
	if err != nil {
		if errors.Is(err, minisign.ErrEncryptedKey) {
			return nil, errors.New("signing.key_file is encrypted: create an unencrypted key with minisign -G -W")
		}
		return nil, errors.New("signing.key_file is not a valid unencrypted minisign secret key")
	}
	derived := priv.Public()
	if pub != nil && (pub.ID != derived.ID || pub.String() != derived.String()) {
		return nil, errors.New("signing.public_key does not match signing.key_file")
	}
	k := &SigningKey{Private: &priv, Public: derived, Derived: pub == nil}
	if runtime.GOOS != "windows" && mode&0o077 != 0 {
		k.Warnings = append(k.Warnings, "signing.key_file is readable by group or others; chmod 0400")
	}
	return k, nil
}

func readKeyFile(path string) ([]byte, os.FileMode, error) {
	f, err := os.Open(path) //nolint:gosec // path comes from the operator's config
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	b, err := readKey(f, maxKeyFileBytes)
	if err != nil {
		return nil, 0, err
	}
	return b, fi.Mode().Perm(), nil
}

// readKey reads all of r, at most limit bytes; a longer input is an error and
// the partial buffer is cleared.
func readKey(r io.Reader, limit int) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		clear(b)
		return nil, err
	}
	if len(b) > limit {
		clear(b)
		return nil, errors.New("too large")
	}
	return b, nil
}
