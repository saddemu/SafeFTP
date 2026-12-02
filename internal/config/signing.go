package config

import (
	"errors"
	"os"

	"github.com/saddemu/safeftp/internal/minisign"
)

// maxKeyFileBytes bounds the secret key read; a real key file is ~200 bytes.
const maxKeyFileBytes = 64 << 10

// SigningKey is the result of CheckSigning.
type SigningKey struct {
	Private *minisign.PrivateKey // nil when only public_key is configured
	Public  minisign.PublicKey
	Derived bool // Public was derived from key_file (public_key unset)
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
		return &SigningKey{Public: *pub}, nil
	}
	b, err := readKeyFile(c.Signing.KeyFile)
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
	return &SigningKey{Private: &priv, Public: derived, Derived: pub == nil}, nil
}

func readKeyFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // path comes from the operator's config
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b := make([]byte, maxKeyFileBytes+1)
	n, err := f.Read(b)
	if err != nil && n == 0 {
		return nil, err
	}
	if n > maxKeyFileBytes {
		clear(b)
		return nil, errors.New("too large")
	}
	return b[:n], nil
}
