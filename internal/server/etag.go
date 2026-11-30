package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
)

// etagFor hashes a fixed 32-byte big-endian encoding (no ambiguity between
// fields) and returns the first 22 base64url characters, quoted.
func etagFor(dev, ino, size, mtimeNS uint64) string {
	var buf [32]byte
	binary.BigEndian.PutUint64(buf[0:], dev)
	binary.BigEndian.PutUint64(buf[8:], ino)
	binary.BigEndian.PutUint64(buf[16:], size)
	binary.BigEndian.PutUint64(buf[24:], mtimeNS)
	sum := sha256.Sum256(buf[:])
	return `"` + base64.RawURLEncoding.EncodeToString(sum[:])[:22] + `"`
}
