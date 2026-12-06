package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"

	"github.com/saddemu/safeftp/internal/integrity"
)

// etagKeySize is the length of the download-ETag key.
const etagKeySize = integrity.ETagKeySize

// etagFor returns the first 22 base64url characters of
// HMAC-SHA-256(key, ino|size|mtime_ns), quoted. The input is a fixed 24-byte
// big-endian encoding (no ambiguity between fields). Keyed, the tag reveals
// nothing about the inode to a client that knows the size and the mtime
// (L-01); the device is left out so a remount keeps the tag.
func etagFor(key []byte, ino, size, mtimeNS uint64) string {
	var buf [24]byte
	binary.BigEndian.PutUint64(buf[0:], ino)
	binary.BigEndian.PutUint64(buf[8:], size)
	binary.BigEndian.PutUint64(buf[16:], mtimeNS)
	m := hmac.New(sha256.New, key)
	_, _ = m.Write(buf[:])
	return `"` + base64.RawURLEncoding.EncodeToString(m.Sum(nil))[:22] + `"`
}

// randomETagKey is the key of a server built without Options.ETagKey: the
// ETags are then stable only for the life of the process.
func randomETagKey() []byte {
	k := make([]byte, etagKeySize)
	_, _ = rand.Read(k) // crypto/rand.Read never fails (Go 1.24+)
	return k
}
