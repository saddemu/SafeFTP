package server

import (
	"crypto/sha256"
	"strconv"
	"strings"
	"sync"

	"github.com/saddemu/safeftp/internal/resolve"
)

const (
	minisigSuffix = ".minisig"
	// sigCacheMax bounds the in-memory signature cache.
	sigCacheMax = 1024
	// sigUntrustedComment is the fixed untrusted comment.
	sigUntrustedComment = "signature from safeftp"
)

// sigKey identifies one signature: the sha256 of the signed SUMS body, plus
// the URL in the trusted comment (the same content in another directory is
// signed for that directory's URL).
type sigKey struct {
	sum [sha256.Size]byte
	url string
}

// sigCache is a bounded FIFO map of signature files.
type sigCache struct {
	mu    sync.Mutex
	max   int
	m     map[sigKey][]byte
	order []sigKey
}

func newSigCache(limit int) *sigCache { return &sigCache{max: limit, m: make(map[sigKey][]byte)} }

func (c *sigCache) get(k sigKey) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[k]
	return v, ok
}

func (c *sigCache) put(k sigKey, v []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.m[k]; ok {
		c.m[k] = v
		return
	}
	for len(c.order) >= c.max {
		delete(c.m, c.order[0])
		c.order = c.order[1:]
	}
	c.m[k] = v
	c.order = append(c.order, k)
}

func (c *sigCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

// sumsURL is the public URL of the directory's SHA256SUMS, built from the
// configured base URL (never from the Host header) and escaped segments.
func (s *server) sumsURL(t resolve.Target) string {
	return strings.TrimRight(s.cfg.BaseURL, "/") + sumsPrefix + strings.Join(escapedSegments(t), "/") + "/" + sumsName
}

// signSums returns the signature file for body, generating and caching it on
// first use. ok is false when the signature is impossible (the trusted
// comment would exceed the minisign limit).
func (s *server) signSums(t resolve.Target, body []byte) (sig []byte, ok bool) {
	u := s.sumsURL(t)
	k := sigKey{sum: sha256.Sum256(body), url: u}
	if v, hit := s.sigs.get(k); hit {
		return v, true
	}
	tc := "timestamp:" + strconv.FormatInt(s.now().Unix(), 10) + "\tfile:" + sumsName + "\turl:" + u
	sig, err := s.signKey.Sign(body, sigUntrustedComment, tc)
	if err != nil {
		return nil, false
	}
	s.sigs.put(k, sig)
	return sig, true
}
