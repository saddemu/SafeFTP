package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"

	"github.com/saddemu/safeftp/internal/i18n"
	"github.com/saddemu/safeftp/internal/web"
)

// langs are the languages with pre-rendered pages.
var langs = []i18n.Lang{i18n.En, i18n.It}

// lang picks the language of one response from the configured policy and
// the request's Accept-Language. It reads only request headers.
func (s *server) lang(r *http.Request) i18n.Lang {
	return i18n.Negotiate(s.cfg.Language, r.Header.Get("Accept-Language"))
}

// vary marks an HTML response as dependent on Accept-Language. A fixed
// language does not vary.
func (s *server) vary(h http.Header) {
	if s.cfg.Language == "auto" {
		h.Add("Vary", "Accept-Language")
	}
}

// chromeFor is the page frame for lang; the caller fills Title, Sections
// and Active.
func (s *server) chromeFor(lang i18n.Lang) web.Chrome {
	return web.Chrome{
		SiteName: s.cfg.SiteName,
		L:        i18n.For(lang),
		Loc:      s.loc,
		TZ:       s.cfg.Timezone,
		PubKey:   s.cfg.Signing.PublicKey,
	}
}

// computeRenderKey digests every input, other than the directory itself
// and the language, that changes a rendered page.
func computeRenderKey(version string, siteName string, sections []string, baseURL, timezone, assetsDigest, pubKey string, integrity bool) string {
	h := sha256.New()
	put := func(v string) {
		_, _ = h.Write([]byte(v))
		_, _ = h.Write([]byte{0})
	}
	put(version)
	put(siteName)
	for _, sec := range sections {
		put(sec)
	}
	put(baseURL)
	put(timezone)
	put(assetsDigest)
	put(pubKey)
	if integrity {
		put("integrity")
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}
