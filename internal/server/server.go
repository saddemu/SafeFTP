package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/saddemu/safeftp/internal/minisign"

	"github.com/saddemu/safeftp/internal/config"
	"github.com/saddemu/safeftp/internal/i18n"
	"github.com/saddemu/safeftp/internal/integrity"
	"github.com/saddemu/safeftp/internal/listing"
	"github.com/saddemu/safeftp/internal/resolve"
	"github.com/saddemu/safeftp/internal/search"
	"github.com/saddemu/safeftp/internal/web"
)

// healthzPath is the liveness endpoint; it is exempt from the rate limit.
const healthzPath = "/-/healthz"

// Options configures New.
type Options struct {
	Config   *config.Config
	Resolver *resolve.Resolver
	Logger   *slog.Logger // nil means slog.Default()
	Version  string       // build version, feeds listing ETag
	Assets   *web.Assets  // built front-end files; required

	// Search returns the current search index; ok is false until the first
	// scan completes. A nil Search means search is never ready.
	Search func() (*search.Index, bool)

	// Cache and Hasher enable the integrity features (SHA256SUMS,
	// Repr-Digest, hiding unreadable files). Cache enables the first two,
	// Hasher the third; nil means the M4 behaviour.
	Cache  *integrity.Cache
	Hasher *integrity.Hasher

	// Downloads is the download limiter; nil means one is built from the
	// configuration. The caller passes its own to read Active (the hasher's
	// busy signal).
	Downloads *DownloadLimiter

	// SigningKey, when set (and Cache is set), enables
	// /-/sums/.../SHA256SUMS.minisig.
	SigningKey *minisign.PrivateKey

	// ETagKey keys the download ETags (32 bytes, integrity.LoadETagKey). nil
	// means a random key per instance: ETags then change on every restart.
	ETagKey []byte
}

type server struct {
	cfg       *config.Config
	res       *resolve.Resolver
	log       *slog.Logger
	version   string
	render    *web.Renderer
	assets    *web.Assets
	loc       *time.Location
	renderKey string                            // render inputs other than directory and language
	pages     map[i18n.Lang]map[int]genericPage // generic error pages, rendered once per language
	clientIP  ClientIPFunc
	html      *RateLimiter
	dl        *DownloadLimiter
	cache     *integrity.Cache  // nil: no SHA256SUMS, no Repr-Digest
	hasher    *integrity.Hasher // nil: no unreadable-file filtering
	sumsPages map[i18n.Lang]genericPage
	work      chan struct{} // global listing/search/sums slots (M-02)

	signKey *minisign.PrivateKey // nil: no .minisig route
	etagKey []byte               // download ETag key, never logged
	sigs    *sigCache
	now     func() time.Time

	// search is never nil: newServer substitutes a "not ready" func.
	search func() (*search.Index, bool)

	// list is listing.List; tests replace it to inject failures.
	list func(ctx context.Context, res *resolve.Resolver, t resolve.Target, page, pageSize int, salt string) (listing.Page, error)
	// marshalJSON is json.Marshal for the search API; tests replace it to reach the 500 path.
	marshalJSON func(v any) ([]byte, error)
	// buildSums is integrity.BuildSums; tests replace it to inject a slow tree.
	buildSums func(ctx context.Context, res *resolve.Resolver, c *integrity.Cache, h *integrity.Hasher, section, source string, rel []string) (integrity.SumsResult, error)

	// testRoutes holds test-only handlers for exact /-/ paths; nil in
	// production.
	testRoutes map[string]http.HandlerFunc
}

// New builds the hardened SafeFTP handler: access log, panic recovery,
// security headers, method filter and the dispatcher.
func New(o Options) (http.Handler, error) {
	s, err := newServer(o)
	if err != nil {
		return nil, err
	}
	return s.handler(), nil
}

func newServer(o Options) (*server, error) {
	if o.Config == nil || o.Resolver == nil {
		return nil, errors.New("server: Config and Resolver are required")
	}
	if o.Assets == nil {
		return nil, errors.New("server: Assets are required")
	}
	etagKey := o.ETagKey
	switch {
	case etagKey == nil:
		etagKey = randomETagKey()
	case len(etagKey) != etagKeySize:
		return nil, fmt.Errorf("server: ETag key must be %d bytes", etagKeySize)
	}
	trusted, err := ParsePrefixes(o.Config.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	rd, err := web.NewRenderer(o.Assets)
	if err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	loc, err := time.LoadLocation(o.Config.Timezone)
	if err != nil {
		return nil, fmt.Errorf("server: timezone: %w", err)
	}
	logger := o.Logger
	if logger == nil {
		logger = slog.Default()
	}
	searchFn := o.Search
	if searchFn == nil {
		searchFn = func() (*search.Index, bool) { return nil, false }
	}
	s := &server{
		search:   searchFn,
		cfg:      o.Config,
		res:      o.Resolver,
		log:      logger,
		version:  o.Version,
		render:   rd,
		loc:      loc,
		assets:   o.Assets,
		clientIP: NewClientIP(trusted),
		html:     NewRateLimiter(o.Config.Limits.HTMLRPS, o.Config.Limits.HTMLBurst),
		dl:       o.Downloads,
		cache:    o.Cache,
		hasher:   o.Hasher,
		now:      time.Now,
		sigs:     newSigCache(sigCacheMax),
		work:     newWorkSlots(),
		etagKey:  etagKey,
	}
	if o.Cache != nil {
		s.signKey = o.SigningKey
	}
	if s.dl == nil {
		s.dl = NewDownloadLimiter(o.Config.Limits.DownloadsPerIP, o.Config.Limits.DownloadsTotal)
	}
	s.buildSums = integrity.BuildSums
	s.marshalJSON = json.Marshal
	s.list = func(ctx context.Context, res *resolve.Resolver, t resolve.Target, page, pageSize int, salt string) (listing.Page, error) {
		var skip func(section, source, rel string) bool
		if s.hasher != nil {
			skip = func(section, source, rel string) bool { return s.hasher.Unreadable(section + "/" + source + "/" + rel) }
		}
		return listing.List(ctx, res, t, page, pageSize, salt, skip)
	}
	s.renderKey = computeRenderKey(o.Version, o.Config.SiteName, o.Resolver.Sections(),
		o.Config.BaseURL, o.Config.Timezone, o.Assets.Digest(), o.Config.Signing.PublicKey, o.Cache != nil)
	s.pages = make(map[i18n.Lang]map[int]genericPage, len(langs))
	for _, l := range langs {
		if s.pages[l], err = renderErrorPages(rd, s.chromeFor(l)); err != nil {
			return nil, fmt.Errorf("server: %w", err)
		}
		if s.sumsPages == nil {
			s.sumsPages = make(map[i18n.Lang]genericPage, len(langs))
		}
		if s.sumsPages[l], err = renderSumsPage(rd, s.chromeFor(l)); err != nil {
			return nil, fmt.Errorf("server: %w", err)
		}
	}
	return s, nil
}

// handler assembles the middleware chain. The access log is outermost so
// it records the final status, including recovered panics.
func (s *server) handler() http.Handler {
	return s.accessLog(s.recoverPanic(s.securityHeaders(s.methodFilter(http.HandlerFunc(s.dispatch)))))
}

// NewHTTPServer returns an http.Server with the SafeFTP timeouts. There is
// deliberately no WriteTimeout: large downloads are bounded by the slot
// limits, not by time. Server errors go to slog.Default at warn level.
func NewHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16384,
		// "OPTIONS *" must reach the method filter (405 with security
		// headers) instead of net/http's built-in 200.
		DisableGeneralOptionsHandler: true,
		ErrorLog:                     slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn),
	}
}

// dispatch routes a request that passed the method filter (rules 2-4).
func (s *server) dispatch(w http.ResponseWriter, r *http.Request) {
	raw, err := resolve.RequestPath(r)
	if err != nil {
		s.treeNotFound(w, r, "", err)
		return
	}
	if raw == healthzPath {
		stateFrom(r).debug = true
		s.healthz(w, r)
		return
	}
	switch raw {
	case searchPath:
		s.searchRoute(w, r, false)
		return
	case searchAPIPath:
		s.searchRoute(w, r, true)
		return
	}
	if h, ok := s.testRoutes[raw]; ok {
		h(w, r)
		return
	}
	if strings.HasPrefix(raw, staticPrefix) {
		s.static(w, r, raw)
		return
	}
	if s.sumsEnabled() && strings.HasPrefix(raw, sumsPrefix) {
		s.sums(w, r, raw)
		return
	}
	if strings.HasPrefix(raw, "/-/") {
		s.treeNotFound(w, r, raw, nil)
		return
	}
	s.tree(w, r, raw)
}

func (s *server) healthz(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Length", "3")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte("ok\n"))
	}
}
