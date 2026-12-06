package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/saddemu/safeftp/internal/minisign"
)

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

const minRescanInterval = 30 * time.Second

// Validate runs the pure checks and returns one error per problem, joined.
// Messages identify sources by name and never include filesystem paths.
//
// Validate does not normalise base_url: only Parse does. A Config built by hand
// must therefore carry an already-normalised origin (lower-case scheme and host,
// no path, no default port).
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	if c.SiteName == "" {
		add("site_name is required")
	}
	if err := validateBaseURL(c.BaseURL, c.AllowInsecureBaseURL); err != nil {
		errs = append(errs, err)
	}
	if _, port, err := net.SplitHostPort(c.Listen); err != nil {
		add("invalid listen address")
	} else if _, ok := parsePort(port); !ok {
		add("invalid listen address: port must be 1-65535")
	}
	switch c.Language {
	case "auto", "en", "it":
	default:
		add("invalid language %q (want auto, en or it)", c.Language)
	}
	// LoadLocation("") silently means UTC; an explicit empty value is a mistake.
	if _, err := time.LoadLocation(c.Timezone); err != nil || c.Timezone == "" {
		add("invalid timezone %q", c.Timezone)
	}
	if c.RescanInterval < minRescanInterval {
		add("rescan_interval must be ≥ 30s")
	}
	if c.PageSize < 1 || c.PageSize > 5000 {
		add("page_size must be between 1 and 5000")
	}
	if !filepath.IsAbs(c.CacheDir) {
		add("cache_dir must be absolute")
	}
	for _, p := range c.HiddenPatterns {
		if _, err := path.Match(p, ""); err != nil {
			add("invalid hidden pattern %q", p)
		}
	}
	for _, cidr := range c.TrustedProxies {
		if _, err := ParseTrustedProxy(cidr); err != nil {
			add("invalid trusted_proxies entry %q", cidr)
		}
	}

	if c.Signing.PublicKey != "" {
		if _, err := minisign.ParsePublicKey(c.Signing.PublicKey); err != nil {
			add("signing.public_key is not a valid minisign public key")
		}
	}

	errs = append(errs, c.validateSections()...)

	for _, l := range []struct {
		name string
		ok   bool
	}{
		{"downloads_per_ip", c.Limits.DownloadsPerIP > 0},
		{"downloads_total", c.Limits.DownloadsTotal > 0},
		{"html_rps", c.Limits.HTMLRPS > 0},
		{"html_burst", c.Limits.HTMLBurst > 0},
		{"max_ranges", c.Limits.MaxRanges > 0},
		{"handler_timeout", c.Limits.HandlerTimeout > 0},
		{"workers", c.Hash.Workers > 0},
		{"max_mb_per_s", c.Hash.MaxMBPerS > 0},
		{"busy_mb_per_s", c.Hash.BusyMBPerS > 0},
	} {
		if !l.ok {
			add("%s must be greater than 0", l.name)
		}
	}
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		add("invalid log level %q (want debug, info, warn or error)", c.Log.Level)
	}
	return errors.Join(errs...)
}

func (c *Config) validateSections() []error {
	var errs []error
	if len(c.Sections) == 0 {
		return []error{errors.New("at least one section is required")}
	}
	seen := make(map[string]bool, len(c.Sections))
	for _, s := range c.Sections {
		switch {
		case !nameRE.MatchString(s.Name):
			errs = append(errs, fmt.Errorf("invalid section name %q", s.Name))
		case seen[s.Name]:
			errs = append(errs, fmt.Errorf("duplicate section %q", s.Name))
		}
		seen[s.Name] = true
		if len(s.Sources) == 0 {
			errs = append(errs, fmt.Errorf("section %q has no sources", s.Name))
		}
		seenSrc := make(map[string]bool, len(s.Sources))
		for _, src := range s.Sources {
			switch {
			case !nameRE.MatchString(src.Name):
				errs = append(errs, fmt.Errorf("invalid source name %q in section %q", src.Name, s.Name))
			case seenSrc[src.Name]:
				errs = append(errs, fmt.Errorf("duplicate source %q in section %q", src.Name, s.Name))
			}
			seenSrc[src.Name] = true
			if !filepath.IsAbs(src.Path) {
				errs = append(errs, fmt.Errorf("path of source %q in section %q must be absolute", src.Name, s.Name))
			}
		}
	}
	return errs
}

func validateBaseURL(raw string, allowInsecure bool) error {
	if raw == "" {
		return errors.New("base_url is required")
	}
	if strings.ContainsAny(raw, "?#") {
		return errors.New("base_url must be an origin: scheme and host only, no path, query, fragment or credentials")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("base_url is not a valid URL")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !allowInsecure) {
		return errors.New("base_url must be https (http needs allow_insecure_base_url)")
	}
	if !validOriginHost(u) {
		return errors.New("base_url must be an origin: scheme and host only, no path, query, fragment or credentials")
	}
	if u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil || u.Opaque != "" {
		return errors.New("base_url must be an origin: scheme and host only, no path, query, fragment or credentials")
	}
	return nil
}

// parsePort reads a TCP port: decimal, 1-65535. It is the one port parser
// for listen, base_url canonicalisation and origin validation.
func parsePort(s string) (int, bool) {
	n, err := strconv.Atoi(s)
	return n, err == nil && n >= 1 && n <= 65535
}

// validOriginHost rejects non-ASCII or percent-encoded hosts (operators must
// use the punycode form) and ports outside 1-65535.
func validOriginHost(u *url.URL) bool {
	for i := 0; i < len(u.Host); i++ {
		if b := u.Host[i]; b >= 0x80 || b == '%' {
			return false
		}
	}
	if p := u.Port(); p != "" {
		if _, ok := parsePort(p); !ok {
			return false
		}
	}
	return true
}

// ParseTrustedProxy parses one trusted_proxies entry: a CIDR or a single IP.
// Zoned addresses are rejected (a zone would be dropped and the address
// trusted on every interface). 4in6 forms are unmapped (a /96 or longer
// prefix becomes IPv4) and the result is masked.
func ParseTrustedProxy(s string) (netip.Prefix, error) {
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if a.Zone() != "" {
			return netip.Prefix{}, errors.New("zoned address")
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a, bits := p.Addr(), p.Bits()
	if a.Is4In6() {
		if bits < 96 {
			return netip.Prefix{}, errors.New("4in6 prefix too short")
		}
		a, bits = a.Unmap(), bits-96
	}
	return netip.PrefixFrom(a, bits).Masked(), nil
}
