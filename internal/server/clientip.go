package server

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
)

// maxXFFHops bounds how many X-Forwarded-For entries are walked from the
// right. The total header size is already bounded by MaxHeaderBytes.
const maxXFFHops = 32

// ClientIPFunc returns the client address of r. It returns the zero
// netip.Addr when r.RemoteAddr cannot be parsed; callers bucket that as one
// shared key.
type ClientIPFunc func(r *http.Request) netip.Addr

// NewClientIP returns a ClientIPFunc that honours X-Forwarded-For only when
// the TCP peer lies in trusted. The header is walked right to left and the
// first address outside trusted wins; entries further left are never parsed.
// A malformed or zoned entry on the walked path, more than 32 hops or an
// all-trusted list yields the peer itself. No other header is
// ever read.
func NewClientIP(trusted []netip.Prefix) ClientIPFunc {
	trusted = append([]netip.Prefix(nil), trusted...)
	isTrusted := func(a netip.Addr) bool {
		for _, p := range trusted {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	return func(r *http.Request) netip.Addr {
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			return netip.Addr{}
		}
		peer := ap.Addr().Unmap().WithZone("")
		if !isTrusted(peer) {
			return peer
		}
		values := r.Header.Values("X-Forwarded-For")
		if len(values) == 0 {
			return peer
		}
		rest := strings.Join(values, ",")
		for range maxXFFHops {
			var entry string
			i := strings.LastIndexByte(rest, ',')
			if i >= 0 {
				entry, rest = rest[i+1:], rest[:i]
			} else {
				entry = rest
			}
			a, ok := parseXFFEntry(strings.TrimSpace(entry))
			if !ok {
				return peer
			}
			if !isTrusted(a) {
				return a
			}
			if i < 0 {
				return peer
			}
		}
		return peer
	}
}

func parseXFFEntry(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return netip.Addr{}, false
		}
		a = ap.Addr()
	}
	if a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// ParsePrefixes converts trusted_proxies entries (CIDRs or single IPs) into
// masked prefixes. 4in6 forms are unmapped. Errors name the entry index only.
func ParsePrefixes(cidrs []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(cidrs))
	for i, s := range cidrs {
		p, err := parsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted_proxies entry %d", i)
		}
		out = append(out, p)
	}
	return out, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, err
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
			return netip.Prefix{}, fmt.Errorf("4in6 prefix too short")
		}
		a, bits = a.Unmap(), bits-96
	}
	return netip.PrefixFrom(a, bits).Masked(), nil
}

// AnonymizeIP zeroes the host bits of a: IPv4 keeps /24, IPv6 keeps /48.
// The zero Addr is returned unchanged.
func AnonymizeIP(a netip.Addr) netip.Addr {
	if !a.IsValid() {
		return a
	}
	a = a.Unmap()
	bits := 48
	if a.Is4() {
		bits = 24
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return netip.Addr{}
	}
	return p.Addr()
}
