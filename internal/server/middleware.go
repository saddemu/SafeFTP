package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strconv"
	"time"

	"github.com/saddemu/safeftp/internal/resolve"
)

const (
	// maxLogPath bounds the escaped path in log records.
	maxLogPath = 512
	// maxLogPage bounds the logged page parameter.
	maxLogPage = 16
	// maxLogMethod bounds the logged method (405 lines carry arbitrary tokens).
	maxLogMethod = 32
)

// securityHeaderValues are sent verbatim on every response.
var securityHeaderValues = [...][2]string{
	{"Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'"},
	{"X-Content-Type-Options", "nosniff"},
	{"Referrer-Policy", "no-referrer"},
	{"Permissions-Policy", "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=(), interest-cohort=(), clipboard-read=(), clipboard-write=(self)"},
	{"Cross-Origin-Opener-Policy", "same-origin"},
	{"Cross-Origin-Resource-Policy", "same-origin"},
}

const hstsHeaderValue = "max-age=63072000; includeSubDomains"

// reqState is per-request data shared by the middleware and handlers. It
// is only touched from the request goroutine (never inside TimeoutHandler).
type reqState struct {
	ip    netip.Addr // client address, for the access log
	key   netip.Addr // limiter key: unmapped, IPv6 aggregated to /64
	lw    *logWriter
	debug bool // log the access record at debug level (healthz)
}

type stateKey struct{}

func stateFrom(r *http.Request) *reqState {
	if st, ok := r.Context().Value(stateKey{}).(*reqState); ok {
		return st
	}
	return &reqState{} // unreachable behind accessLog; keeps handlers total
}

// limiterKey is the bucket key for both limiters: a 4in6 address counts as
// its IPv4 form, and IPv6 clients are aggregated per /64 since one host
// usually owns a whole /64.
func limiterKey(ip netip.Addr) netip.Addr {
	k := ip.Unmap()
	if k.Is6() {
		k = netip.PrefixFrom(k, 64).Masked().Addr()
	}
	return k
}

// retryAfter formats d as whole seconds, rounded up, at least 1.
func retryAfter(d time.Duration) string {
	secs := max(int64(1), int64((d+time.Second-1)/time.Second))
	return strconv.FormatInt(secs, 10)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// accessLog wraps the writer, resolves the client IP and emits one
// "request" record per request, also when a panic unwinds through it.
func (s *server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ip := s.clientIP(r)
		lw := &logWriter{ResponseWriter: w}
		st := &reqState{ip: ip, key: limiterKey(ip), lw: lw}
		r = r.WithContext(context.WithValue(r.Context(), stateKey{}, st))
		defer func() {
			path, _ := resolve.RequestPath(r) // "" when the target is not a valid encoding
			logIP := ip
			if s.cfg.Log.AnonymizeIP {
				logIP = AnonymizeIP(ip)
			}
			ipText := ""
			if logIP.IsValid() {
				logIP = logIP.Unmap()
				ipText = logIP.String()
			}
			attrs := make([]slog.Attr, 0, 9)
			attrs = append(attrs,
				slog.String("method", truncate(r.Method, maxLogMethod)),
				slog.String("path", truncate(path, maxLogPath)),
				slog.Int("status", lw.statusOrOK()),
				slog.Int64("bytes", lw.bytes),
				slog.Int64("dur_ms", time.Since(start).Milliseconds()),
				slog.String("ip", ipText),
				slog.Bool("range", r.Header.Get("Range") != ""),
			)
			if vals := pageValues(r.URL.RawQuery); len(vals) > 0 {
				attrs = append(attrs, slog.String("page", truncate(vals[0], maxLogPage)))
			}
			level := slog.LevelInfo
			if st.debug {
				level = slog.LevelDebug
			}
			s.log.LogAttrs(r.Context(), level, "request", attrs...)
		}()
		next.ServeHTTP(lw, r)
	})
}

// recoverPanic turns a panic into the generic 500 page. When the response
// has already started, the connection is aborted instead, so the client
// cannot mistake a truncated body for a complete one.
func (s *server) recoverPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			v := recover()
			if v == nil {
				return
			}
			if v == http.ErrAbortHandler { //nolint:errorlint // net/http compares the sentinel by identity
				panic(v)
			}
			s.log.LogAttrs(r.Context(), slog.LevelError, "panic",
				slog.String("panic", fmt.Sprint(v)),
				slog.String("stack", string(debug.Stack())))
			if stateFrom(r).lw.wroteHeader {
				panic(http.ErrAbortHandler)
			}
			s.writeError(w, r, http.StatusInternalServerError)
		}()
		next.ServeHTTP(w, r)
	})
}

// securityHeaders sets the fixed headers before any handler runs, so they
// cover every status, downloads included.
func (s *server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.setSecurityHeaders(w.Header())
		next.ServeHTTP(w, r)
	})
}

func (s *server) setSecurityHeaders(h http.Header) {
	for _, kv := range securityHeaderValues {
		h.Set(kv[0], kv[1])
	}
	if s.cfg.HSTS {
		h.Set("Strict-Transport-Security", hstsHeaderValue)
	}
}

// methodFilter allows only GET and HEAD without a request body. A
// refused body also ends the connection: the body is never read, and with
// Content-Length plus Transfer-Encoding (a smuggling pattern; net/http
// keeps only the latter) RFC 9112 6.1 requires closing after the response.
func (s *server) methodFilter(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hasBody := r.ContentLength != 0 || len(r.TransferEncoding) > 0
		if (r.Method != http.MethodGet && r.Method != http.MethodHead) || hasBody {
			closeConn := ""
			if hasBody {
				closeConn = "close"
			}
			s.writeError(w, r, http.StatusMethodNotAllowed, "Allow", "GET, HEAD", "Connection", closeConn)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// allowHTML consumes one HTML token for the client. On refusal it writes
// the 429 page and returns false.
func (s *server) allowHTML(w http.ResponseWriter, r *http.Request) bool {
	ok, wait := s.html.Allow(stateFrom(r).key)
	if !ok {
		s.writeError(w, r, http.StatusTooManyRequests, "Retry-After", retryAfter(wait))
	}
	return ok
}

// withTimeout bounds an HTML handler. On timeout the client gets the
// generic 503 page; the outer writer already carries the security headers.
func (s *server) withTimeout(h http.Handler) http.Handler {
	th := http.TimeoutHandler(h, s.cfg.Limits.HandlerTimeout, string(s.pages[http.StatusServiceUnavailable]))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Used for the 503 body; a completed handler's own headers replace it.
		w.Header().Set("Content-Type", htmlType)
		w.Header().Set("Cache-Control", "no-store")
		th.ServeHTTP(w, r)
	})
}
