package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"runtime"

	"github.com/saddemu/safeftp/internal/i18n"
)

// workRetryAfter is the Retry-After (seconds) of the 503 sent when no work
// slot frees up before the handler deadline.
const workRetryAfter = "5"

// workSlotsFor is the global bound on concurrent listing, search and
// SHA256SUMS work: max(8, 4 x GOMAXPROCS). The per-address token bucket
// bounds how often one client starts such work; this bounds how much runs
// at once, so memory is the slot count times the per-request peak (M-02).
func workSlotsFor(procs int) int { return max(8, 4*procs) }

func newWorkSlots() chan struct{} { return make(chan struct{}, workSlotsFor(runtime.GOMAXPROCS(0))) }

// acquireWork takes a work slot, waiting at most until ctx ends (the
// handler deadline). On failure it writes the 503 and returns false; on
// success the caller must call release.
func (s *server) acquireWork(ctx context.Context, w http.ResponseWriter, r *http.Request, lang i18n.Lang) (release func(), ok bool) {
	select {
	case s.work <- struct{}{}:
		return func() { <-s.work }, true
	default:
	}
	select {
	case s.work <- struct{}{}:
		return func() { <-s.work }, true
	case <-ctx.Done():
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		s.log.LogAttrs(r.Context(), slog.LevelWarn, "busy: no work slot before the deadline")
	} else {
		s.log.LogAttrs(r.Context(), slog.LevelDebug, "busy: canceled while waiting for a work slot")
	}
	s.writeErrorLang(w, r, lang, http.StatusServiceUnavailable, "Retry-After", workRetryAfter)
	return nil, false
}
