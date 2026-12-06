package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/saddemu/safeftp/internal/config"
	"github.com/saddemu/safeftp/internal/errkind"
	"github.com/saddemu/safeftp/internal/integrity"
	"github.com/saddemu/safeftp/internal/minisign"
	"github.com/saddemu/safeftp/internal/resolve"
	"github.com/saddemu/safeftp/internal/scanner"
	"github.com/saddemu/safeftp/internal/server"
	"github.com/saddemu/safeftp/internal/web"
	webdist "github.com/saddemu/safeftp/web"
)

const (
	defaultConfigPath = "/etc/safeftp/config.yaml"
	hasherStopGrace   = 10 * time.Second

	// bytesPerMB converts hash.max_mb_per_s and hash.busy_mb_per_s: 1 MB is
	// 1,000,000 bytes (decimal, like disk and network rates), not 1 MiB.
	bytesPerMB = 1_000_000
)

// shutdownGrace bounds both the HTTP drain and the wait for the scanner. It
// is a variable only so tests can shorten it.
var shutdownGrace = 30 * time.Second

// Test-only seams; both are unset in production.
var (
	listenOverride string
	listenHook     func(net.Addr)
)

func parseLevel(s string) slog.Level {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// serveLockedMsg is what serve says: the holder is another server or a
// running `verify -update`.
const serveLockedMsg = "cache in use (another server or verify -update); stop it first"

const cacheLockedMsg = "cache in use by a running server; stop it first"

// runServe loads the configuration and serves until ctx is cancelled.
func runServe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	_ = stdout
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", defaultConfigPath, "path to the configuration file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fail := func(err error) int {
		_, _ = fmt.Fprintf(stderr, "safeftp: %v\n", err)
		return 1
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return fail(err)
	}
	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: parseLevel(cfg.Log.Level)}))
	warnings, err := config.CheckFilesystem(cfg)
	if err != nil {
		return fail(err)
	}
	for _, w := range warnings {
		logger.Warn(w)
	}
	if err := config.CheckCacheDir(cfg); err != nil {
		return fail(err)
	}
	// Held for the whole run: verify -update takes the same lock and refuses
	// while a server is up. Registered first, so released last.
	unlock, err := integrity.LockCacheDir(cfg.CacheDir)
	if err != nil {
		if errors.Is(err, integrity.ErrCacheLocked) {
			return fail(errors.New(serveLockedMsg))
		}
		return fail(err)
	}
	defer unlock()
	integrity.HousekeepCacheDir(cfg.CacheDir, time.Now(), logger)
	signing, err := config.CheckSigning(cfg)
	if err != nil {
		return fail(err)
	}
	if signing != nil {
		for _, w := range signing.Warnings {
			logger.Warn(w)
		}
	}
	var signKey *minisign.PrivateKey
	if signing != nil {
		signKey = signing.Private
		if signing.Derived {
			logger.Info("derived signing.public_key", "public_key", signing.Public.String())
		}
	}
	res, err := resolve.New(cfg.Sections, resolve.Options{
		HiddenPatterns: cfg.HiddenPatterns,
		FollowSymlinks: cfg.FollowSymlinks,
	})
	if err != nil {
		return fail(err)
	}
	// scannerStuck is set when the scanner outlives shutdownGrace: a thread
	// blocked in a syscall cannot be interrupted, and closing the roots under
	// it is not safe.
	var scannerStuck bool
	defer func() {
		if !scannerStuck {
			_ = res.Close()
		}
	}()

	assets, err := web.LoadAssets(webdist.Dist, "dist")
	if err != nil {
		logger.Error("loading assets", "err", err)
		return fail(errors.New("assets not built: run make web"))
	}
	cache, err := integrity.OpenCache(cfg.CacheDir, logger)
	if err != nil {
		return fail(err)
	}
	etagKey, err := integrity.LoadETagKey(cfg.CacheDir, logger)
	if err != nil {
		return fail(err)
	}
	downloads := server.NewDownloadLimiter(cfg.Limits.DownloadsPerIP, cfg.Limits.DownloadsTotal)
	var hasher *integrity.Hasher
	hasher = integrity.NewHasher(res, cache, integrity.HasherOptions{
		Workers:         cfg.Hash.Workers,
		MaxBytesPerSec:  int64(cfg.Hash.MaxMBPerS) * bytesPerMB,
		BusyBytesPerSec: int64(cfg.Hash.BusyMBPerS) * bytesPerMB,
		Busy:            busyFunc(downloads),
		CheckpointDir:   filepath.Join(cfg.CacheDir, "checkpoints"),
		OnDrained: func() {
			integrity.HousekeepCacheDir(cfg.CacheDir, time.Now(), logger)
			hasher.CleanCheckpointTemps(false)
		},
	}, logger)
	hasher.CleanCheckpointTemps(true)
	// Shutdown order: this defer runs after the scanner's (LIFO) and before
	// the roots are closed. Stop persists the checkpoints of running hashes
	// and saves the cache.
	defer func() {
		hctx, cancel := context.WithTimeout(context.Background(), hasherStopGrace)
		defer cancel()
		if err := hasher.Stop(hctx); err != nil {
			logger.Warn("hasher stop", "err", err)
		}
		if err := cache.Save(); err != nil {
			logger.Warn("hash cache save failed", "err", errkind.Kind(err))
		}
	}()
	sc := scanner.New(res, cfg.RescanInterval, logger, scanner.Options{Hasher: hasher, Cache: cache})
	h, err := server.New(server.Options{
		Config: cfg, Resolver: res, Logger: logger, Version: version, Assets: assets,
		Search: sc.Current, Cache: cache, Hasher: hasher, Downloads: downloads,
		SigningKey: signKey, ETagKey: etagKey,
	})
	if err != nil {
		return fail(err)
	}
	// NewHTTPServer binds its ErrorLog to slog.Default() at construction.
	slog.SetDefault(logger)
	addr := cfg.Listen
	if listenOverride != "" {
		addr = listenOverride
	}
	srv := server.NewHTTPServer(addr, h)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fail(err)
	}
	if listenHook != nil {
		listenHook(ln.Addr())
	}

	sources := 0
	for _, s := range cfg.Sections {
		sources += len(s.Sources)
	}
	logger.Info("starting",
		"version", version,
		"listen", ln.Addr().String(),
		"sections", len(cfg.Sections),
		"sources", sources,
		"follow_symlinks", cfg.FollowSymlinks,
		"hsts", cfg.HSTS,
	)

	// Shutdown order (R2): defers run LIFO, so this one stops the scanner
	// and waits for Run to return, then the hasher defer above stops and
	// saves, and only then the deferred res.Close closes the roots.
	scanCtx, stopScan := context.WithCancel(ctx)
	scanDone := make(chan struct{})
	go func() {
		defer close(scanDone)
		runScanner(scanCtx, sc)
	}()
	defer func() {
		stopScan()
		t := time.NewTimer(shutdownGrace)
		defer t.Stop()
		select {
		case <-scanDone:
		case <-t.C:
			scannerStuck = true
			logger.Error("scanner did not stop; exiting without closing roots")
		}
	}()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()

	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return fail(err)
		}
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
		defer cancel()
		if err := srv.Shutdown(sctx); err != nil {
			_ = srv.Close()
		}
		if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("serve", "err", err)
		}
	}
	logger.Info("stopped")
	return 0
}

// runScanner runs the scan loop until ctx ends; tests replace it to simulate
// a scanner stuck in a syscall.
var runScanner = func(ctx context.Context, sc *scanner.Scanner) { sc.Run(ctx) }

// busyFunc is the hasher's busy signal: true while any download is in flight.
func busyFunc(dl *server.DownloadLimiter) func() bool {
	return func() bool { return dl.Active() > 0 }
}
