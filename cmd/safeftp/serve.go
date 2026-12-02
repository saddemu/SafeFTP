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
	"strings"
	"time"

	"github.com/saddemu/safeftp/internal/config"
	"github.com/saddemu/safeftp/internal/resolve"
	"github.com/saddemu/safeftp/internal/scanner"
	"github.com/saddemu/safeftp/internal/server"
	"github.com/saddemu/safeftp/internal/web"
	webdist "github.com/saddemu/safeftp/web"
)

const (
	defaultConfigPath = "/etc/safeftp/config.yaml"
	shutdownGrace     = 30 * time.Second
)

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
	res, err := resolve.New(cfg.Sections, resolve.Options{
		HiddenPatterns: cfg.HiddenPatterns,
		FollowSymlinks: cfg.FollowSymlinks,
	})
	if err != nil {
		return fail(err)
	}
	defer func() { _ = res.Close() }()

	assets, err := web.LoadAssets(webdist.Dist, "dist")
	if err != nil {
		logger.Error("loading assets", "err", err)
		return fail(errors.New("assets not built: run make web"))
	}
	sc := scanner.New(res, cfg.RescanInterval, logger)
	h, err := server.New(server.Options{
		Config: cfg, Resolver: res, Logger: logger, Version: version, Assets: assets,
		Search: sc.Current,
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
	// and waits for Run to return before the deferred res.Close above
	// closes the roots it walks.
	scanCtx, stopScan := context.WithCancel(ctx)
	scanDone := make(chan struct{})
	go func() {
		defer close(scanDone)
		sc.Run(scanCtx)
	}()
	defer func() {
		stopScan()
		<-scanDone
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
