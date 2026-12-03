// Command safeftp is a read-only HTTPS file server.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"sync"
	"syscall"
)

// version is set at build time via -ldflags "-X main.version=...".
var version = "dev"

// readBuildInfo is a test seam for versionText.
var readBuildInfo = debug.ReadBuildInfo

// versionText is the output of `safeftp version`: the build version, then the
// Go toolchain and the VCS revision when the binary carries them.
func versionText() string {
	out := fmt.Sprintf("safeftp %s\n", version)
	bi, ok := readBuildInfo()
	if !ok {
		return out
	}
	if bi.GoVersion != "" {
		out += "built with " + bi.GoVersion + "\n"
	}
	for _, s := range bi.Settings {
		if s.Key == "vcs.revision" && s.Value != "" {
			out += "revision " + s.Value + "\n"
		}
	}
	return out
}

// signalContext returns a context cancelled by the first value on sigs.
// A second value calls onForce (the caller exits immediately). stop releases
// the watcher and cancels the context; it is idempotent.
func signalContext(parent context.Context, sigs <-chan os.Signal, onForce func()) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	quit := make(chan struct{})
	var once sync.Once
	go func() {
		stopped := func() bool {
			select {
			case <-quit:
				return true
			default:
				return false
			}
		}
		select {
		case <-sigs:
			if stopped() {
				return
			}
			cancel()
		case <-quit:
			return
		}
		select {
		case <-sigs:
			if !stopped() {
				onForce()
			}
		case <-quit:
		}
	}()
	return ctx, func() {
		once.Do(func() { close(quit) })
		cancel()
	}
}

// notifyContext is signalContext on SIGINT and SIGTERM: the first cancels
// the context (graceful shutdown), the second exits the process with status 1.
func notifyContext(stderr io.Writer) (context.Context, func()) {
	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	ctx, stop := signalContext(context.Background(), sigs, func() {
		_, _ = io.WriteString(stderr, "safeftp: second signal, exiting immediately\n")
		os.Exit(1)
	})
	return ctx, func() {
		signal.Stop(sigs)
		stop()
	}
}

const usage = "usage: safeftp <serve|verify|healthcheck|version>\n"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, usage)
		return 2
	}
	switch args[0] {
	case "version":
		if len(args) != 1 {
			_, _ = io.WriteString(stderr, usage)
			return 2
		}
		_, _ = io.WriteString(stdout, versionText())
		return 0
	case "serve":
		ctx, stop := notifyContext(stderr)
		defer stop()
		return runServe(ctx, args[1:], stdout, stderr)
	case "healthcheck":
		return runHealthcheck(args[1:], stdout, stderr)
	case "verify":
		ctx, stop := notifyContext(stderr)
		defer stop()
		return runVerify(ctx, args[1:], stdout, stderr)
	default:
		_, _ = io.WriteString(stderr, usage)
		return 2
	}
}
