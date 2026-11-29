// Command safeftp is a read-only HTTPS file server.
package main

import (
	"fmt"
	"io"
	"os"
)

// version is set at build time via -ldflags "-X main.version=...".
var version = "dev"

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
		_, _ = fmt.Fprintf(stdout, "safeftp %s\n", version)
		return 0
	case "serve", "verify", "healthcheck":
		_, _ = fmt.Fprintf(stderr, "safeftp %s: not implemented\n", args[0])
		return 1
	default:
		_, _ = io.WriteString(stderr, usage)
		return 2
	}
}
