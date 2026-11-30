package main

import (
	"flag"
	"io"
	"net/http"
	"time"
)

const defaultHealthURL = "http://127.0.0.1:5803/-/healthz"

// runHealthcheck is the container HEALTHCHECK: silent and exit 0 on HTTP 200,
// otherwise one fixed stderr line and exit 1.
func runHealthcheck(args []string, _, stderr io.Writer) int {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	url := fs.String("url", defaultHealthURL, "health endpoint URL")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	client := &http.Client{
		Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(*url)
	if err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return 0
		}
	}
	_, _ = io.WriteString(stderr, "healthcheck: unhealthy\n")
	return 1
}
