package config

import (
	"strings"
	"testing"
)

// FuzzParse (I-05): Parse never panics, and an accepted configuration is
// a fixpoint: its base_url is an origin (no query, fragment or userinfo,
// no trailing slash) that normalises to itself and that Validate accepts
// again.
func FuzzParse(f *testing.F) {
	f.Add(minimalYAML)
	f.Add(minimalYAML + "trusted_proxies: [\"172.30.53.1/32\", \"2001:db8::/48\"]\n")
	f.Add(strings.Replace(minimalYAML, `"https://files.example.com"`, `"HTTPS://Files.Example.COM:443/"`, 1))
	f.Add(strings.Replace(minimalYAML, `"https://files.example.com"`, `"https://[2001:DB8::1]:8443"`, 1))
	f.Add(minimalYAML + "limits:\n  downloads_per_ip: 4\n  handler_timeout: 2s\nhidden_patterns: [\"*.part\", \"[!a]*\"]\n")
	f.Add(minimalYAML + "---\n" + minimalYAML)
	f.Add("base_url: \"https://u@files.example.com?x#y\"\n")
	f.Add("site_name: [\n")
	f.Fuzz(func(t *testing.T, doc string) {
		c, err := Parse(strings.NewReader(doc))
		if err != nil {
			if c != nil {
				t.Fatal("config returned with an error")
			}
			return
		}
		if strings.ContainsAny(c.BaseURL, "?#@") || strings.HasSuffix(c.BaseURL, "/") {
			t.Fatalf("accepted base_url %q", c.BaseURL)
		}
		if n := normaliseBaseURL(c.BaseURL); n != c.BaseURL {
			t.Fatalf("base_url %q normalises to %q", c.BaseURL, n)
		}
		if err := c.Validate(); err != nil {
			t.Fatalf("accepted config fails Validate: %v", err)
		}
	})
}
