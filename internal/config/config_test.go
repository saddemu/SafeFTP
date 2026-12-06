package config

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

const minimalYAML = `site_name: "Test"
base_url: "https://files.example.com"
sections:
  - name: iso
    sources:
      - name: linux
        path: /data/iso/linux
`

func validConfig() *Config {
	c := &Config{
		SiteName:       "Test",
		BaseURL:        "https://files.example.com",
		Listen:         ":5803",
		Language:       "auto",
		Timezone:       "UTC",
		CacheDir:       "/var/cache/safeftp",
		RescanInterval: 10 * time.Minute,
		PageSize:       500,
		Limits: Limits{
			DownloadsPerIP: 16, DownloadsTotal: 128, HTMLRPS: 10, HTMLBurst: 20,
			MaxRanges: 8, HandlerTimeout: 10 * time.Second,
		},
		Hash: Hash{Workers: 1, MaxMBPerS: 200, BusyMBPerS: 25},
		Log:  Log{Level: "info"},
		Sections: []Section{
			{Name: "iso", Sources: []Source{{Name: "linux", Path: "/data/iso/linux"}, {Name: "windows", Path: "/data/iso/windows"}}},
			{Name: "media", Sources: []Source{{Name: "linux", Path: "/data/media/linux"}}},
		},
	}
	return c
}

func TestParse(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		c, err := Parse(strings.NewReader(minimalYAML))
		if err != nil {
			t.Fatal(err)
		}
		checks := []struct {
			name      string
			got, want any
		}{
			{"listen", c.Listen, ":5803"},
			{"language", c.Language, "auto"},
			{"timezone", c.Timezone, "UTC"},
			{"cache_dir", c.CacheDir, "/var/cache/safeftp"},
			{"rescan_interval", c.RescanInterval, 10 * time.Minute},
			{"page_size", c.PageSize, 500},
			{"downloads_per_ip", c.Limits.DownloadsPerIP, 16},
			{"downloads_total", c.Limits.DownloadsTotal, 128},
			{"html_rps", c.Limits.HTMLRPS, 10},
			{"html_burst", c.Limits.HTMLBurst, 20},
			{"max_ranges", c.Limits.MaxRanges, 8},
			{"handler_timeout", c.Limits.HandlerTimeout, 10 * time.Second},
			{"workers", c.Hash.Workers, 1},
			{"max_mb_per_s", c.Hash.MaxMBPerS, 200},
			{"busy_mb_per_s", c.Hash.BusyMBPerS, 25},
			{"log level", c.Log.Level, "info"},
		}
		for _, ch := range checks {
			if ch.got != ch.want {
				t.Errorf("%s = %v, want %v", ch.name, ch.got, ch.want)
			}
		}
	})
	t.Run("unknown key", func(t *testing.T) {
		_, err := Parse(strings.NewReader(minimalYAML + "sectons: []\n"))
		if err == nil || !strings.Contains(err.Error(), "sectons") {
			t.Fatalf("err = %v, want mention of sectons", err)
		}
	})
	t.Run("crlf", func(t *testing.T) {
		lf, err := Parse(strings.NewReader(minimalYAML))
		if err != nil {
			t.Fatal(err)
		}
		crlf, err := Parse(strings.NewReader(strings.ReplaceAll(minimalYAML, "\n", "\r\n")))
		if err != nil {
			t.Fatal(err)
		}
		if lf.SiteName != crlf.SiteName || lf.BaseURL != crlf.BaseURL || lf.Sections[0].Sources[0] != crlf.Sections[0].Sources[0] {
			t.Fatalf("CRLF differs: %+v vs %+v", lf, crlf)
		}
	})
	t.Run("trailing slash", func(t *testing.T) {
		y := strings.Replace(minimalYAML, "files.example.com\"", "files.example.com/\"", 1)
		c, err := Parse(strings.NewReader(y))
		if err != nil {
			t.Fatal(err)
		}
		if c.BaseURL != "https://files.example.com" {
			t.Fatalf("base_url = %q", c.BaseURL)
		}
	})
	t.Run("duration string", func(t *testing.T) {
		c, err := Parse(strings.NewReader(minimalYAML + "rescan_interval: 45s\n"))
		if err != nil {
			t.Fatal(err)
		}
		if c.RescanInterval != 45*time.Second {
			t.Fatalf("rescan_interval = %v", c.RescanInterval)
		}
	})
	t.Run("empty", func(t *testing.T) {
		_, err := Parse(strings.NewReader(""))
		if err == nil || !strings.Contains(err.Error(), "empty config") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("multiple documents", func(t *testing.T) {
		_, err := Parse(strings.NewReader(minimalYAML + "---\n" + minimalYAML))
		if err == nil {
			t.Fatal("want error for multiple documents")
		}
	})
	t.Run("invalid yaml", func(t *testing.T) {
		if _, err := Parse(strings.NewReader("sections: [")); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("validation error propagates", func(t *testing.T) {
		_, err := Parse(strings.NewReader("site_name: x\n"))
		if err == nil || !strings.Contains(err.Error(), "at least one section") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestLoad(t *testing.T) {
	p := t.TempDir() + "/c.yaml"
	if err := os.WriteFile(p, []byte(minimalYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p + ".missing"); err == nil {
		t.Fatal("want error for missing file")
	}
}

func TestExampleConfigParses(t *testing.T) {
	c, err := Load("../../examples/config.yaml.example")
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":5803" || c.BaseURL != "https://files.example.com" || len(c.Sections) != 3 {
		t.Fatalf("unexpected example config: %+v", c)
	}
}

func TestValidate(t *testing.T) {
	long := strings.Repeat("a", 65)
	rows := []struct {
		name    string
		mutate  func(*Config)
		wantErr string // empty: no error
	}{
		{"valid", func(*Config) {}, ""},
		{"empty site_name", func(c *Config) { c.SiteName = "" }, "site_name is required"},
		{"uppercase section", func(c *Config) { c.Sections[0].Name = "Media" }, `invalid section name "Media"`},
		{"dash section", func(c *Config) { c.Sections[0].Name = "-x" }, `invalid section name "-x"`},
		{"long section", func(c *Config) { c.Sections[0].Name = long }, "invalid section name"},
		{"max length section", func(c *Config) { c.Sections[0].Name = strings.Repeat("a", 64) }, ""},
		{"invalid source name", func(c *Config) { c.Sections[0].Sources[0].Name = "Bad" }, `invalid source name "Bad"`},
		{"duplicate section", func(c *Config) { c.Sections[1].Name = "iso" }, `duplicate section "iso"`},
		{"duplicate source", func(c *Config) { c.Sections[0].Sources[1].Name = "linux" }, `duplicate source "linux" in section "iso"`},
		{"same source in two sections", func(*Config) {}, ""},
		{"no sections", func(c *Config) { c.Sections = []Section{} }, "at least one section"},
		{"no sources", func(c *Config) { c.Sections[0].Sources = nil }, `section "iso" has no sources`},
		{"empty path", func(c *Config) { c.Sections[0].Sources[0].Path = "" }, "must be absolute"},
		{"relative path", func(c *Config) { c.Sections[0].Sources[0].Path = "data/x" }, "must be absolute"},
		{"http base_url", func(c *Config) { c.BaseURL = "http://files.example.com" }, "base_url must be https"},
		{"http allowed", func(c *Config) { c.BaseURL = "http://files.example.com"; c.AllowInsecureBaseURL = true }, ""},
		{"ftp base_url", func(c *Config) { c.BaseURL = "ftp://files.example.com"; c.AllowInsecureBaseURL = true }, "base_url must be https"},
		{"empty base_url", func(c *Config) { c.BaseURL = "" }, "base_url"},
		{"base_url path", func(c *Config) { c.BaseURL = "https://files.example.com/x" }, "base_url must be an origin"},
		{"base_url query", func(c *Config) { c.BaseURL = "https://files.example.com?a=b" }, "base_url must be an origin"},
		{"base_url fragment", func(c *Config) { c.BaseURL = "https://files.example.com#f" }, "base_url must be an origin"},
		{"base_url userinfo", func(c *Config) { c.BaseURL = "https://u:p@files.example.com" }, "base_url must be an origin"},
		{"base_url no host", func(c *Config) { c.BaseURL = "https://" }, "base_url must be an origin"},
		{"base_url unparsable", func(c *Config) { c.BaseURL = "https://%zz" }, "base_url"},
		{"bad cidr", func(c *Config) { c.TrustedProxies = []string{"192.0.2.0/33"} }, "invalid trusted_proxies"},
		{"good cidr", func(c *Config) { c.TrustedProxies = []string{"172.30.53.1/32", "2001:db8::/32"} }, ""},
		{"single ip", func(c *Config) { c.TrustedProxies = []string{"203.0.113.9", "2001:db8::1"} }, ""},
		{"4in6 cidr", func(c *Config) { c.TrustedProxies = []string{"::ffff:198.51.100.0/120"} }, ""},
		{"4in6 too short", func(c *Config) { c.TrustedProxies = []string{"::ffff:198.51.100.0/64"} }, "invalid trusted_proxies"},
		{"zoned ip", func(c *Config) { c.TrustedProxies = []string{"fe80::1%eth0"} }, "invalid trusted_proxies"},
		{"zoned prefix", func(c *Config) { c.TrustedProxies = []string{"fe80::1%eth0/64"} }, "invalid trusted_proxies"},
		{"bad hidden pattern", func(c *Config) { c.HiddenPatterns = []string{"["} }, "invalid hidden pattern"},
		// Fold soundness is the resolver's check; config only needs valid globs.
		{"hidden escaped backslash then class", func(c *Config) { c.HiddenPatterns = []string{`\\[^x]`} }, ""},
		{"hidden escaped caret in class", func(c *Config) { c.HiddenPatterns = []string{`[\^]`} }, ""},
		{"bad language", func(c *Config) { c.Language = "fr" }, "invalid language"},
		{"good language", func(c *Config) { c.Language = "it" }, ""},
		{"bad timezone", func(c *Config) { c.Timezone = "Mars/Base" }, "invalid timezone"},
		{"short rescan", func(c *Config) { c.RescanInterval = time.Second }, "rescan_interval must be ≥ 30s"},
		{"page_size zero", func(c *Config) { c.PageSize = 0 }, "page_size"},
		{"page_size big", func(c *Config) { c.PageSize = 5001 }, "page_size"},
		{"bad listen", func(c *Config) { c.Listen = "nope" }, "invalid listen"},
		{"listen port zero", func(c *Config) { c.Listen = ":0" }, "invalid listen"},
		{"listen port big", func(c *Config) { c.Listen = ":65536" }, "invalid listen"},
		{"listen port text", func(c *Config) { c.Listen = ":http" }, "invalid listen"},
		{"empty cache_dir", func(c *Config) { c.CacheDir = "" }, "cache_dir"},
		{"relative cache_dir", func(c *Config) { c.CacheDir = "cache" }, "cache_dir"},
		{"downloads_per_ip", func(c *Config) { c.Limits.DownloadsPerIP = 0 }, "downloads_per_ip"},
		{"downloads_total", func(c *Config) { c.Limits.DownloadsTotal = -1 }, "downloads_total"},
		{"html_rps", func(c *Config) { c.Limits.HTMLRPS = 0 }, "html_rps"},
		{"html_burst", func(c *Config) { c.Limits.HTMLBurst = 0 }, "html_burst"},
		{"max_ranges", func(c *Config) { c.Limits.MaxRanges = 0 }, "max_ranges"},
		{"handler_timeout", func(c *Config) { c.Limits.HandlerTimeout = 0 }, "handler_timeout"},
		{"workers", func(c *Config) { c.Hash.Workers = 0 }, "workers"},
		{"max_mb_per_s", func(c *Config) { c.Hash.MaxMBPerS = 0 }, "max_mb_per_s"},
		{"busy_mb_per_s", func(c *Config) { c.Hash.BusyMBPerS = 0 }, "busy_mb_per_s"},
		{"log level", func(c *Config) { c.Log.Level = "loud" }, "invalid log level"},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			c := validConfig()
			r.mutate(c)
			err := c.Validate()
			if r.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), r.wantErr) {
				t.Fatalf("err = %v, want substring %q", err, r.wantErr)
			}
		})
	}
}

func TestValidateReportsAllProblems(t *testing.T) {
	c := validConfig()
	c.Language = "fr"
	c.PageSize = 0
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "invalid language") || !strings.Contains(err.Error(), "page_size") {
		t.Fatalf("err = %v", err)
	}
}

func TestValidateNoPathLeak(t *testing.T) {
	c := validConfig()
	c.Sections[0].Sources[0].Path = "relative/secret-location"
	err := c.Validate()
	if err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(err.Error(), "secret-location") {
		t.Fatalf("error leaks path: %v", err)
	}
	if !strings.Contains(err.Error(), `"linux"`) {
		t.Fatalf("error lacks source name: %v", err)
	}
}

func TestParseExplicitZeroRejected(t *testing.T) {
	rows := []struct{ name, yaml, field string }{
		{"page_size", "page_size: 0\n", "page_size"},
		{"rescan_interval", "rescan_interval: 0s\n", "rescan_interval"},
		{"downloads_per_ip", "limits:\n  downloads_per_ip: 0\n", "downloads_per_ip"},
		{"downloads_total", "limits:\n  downloads_total: 0\n", "downloads_total"},
		{"html_rps", "limits:\n  html_rps: 0\n", "html_rps"},
		{"html_burst", "limits:\n  html_burst: 0\n", "html_burst"},
		{"max_ranges", "limits:\n  max_ranges: 0\n", "max_ranges"},
		{"handler_timeout", "limits:\n  handler_timeout: 0s\n", "handler_timeout"},
		{"workers", "hash:\n  workers: 0\n", "workers"},
		{"max_mb_per_s", "hash:\n  max_mb_per_s: 0\n", "max_mb_per_s"},
		{"busy_mb_per_s", "hash:\n  busy_mb_per_s: 0\n", "busy_mb_per_s"},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(minimalYAML + r.yaml))
			if err == nil || !strings.Contains(err.Error(), r.field) {
				t.Fatalf("err = %v, want mention of %s", err, r.field)
			}
		})
	}
}

func TestParseEdgeCases(t *testing.T) {
	rows := []struct {
		name, extra, wantErr string
	}{
		{"nested unknown key", "limits: {foo: 1}\n", "foo"},
		{"duplicate key", "page_size: 5\npage_size: 6\n", "page_size"},
		{"bare int duration", "rescan_interval: 10\n", "time.Duration"},
		{"negative handler_timeout", "limits: {handler_timeout: -5s}\n", "handler_timeout"},
		{"empty listen", "listen: \"\"\n", "listen"},
		{"empty language", "language: \"\"\n", "language"},
		{"empty timezone", "timezone: \"\"\n", "timezone"},
		{"empty cache_dir", "cache_dir: \"\"\n", "cache_dir"},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(minimalYAML + r.extra))
			if err == nil || !strings.Contains(err.Error(), r.wantErr) {
				t.Fatalf("err = %v, want mention of %q", err, r.wantErr)
			}
		})
	}
	t.Run("partial nested override", func(t *testing.T) {
		c, err := Parse(strings.NewReader(minimalYAML + "limits: {max_ranges: 4}\n"))
		if err != nil {
			t.Fatal(err)
		}
		want := defaultConfig().Limits
		want.MaxRanges = 4
		if c.Limits != want {
			t.Fatalf("limits = %+v, want %+v", c.Limits, want)
		}
	})
}

func TestParseBaseURLNormalisation(t *testing.T) {
	ok := []struct{ in, want string }{
		{"https://Files.Example.COM", "https://files.example.com"},
		{"HTTPS://files.example.com", "https://files.example.com"},
		{"https://files.example.com:443", "https://files.example.com"},
		{"https://files.example.com:8443", "https://files.example.com:8443"},
		{"https://[2001:db8::1]", "https://[2001:db8::1]"},
		{"https://[2001:DB8::A]", "https://[2001:db8::a]"},
		{"https://[2001:db8::1]:443", "https://[2001:db8::1]"},
		{"https://files.example.com:80", "https://files.example.com:80"},
		{"https://files.example.com/", "https://files.example.com"},
		{"https://files.example.com:0443", "https://files.example.com"},
		{"https://files.example.com:00443", "https://files.example.com"},
		{"https://files.example.com:08443", "https://files.example.com:8443"},
		{"https://files.example.com:", "https://files.example.com"},
		{"https://files.example.com.", "https://files.example.com"},
		{"https://xn--mnchen-3ya.example", "https://xn--mnchen-3ya.example"},
	}
	for _, r := range ok {
		t.Run(r.in, func(t *testing.T) {
			y := strings.Replace(minimalYAML, "https://files.example.com", r.in, 1)
			c, err := Parse(strings.NewReader(y))
			if err != nil {
				t.Fatal(err)
			}
			if c.BaseURL != r.want {
				t.Fatalf("base_url = %q, want %q", c.BaseURL, r.want)
			}
		})
	}
	t.Run("http default port", func(t *testing.T) {
		y := strings.Replace(minimalYAML, "https://files.example.com\"", "HTTP://Files.Example.com:80\"\nallow_insecure_base_url: true", 1)
		c, err := Parse(strings.NewReader(y))
		if err != nil {
			t.Fatal(err)
		}
		if c.BaseURL != "http://files.example.com" {
			t.Fatalf("base_url = %q", c.BaseURL)
		}
	})
	bad := []string{
		"https://u:p@files.example.com",
		"https://files.example.com:0",
		"https://files.example.com:65536",
		"https://m\u00fcnchen.example",
		"https://\uff26\uff29\uff2c\uff25\uff33.example.com",
		"https://m%C3%BCnchen.example",
		"https://files%2eexample.com",
		" https://files.example.com",
		"https://files.example.com ",
		"https://files .example.com",
		"https://files.example.com\t",
		"https://files.example.com\n",
		"https://[fe80::1%25eth0]",
	}
	for _, in := range bad {
		t.Run(fmt.Sprintf("reject %q", in), func(t *testing.T) {
			y := strings.Replace(minimalYAML, "https://files.example.com", in, 1)
			if _, err := Parse(strings.NewReader(y)); err == nil {
				t.Fatal("want error")
			}
		})
	}
	for _, in := range []string{"https://files.example.com?", "https://files.example.com#", "https://files.example.com/?", "https://files.example.com/#"} {
		t.Run("reject "+in, func(t *testing.T) {
			y := strings.Replace(minimalYAML, "https://files.example.com", in, 1)
			_, err := Parse(strings.NewReader(y))
			if err == nil || !strings.Contains(err.Error(), "base_url must be an origin") {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

// TestValidateTrustedProxySingleIP: a bare IP is a valid trusted_proxies
// entry, as the server accepts it.
func TestValidateTrustedProxySingleIP(t *testing.T) {
	c := validConfig()
	c.TrustedProxies = []string{"203.0.113.9"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestParseTrustedProxy(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.9":             "203.0.113.9/32",
		"::ffff:203.0.113.9":      "203.0.113.9/32",
		"2001:db8::1":             "2001:db8::1/128",
		"::ffff:198.51.100.0/120": "198.51.100.0/24",
		"192.0.2.9/24":            "192.0.2.0/24",
	} {
		got, err := ParseTrustedProxy(in)
		if err != nil || got.String() != want {
			t.Errorf("ParseTrustedProxy(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
}

func TestParseTrustedProxyRejectsZone(t *testing.T) {
	for _, in := range []string{"fe80::1%eth0", "fe80::1%eth0/64", "fe80::%1"} {
		if p, err := ParseTrustedProxy(in); err == nil {
			t.Errorf("ParseTrustedProxy(%q) = %v, want error", in, p)
		}
	}
}
