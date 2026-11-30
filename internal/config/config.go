// Package config loads and validates the SafeFTP YAML configuration.
package config

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // embed the timezone database so the scratch image can resolve zones

	"go.yaml.in/yaml/v3"
)

// Config is the root of the YAML configuration file.
type Config struct {
	SiteName             string        `yaml:"site_name"`
	BaseURL              string        `yaml:"base_url"`
	AllowInsecureBaseURL bool          `yaml:"allow_insecure_base_url"`
	Listen               string        `yaml:"listen"`
	Language             string        `yaml:"language"`
	Timezone             string        `yaml:"timezone"`
	Sections             []Section     `yaml:"sections"`
	HiddenPatterns       []string      `yaml:"hidden_patterns"`
	FollowSymlinks       bool          `yaml:"follow_symlinks"`
	Strict               bool          `yaml:"strict"`
	HSTS                 bool          `yaml:"hsts"`
	TrustedProxies       []string      `yaml:"trusted_proxies"`
	CacheDir             string        `yaml:"cache_dir"`
	RescanInterval       time.Duration `yaml:"rescan_interval"`
	PageSize             int           `yaml:"page_size"`
	Limits               Limits        `yaml:"limits"`
	Hash                 Hash          `yaml:"hash"`
	Signing              Signing       `yaml:"signing"`
	Log                  Log           `yaml:"log"`
}

// Section is a top-level folder of the URL space.
type Section struct {
	Name    string   `yaml:"name"`
	Sources []Source `yaml:"sources"`
}

// Source is a directory mounted below a section.
type Source struct {
	Name string `yaml:"name"`
	Path string `yaml:"path"`
}

// Limits holds the abuse limits.
type Limits struct {
	DownloadsPerIP int           `yaml:"downloads_per_ip"`
	DownloadsTotal int           `yaml:"downloads_total"`
	HTMLRPS        int           `yaml:"html_rps"`
	HTMLBurst      int           `yaml:"html_burst"`
	MaxRanges      int           `yaml:"max_ranges"`
	HandlerTimeout time.Duration `yaml:"handler_timeout"`
}

// Hash configures checksum computation.
type Hash struct {
	Workers    int `yaml:"workers"`
	MaxMBPerS  int `yaml:"max_mb_per_s"`
	BusyMBPerS int `yaml:"busy_mb_per_s"`
}

// Signing configures optional manifest signing.
type Signing struct {
	KeyFile   string `yaml:"key_file"`
	PublicKey string `yaml:"public_key"`
}

// Log configures logging.
type Log struct {
	Level       string `yaml:"level"`
	AnonymizeIP bool   `yaml:"anonymize_ip"`
	Queries     bool   `yaml:"queries"`
}

// Parse strictly decodes one YAML document, applies defaults and validates.
func Parse(r io.Reader) (*Config, error) {
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)

	// Absent keys keep their defaults; an explicit zero reaches Validate.
	c := defaultConfig()
	if err := dec.Decode(&c); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("empty config")
		}
		return nil, fmt.Errorf("decode config: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, fmt.Errorf("decode config: %w", err)
		}
		return nil, errors.New("config must contain a single YAML document")
	}

	c.BaseURL = normaliseBaseURL(strings.TrimSuffix(c.BaseURL, "/"))
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// normaliseBaseURL lowercases scheme and host and drops the default port so
// later code can build links as BaseURL + escapedPath. Input that is not a
// plain origin is returned unchanged (apart from what is safe to fix) and is
// rejected by Validate.
func normaliseBaseURL(raw string) string {
	if strings.ContainsAny(raw, "?#") {
		return raw // Validate rejects it
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if n, err := strconv.Atoi(port); err == nil && n >= 1 && n <= 65535 {
		port = strconv.Itoa(n) // canonical form; invalid ports stay for Validate
	}
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		host += ":" + port
	}
	// Anything beyond scheme and host (path, userinfo) is kept for Validate.
	u.Scheme, u.Host = scheme, host
	return u.String()
}

// Load opens path and parses it.
func Load(path string) (*Config, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the config path is chosen by the operator
	if err != nil {
		return nil, fmt.Errorf("open config: %w", err)
	}
	defer func() { _ = f.Close() }()
	return Parse(f)
}

func defaultConfig() Config {
	return Config{
		Listen:         ":5803",
		Language:       "auto",
		Timezone:       "UTC",
		CacheDir:       "/var/cache/safeftp",
		RescanInterval: 10 * time.Minute,
		PageSize:       500,
		Limits: Limits{
			DownloadsPerIP: 16,
			DownloadsTotal: 128,
			HTMLRPS:        10,
			HTMLBurst:      20,
			MaxRanges:      8,
			HandlerTimeout: 10 * time.Second,
		},
		Hash: Hash{Workers: 1, MaxMBPerS: 200, BusyMBPerS: 25},
		Log:  Log{Level: "info"},
	}
}
