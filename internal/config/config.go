package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Server ServerConfig `yaml:"server"`
	Limits LimitsConfig `yaml:"limits"`
	Canary CanaryConfig `yaml:"canary"`
	Tarpit TarpitConfig `yaml:"tarpit"`
	Alerts AlertsConfig `yaml:"alerts"`
}

type ServerConfig struct {
	Listen              string   `yaml:"listen"`
	OpsListen           string   `yaml:"ops_listen"` // optional loopback listener for /healthz and /metrics
	Upstream            string   `yaml:"upstream"`
	Mode                string   `yaml:"mode"` // monitor | enforce
	ReadHeaderTimeoutMs int      `yaml:"read_header_timeout_ms"`
	TrustedProxies      []string `yaml:"trusted_proxies"`
	AllowCIDRs          []string `yaml:"allow_cidrs"`
}

type LimitsConfig struct {
	MaxConcurrentTarpitStreams int `yaml:"max_concurrent_tarpit_streams"`
	MaxTarpitBytesPerStream    int `yaml:"max_tarpit_bytes_per_stream"`
	MaxTrackedClients          int `yaml:"max_tracked_clients"`
	MaxIssuedCanaries          int `yaml:"max_issued_canaries"`
	ClientTTLSeconds           int `yaml:"client_ttl_seconds"`
	MaxBodyScanBytes           int `yaml:"max_body_scan_bytes"`
}

type DecoyConfig struct {
	Path     string `yaml:"path"`
	Template string `yaml:"template"`
}

type CanaryConfig struct {
	HMACSecretEnv  string        `yaml:"hmac_secret_env"`
	InjectHTMLLink bool          `yaml:"inject_html_link"`
	Decoys         []DecoyConfig `yaml:"decoys"`
	PrefixZones    []string      `yaml:"prefix_zones"`
}

type TarpitConfig struct {
	Enabled        bool `yaml:"enabled"`
	DripIntervalMs int  `yaml:"drip_interval_ms"`
	DripJitterMs   int  `yaml:"drip_jitter_ms"`
	ChunkBytes     int  `yaml:"chunk_bytes"`
	LinksPerPage   int  `yaml:"links_per_page"`
}

type AlertsConfig struct {
	WebhookURL         string `yaml:"webhook_url"`
	MaxAlertsPerMinute int    `yaml:"max_alerts_per_minute"`
	MaxWebhookFailures int    `yaml:"max_webhook_failures"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) applyDefaults() {
	if c.Server.Listen == "" {
		c.Server.Listen = ":8080"
	}
	if c.Server.Mode == "" {
		c.Server.Mode = "monitor"
	}
	if c.Server.ReadHeaderTimeoutMs <= 0 {
		c.Server.ReadHeaderTimeoutMs = 5000
	}
	if c.Limits.MaxConcurrentTarpitStreams <= 0 {
		c.Limits.MaxConcurrentTarpitStreams = 2048
	}
	if c.Limits.MaxTarpitBytesPerStream <= 0 {
		c.Limits.MaxTarpitBytesPerStream = 1048576
	}
	if c.Limits.MaxTrackedClients <= 0 {
		c.Limits.MaxTrackedClients = 50000
	}
	if c.Limits.MaxIssuedCanaries <= 0 {
		c.Limits.MaxIssuedCanaries = 100000
	}
	if c.Limits.ClientTTLSeconds <= 0 {
		c.Limits.ClientTTLSeconds = 3600
	}
	if c.Limits.MaxBodyScanBytes <= 0 {
		c.Limits.MaxBodyScanBytes = 65536
	}
	if c.Canary.HMACSecretEnv == "" {
		c.Canary.HMACSecretEnv = "BAFFLE_HMAC_SECRET"
	}
	if len(c.Canary.PrefixZones) == 0 {
		c.Canary.PrefixZones = []string{"/.git/", "/.aws/", "/.ssh/", "/actuator/", "/wp-admin/"}
	}
	if c.Tarpit.DripIntervalMs < 0 {
		c.Tarpit.DripIntervalMs = 0
	}
	if c.Tarpit.DripJitterMs < 0 {
		c.Tarpit.DripJitterMs = 0
	}
	if c.Tarpit.ChunkBytes <= 0 {
		c.Tarpit.ChunkBytes = 512
	}
	if c.Tarpit.LinksPerPage <= 0 {
		c.Tarpit.LinksPerPage = 18
	}
	if c.Alerts.MaxAlertsPerMinute <= 0 {
		c.Alerts.MaxAlertsPerMinute = 5
	}
	if c.Alerts.MaxWebhookFailures <= 0 {
		c.Alerts.MaxWebhookFailures = 5
	}
}

func (c *Config) Validate() error {
	if c.Server.Upstream == "" {
		return errors.New("server.upstream is required")
	}
	u, err := url.Parse(c.Server.Upstream)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("invalid server.upstream %q", c.Server.Upstream)
	}
	if c.Server.Mode != "monitor" && c.Server.Mode != "enforce" {
		return fmt.Errorf("server.mode must be 'monitor' or 'enforce', got %q", c.Server.Mode)
	}
	if c.Limits.MaxConcurrentTarpitStreams <= 0 {
		return errors.New("limits.max_concurrent_tarpit_streams must be > 0")
	}
	for _, s := range c.Server.TrustedProxies {
		if _, err := netip.ParsePrefix(s); err != nil {
			if _, err2 := netip.ParseAddr(s); err2 != nil {
				return fmt.Errorf("invalid server.trusted_proxies entry %q", s)
			}
		}
	}
	for _, s := range c.Server.AllowCIDRs {
		if _, err := netip.ParsePrefix(s); err != nil {
			if _, err2 := netip.ParseAddr(s); err2 != nil {
				return fmt.Errorf("invalid server.allow_cidrs entry %q", s)
			}
		}
	}
	return nil
}

// HMACSecret reads the canary signing secret from the configured env var.
func (c *Config) HMACSecret() []byte {
	return []byte(os.Getenv(c.Canary.HMACSecretEnv))
}

// ParsePrefixes converts IP or CIDR strings into netip.Prefix slices.
func ParsePrefixes(entries []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(entries))
	for _, s := range entries {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			bits := 128
			if a.Is4() {
				bits = 32
			}
			out = append(out, netip.PrefixFrom(a, bits))
		}
	}
	return out
}
