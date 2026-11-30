// Package config loads the control-plane configuration.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/vroncoroni/quadfleet/internal/server/auth"
)

// DefaultPath is the default configuration file.
const DefaultPath = "/etc/quadfleet/server.yaml"

// TLS holds the HTTPS listener certificate. When empty the server listens in
// plain HTTP and must sit behind a TLS-terminating reverse proxy.
type TLS struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

// AgentClient holds the mTLS credentials used to reach agents.
type AgentClient struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
	CAFile   string `yaml:"ca_file"`
}

// SSH holds the defaults of the SSH connector.
type SSH struct {
	User    string `yaml:"user"`
	KeyFile string `yaml:"key_file"`
}

// OIDC enables OpenID Connect login.
type OIDC struct {
	Enabled          bool `yaml:"enabled"`
	auth.OIDCConfig  `yaml:",inline"`
	ClientSecretFile string `yaml:"client_secret_file"`
}

// Config is the server configuration file.
type Config struct {
	Listen         string        `yaml:"listen"`
	PublicURL      string        `yaml:"public_url"`
	TLS            TLS           `yaml:"tls"`
	Database       string        `yaml:"database"`
	SessionTTL     time.Duration `yaml:"session_ttl"`
	SecureCookies  *bool         `yaml:"secure_cookies"`
	TrustedProxies []string      `yaml:"trusted_proxies"`
	LocalAuth      *bool         `yaml:"local_auth"`
	AgentClient    AgentClient   `yaml:"agent_client"`
	SSH            SSH           `yaml:"ssh"`
	CommandTimeout time.Duration `yaml:"command_timeout"`
	HealthInterval time.Duration `yaml:"health_interval"`
	OIDC           OIDC          `yaml:"oidc"`
	LogLevel       string        `yaml:"log_level"`

	trusted []netip.Prefix
}

// Load reads, defaults and validates a configuration file.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator supplied path
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if err := c.Finalize(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

func boolPtr(v bool) *bool { return &v }

// Finalize applies defaults, environment overrides and validation.
func (c *Config) Finalize() error {
	if c.Listen == "" {
		c.Listen = ":8080"
	}
	if c.Database == "" {
		c.Database = "/var/lib/quadfleet/quadfleet.db"
	}
	if c.SessionTTL <= 0 {
		c.SessionTTL = 12 * time.Hour
	}
	if c.SecureCookies == nil {
		c.SecureCookies = boolPtr(true)
	}
	if c.LocalAuth == nil {
		c.LocalAuth = boolPtr(true)
	}
	if c.CommandTimeout <= 0 {
		c.CommandTimeout = 60 * time.Second
	}
	if c.HealthInterval <= 0 {
		c.HealthInterval = time.Minute
	}
	if c.SSH.User == "" {
		c.SSH.User = "quadfleet-ctrl"
	}
	if v := os.Getenv("QUADFLEET_OIDC_CLIENT_SECRET"); v != "" {
		c.OIDC.ClientSecret = v
	}
	if c.OIDC.ClientSecretFile != "" {
		b, err := os.ReadFile(c.OIDC.ClientSecretFile)
		if err != nil {
			return fmt.Errorf("oidc.client_secret_file: %w", err)
		}
		c.OIDC.ClientSecret = strings.TrimSpace(string(b))
	}
	if c.OIDC.Enabled {
		if c.OIDC.Issuer == "" || c.OIDC.ClientID == "" || c.OIDC.RedirectURL == "" {
			return errors.New("oidc requires issuer, client_id and redirect_url")
		}
	}
	if !*c.LocalAuth && !c.OIDC.Enabled {
		return errors.New("at least one of local_auth and oidc must be enabled")
	}
	if (c.TLS.CertFile == "") != (c.TLS.KeyFile == "") {
		return errors.New("tls.cert_file and tls.key_file must be set together")
	}
	c.trusted = nil
	for _, p := range c.TrustedProxies {
		pfx, err := netip.ParsePrefix(p)
		if err != nil {
			addr, aerr := netip.ParseAddr(p)
			if aerr != nil {
				return fmt.Errorf("trusted_proxies: invalid %q", p)
			}
			pfx = netip.PrefixFrom(addr, addr.BitLen())
		}
		c.trusted = append(c.trusted, pfx)
	}
	return nil
}

// Trusted returns the parsed trusted proxy prefixes.
func (c *Config) Trusted() []netip.Prefix { return c.trusted }
