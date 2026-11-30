// Package agent implements the host side of QuadFleet: the mTLS REST agent,
// the SSH forced-command wrapper and the internal helper that runs in the
// context of the target Linux user.
package agent

import (
	"fmt"
	"os"
	"slices"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/vroncoroni/quadfleet/internal/hostops"
	"github.com/vroncoroni/quadfleet/internal/validate"
)

// DefaultConfigPath is the configuration file used by the agent and the SSH
// wrapper when none is given.
const DefaultConfigPath = "/etc/quadfleet/agent.yaml"

// Privilege modes describe how the agent switches to the target Linux user.
const (
	ModeAuto   = "auto"   // setuid when running as root, otherwise none (agent) or sudo (wrapper)
	ModeSetuid = "setuid" // the agent runs as root and spawns the helper with the user's credentials
	ModeSudo   = "sudo"   // the helper is spawned through `sudo -n -u <user>`
	ModeNone   = "none"   // operations run in-process; only the agent's own user can be managed
)

// TLSConfig configures the mTLS listener.
type TLSConfig struct {
	CertFile     string `yaml:"cert_file"`
	KeyFile      string `yaml:"key_file"`
	ClientCAFile string `yaml:"client_ca_file"`
	// AllowedClientNames restricts accepted client certificates to these
	// common names / DNS SANs. Empty means any certificate signed by the CA.
	AllowedClientNames []string `yaml:"allowed_client_names"`
}

// Config is the agent configuration file.
type Config struct {
	Hostname       string        `yaml:"hostname"`
	Listen         string        `yaml:"listen"`
	TLS            TLSConfig     `yaml:"tls"`
	AllowedUsers   []string      `yaml:"allowed_users"`
	PrivilegeMode  string        `yaml:"privilege_mode"`
	HelperPath     string        `yaml:"helper_path"`
	SudoPath       string        `yaml:"sudo_path"`
	CommandTimeout time.Duration `yaml:"command_timeout"`
	Bins           hostops.Bins  `yaml:"bins"`
	// QuadletDirs overrides the Quadlet search path. Only honoured in
	// privilege_mode "none" (development and tests).
	QuadletDirs []string `yaml:"quadlet_dirs"`
}

// LoadConfig reads and validates a configuration file.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator supplied path
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// ApplyDefaults fills unset fields.
func (c *Config) ApplyDefaults() {
	if c.Listen == "" {
		c.Listen = ":9443"
	}
	if c.PrivilegeMode == "" {
		c.PrivilegeMode = ModeAuto
	}
	if c.SudoPath == "" {
		c.SudoPath = "/usr/bin/sudo"
	}
	if c.CommandTimeout <= 0 {
		c.CommandTimeout = 90 * time.Second
	}
	c.Bins = c.Bins.WithDefaults()
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	switch c.PrivilegeMode {
	case ModeAuto, ModeSetuid, ModeSudo, ModeNone:
	default:
		return fmt.Errorf("invalid privilege_mode %q", c.PrivilegeMode)
	}
	for _, u := range c.AllowedUsers {
		if err := validate.LinuxUser(u); err != nil {
			return fmt.Errorf("allowed_users: %w", err)
		}
	}
	return nil
}

// UserAllowed reports whether a Linux user is in the allow list.
func (c *Config) UserAllowed(u string) bool {
	return slices.Contains(c.AllowedUsers, u)
}
