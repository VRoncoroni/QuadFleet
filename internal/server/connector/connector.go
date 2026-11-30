// Package connector lets the control plane reach managed hosts, either via the
// mTLS REST agent or via SSH and the forced-command wrapper.
package connector

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/vroncoroni/quadfleet/internal/agent"
	"github.com/vroncoroni/quadfleet/internal/api"
	"github.com/vroncoroni/quadfleet/internal/server/store"
)

// Connector talks to one host.
type Connector interface {
	Health(ctx context.Context) (*api.Health, error)
	// Do executes a request and decodes the JSON response into out.
	Do(ctx context.Context, r agent.Request, out any) error
}

// Defaults for host addresses without a port.
const (
	DefaultAgentPort = 9443
	DefaultSSHPort   = 22
)

// Config holds the control-plane side credentials.
type Config struct {
	// mTLS client certificate presented to agents and CA used to verify them.
	ClientCertFile string
	ClientKeyFile  string
	CAFile         string
	// SSH defaults, overridable per host.
	SSHUser    string
	SSHKeyFile string
	Timeout    time.Duration
}

// Manager builds and caches connectors.
type Manager struct {
	cfg        Config
	clientCert *tls.Certificate
	caPool     *x509.CertPool

	mu    sync.Mutex
	cache map[int64]cached
}

type cached struct {
	key  string
	conn Connector
}

// NewManager loads the credentials. Agent or SSH credentials may be absent if
// the corresponding connector is not used.
func NewManager(cfg Config) (*Manager, error) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.SSHUser == "" {
		cfg.SSHUser = "quadfleet-ctrl"
	}
	m := &Manager{cfg: cfg, cache: map[int64]cached{}}
	if cfg.ClientCertFile != "" {
		c, err := tls.LoadX509KeyPair(cfg.ClientCertFile, cfg.ClientKeyFile)
		if err != nil {
			return nil, fmt.Errorf("loading agent client certificate: %w", err)
		}
		m.clientCert = &c
	}
	if cfg.CAFile != "" {
		pool, err := loadPool(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		m.caPool = pool
	}
	return m, nil
}

func loadPool(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator supplied path
	if err != nil {
		return nil, fmt.Errorf("reading CA %s: %w", path, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%s contains no certificate", path)
	}
	return pool, nil
}

// For returns the connector of a host.
func (m *Manager) For(h *store.Host) (Connector, error) {
	key := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s", h.ConnectorType, h.Address, h.TLSCertRef, h.TLSServerName, h.SSHKeyRef, h.SSHUser, h.SSHHostKey)
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.cache[h.ID]; ok && c.key == key {
		return c.conn, nil
	}
	var conn Connector
	var err error
	switch h.ConnectorType {
	case store.ConnectorAgent:
		conn, err = m.newAgent(h)
	case store.ConnectorSSH:
		conn, err = m.newSSH(h)
	default:
		err = fmt.Errorf("unknown connector type %q", h.ConnectorType)
	}
	if err != nil {
		return nil, api.Errorf(api.CodeUnavailable, "host %s: %v", h.Name, err)
	}
	m.cache[h.ID] = cached{key: key, conn: conn}
	return conn, nil
}

// Forget drops a cached connector.
func (m *Manager) Forget(id int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.cache[id]; ok {
		if a, ok := c.conn.(*AgentConnector); ok {
			a.client.CloseIdleConnections()
		}
		delete(m.cache, id)
	}
}

func withDefaultPort(addr string, port int) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(addr, strconv.Itoa(port))
}

func (m *Manager) newAgent(h *store.Host) (Connector, error) {
	if m.clientCert == nil {
		return nil, errors.New("agent_client.cert_file is not configured")
	}
	pool := m.caPool
	if h.TLSCertRef != "" {
		p, err := loadPool(h.TLSCertRef)
		if err != nil {
			return nil, err
		}
		pool = p
	}
	if pool == nil {
		return nil, errors.New("no CA configured to verify the agent certificate")
	}
	addr := withDefaultPort(h.Address, DefaultAgentPort)
	serverName := h.TLSServerName
	if serverName == "" {
		serverName, _, _ = net.SplitHostPort(addr)
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{*m.clientCert},
		RootCAs:      pool,
		ServerName:   serverName,
	}
	return newAgentConnector("https://"+addr, tlsCfg, m.cfg.Timeout), nil
}

func (m *Manager) newSSH(h *store.Host) (Connector, error) {
	keyFile := h.SSHKeyRef
	if keyFile == "" {
		keyFile = m.cfg.SSHKeyFile
	}
	if keyFile == "" {
		return nil, errors.New("no SSH private key configured")
	}
	b, err := os.ReadFile(keyFile) // #nosec G304 -- operator supplied path
	if err != nil {
		return nil, fmt.Errorf("reading SSH key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("parsing SSH key: %w", err)
	}
	hostKey, err := ParseHostKey(h.SSHHostKey)
	if err != nil {
		return nil, err
	}
	user := h.SSHUser
	if user == "" {
		user = m.cfg.SSHUser
	}
	return &SSHConnector{
		Addr: withDefaultPort(h.Address, DefaultSSHPort),
		Config: &ssh.ClientConfig{
			User:            user,
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
			HostKeyCallback: ssh.FixedHostKey(hostKey),
			// Negotiate the pinned key type: sshd offers several host keys
			// and would otherwise present another one than the pinned key.
			HostKeyAlgorithms: HostKeyAlgorithms(hostKey),
			Timeout:           10 * time.Second,
		},
		Timeout: m.cfg.Timeout,
	}, nil
}

// HostKeyAlgorithms returns the signature algorithms usable with a host key.
func HostKeyAlgorithms(k ssh.PublicKey) []string {
	if k.Type() == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	return []string{k.Type()}
}

// ParseHostKey parses a host public key in authorized_keys or known_hosts
// format ("ssh-ed25519 AAAA..." or "host ssh-ed25519 AAAA..."). Pinning the host
// key is mandatory.
func ParseHostKey(s string) (ssh.PublicKey, error) {
	if s == "" {
		return nil, errors.New("ssh_host_key is required (pinned host key)")
	}
	if k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s)); err == nil {
		return k, nil
	}
	if _, _, k, _, _, err := ssh.ParseKnownHosts([]byte(s)); err == nil {
		return k, nil
	}
	return nil, errors.New("invalid ssh_host_key")
}
