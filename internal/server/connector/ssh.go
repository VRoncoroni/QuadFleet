package connector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/vroncoroni/quadfleet/internal/agent"
	"github.com/vroncoroni/quadfleet/internal/api"
)

// SSHConnector runs wrapper commands over SSH. The remote account must use
// `quadfleet-agent ssh-wrapper` as forced command.
type SSHConnector struct {
	Addr    string
	Config  *ssh.ClientConfig
	Timeout time.Duration
}

// Health implements Connector.
func (s *SSHConnector) Health(ctx context.Context) (*api.Health, error) {
	var h api.Health
	return &h, s.run(ctx, "health", &h)
}

// Do implements Connector.
func (s *SSHConnector) Do(ctx context.Context, r agent.Request, out any) error {
	if err := r.Validate(); err != nil {
		return err
	}
	return s.run(ctx, agent.WrapperCommand(r), out)
}

func (s *SSHConnector) run(ctx context.Context, command string, out any) error {
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	d := net.Dialer{Timeout: s.Config.Timeout}
	conn, err := d.DialContext(ctx, "tcp", s.Addr)
	if err != nil {
		return api.Errorf(api.CodeUnavailable, "ssh dial %s: %v", s.Addr, err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	c, chans, reqs, err := ssh.NewClientConn(conn, s.Addr, s.Config)
	if err != nil {
		_ = conn.Close()
		return api.Errorf(api.CodeUnavailable, "ssh handshake with %s: %v", s.Addr, err)
	}
	client := ssh.NewClient(c, chans, reqs)
	defer func() { _ = client.Close() }()
	sess, err := client.NewSession()
	if err != nil {
		return api.Errorf(api.CodeUnavailable, "ssh session: %v", err)
	}
	defer func() { _ = sess.Close() }()
	var stdout, stderr bytes.Buffer
	sess.Stdout, sess.Stderr = &stdout, &stderr
	runErr := sess.Run(command)
	if ctx.Err() != nil {
		return api.Errorf(api.CodeUnavailable, "ssh command timed out")
	}
	if runErr != nil {
		var e api.Error
		if json.Unmarshal(stdout.Bytes(), &e) == nil && e.Code != "" {
			return &e
		}
		var exit *ssh.ExitError
		if errors.As(runErr, &exit) {
			return api.Errorf(api.CodeExecFailed, "remote command failed (status %d): %s", exit.ExitStatus(), bytes.TrimSpace(stderr.Bytes()))
		}
		return api.Errorf(api.CodeUnavailable, "ssh: %v", runErr)
	}
	if err := json.Unmarshal(stdout.Bytes(), out); err != nil {
		return api.Errorf(api.CodeUnavailable, "decoding wrapper output: %v", err)
	}
	return nil
}
