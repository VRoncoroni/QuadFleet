package connector

import (
	"context"
	"io"
	"net/http/httptest"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/vroncoroni/quadfleet/internal/agent"
	"github.com/vroncoroni/quadfleet/internal/api"
	"github.com/vroncoroni/quadfleet/internal/pki"
	"github.com/vroncoroni/quadfleet/internal/server/store"
	"github.com/vroncoroni/quadfleet/internal/testutil"
)

func me(t *testing.T) string {
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return u.Username
}

func newAgent(t *testing.T) (*agent.Agent, testutil.Env) {
	env := testutil.NewEnv(t)
	cfg := &agent.Config{Hostname: "h1", AllowedUsers: []string{me(t)}, PrivilegeMode: agent.ModeNone, Bins: env.Bins(), QuadletDirs: []string{env.QuadletDir}}
	cfg.ApplyDefaults()
	b, err := agent.NewBackend(cfg, agent.ModeNone)
	if err != nil {
		t.Fatal(err)
	}
	return &agent.Agent{Config: cfg, Backend: b}, env
}

func exercise(t *testing.T, c Connector, env testutil.Env) {
	t.Helper()
	ctx := context.Background()
	u := me(t)
	h, err := c.Health(ctx)
	if err != nil || h.Status != "ok" || len(h.AllowedUsers) != 1 {
		t.Fatalf("health: %+v %v", h, err)
	}
	var l api.UnitList
	if err := c.Do(ctx, agent.Request{Op: agent.OpUnits, User: u}, &l); err != nil || len(l.Units) != 4 {
		t.Fatalf("units: %+v %v", l, err)
	}
	var logs api.Logs
	if err := c.Do(ctx, agent.Request{Op: agent.OpLogs, User: u, Unit: "caddy.service", Logs: api.LogQuery{Lines: 10, Since: "2024-01-01 00:00:00"}}, &logs); err != nil || len(logs.Entries) != 3 {
		t.Fatalf("logs: %+v %v", logs, err)
	}
	if !strings.Contains(strings.Join(env.Calls(t), "\n"), "--since=2024-01-01 00:00:00") {
		t.Fatalf("since not forwarded: %v", env.Calls(t))
	}
	var res api.ActionResult
	if err := c.Do(ctx, agent.Request{Op: agent.OpAction, User: u, Unit: "caddy.service", Action: "stop"}, &res); err != nil || !res.Success {
		t.Fatalf("action: %+v %v", res, err)
	}
	if env.State(t, "caddy.service") != "inactive" {
		t.Fatal("unit not stopped")
	}
	err = c.Do(ctx, agent.Request{Op: agent.OpAction, User: u, Unit: "broken.service", Action: "start"}, &res)
	if api.AsError(err).Code != api.CodeExecFailed {
		t.Fatalf("expected exec_failed, got %v", err)
	}
	err = c.Do(ctx, agent.Request{Op: agent.OpUnit, User: u, Unit: "sshd.service"}, &res)
	if api.AsError(err).Code != api.CodeNotFound {
		t.Fatalf("expected not_found, got %v", err)
	}
	err = c.Do(ctx, agent.Request{Op: agent.OpUnits, User: "other-user"}, &l)
	if api.AsError(err).Code != api.CodeForbidden {
		t.Fatalf("expected forbidden, got %v", err)
	}
}

func TestAgentConnector(t *testing.T) {
	a, env := newAgent(t)
	dir := t.TempDir()
	ca, _ := pki.InitCA(dir, "ca", time.Hour)
	crt, key, _ := ca.Issue(dir, "h1.example", []string{"h1.example"}, pki.ServerAuth, time.Hour)
	ccrt, ckey, _ := ca.Issue(dir, "quadfleet-central", nil, pki.ClientAuth, time.Hour)
	a.Config.TLS = agent.TLSConfig{CertFile: crt, KeyFile: key, ClientCAFile: filepath.Join(dir, pki.CACertFile), AllowedClientNames: []string{"quadfleet-central"}}
	tlsCfg, err := agent.ServerTLSConfig(a.Config.TLS)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(a.Handler())
	srv.TLS = tlsCfg
	srv.StartTLS()
	defer srv.Close()

	m, err := NewManager(Config{ClientCertFile: ccrt, ClientKeyFile: ckey, CAFile: filepath.Join(dir, pki.CACertFile), Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	host := &store.Host{ID: 1, Name: "h1", Address: srv.Listener.Addr().String(), ConnectorType: store.ConnectorAgent, TLSServerName: "h1.example"}
	c, err := m.For(host)
	if err != nil {
		t.Fatal(err)
	}
	exercise(t, c, env)
	if c2, _ := m.For(host); c2 != c {
		t.Fatal("connector should be cached")
	}
	host.TLSServerName = "wrong.example"
	c3, _ := m.For(host)
	if _, err := c3.Health(context.Background()); api.AsError(err).Code != api.CodeUnavailable {
		t.Fatalf("expected TLS verification failure, got %v", err)
	}
	m.Forget(1)
}

func TestSSHConnector(t *testing.T) {
	a, env := newAgent(t)
	srv := testutil.StartSSHServer(t, func(cmd string, out io.Writer) int {
		return a.RunWrapper(context.Background(), cmd, out)
	})
	m, err := NewManager(Config{SSHKeyFile: srv.ClientKeyFile})
	if err != nil {
		t.Fatal(err)
	}
	host := &store.Host{ID: 2, Name: "h2", Address: srv.Addr, ConnectorType: store.ConnectorSSH, SSHHostKey: srv.HostKeyLine()}
	c, err := m.For(host)
	if err != nil {
		t.Fatal(err)
	}
	exercise(t, c, env)

	// sshd offers several host key types: pinning any one of them must work.
	for _, k := range []string{srv.HostKeyLine(), string(ssh.MarshalAuthorizedKey(srv.ECDSAHostKey))} {
		host.SSHHostKey = k
		c, err := m.For(host)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Health(context.Background()); err != nil {
			t.Fatalf("pinned %s: %v", strings.Fields(k)[0], err)
		}
	}

	// A wrong pinned host key must abort the connection.
	other := testutil.StartSSHServer(t, func(string, io.Writer) int { return 0 })
	host.SSHHostKey = other.HostKeyLine()
	c, _ = m.For(host)
	if _, err := c.Health(context.Background()); err == nil || !strings.Contains(err.Error(), "handshake") {
		t.Fatalf("expected host key mismatch, got %v", err)
	}
}

func TestManagerErrors(t *testing.T) {
	m, _ := NewManager(Config{})
	if _, err := m.For(&store.Host{Name: "a", ConnectorType: store.ConnectorAgent}); err == nil {
		t.Fatal("agent without client cert accepted")
	}
	if _, err := m.For(&store.Host{Name: "b", ConnectorType: store.ConnectorSSH}); err == nil {
		t.Fatal("ssh without key accepted")
	}
	if _, err := m.For(&store.Host{Name: "c", ConnectorType: "x"}); err == nil {
		t.Fatal("unknown connector accepted")
	}
	if _, err := ParseHostKey(""); err == nil {
		t.Fatal("empty host key accepted")
	}
	if _, err := ParseHostKey("garbage"); err == nil {
		t.Fatal("invalid host key accepted")
	}
	if withDefaultPort("h", 22) != "h:22" || withDefaultPort("h:2222", 22) != "h:2222" || withDefaultPort("::1", 22) != "[::1]:22" {
		t.Fatal("withDefaultPort broken")
	}
}
