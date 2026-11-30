//go:build e2e

// Package e2e builds the real binaries and runs a complete scenario:
// PKI bootstrap, CLI administration, control plane, mTLS agent and SSH
// wrapper (driven through an in-process SSH server), using fake
// systemctl/journalctl/podman binaries.
package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vroncoroni/quadfleet/internal/testutil"
)

type bins struct{ agent, server string }

func build(t *testing.T) bins {
	t.Helper()
	dir := t.TempDir()
	b := bins{agent: filepath.Join(dir, "quadfleet-agent"), server: filepath.Join(dir, "quadfleet-server")}
	for out, pkg := range map[string]string{b.agent: "./cmd/quadfleet-agent", b.server: "./cmd/quadfleet-server"} {
		cmd := exec.Command("go", "build", "-o", out, pkg)
		cmd.Dir = "../.."
		if o, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", pkg, err, o)
		}
	}
	return b
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func run(t *testing.T, stdin string, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", filepath.Base(name), args, err, out)
	}
	return string(out)
}

func start(t *testing.T, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	var logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
		}
		if t.Failed() {
			t.Logf("%s logs:\n%s", filepath.Base(name), logs.String())
		}
	})
}

func waitTCP(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.Dial("tcp", addr); err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s did not start listening", addr)
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

type session struct {
	t    *testing.T
	base string
	c    *http.Client
	csrf string
}

func login(t *testing.T, base, username, password string) *session {
	jar, _ := cookiejar.New(nil)
	s := &session{t: t, base: base, c: &http.Client{Jar: jar, Timeout: 30 * time.Second}}
	s.call("POST", "/api/auth/login", fmt.Sprintf(`{"username":%q,"password":%q}`, username, password), 200, nil)
	var me struct {
		CSRFToken string `json:"csrf_token"`
	}
	s.call("GET", "/api/auth/me", "", 200, &me)
	s.csrf = me.CSRFToken
	return s
}

func (s *session) call(method, path, body string, status int, out any) []byte {
	s.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, s.base+path, rd)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if s.csrf != "" {
		req.Header.Set("X-CSRF-Token", s.csrf)
	}
	resp, err := s.c.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != status {
		s.t.Fatalf("%s %s: status %d, want %d: %s", method, path, resp.StatusCode, status, b)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			s.t.Fatalf("decoding %s: %v", path, err)
		}
	}
	return b
}

type overview struct {
	Hosts []struct {
		Name   string
		Status string
		Error  string
		Users  []struct {
			LinuxUser string `json:"linux_user"`
			Error     string
			Units     []struct {
				UnitName    string `json:"unit_name"`
				ActiveState string `json:"active_state"`
				Role        string
			}
		}
	}
}

func TestEndToEnd(t *testing.T) {
	b := build(t)
	me, _ := user.Current()
	work := t.TempDir()
	pkiDir := filepath.Join(work, "pki")
	db := filepath.Join(work, "quadfleet.db")

	// 1. PKI bootstrap through the CLI.
	run(t, "", b.server, "pki", "init", "--dir", pkiDir)
	run(t, "", b.server, "pki", "issue", "--dir", pkiDir, "--name", "agent-1", "--hosts", "127.0.0.1,localhost")
	run(t, "", b.server, "pki", "issue", "--dir", pkiDir, "--name", "quadfleet-central", "--client")

	// 2. Two fake hosts: one served by the mTLS agent, one by the SSH wrapper.
	envAgent := testutil.NewEnv(t)
	envSSH := testutil.NewEnv(t)
	agentPort := freePort(t)
	agentCfg := filepath.Join(work, "agent.yaml")
	write(t, agentCfg, fmt.Sprintf(`hostname: agent-1
listen: 127.0.0.1:%d
tls:
  cert_file: %s
  key_file: %s
  client_ca_file: %s
  allowed_client_names: [quadfleet-central]
allowed_users: [%s]
privilege_mode: none
bins: {systemctl: %s, journalctl: %s, podman: %s}
quadlet_dirs: [%s]
`, agentPort, filepath.Join(pkiDir, "agent-1.crt"), filepath.Join(pkiDir, "agent-1.key"), filepath.Join(pkiDir, "ca.crt"),
		me.Username, envAgent.Bins().Systemctl, envAgent.Bins().Journalctl, envAgent.Bins().Podman, envAgent.QuadletDir))
	run(t, "", b.agent, "check-config", "--config", agentCfg)
	start(t, b.agent, "serve", "--config", agentCfg)

	wrapperCfg := filepath.Join(work, "wrapper.yaml")
	write(t, wrapperCfg, fmt.Sprintf(`allowed_users: [%s]
privilege_mode: none
bins: {systemctl: %s, journalctl: %s, podman: %s}
quadlet_dirs: [%s]
`, me.Username, envSSH.Bins().Systemctl, envSSH.Bins().Journalctl, envSSH.Bins().Podman, envSSH.QuadletDir))
	// The SSH server mimics sshd + `command="quadfleet-agent ssh-wrapper"`.
	sshd := testutil.StartSSHServer(t, func(cmd string, out io.Writer) int {
		c := exec.Command(b.agent, "ssh-wrapper", "--config", wrapperCfg)
		c.Env = append(os.Environ(), "SSH_ORIGINAL_COMMAND="+cmd)
		c.Stdout = out
		if err := c.Run(); err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				return ee.ExitCode()
			}
			return 255
		}
		return 0
	})
	hostKeyFile := filepath.Join(work, "ssh_host_key.pub")
	write(t, hostKeyFile, sshd.HostKeyLine())

	// 3. Control plane configuration and administration through the CLI.
	serverPort := freePort(t)
	serverCfg := filepath.Join(work, "server.yaml")
	write(t, serverCfg, fmt.Sprintf(`listen: 127.0.0.1:%d
database: %s
secure_cookies: false
health_interval: 2s
agent_client:
  cert_file: %s
  key_file: %s
  ca_file: %s
ssh:
  key_file: %s
`, serverPort, db, filepath.Join(pkiDir, "quadfleet-central.crt"), filepath.Join(pkiDir, "quadfleet-central.key"), filepath.Join(pkiDir, "ca.crt"), sshd.ClientKeyFile))
	const adminPW, opPW = "admin password 123", "operator password 1"
	run(t, adminPW+"\n", b.server, "user", "add", "--config", serverCfg, "--username", "admin", "--admin", "--password-stdin")
	run(t, opPW+"\n", b.server, "user", "add", "--config", serverCfg, "--username", "ops", "--password-stdin")
	run(t, "", b.server, "host", "add", "--config", serverCfg, "--name", "agent-1", "--address", fmt.Sprintf("127.0.0.1:%d", agentPort))
	run(t, "", b.server, "host", "add", "--config", serverCfg, "--name", "ssh-1", "--connector", "ssh", "--address", sshd.Addr, "--ssh-host-key-file", hostKeyFile)
	run(t, "", b.server, "perm", "add", "--config", serverCfg, "--username", "ops", "--host", "agent-1", "--linux-user", me.Username, "--units", "caddy*", "--role", "operator")
	run(t, "", b.server, "perm", "add", "--config", serverCfg, "--username", "ops", "--host", "ssh-1", "--role", "viewer")
	if out := run(t, "", b.server, "perm", "list", "--config", serverCfg); strings.Count(out, "\n") != 3 {
		t.Fatalf("unexpected permissions:\n%s", out)
	}
	start(t, b.server, "serve", "--config", serverCfg)
	base := fmt.Sprintf("http://127.0.0.1:%d", serverPort)
	waitTCP(t, strings.TrimPrefix(base, "http://"))

	// 4. Wait until the monitor has seen both hosts online.
	admin := login(t, base, "admin", adminPW)
	deadline := time.Now().Add(20 * time.Second)
	for {
		var hosts struct {
			Hosts []struct {
				Name          string
				Status        string
				StatusMessage string `json:"status_message"`
			}
		}
		admin.call("GET", "/api/admin/hosts", "", 200, &hosts)
		online := 0
		for _, h := range hosts.Hosts {
			if h.Status == "online" {
				online++
			}
		}
		if online == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("hosts not online: %+v", hosts)
		}
		time.Sleep(500 * time.Millisecond)
	}

	// 5. Admin sees all 8 units across both hosts.
	var ov overview
	admin.call("GET", "/api/overview", "", 200, &ov)
	total := 0
	for _, h := range ov.Hosts {
		for _, u := range h.Users {
			if u.Error != "" {
				t.Fatalf("%s/%s: %s", h.Name, u.LinuxUser, u.Error)
			}
			total += len(u.Units)
		}
	}
	if total != 8 {
		t.Fatalf("expected 8 units, got %d: %+v", total, ov)
	}

	// 6. The operator sees caddy on agent-1 (operator) and everything on ssh-1 (viewer).
	ops := login(t, base, "ops", opPW)
	ops.call("GET", "/api/overview", "", 200, &ov)
	roles := map[string]string{}
	for _, h := range ov.Hosts {
		for _, u := range h.Users {
			for _, unit := range u.Units {
				roles[h.Name+"/"+unit.UnitName] = unit.Role
			}
		}
	}
	if len(roles) != 5 || roles["agent-1/caddy.service"] != "operator" || roles["ssh-1/caddy.service"] != "viewer" {
		t.Fatalf("unexpected visibility %v", roles)
	}

	unit := func(host, u string) string { return "/api/hosts/" + host + "/users/" + me.Username + "/units/" + u }
	// Lifecycle through mTLS.
	ops.call("POST", unit("agent-1", "caddy.service")+"/action", `{"action":"restart"}`, 200, nil)
	ops.call("POST", unit("agent-1", "caddy.service")+"/action", `{"action":"stop"}`, 200, nil)
	if envAgent.State(t, "caddy.service") != "inactive" {
		t.Fatal("stop did not reach the agent host")
	}
	// Viewer on the SSH host cannot act.
	ops.call("POST", unit("ssh-1", "caddy.service")+"/action", `{"action":"stop"}`, 403, nil)
	if envSSH.State(t, "caddy.service") != "active" {
		t.Fatal("forbidden action reached the host")
	}
	// Admin acts through SSH.
	admin.call("POST", unit("ssh-1", "caddy.service")+"/action", `{"action":"stop"}`, 200, nil)
	if envSSH.State(t, "caddy.service") != "inactive" {
		t.Fatal("stop did not reach the SSH host")
	}
	admin.call("POST", "/api/hosts/ssh-1/users/"+me.Username+"/daemon-reload", "", 200, nil)

	// Logs, config (masked), inspect through both connectors.
	for _, host := range []string{"agent-1", "ssh-1"} {
		var logs struct{ Entries []struct{ Message string } }
		ops.call("GET", unit(host, "caddy.service")+"/logs?lines=10&priority=4&since=-1h", "", 200, &logs)
		if len(logs.Entries) != 3 {
			t.Fatalf("%s: unexpected logs %+v", host, logs)
		}
		cfg := string(ops.call("GET", unit(host, "caddy.service")+"/config", "", 200, nil))
		if !strings.Contains(cfg, "docker.io/library/caddy") || strings.Contains(cfg, "hunter2") {
			t.Fatalf("%s: config not masked: %s", host, cfg)
		}
		ins := string(ops.call("GET", unit(host, "caddy.service")+"/inspect", "", 200, nil))
		if !strings.Contains(ins, "systemd-caddy") || strings.Contains(ins, "s3cr3t") {
			t.Fatalf("%s: inspect not masked: %s", host, ins)
		}
	}
	// Non-Quadlet units are refused by the host even for admins.
	admin.call("GET", unit("agent-1", "sshd.service"), "", 404, nil)
	admin.call("GET", unit("ssh-1", "sshd.service"), "", 404, nil)
	// Failing action surfaces the systemctl error.
	admin.call("POST", unit("agent-1", "broken.service")+"/action", `{"action":"start"}`, 422, nil)

	// 7. Audit trail.
	var audit struct{ Total int }
	admin.call("GET", "/api/admin/audit?limit=100", "", 200, &audit)
	raw := string(admin.call("GET", "/api/admin/audit?limit=100", "", 200, nil))
	for _, want := range []string{`"action":"restart"`, `"action":"daemon-reload"`, `"result":"failure"`, `"web_user":"ops"`} {
		if !strings.Contains(raw, want) {
			t.Errorf("audit log misses %s", want)
		}
	}
	if audit.Total < 8 {
		t.Fatalf("expected at least 8 audit entries, got %d", audit.Total)
	}

	// 8. Web UI is served.
	resp, err := http.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "js/app.js") {
		t.Fatal("web UI not served")
	}
}
