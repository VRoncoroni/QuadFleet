package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vroncoroni/quadfleet/internal/api"
	"github.com/vroncoroni/quadfleet/internal/hostops"
	"github.com/vroncoroni/quadfleet/internal/pki"
	"github.com/vroncoroni/quadfleet/internal/testutil"
)

// helperOptionsFile lives next to the test binary; it tells the re-executed
// test binary (acting as `quadfleet-agent internal`) where the fakes are.
func helperOptionsFile() string {
	exe, _ := os.Executable()
	return filepath.Join(filepath.Dir(exe), "qf-internal-test.json")
}

type helperOpts struct {
	Bins       hostops.Bins
	QuadletDir string
}

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "internal" {
		var o helperOpts
		b, err := os.ReadFile(helperOptionsFile())
		if err == nil {
			_ = json.Unmarshal(b, &o)
		}
		os.Exit(RunInternal(os.Args[2:], os.Stdout, InternalOptions{
			Bins:        o.Bins,
			QuadletDirs: []hostops.QuadletDir{{Path: o.QuadletDir, Recursive: true}},
		}))
	}
	os.Exit(m.Run())
}

func currentUser(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return u.Username
}

func newInProcessAgent(t *testing.T) (*Agent, testutil.Env) {
	t.Helper()
	env := testutil.NewEnv(t)
	cfg := &Config{Hostname: "test-host", AllowedUsers: []string{currentUser(t)}, PrivilegeMode: ModeNone, Bins: env.Bins(), QuadletDirs: []string{env.QuadletDir}}
	cfg.ApplyDefaults()
	b, err := NewBackend(cfg, ModeNone)
	if err != nil {
		t.Fatal(err)
	}
	return &Agent{Config: cfg, Backend: b}, env
}

func TestRequestArgsRoundTrip(t *testing.T) {
	reqs := []Request{
		{Op: OpUnits, User: "app"},
		{Op: OpUnit, User: "app", Unit: "a.service"},
		{Op: OpAction, User: "app", Unit: "a.service", Action: "restart"},
		{Op: OpLogs, User: "app", Unit: "a.service", Logs: api.LogQuery{Lines: 20, Since: "2024-01-01 10:00:00", Priority: "err"}},
		{Op: OpDaemonReload, User: "app"},
	}
	for _, r := range reqs {
		got, err := ParseArgs(r.Args())
		if err != nil {
			t.Fatalf("%+v: %v", r, err)
		}
		if r.Op != OpLogs {
			got.Logs = r.Logs
		}
		if got != r {
			t.Fatalf("round trip mismatch: %+v != %+v", got, r)
		}
	}
	for _, bad := range [][]string{
		{"--op=units", "--user=root;id"},
		{"--op=action", "--user=a", "--unit=a.service", "--action=kill"},
		{"--op=units", "--user=a", "extra"},
		{"--op=shell", "--user=a"},
		{"--op=logs", "--user=a", "--unit=a.service", "--since=$(id)"},
	} {
		if _, err := ParseArgs(bad); err == nil {
			t.Errorf("ParseArgs(%v) accepted", bad)
		}
	}
}

func TestWrapperCommandRoundTrip(t *testing.T) {
	reqs := []Request{
		{Op: OpUnits, User: "app"},
		{Op: OpUnit, User: "app", Unit: "a.service"},
		{Op: OpConfig, User: "app", Unit: "a.service"},
		{Op: OpInspect, User: "app", Unit: "a.service"},
		{Op: OpAction, User: "app", Unit: "a.service", Action: "stop"},
		{Op: OpLogs, User: "app", Unit: "a.service", Logs: api.LogQuery{Lines: 20, Since: "2024-01-01 10:00:00", Priority: "3"}},
		{Op: OpDaemonReload, User: "app"},
	}
	for _, r := range reqs {
		cmd := WrapperCommand(r)
		_, got, err := ParseWrapperCommand(cmd)
		if err != nil {
			t.Fatalf("%q: %v", cmd, err)
		}
		if r.Op != OpLogs {
			got.Logs = r.Logs
		}
		if got != r {
			t.Fatalf("%q: %+v != %+v", cmd, got, r)
		}
	}
	for _, bad := range []string{"", "bash", "units", "units a b", "restart app sshd", "restart app x.service; id", "logs a b.service lines=x", "kill app a.service"} {
		if _, _, err := ParseWrapperCommand(bad); err == nil {
			t.Errorf("ParseWrapperCommand(%q) accepted", bad)
		}
	}
}

func TestAgentAllowList(t *testing.T) {
	a, _ := newInProcessAgent(t)
	_, err := a.Handle(context.Background(), Request{Op: OpUnits, User: "nobody-else"})
	if api.AsError(err).Code != api.CodeForbidden {
		t.Fatalf("expected forbidden, got %v", err)
	}
}

func TestInProcessRefusesOtherUsers(t *testing.T) {
	b := &InProcessBackend{}
	_, err := b.Do(context.Background(), Request{Op: OpUnits, User: "definitely-not-me"})
	if api.AsError(err).Code != api.CodeForbidden {
		t.Fatalf("expected forbidden, got %v", err)
	}
}

func TestWrapperExecution(t *testing.T) {
	a, env := newInProcessAgent(t)
	me := currentUser(t)
	var out bytes.Buffer
	if code := a.RunWrapper(context.Background(), "restart "+me+" caddy.service", &out); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	var res api.ActionResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || !res.Success || res.Unit.ActiveState != "active" {
		t.Fatalf("unexpected result %s (%v)", out.String(), err)
	}
	out.Reset()
	if code := a.RunWrapper(context.Background(), "bash -i", &out); code != 1 || !strings.Contains(out.String(), "not allowed") {
		t.Fatalf("expected refusal, got %d %s", code, out.String())
	}
	out.Reset()
	if code := a.RunWrapper(context.Background(), "users", &out); code != 0 || !strings.Contains(out.String(), me) {
		t.Fatalf("users failed: %s", out.String())
	}
	out.Reset()
	if code := a.RunWrapper(context.Background(), "start "+me+" broken.service", &out); code != 1 || !strings.Contains(out.String(), "exec_failed") {
		t.Fatalf("expected exec failure, got %d %s", code, out.String())
	}
	if env.State(t, "broken.service") != "failed" {
		t.Fatal("fake state not updated")
	}
}

type mtlsFixture struct {
	dir    string
	ca     *pki.CA
	server *httptest.Server
}

func newMTLSServer(t *testing.T, a *Agent, allowed []string) *mtlsFixture {
	t.Helper()
	dir := t.TempDir()
	ca, err := pki.InitCA(dir, "test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	crt, key, err := ca.Issue(dir, "agent", []string{"127.0.0.1", "localhost"}, pki.ServerAuth, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	a.Config.TLS = TLSConfig{CertFile: crt, KeyFile: key, ClientCAFile: filepath.Join(dir, pki.CACertFile), AllowedClientNames: allowed}
	tlsCfg, err := ServerTLSConfig(a.Config.TLS)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(a.Handler())
	srv.TLS = tlsCfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &mtlsFixture{dir: dir, ca: ca, server: srv}
}

func (f *mtlsFixture) client(t *testing.T, clientName string) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(f.ca.Cert)
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
	if clientName != "" {
		crt, key, err := f.ca.Issue(f.dir, clientName, nil, pki.ClientAuth, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		pair, err := tls.LoadX509KeyPair(crt, key)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 10 * time.Second}
}

func TestHTTPAgentMTLS(t *testing.T) {
	a, env := newInProcessAgent(t)
	f := newMTLSServer(t, a, []string{"quadfleet-central"})
	me := currentUser(t)
	c := f.client(t, "quadfleet-central")
	base := f.server.URL + "/api/v1"

	get := func(path string, status int) []byte {
		t.Helper()
		resp, err := c.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != status {
			t.Fatalf("GET %s: status %d, want %d: %s", path, resp.StatusCode, status, b)
		}
		return b
	}

	var h api.Health
	_ = json.Unmarshal(get("/health", 200), &h)
	if h.Status != "ok" || h.Hostname != "test-host" || h.Mode != ModeNone {
		t.Fatalf("unexpected health %+v", h)
	}
	var units api.UnitList
	_ = json.Unmarshal(get("/users/"+me+"/units", 200), &units)
	if len(units.Units) != 4 {
		t.Fatalf("expected 4 units, got %+v", units)
	}
	get("/users/"+me+"/units/caddy.service", 200)
	cfgBody := get("/users/"+me+"/units/caddy.service/config", 200)
	if !strings.Contains(string(cfgBody), "docker.io/library/caddy") {
		t.Fatalf("config missing source: %s", cfgBody)
	}
	get("/users/"+me+"/units/caddy.service/inspect", 200)
	logs := get("/users/"+me+"/units/caddy.service/logs?lines=5&priority=err", 200)
	if !strings.Contains(string(logs), "slow request") {
		t.Fatalf("unexpected logs %s", logs)
	}
	get("/users/"+me+"/units/sshd.service", 404)
	get("/users/"+me+"/units/x;id.service", 400)
	get("/users/root2/units", 403)
	get("/users/"+me+"/units/caddy.service/logs?lines=abc", 400)

	resp, err := c.Post(base+"/users/"+me+"/units/caddy.service/action", "application/json", strings.NewReader(`{"action":"stop"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || env.State(t, "caddy.service") != "inactive" {
		t.Fatalf("stop failed: %d", resp.StatusCode)
	}
	resp, err = c.Post(base+"/users/"+me+"/daemon-reload", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("daemon-reload failed: %d", resp.StatusCode)
	}

	// A certificate from the right CA but with another name is refused.
	resp, err = f.client(t, "intruder").Get(base + "/health")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unknown client name, got %d", resp.StatusCode)
	}
	// No client certificate: the TLS handshake fails.
	if resp, err := f.client(t, "").Get(base + "/health"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("request without client certificate succeeded")
	}
}

func writeHelperOptions(t *testing.T, env testutil.Env) {
	t.Helper()
	b, _ := json.Marshal(helperOpts{Bins: env.Bins(), QuadletDir: env.QuadletDir})
	if err := os.WriteFile(helperOptionsFile(), b, 0o644); err != nil { // #nosec G306 -- test file
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(helperOptionsFile()) })
}

func testHelperBackend(t *testing.T, b *HelperBackend) {
	env := testutil.NewEnv(t)
	writeHelperOptions(t, env)
	me := currentUser(t)
	ctx := context.Background()
	raw, err := b.Do(ctx, Request{Op: OpUnits, User: me})
	if err != nil {
		t.Fatal(err)
	}
	var l api.UnitList
	if err := json.Unmarshal(raw, &l); err != nil || len(l.Units) != 4 {
		t.Fatalf("unexpected units %s (%v)", raw, err)
	}
	if _, err := b.Do(ctx, Request{Op: OpAction, User: me, Unit: "caddy.service", Action: "restart"}); err != nil {
		t.Fatal(err)
	}
	_, err = b.Do(ctx, Request{Op: OpAction, User: me, Unit: "nope.service", Action: "restart"})
	if api.AsError(err).Code != api.CodeNotFound {
		t.Fatalf("expected not_found from helper, got %v", err)
	}
	_, err = b.Do(ctx, Request{Op: OpUnits, User: "no-such-user-qf"})
	if api.AsError(err).Code != api.CodeNotFound {
		t.Fatalf("expected not_found for unknown user, got %v", err)
	}
}

func TestHelperBackendSetuid(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("setuid mode requires root")
	}
	exe, _ := os.Executable()
	testHelperBackend(t, &HelperBackend{HelperPath: exe, Setuid: true, Timeout: 20 * time.Second})
}

func TestHelperBackendSudo(t *testing.T) {
	sudo, err := exec.LookPath("sudo")
	if err != nil || exec.Command(sudo, "-n", "true").Run() != nil {
		t.Skip("passwordless sudo not available")
	}
	exe, _ := os.Executable()
	testHelperBackend(t, &HelperBackend{HelperPath: exe, SudoPath: sudo, Timeout: 20 * time.Second})
}

func TestRunInternalRejectsOtherUser(t *testing.T) {
	var out bytes.Buffer
	code := RunInternal([]string{"--op=units", "--user=someone-else"}, &out, InternalOptions{})
	if code != 1 || !strings.Contains(out.String(), "forbidden") {
		t.Fatalf("expected forbidden, got %d %s", code, out.String())
	}
}

func TestConfig(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "agent.yaml")
	_ = os.WriteFile(p, []byte("allowed_users: [appuser]\ncommand_timeout: 30s\n"), 0o600)
	c, err := LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":9443" || c.CommandTimeout != 30*time.Second || !c.UserAllowed("appuser") || c.UserAllowed("root") {
		t.Fatalf("unexpected config %+v", c)
	}
	_ = os.WriteFile(p, []byte("allowed_users: ['bad user']\n"), 0o600)
	if _, err := LoadConfig(p); err == nil {
		t.Fatal("invalid user accepted")
	}
	_ = os.WriteFile(p, []byte("privilege_mode: magic\n"), 0o600)
	if _, err := LoadConfig(p); err == nil {
		t.Fatal("invalid mode accepted")
	}
}
