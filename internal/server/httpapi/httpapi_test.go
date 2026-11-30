package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/user"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/vroncoroni/quadfleet/internal/agent"
	"github.com/vroncoroni/quadfleet/internal/api"
	"github.com/vroncoroni/quadfleet/internal/server/auth"
	"github.com/vroncoroni/quadfleet/internal/server/connector"
	"github.com/vroncoroni/quadfleet/internal/server/store"
	"github.com/vroncoroni/quadfleet/internal/testutil"
)

// localConnector calls an in-process agent without network.
type localConnector struct{ a *agent.Agent }

func (l localConnector) Health(context.Context) (*api.Health, error) {
	h := l.a.Health()
	return &h, nil
}

func (l localConnector) Do(ctx context.Context, r agent.Request, out any) error {
	raw, err := l.a.Handle(ctx, r)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

type fakeConns struct {
	conns map[string]connector.Connector
}

func (f *fakeConns) For(h *store.Host) (connector.Connector, error) {
	c, ok := f.conns[h.Name]
	if !ok {
		return nil, api.Errorf(api.CodeUnavailable, "host %s unreachable", h.Name)
	}
	return c, nil
}
func (f *fakeConns) Forget(int64) {}

type fixture struct {
	t     *testing.T
	st    *store.Store
	srv   *Server
	ts    *httptest.Server
	env   testutil.Env
	linux string
	host  *store.Host
	idp   *testutil.FakeIDP
}

const password = "correct horse battery"

func TestMain(m *testing.M) {
	auth.BcryptCost = 4
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	os.Exit(m.Run())
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	u, _ := user.Current()
	env := testutil.NewEnv(t)
	cfg := &agent.Config{AllowedUsers: []string{u.Username}, PrivilegeMode: agent.ModeNone, Bins: env.Bins(), QuadletDirs: []string{env.QuadletDir}}
	cfg.ApplyDefaults()
	b, _ := agent.NewBackend(cfg, agent.ModeNone)
	conns := &fakeConns{conns: map[string]connector.Connector{"srv1": localConnector{&agent.Agent{Config: cfg, Backend: b}}}}

	idp := testutil.NewFakeIDP(t, "quadfleet")
	f := &fixture{t: t, st: st, env: env, linux: u.Username, idp: idp}
	static := fstest.MapFS{"index.html": {Data: []byte("<html>QuadFleet</html>")}}
	f.ts = httptest.NewUnstartedServer(nil)
	f.ts.Start()
	oidc := auth.NewOIDC(auth.OIDCConfig{Issuer: idp.URL, ClientID: "quadfleet", RedirectURL: f.ts.URL + "/api/auth/oidc/callback"})
	f.srv = New(st, conns, slog.New(slog.NewTextHandler(io.Discard, nil)), Options{LocalAuth: true, OIDC: oidc, Static: static, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}})
	f.ts.Config.Handler = f.srv.Handler()
	t.Cleanup(f.ts.Close)

	ctx := context.Background()
	f.host = &store.Host{Name: "srv1", Address: "srv1", ConnectorType: store.ConnectorAgent}
	_ = st.CreateHost(ctx, f.host)
	_ = st.CreateHost(ctx, &store.Host{Name: "secret-host", Address: "x", ConnectorType: store.ConnectorAgent})
	if _, err := f.srv.CheckHost(ctx, f.host); err != nil {
		t.Fatal(err)
	}
	pw := password
	for _, name := range []string{"admin", "viewer", "operator", "web-op", "nobody"} {
		if err := CreateLocalUser(ctx, st, UserRequest{Username: name, Password: &pw, Admin: name == "admin"}); err != nil {
			t.Fatal(err)
		}
	}
	grant := func(username, linux, pattern, role string) {
		p, err := BuildPermission(ctx, st, PermissionRequest{Username: username, Host: "srv1", LinuxUser: linux, UnitPattern: pattern, Role: role})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.CreatePermission(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	grant("viewer", f.linux, "*", "viewer")
	grant("operator", f.linux, "*", "operator")
	grant("web-op", f.linux, "caddy*", "operator")
	return f
}

type client struct {
	t    *testing.T
	f    *fixture
	http *http.Client
	csrf string
}

func (f *fixture) client() *client {
	jar, _ := cookiejar.New(nil)
	return &client{t: f.t, f: f, http: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (c *client) do(method, path, body string, headers ...string) (int, []byte) {
	c.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, c.f.ts.URL+path, rd)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.csrf != "" {
		req.Header.Set(csrfHeader, c.csrf)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (c *client) expect(method, path, body string, status int) []byte {
	c.t.Helper()
	got, b := c.do(method, path, body)
	if got != status {
		c.t.Fatalf("%s %s: status %d, want %d: %s", method, path, got, status, b)
	}
	return b
}

func (f *fixture) login(username string) *client {
	c := f.client()
	c.expect("POST", "/api/auth/login", `{"username":"`+username+`","password":"`+password+`"}`, 200)
	var me meResponse
	_ = json.Unmarshal(c.expect("GET", "/api/auth/me", "", 200), &me)
	if me.Username != username || me.CSRFToken == "" {
		f.t.Fatalf("unexpected me %+v", me)
	}
	c.csrf = me.CSRFToken
	return c
}

func (f *fixture) unitPath(unit string) string {
	return "/api/hosts/srv1/users/" + f.linux + "/units/" + unit
}

func TestLoginLogout(t *testing.T) {
	f := newFixture(t)
	c := f.client()
	c.expect("GET", "/api/auth/me", "", 401)
	c.expect("POST", "/api/auth/login", `{"username":"viewer","password":"wrong-password"}`, 401)
	c.expect("POST", "/api/auth/login", `{"username":"ghost","password":"wrong-password"}`, 401)
	if s, _ := c.do("POST", "/api/auth/login", `{"username":"viewer"}`, "Content-Type", "text/plain"); s != 400 {
		t.Fatalf("non-JSON login accepted: %d", s)
	}
	v := f.login("viewer")
	var me meResponse
	_ = json.Unmarshal(v.expect("GET", "/api/auth/me", "", 200), &me)
	if me.IsAdmin {
		t.Fatal("viewer reported as admin")
	}
	csrf := v.csrf
	v.csrf = ""
	v.expect("POST", "/api/auth/logout", "", 403)
	v.csrf = csrf
	v.expect("POST", "/api/auth/logout", "", 200)
	v.expect("GET", "/api/auth/me", "", 401)

	entries, _, _ := f.st.ListAudit(context.Background(), store.AuditFilter{Action: "login"})
	var failures int
	for _, e := range entries {
		if e.Result == store.ResultFailure {
			failures++
		}
	}
	if failures != 2 {
		t.Fatalf("expected 2 failed logins audited, got %d", failures)
	}
}

func TestLoginRateLimit(t *testing.T) {
	f := newFixture(t)
	c := f.client()
	for i := 0; i < 10; i++ {
		c.expect("POST", "/api/auth/login", `{"username":"viewer","password":"wrong-password"}`, 401)
	}
	c.expect("POST", "/api/auth/login", `{"username":"viewer","password":"`+password+`"}`, 429)
}

func TestDisabledUserLosesAccess(t *testing.T) {
	f := newFixture(t)
	v := f.login("viewer")
	a := f.login("admin")
	u, _ := f.st.GetUserByUsername(context.Background(), "viewer")
	a.expect("PUT", "/api/admin/users/"+itoa(u.ID), `{"disabled":true}`, 200)
	v.expect("GET", "/api/overview", "", 401)
	f.client().expect("POST", "/api/auth/login", `{"username":"viewer","password":"`+password+`"}`, 401)
}

func itoa(i int64) string { b, _ := json.Marshal(i); return string(b) }

func TestOverviewAndRBACFiltering(t *testing.T) {
	f := newFixture(t)
	var ov struct {
		Hosts []OverviewHost `json:"hosts"`
	}
	_ = json.Unmarshal(f.login("web-op").expect("GET", "/api/overview", "", 200), &ov)
	if len(ov.Hosts) != 1 || ov.Hosts[0].Name != "srv1" {
		t.Fatalf("unexpected hosts %+v", ov.Hosts)
	}
	units := ov.Hosts[0].Users[0].Units
	if len(units) != 1 || units[0].UnitName != "caddy.service" || units[0].Role != "operator" || units[0].QuadletPath != "" {
		t.Fatalf("pattern filtering failed: %+v", units)
	}
	if ov.Hosts[0].Users[0].CanDaemonReload {
		t.Fatal("pattern-scoped operator must not daemon-reload")
	}

	var adminOv struct{ Hosts []OverviewHost }
	_ = json.Unmarshal(f.login("admin").expect("GET", "/api/overview", "", 200), &adminOv)
	if len(adminOv.Hosts) != 2 || adminOv.Hosts[0].Name != "secret-host" || adminOv.Hosts[0].Error == "" || adminOv.Hosts[1].Error != "" {
		t.Fatalf("admin should see both hosts, the unchecked one with an error: %+v", adminOv.Hosts)
	}

	n := f.login("nobody")
	var nobodyOv struct{ Hosts []OverviewHost }
	_ = json.Unmarshal(n.expect("GET", "/api/overview", "", 200), &nobodyOv)
	if len(nobodyOv.Hosts) != 0 {
		t.Fatal("user without grants sees hosts")
	}
	n.expect("GET", f.unitPath("caddy.service"), "", 404)
	n.expect("GET", "/api/hosts/srv1/users", "", 404)

	w := f.login("web-op")
	w.expect("GET", f.unitPath("app-pod.service"), "", 404)
	w.expect("GET", "/api/hosts/secret-host/users/x/units", "", 404)
	w.expect("GET", "/api/hosts/srv1/users/root;id/units", "", 400)
}

func TestActions(t *testing.T) {
	f := newFixture(t)
	v := f.login("viewer")
	v.expect("POST", f.unitPath("caddy.service")+"/action", `{"action":"stop"}`, 403)
	if f.env.State(t, "caddy.service") != "active" {
		t.Fatal("viewer was able to stop the unit")
	}
	o := f.login("operator")
	o.csrf = "forged"
	o.expect("POST", f.unitPath("caddy.service")+"/action", `{"action":"stop"}`, 403)
	o = f.login("operator")
	var res api.ActionResult
	_ = json.Unmarshal(o.expect("POST", f.unitPath("caddy.service")+"/action", `{"action":"stop"}`, 200), &res)
	if !res.Success || res.Unit.ActiveState != "inactive" || res.Host != "srv1" || f.env.State(t, "caddy.service") != "inactive" {
		t.Fatalf("stop failed: %+v", res)
	}
	o.expect("POST", f.unitPath("caddy.service")+"/action", `{"action":"kill"}`, 400)
	b := o.expect("POST", f.unitPath("broken.service")+"/action", `{"action":"start"}`, 422)
	if !strings.Contains(string(b), "failed") {
		t.Fatalf("unexpected failure body %s", b)
	}
	o.expect("POST", "/api/hosts/srv1/users/"+f.linux+"/daemon-reload", "", 200)
	f.login("web-op").expect("POST", "/api/hosts/srv1/users/"+f.linux+"/daemon-reload", "", 403)

	entries, _, _ := f.st.ListAudit(context.Background(), store.AuditFilter{Host: "srv1"})
	summary := map[string]int{}
	for _, e := range entries {
		summary[e.WebUser+"/"+e.Action+"/"+e.Result]++
	}
	for _, want := range []string{"viewer/stop/failure", "operator/stop/success", "operator/start/failure", "operator/daemon-reload/success", "web-op/daemon-reload/failure"} {
		if summary[want] != 1 {
			t.Errorf("missing audit entry %s in %v", want, summary)
		}
	}
}

func TestMaskingAndReveal(t *testing.T) {
	f := newFixture(t)
	v := f.login("viewer")
	b := v.expect("GET", f.unitPath("caddy.service")+"/config", "", 200)
	if strings.Contains(string(b), "hunter2") || strings.Contains(string(b), "s3cr3t") || !strings.Contains(string(b), "docker.io/library/caddy") {
		t.Fatalf("config not masked: %s", b)
	}
	b = v.expect("GET", f.unitPath("caddy.service")+"/inspect", "", 200)
	if strings.Contains(string(b), "hunter2") || !strings.Contains(string(b), "MODE=prod") {
		t.Fatalf("inspect not masked: %s", b)
	}
	b = v.expect("GET", f.unitPath("caddy.service"), "", 200)
	if strings.Contains(string(b), "hunter2") {
		t.Fatalf("properties not masked: %s", b)
	}
	v.expect("GET", f.unitPath("caddy.service")+"/config?reveal=true", "", 403)
	b = f.login("operator").expect("GET", f.unitPath("caddy.service")+"/inspect?reveal=true", "", 200)
	if !strings.Contains(string(b), "hunter2") {
		t.Fatalf("reveal did not reveal: %s", b)
	}
	entries, _, _ := f.st.ListAudit(context.Background(), store.AuditFilter{Action: "reveal_secrets"})
	if len(entries) != 2 {
		t.Fatalf("expected 2 reveal audit entries, got %d", len(entries))
	}
}

func TestLogs(t *testing.T) {
	f := newFixture(t)
	v := f.login("viewer")
	var l api.Logs
	_ = json.Unmarshal(v.expect("GET", f.unitPath("caddy.service")+"/logs?lines=50&q=SLOW", "", 200), &l)
	if len(l.Entries) != 1 || l.Entries[0].Message != "slow request" {
		t.Fatalf("search filter failed: %+v", l)
	}
	v.expect("GET", f.unitPath("caddy.service")+"/logs?priority=loud", "", 400)
	v.expect("GET", f.unitPath("caddy.service")+"/logs?lines=x", "", 400)
}

func TestAdmin(t *testing.T) {
	f := newFixture(t)
	f.login("operator").expect("GET", "/api/admin/hosts", "", 403)
	a := f.login("admin")
	var hosts struct{ Hosts []store.Host }
	_ = json.Unmarshal(a.expect("GET", "/api/admin/hosts", "", 200), &hosts)
	if len(hosts.Hosts) != 2 || hosts.Hosts[1].LinuxUsers[0] != f.linux || hosts.Hosts[1].Status != "online" {
		t.Fatalf("unexpected hosts %+v", hosts.Hosts)
	}
	a.expect("POST", "/api/admin/hosts", `{"name":"bad host","address":"x","connector_type":"agent_mtls"}`, 400)
	a.expect("POST", "/api/admin/hosts", `{"name":"s2","address":"x","connector_type":"ssh"}`, 400)
	a.expect("POST", "/api/admin/hosts", `{"name":"srv1","address":"x","connector_type":"agent_mtls"}`, 409)
	a.expect("POST", "/api/admin/hosts", `{"name":"s3","address":"x","connector_type":"agent_mtls","extra":1}`, 400)
	var h store.Host
	_ = json.Unmarshal(a.expect("POST", "/api/admin/hosts", `{"name":"s2","address":"s2.example:9443","connector_type":"agent_mtls"}`, 201), &h)
	a.expect("PUT", "/api/admin/hosts/"+itoa(h.ID), `{"name":"s2","address":"s2.example:9444","connector_type":"agent_mtls"}`, 200)
	var check map[string]any
	_ = json.Unmarshal(a.expect("POST", "/api/admin/hosts/"+itoa(h.ID)+"/check", "", 200), &check)
	if check["error"] == nil {
		t.Fatal("check of unreachable host should report an error")
	}
	a.expect("DELETE", "/api/admin/hosts/"+itoa(h.ID), "", 200)
	a.expect("DELETE", "/api/admin/hosts/"+itoa(h.ID), "", 404)

	a.expect("POST", "/api/admin/users", `{"username":"new","password":"short"}`, 400)
	var nu store.User
	_ = json.Unmarshal(a.expect("POST", "/api/admin/users", `{"username":"new","password":"`+password+`"}`, 201), &nu)
	a.expect("POST", "/api/admin/users", `{"username":"new","password":"`+password+`"}`, 409)
	a.expect("POST", "/api/admin/permissions", `{"username":"new","host":"*","linux_user":"*","unit_pattern":"[","role":"viewer"}`, 400)
	a.expect("POST", "/api/admin/permissions", `{"username":"new","oidc_group":"g","role":"viewer"}`, 400)
	a.expect("POST", "/api/admin/permissions", `{"username":"new","role":"superuser"}`, 400)
	a.expect("POST", "/api/admin/permissions", `{"username":"ghost","role":"viewer"}`, 404)
	var p store.Permission
	_ = json.Unmarshal(a.expect("POST", "/api/admin/permissions", `{"username":"new","host":"srv1","linux_user":"`+f.linux+`","unit_pattern":"app*","role":"viewer"}`, 201), &p)
	var ov struct{ Hosts []OverviewHost }
	_ = json.Unmarshal(f.login("new").expect("GET", "/api/overview", "", 200), &ov)
	if len(ov.Hosts) != 1 || len(ov.Hosts[0].Users[0].Units) != 1 || ov.Hosts[0].Users[0].Units[0].UnitName != "app-pod.service" {
		t.Fatalf("new permission not effective: %+v", ov)
	}
	a.expect("DELETE", "/api/admin/permissions/"+itoa(p.ID), "", 200)
	a.expect("DELETE", "/api/admin/users/"+itoa(nu.ID), "", 200)
	me, _ := f.st.GetUserByUsername(context.Background(), "admin")
	a.expect("DELETE", "/api/admin/users/"+itoa(me.ID), "", 400)

	var audit struct {
		Entries []store.AuditEntry
		Total   int
	}
	_ = json.Unmarshal(a.expect("GET", "/api/admin/audit?action=host.create&limit=10", "", 200), &audit)
	if audit.Total != 4 {
		t.Fatalf("expected 4 host.create audit entries, got %d", audit.Total)
	}
}

func TestOIDCLogin(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	p, _ := BuildPermission(ctx, f.st, PermissionRequest{OIDCGroup: "platform", Host: "*", LinuxUser: "*", UnitPattern: "*", Role: "operator"})
	_ = f.st.CreatePermission(ctx, p)
	f.idp.SetClaims(map[string]any{"preferred_username": "olivia", "name": "Olivia", "groups": []any{"platform"}})

	c := f.client()
	resp, err := c.http.Get(f.ts.URL + "/api/auth/oidc/login")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(loc, f.idp.URL) {
		t.Fatalf("unexpected redirect %d %s", resp.StatusCode, loc)
	}
	resp, err = c.http.Get(loc) // IdP redirects back to the callback
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	resp, err = c.http.Get(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.Header.Get("Location") != "/#/" {
		t.Fatalf("callback failed: %s", resp.Header.Get("Location"))
	}
	var me meResponse
	_ = json.Unmarshal(c.expect("GET", "/api/auth/me", "", 200), &me)
	if me.Username != "olivia" || me.AuthSource != "oidc" || me.Groups[0] != "platform" {
		t.Fatalf("unexpected me %+v", me)
	}
	c.csrf = me.CSRFToken
	c.expect("POST", f.unitPath("caddy.service")+"/action", `{"action":"restart"}`, 200)

	// A callback without the state cookie is rejected.
	other := f.client()
	resp, _ = other.http.Get(f.ts.URL + "/api/auth/oidc/callback?state=x&code=y")
	_ = resp.Body.Close()
	if !strings.Contains(resp.Header.Get("Location"), "error=") {
		t.Fatal("forged callback accepted")
	}
	// Local login cannot be used for an OIDC account.
	f.client().expect("POST", "/api/auth/login", `{"username":"olivia","password":"`+password+`"}`, 401)
}

func TestMiscEndpoints(t *testing.T) {
	f := newFixture(t)
	c := f.client()
	b := c.expect("GET", "/", "", 200)
	if !strings.Contains(string(b), "QuadFleet") {
		t.Fatal("static UI not served")
	}
	c.expect("GET", "/healthz", "", 200)
	c.expect("GET", "/api/nope", "", 404)
	var cfg map[string]bool
	_ = json.Unmarshal(c.expect("GET", "/api/auth/config", "", 200), &cfg)
	if !cfg["local_enabled"] || !cfg["oidc_enabled"] {
		t.Fatalf("unexpected auth config %v", cfg)
	}
	resp, _ := c.http.Get(f.ts.URL + "/api/auth/config")
	_ = resp.Body.Close()
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'self'") || resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatal("security headers missing")
	}
	var hosts struct{ Hosts []HostView }
	_ = json.Unmarshal(f.login("viewer").expect("GET", "/api/hosts", "", 200), &hosts)
	if len(hosts.Hosts) != 1 || hosts.Hosts[0].LinuxUsers[0] != f.linux {
		t.Fatalf("unexpected hosts %+v", hosts)
	}
}

func TestClientIP(t *testing.T) {
	s := &Server{opts: Options{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.1.2.3:5555"
	req.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.7")
	if got := s.clientIP(req); got != "203.0.113.9" {
		t.Fatalf("got %s", got)
	}
	req.RemoteAddr = "198.51.100.1:5555"
	if got := s.clientIP(req); got != "198.51.100.1" {
		t.Fatalf("untrusted peer must not be able to spoof: %s", got)
	}
}
