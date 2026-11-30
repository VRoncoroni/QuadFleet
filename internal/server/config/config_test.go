package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func write(t *testing.T, content string) string {
	p := filepath.Join(t.TempDir(), "server.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaults(t *testing.T) {
	c, err := Load(write(t, "database: /tmp/x.db\ntrusted_proxies: [127.0.0.1, 10.0.0.0/8]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":8080" || c.SessionTTL != 12*time.Hour || !*c.SecureCookies || !*c.LocalAuth || len(c.Trusted()) != 2 || c.SSH.User != "quadfleet-ctrl" {
		t.Fatalf("unexpected defaults %+v", c)
	}
}

func TestOIDCValidation(t *testing.T) {
	if _, err := Load(write(t, "oidc:\n  enabled: true\n  issuer: https://idp\n")); err == nil {
		t.Fatal("incomplete OIDC accepted")
	}
	t.Setenv("QUADFLEET_OIDC_CLIENT_SECRET", "from-env")
	c, err := Load(write(t, "local_auth: false\noidc:\n  enabled: true\n  issuer: https://idp\n  client_id: q\n  redirect_url: https://q/cb\n  groups_claim: roles\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.OIDC.ClientSecret != "from-env" || c.OIDC.GroupsClaim != "roles" {
		t.Fatalf("unexpected oidc %+v", c.OIDC)
	}
}

func TestInvalid(t *testing.T) {
	for _, content := range []string{
		"local_auth: false\n",
		"tls:\n  cert_file: a\n",
		"trusted_proxies: [nope]\n",
		"listen: [\n",
	} {
		if _, err := Load(write(t, content)); err == nil {
			t.Errorf("config %q accepted", content)
		}
	}
}
