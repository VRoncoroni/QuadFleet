package auth

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"testing"

	"github.com/vroncoroni/quadfleet/internal/testutil"
)

func TestMain(m *testing.M) {
	BcryptCost = 4
	os.Exit(m.Run())
}

func TestPasswords(t *testing.T) {
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("short password accepted")
	}
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !CheckPassword(h, "correct horse battery") || CheckPassword(h, "wrong password!") || CheckPassword("", "x") {
		t.Fatal("CheckPassword misbehaves")
	}
	if a, b := RandomToken(), RandomToken(); a == b || len(a) < 40 {
		t.Fatal("weak tokens")
	}
	for _, u := range []string{"alice", "a.b@corp.example", "x_1-2"} {
		if !ValidUsername(u) {
			t.Errorf("%q rejected", u)
		}
	}
	for _, u := range []string{"", "-a", "a b", "a/b", "<script>"} {
		if ValidUsername(u) {
			t.Errorf("%q accepted", u)
		}
	}
}

func login(t *testing.T, o *OIDC) (*Identity, error) {
	t.Helper()
	authURL, state, err := o.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Query().Get("state") != state {
		t.Fatal("state not round-tripped")
	}
	return o.Finish(context.Background(), state, loc.Query().Get("code"))
}

func TestOIDCFlow(t *testing.T) {
	idp := testutil.NewFakeIDP(t, "quadfleet")
	o := NewOIDC(OIDCConfig{Issuer: idp.URL, ClientID: "quadfleet", ClientSecret: "s", RedirectURL: "http://localhost/cb", AllowedGroups: []string{"ops", "dev"}})

	idp.SetClaims(map[string]any{"preferred_username": "carol", "name": "Carol", "groups": []any{"ops", "x"}})
	id, err := login(t, o)
	if err != nil {
		t.Fatal(err)
	}
	if id.Username != "carol" || id.DisplayName != "Carol" || len(id.Groups) != 2 {
		t.Fatalf("unexpected identity %+v", id)
	}

	idp.SetClaims(map[string]any{"email": "dave@example.com", "groups": "dev"})
	id, err = login(t, o)
	if err != nil || id.Username != "dave@example.com" || id.Groups[0] != "dev" {
		t.Fatalf("fallback to email failed: %+v %v", id, err)
	}

	idp.SetClaims(map[string]any{"preferred_username": "eve", "groups": []any{"other"}})
	if _, err := login(t, o); err == nil {
		t.Fatal("user outside allowed groups accepted")
	}

	if _, err := o.Finish(context.Background(), "forged-state", "code"); err == nil {
		t.Fatal("unknown state accepted")
	}
}

func TestOIDCDiscoveryFailure(t *testing.T) {
	o := NewOIDC(OIDCConfig{Issuer: "http://127.0.0.1:1", ClientID: "x"})
	if _, _, err := o.Begin(context.Background()); err == nil {
		t.Fatal("expected discovery error")
	}
}
