package auth

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// OIDCConfig configures the OpenID Connect provider.
type OIDCConfig struct {
	Issuer           string   `yaml:"issuer"`
	ClientID         string   `yaml:"client_id"`
	ClientSecret     string   `yaml:"client_secret"`
	RedirectURL      string   `yaml:"redirect_url"`
	Scopes           []string `yaml:"scopes"`
	UsernameClaim    string   `yaml:"username_claim"`
	GroupsClaim      string   `yaml:"groups_claim"`
	DisplayNameClaim string   `yaml:"display_name_claim"`
	// AllowedGroups, when set, rejects users that belong to none of them.
	AllowedGroups []string `yaml:"allowed_groups"`
}

// Identity is the result of a successful OIDC login.
type Identity struct {
	Username    string
	DisplayName string
	Groups      []string
}

type pendingAuth struct {
	nonce    string
	verifier string
	expires  time.Time
}

// OIDC drives the authorization code flow with PKCE.
type OIDC struct {
	cfg OIDCConfig

	initMu   sync.Mutex
	verifier *oidc.IDTokenVerifier
	oauth    *oauth2.Config

	mu      sync.Mutex
	pending map[string]pendingAuth
	now     func() time.Time
}

// NewOIDC returns a provider; discovery happens lazily on first use so that
// the control plane can start while the identity provider is unreachable.
func NewOIDC(cfg OIDCConfig) *OIDC {
	if cfg.UsernameClaim == "" {
		cfg.UsernameClaim = "preferred_username"
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	if cfg.DisplayNameClaim == "" {
		cfg.DisplayNameClaim = "name"
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{oidc.ScopeOpenID, "profile", "email", "groups"}
	}
	return &OIDC{cfg: cfg, pending: map[string]pendingAuth{}, now: time.Now}
}

func (o *OIDC) init(ctx context.Context) error {
	o.initMu.Lock()
	defer o.initMu.Unlock()
	if o.oauth != nil {
		return nil
	}
	p, err := oidc.NewProvider(ctx, o.cfg.Issuer)
	if err != nil {
		return fmt.Errorf("OIDC discovery: %w", err)
	}
	o.verifier = p.Verifier(&oidc.Config{ClientID: o.cfg.ClientID})
	o.oauth = &oauth2.Config{
		ClientID:     o.cfg.ClientID,
		ClientSecret: o.cfg.ClientSecret,
		RedirectURL:  o.cfg.RedirectURL,
		Endpoint:     p.Endpoint(),
		Scopes:       o.cfg.Scopes,
	}
	return nil
}

// Begin starts a login and returns the URL to redirect to and the state to
// bind to the browser.
func (o *OIDC) Begin(ctx context.Context) (string, string, error) {
	if err := o.init(ctx); err != nil {
		return "", "", err
	}
	state, nonce, verifier := RandomToken(), RandomToken(), oauth2.GenerateVerifier()
	o.mu.Lock()
	now := o.now()
	for k, p := range o.pending {
		if now.After(p.expires) {
			delete(o.pending, k)
		}
	}
	o.pending[state] = pendingAuth{nonce: nonce, verifier: verifier, expires: now.Add(10 * time.Minute)}
	o.mu.Unlock()
	url := o.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
	return url, state, nil
}

// Finish exchanges the code and validates the ID token.
func (o *OIDC) Finish(ctx context.Context, state, code string) (*Identity, error) {
	if err := o.init(ctx); err != nil {
		return nil, err
	}
	o.mu.Lock()
	p, ok := o.pending[state]
	delete(o.pending, state)
	o.mu.Unlock()
	if !ok || o.now().After(p.expires) {
		return nil, errors.New("unknown or expired login state")
	}
	tok, err := o.oauth.Exchange(ctx, code, oauth2.VerifierOption(p.verifier))
	if err != nil {
		return nil, fmt.Errorf("exchanging code: %w", err)
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok {
		return nil, errors.New("no id_token in token response")
	}
	idt, err := o.verifier.Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("verifying id_token: %w", err)
	}
	if idt.Nonce != p.nonce {
		return nil, errors.New("id_token nonce mismatch")
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		return nil, err
	}
	id := &Identity{
		Username:    stringClaim(claims, o.cfg.UsernameClaim),
		DisplayName: stringClaim(claims, o.cfg.DisplayNameClaim),
		Groups:      listClaim(claims, o.cfg.GroupsClaim),
	}
	if id.Username == "" {
		id.Username = stringClaim(claims, "email")
	}
	if id.Username == "" || !ValidUsername(id.Username) {
		return nil, fmt.Errorf("id_token has no usable %q claim", o.cfg.UsernameClaim)
	}
	if len(o.cfg.AllowedGroups) > 0 && !intersects(id.Groups, o.cfg.AllowedGroups) {
		return nil, fmt.Errorf("user %q is not a member of an allowed group", id.Username)
	}
	return id, nil
}

func stringClaim(c map[string]any, k string) string {
	s, _ := c[k].(string)
	return s
}

func listClaim(c map[string]any, k string) []string {
	switch v := c[k].(type) {
	case string:
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return []string{}
}

func intersects(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}
