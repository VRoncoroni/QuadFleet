package httpapi

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/vroncoroni/quadfleet/internal/api"
	"github.com/vroncoroni/quadfleet/internal/server/auth"
	"github.com/vroncoroni/quadfleet/internal/server/rbac"
	"github.com/vroncoroni/quadfleet/internal/server/store"
)

const (
	sessionCookie   = "quadfleet_session"
	oidcStateCookie = "quadfleet_oidc_state"
	csrfHeader      = "X-CSRF-Token"
)

// Request is the authenticated context passed to handlers.
type Request struct {
	*http.Request
	Principal *rbac.Principal
	User      *store.User
	Session   *store.Session
	IP        string
}

type authedHandler func(w http.ResponseWriter, r *Request)

func (s *Server) authed(h authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		req, err := s.authenticate(r)
		if err != nil {
			writeError(w, err)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			got := r.Header.Get(csrfHeader)
			if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(req.Session.CSRFToken)) != 1 {
				writeError(w, api.Errorf(api.CodeForbidden, "missing or invalid CSRF token"))
				return
			}
		}
		h(w, req)
	}
}

func (s *Server) admin(h authedHandler) http.HandlerFunc {
	return s.authed(func(w http.ResponseWriter, r *Request) {
		if !r.Principal.IsAdmin() {
			writeError(w, api.Errorf(api.CodeForbidden, "administrator role required"))
			return
		}
		h(w, r)
	})
}

func (s *Server) authenticate(r *http.Request) (*Request, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return nil, api.Errorf(api.CodeUnauthenticated, "authentication required")
	}
	ctx := r.Context()
	sess, err := s.store.GetSession(ctx, store.HashToken(c.Value))
	if err != nil {
		return nil, api.Errorf(api.CodeUnauthenticated, "session expired")
	}
	u, err := s.store.GetUser(ctx, sess.UserID)
	if err != nil || u.Disabled {
		return nil, api.Errorf(api.CodeUnauthenticated, "account disabled")
	}
	p, err := s.principal(ctx, u, sess.Groups)
	if err != nil {
		return nil, err
	}
	return &Request{Request: r, Principal: p, User: u, Session: sess, IP: s.clientIP(r)}, nil
}

func (s *Server) principal(ctx context.Context, u *store.User, groups []string) (*rbac.Principal, error) {
	perms, err := s.store.PermissionsFor(ctx, u.ID, groups)
	if err != nil {
		return nil, err
	}
	p := &rbac.Principal{UserID: u.ID, Username: u.Username, Groups: groups}
	for _, perm := range perms {
		g := rbac.Grant{LinuxUser: perm.LinuxUser, UnitPattern: perm.UnitPattern, Role: rbac.ParseRole(perm.Role)}
		if perm.HostID != nil {
			g.HostID = *perm.HostID
		}
		p.Grants = append(p.Grants, g)
	}
	return p, nil
}

func (s *Server) handleAuthConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"local_enabled": s.opts.LocalAuth, "oidc_enabled": s.opts.OIDC != nil})
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if !s.opts.LocalAuth {
		writeError(w, api.Errorf(api.CodeForbidden, "local authentication is disabled"))
		return
	}
	var body loginRequest
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	now := s.now()
	if s.limiter.blocked(ip, now) {
		writeError(w, api.Errorf(api.CodeRateLimited, "too many failed login attempts, try again later"))
		return
	}
	u, err := s.store.GetUserByUsername(r.Context(), body.Username)
	hash := ""
	if err == nil && u.AuthSource == "local" && !u.Disabled {
		hash = u.PasswordHash
	}
	if !auth.CheckPassword(hash, body.Password) {
		s.limiter.fail(ip, now)
		s.audit(r.Context(), store.AuditEntry{WebUser: body.Username, SourceIP: ip, Action: "login", Result: store.ResultFailure, Details: "invalid credentials"})
		writeError(w, api.Errorf(api.CodeUnauthenticated, "invalid username or password"))
		return
	}
	s.limiter.reset(ip)
	if err := s.startSession(w, r, u, nil, ip, "local"); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u *store.User, groups []string, ip, method string) error {
	token := auth.RandomToken()
	now := s.now()
	sess := &store.Session{TokenHash: store.HashToken(token), UserID: u.ID, CSRFToken: auth.RandomToken(), Groups: groups, SourceIP: ip, CreatedAt: now, ExpiresAt: now.Add(s.opts.SessionTTL)}
	if err := s.store.CreateSession(r.Context(), sess); err != nil {
		return err
	}
	_ = s.store.TouchLogin(r.Context(), u.ID)
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure is configurable for plain-HTTP development setups only
		Name: sessionCookie, Value: token, Path: "/", HttpOnly: true, Secure: s.opts.SecureCookies,
		SameSite: http.SameSiteLaxMode, Expires: sess.ExpiresAt,
	})
	s.audit(r.Context(), store.AuditEntry{WebUser: u.Username, SourceIP: ip, Action: "login", Result: store.ResultSuccess, Details: method})
	return nil
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	req, err := s.authenticate(r)
	if err == nil {
		if r.Header.Get(csrfHeader) != req.Session.CSRFToken {
			writeError(w, api.Errorf(api.CodeForbidden, "missing or invalid CSRF token"))
			return
		}
		_ = s.store.DeleteSession(r.Context(), req.Session.TokenHash)
		s.audit(r.Context(), store.AuditEntry{WebUser: req.User.Username, SourceIP: req.IP, Action: "logout", Result: store.ResultSuccess})
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // see startSession
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.opts.SecureCookies, SameSite: http.SameSiteLaxMode})
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

type meResponse struct {
	Username    string   `json:"username"`
	DisplayName string   `json:"display_name"`
	AuthSource  string   `json:"auth_source"`
	Groups      []string `json:"groups"`
	IsAdmin     bool     `json:"is_admin"`
	CSRFToken   string   `json:"csrf_token"`
	ExpiresAt   string   `json:"expires_at"`
}

func (s *Server) handleMe(w http.ResponseWriter, r *Request) {
	groups := r.Session.Groups
	if groups == nil {
		groups = []string{}
	}
	writeJSON(w, http.StatusOK, meResponse{
		Username: r.User.Username, DisplayName: r.User.DisplayName, AuthSource: r.User.AuthSource, Groups: groups,
		IsAdmin: r.Principal.IsAdmin(), CSRFToken: r.Session.CSRFToken, ExpiresAt: r.Session.ExpiresAt.Format(time.RFC3339),
	})
}

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if s.opts.OIDC == nil {
		writeError(w, api.Errorf(api.CodeNotFound, "OIDC is not enabled"))
		return
	}
	authURL, state, err := s.opts.OIDC.Begin(r.Context())
	if err != nil {
		s.log.Error("OIDC login", "error", err)
		writeError(w, api.Errorf(api.CodeUnavailable, "identity provider unavailable"))
		return
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // see startSession
		Name: oidcStateCookie, Value: state, Path: "/api/auth/oidc/", MaxAge: 600, HttpOnly: true, Secure: s.opts.SecureCookies, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	fail := func(msg string, err error) {
		s.log.Warn("OIDC callback failed", "error", err)
		s.audit(r.Context(), store.AuditEntry{SourceIP: ip, Action: "login", Result: store.ResultFailure, Details: "oidc: " + msg})
		http.Redirect(w, r, "/#/login?error="+url.QueryEscape(msg), http.StatusFound)
	}
	if s.opts.OIDC == nil {
		writeError(w, api.Errorf(api.CodeNotFound, "OIDC is not enabled"))
		return
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // see startSession
		Name: oidcStateCookie, Value: "", Path: "/api/auth/oidc/", MaxAge: -1, HttpOnly: true, Secure: s.opts.SecureCookies, SameSite: http.SameSiteLaxMode})
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		fail("identity provider error: "+e, errors.New(e))
		return
	}
	c, err := r.Cookie(oidcStateCookie)
	if err != nil || c.Value == "" || subtle.ConstantTimeCompare([]byte(c.Value), []byte(q.Get("state"))) != 1 {
		fail("invalid login state", errors.New("state cookie mismatch"))
		return
	}
	id, err := s.opts.OIDC.Finish(r.Context(), q.Get("state"), q.Get("code"))
	if err != nil {
		fail("login rejected", err)
		return
	}
	u, err := s.store.UpsertOIDCUser(r.Context(), id.Username, id.DisplayName)
	if err != nil {
		fail("account conflict", err)
		return
	}
	if u.Disabled {
		fail("account disabled", errors.New("disabled"))
		return
	}
	if err := s.startSession(w, r, u, id.Groups, ip, "oidc"); err != nil {
		fail("session error", err)
		return
	}
	http.Redirect(w, r, "/#/", http.StatusFound)
}
