// Package httpapi implements the REST API and the web UI hosting of the
// QuadFleet control plane.
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/vroncoroni/quadfleet/internal/api"
	"github.com/vroncoroni/quadfleet/internal/server/auth"
	"github.com/vroncoroni/quadfleet/internal/server/connector"
	"github.com/vroncoroni/quadfleet/internal/server/store"
)

// Connectors resolves the connector of a host.
type Connectors interface {
	For(h *store.Host) (connector.Connector, error)
	Forget(id int64)
}

// Options configures the server.
type Options struct {
	SessionTTL     time.Duration
	SecureCookies  bool
	TrustedProxies []netip.Prefix
	LocalAuth      bool
	OIDC           *auth.OIDC
	// Static is the web UI; nil disables it.
	Static fs.FS
	// RequestTimeout bounds calls to hosts.
	RequestTimeout time.Duration
}

// Server is the control-plane HTTP server.
type Server struct {
	store   *store.Store
	conns   Connectors
	log     *slog.Logger
	opts    Options
	limiter *loginLimiter
	now     func() time.Time
}

// New creates a server.
func New(st *store.Store, conns Connectors, log *slog.Logger, opts Options) *Server {
	if opts.SessionTTL <= 0 {
		opts.SessionTTL = 12 * time.Hour
	}
	if opts.RequestTimeout <= 0 {
		opts.RequestTimeout = 60 * time.Second
	}
	if log == nil {
		log = slog.Default()
	}
	return &Server{store: st, conns: conns, log: log, opts: opts, limiter: newLoginLimiter(10, 15*time.Minute), now: time.Now}
}

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := s.store.Ping(r.Context()); err != nil {
			writeError(w, api.Errorf(api.CodeUnavailable, "database unavailable"))
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	// Authentication.
	mux.HandleFunc("GET /api/auth/config", s.handleAuthConfig)
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/auth/me", s.authed(s.handleMe))
	mux.HandleFunc("GET /api/auth/oidc/login", s.handleOIDCLogin)
	mux.HandleFunc("GET /api/auth/oidc/callback", s.handleOIDCCallback)

	// Hosts and units.
	mux.HandleFunc("GET /api/overview", s.authed(s.handleOverview))
	mux.HandleFunc("GET /api/hosts", s.authed(s.handleHosts))
	mux.HandleFunc("GET /api/hosts/{host}/users", s.authed(s.handleHostUsers))
	mux.HandleFunc("GET /api/hosts/{host}/users/{user}/units", s.authed(s.handleUnits))
	mux.HandleFunc("GET /api/hosts/{host}/users/{user}/units/{unit}", s.authed(s.handleUnit))
	mux.HandleFunc("GET /api/hosts/{host}/users/{user}/units/{unit}/config", s.authed(s.handleConfig))
	mux.HandleFunc("GET /api/hosts/{host}/users/{user}/units/{unit}/inspect", s.authed(s.handleInspect))
	mux.HandleFunc("GET /api/hosts/{host}/users/{user}/units/{unit}/logs", s.authed(s.handleLogs))
	mux.HandleFunc("POST /api/hosts/{host}/users/{user}/units/{unit}/action", s.authed(s.handleAction))
	mux.HandleFunc("POST /api/hosts/{host}/users/{user}/daemon-reload", s.authed(s.handleDaemonReload))

	// Administration.
	mux.HandleFunc("GET /api/admin/hosts", s.admin(s.handleAdminListHosts))
	mux.HandleFunc("POST /api/admin/hosts", s.admin(s.handleAdminCreateHost))
	mux.HandleFunc("PUT /api/admin/hosts/{id}", s.admin(s.handleAdminUpdateHost))
	mux.HandleFunc("DELETE /api/admin/hosts/{id}", s.admin(s.handleAdminDeleteHost))
	mux.HandleFunc("POST /api/admin/hosts/{id}/check", s.admin(s.handleAdminCheckHost))
	mux.HandleFunc("GET /api/admin/users", s.admin(s.handleAdminListUsers))
	mux.HandleFunc("POST /api/admin/users", s.admin(s.handleAdminCreateUser))
	mux.HandleFunc("PUT /api/admin/users/{id}", s.admin(s.handleAdminUpdateUser))
	mux.HandleFunc("DELETE /api/admin/users/{id}", s.admin(s.handleAdminDeleteUser))
	mux.HandleFunc("GET /api/admin/permissions", s.admin(s.handleAdminListPermissions))
	mux.HandleFunc("POST /api/admin/permissions", s.admin(s.handleAdminCreatePermission))
	mux.HandleFunc("DELETE /api/admin/permissions/{id}", s.admin(s.handleAdminDeletePermission))
	mux.HandleFunc("GET /api/admin/audit", s.admin(s.handleAdminAudit))

	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, api.Errorf(api.CodeNotFound, "no such endpoint"))
	})
	if s.opts.Static != nil {
		mux.Handle("/", staticHandler(s.opts.Static))
	}
	return s.recoverer(s.securityHeaders(mux))
}

func staticHandler(fsys fs.FS) http.Handler {
	files := http.FileServerFS(fsys)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeError(w, api.Errorf(api.CodeNotFound, "not found"))
			return
		}
		if strings.HasSuffix(r.URL.Path, ".js") || strings.HasSuffix(r.URL.Path, ".css") || r.URL.Path == "/" {
			w.Header().Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if s.opts.SecureCookies {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler { //nolint:errorlint // sentinel compared by identity as documented
					panic(v)
				}
				s.log.Error("panic serving request", "path", r.URL.Path, "panic", v, "stack", string(debug.Stack()))
				writeError(w, api.Errorf(api.CodeInternal, "internal error"))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// clientIP returns the client address, honouring X-Forwarded-For only when
// the direct peer is a trusted proxy.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil || !s.trusted(peer) {
		return host
	}
	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return host
	}
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		ip, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			break
		}
		if !s.trusted(ip) {
			return ip.String()
		}
		host = ip.String()
	}
	return host
}

func (s *Server) trusted(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range s.opts.TrustedProxies {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, err error) {
	e := api.AsError(err)
	writeJSON(w, api.HTTPStatus(e.Code), e)
}

func decodeJSON(r *http.Request, v any) error {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		return api.Errorf(api.CodeInvalidArgument, "Content-Type must be application/json")
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return api.Errorf(api.CodeInvalidArgument, "invalid JSON body: %v", err)
	}
	return nil
}

// storeError maps store errors to API errors.
func storeError(err error, what string) error {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return api.Errorf(api.CodeNotFound, "%s not found", what)
	case errors.Is(err, store.ErrConflict):
		return api.Errorf(api.CodeConflict, "%s already exists", what)
	}
	return err
}

// audit writes an audit record; failures are logged but never block the request.
func (s *Server) audit(ctx context.Context, e store.AuditEntry) {
	if err := s.store.AddAudit(context.WithoutCancel(ctx), &e); err != nil {
		s.log.Error("writing audit log", "error", err, "action", e.Action)
	}
	s.log.Info("audit", "user", e.WebUser, "ip", e.SourceIP, "host", e.Host, "linux_user", e.LinuxUser, "unit", e.Unit, "action", e.Action, "result", e.Result)
}

// loginLimiter throttles failed logins per client IP.
type loginLimiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string][]time.Time
}

func newLoginLimiter(maxFailures int, window time.Duration) *loginLimiter {
	return &loginLimiter{max: maxFailures, window: window, hits: map[string][]time.Time{}}
}

func (l *loginLimiter) prune(key string, now time.Time) []time.Time {
	kept := l.hits[key][:0]
	for _, t := range l.hits[key] {
		if now.Sub(t) < l.window {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(l.hits, key)
		return nil
	}
	l.hits[key] = kept
	return kept
}

func (l *loginLimiter) blocked(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.prune(key, now)) >= l.max
}

func (l *loginLimiter) fail(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.hits[key] = append(l.prune(key, now), now)
}

func (l *loginLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.hits, key)
}
