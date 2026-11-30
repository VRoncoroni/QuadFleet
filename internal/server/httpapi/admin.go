package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/vroncoroni/quadfleet/internal/api"
	"github.com/vroncoroni/quadfleet/internal/server/auth"
	"github.com/vroncoroni/quadfleet/internal/server/connector"
	"github.com/vroncoroni/quadfleet/internal/server/rbac"
	"github.com/vroncoroni/quadfleet/internal/server/store"
	"github.com/vroncoroni/quadfleet/internal/validate"
)

func pathID(r *Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, api.Errorf(api.CodeInvalidArgument, "invalid id")
	}
	return id, nil
}

func (s *Server) adminAudit(r *Request, action, details string, err error) {
	e := store.AuditEntry{WebUser: r.User.Username, SourceIP: r.IP, Action: action, Result: store.ResultSuccess, Details: details}
	if err != nil {
		e.Result = store.ResultFailure
		e.Details = strings.TrimSpace(details + " " + api.AsError(err).Message)
	}
	s.audit(r.Context(), e)
}

// ---- hosts -----------------------------------------------------------------

type hostRequest struct {
	Name          string `json:"name"`
	Address       string `json:"address"`
	ConnectorType string `json:"connector_type"`
	TLSCertRef    string `json:"tls_cert_ref"`
	TLSServerName string `json:"tls_server_name"`
	SSHKeyRef     string `json:"ssh_key_ref"`
	SSHUser       string `json:"ssh_user"`
	SSHHostKey    string `json:"ssh_host_key"`
}

func (b *hostRequest) apply(h *store.Host) error {
	b.Name, b.Address, b.SSHHostKey = strings.TrimSpace(b.Name), strings.TrimSpace(b.Address), strings.TrimSpace(b.SSHHostKey)
	if err := validate.HostName(b.Name); err != nil {
		return err
	}
	if b.Address == "" || strings.ContainsAny(b.Address, " /\\?#@") {
		return api.Errorf(api.CodeInvalidArgument, "invalid address %q (expected host or host:port)", b.Address)
	}
	switch b.ConnectorType {
	case store.ConnectorAgent:
	case store.ConnectorSSH:
		if _, err := connector.ParseHostKey(b.SSHHostKey); err != nil {
			return api.Errorf(api.CodeInvalidArgument, "%v", err)
		}
		if b.SSHUser != "" && validate.LinuxUser(b.SSHUser) != nil {
			return api.Errorf(api.CodeInvalidArgument, "invalid ssh_user")
		}
	default:
		return api.Errorf(api.CodeInvalidArgument, "connector_type must be agent_mtls or ssh")
	}
	h.Name, h.Address, h.ConnectorType = b.Name, b.Address, b.ConnectorType
	h.TLSCertRef, h.TLSServerName = b.TLSCertRef, b.TLSServerName
	h.SSHKeyRef, h.SSHUser, h.SSHHostKey = b.SSHKeyRef, b.SSHUser, b.SSHHostKey
	return nil
}

func (s *Server) handleAdminListHosts(w http.ResponseWriter, r *Request) {
	hosts, err := s.store.ListHosts(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": hosts})
}

func (s *Server) handleAdminCreateHost(w http.ResponseWriter, r *Request) {
	var body hostRequest
	if err := decodeJSON(r.Request, &body); err != nil {
		writeError(w, err)
		return
	}
	h := &store.Host{}
	err := body.apply(h)
	if err == nil {
		err = storeError(s.store.CreateHost(r.Context(), h), "host")
	}
	s.adminAudit(r, "host.create", "host="+body.Name, err)
	if err != nil {
		writeError(w, err)
		return
	}
	// Probe asynchronously so that the UI shows a status quickly.
	go func() { _, _ = s.CheckHost(context.WithoutCancel(r.Context()), h) }()
	writeJSON(w, http.StatusCreated, h)
}

func (s *Server) handleAdminUpdateHost(w http.ResponseWriter, r *Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var body hostRequest
	if err := decodeJSON(r.Request, &body); err != nil {
		writeError(w, err)
		return
	}
	h, err := s.store.GetHost(r.Context(), id)
	if err != nil {
		writeError(w, storeError(err, "host"))
		return
	}
	err = body.apply(h)
	if err == nil {
		err = storeError(s.store.UpdateHost(r.Context(), h), "host")
	}
	s.adminAudit(r, "host.update", "host="+h.Name, err)
	if err != nil {
		writeError(w, err)
		return
	}
	s.conns.Forget(h.ID)
	writeJSON(w, http.StatusOK, h)
}

func (s *Server) handleAdminDeleteHost(w http.ResponseWriter, r *Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	h, err := s.store.GetHost(r.Context(), id)
	if err == nil {
		err = s.store.DeleteHost(r.Context(), id)
	}
	err = storeError(err, "host")
	name := ""
	if h != nil {
		name = h.Name
	}
	s.adminAudit(r, "host.delete", "host="+name, err)
	if err != nil {
		writeError(w, err)
		return
	}
	s.conns.Forget(id)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleAdminCheckHost(w http.ResponseWriter, r *Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	h, err := s.store.GetHost(r.Context(), id)
	if err != nil {
		writeError(w, storeError(err, "host"))
		return
	}
	health, err := s.CheckHost(r.Context(), h)
	updated, _ := s.store.GetHost(r.Context(), id)
	resp := map[string]any{"host": updated}
	if err != nil {
		resp["error"] = api.AsError(err).Message
	} else {
		resp["health"] = health
	}
	writeJSON(w, http.StatusOK, resp)
}

// CheckHost probes a host and records its status and Linux users.
func (s *Server) CheckHost(ctx context.Context, h *store.Host) (*api.Health, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	c, err := s.conns.For(h)
	var health *api.Health
	if err == nil {
		health, err = c.Health(ctx)
	}
	if err != nil {
		msg := api.AsError(err).Message
		if uerr := s.store.UpdateHostStatus(context.WithoutCancel(ctx), h.ID, "offline", msg, "", nil); uerr != nil && !errors.Is(uerr, store.ErrNotFound) {
			s.log.Error("updating host status", "host", h.Name, "error", uerr)
		}
		return nil, err
	}
	users := health.AllowedUsers
	if users == nil {
		users = []string{}
	}
	if uerr := s.store.UpdateHostStatus(context.WithoutCancel(ctx), h.ID, "online", "", health.Version, users); uerr != nil && !errors.Is(uerr, store.ErrNotFound) {
		s.log.Error("updating host status", "host", h.Name, "error", uerr)
	}
	return health, nil
}

// RunMonitor checks every host periodically and purges expired sessions until
// ctx is cancelled.
func (s *Server) RunMonitor(ctx context.Context, interval time.Duration) {
	tick := func() {
		hosts, err := s.store.ListHosts(ctx)
		if err != nil {
			s.log.Error("listing hosts", "error", err)
			return
		}
		sem := make(chan struct{}, 16)
		done := make(chan struct{}, len(hosts))
		for i := range hosts {
			go func(h *store.Host) {
				sem <- struct{}{}
				defer func() { <-sem; done <- struct{}{} }()
				if _, err := s.CheckHost(ctx, h); err != nil {
					s.log.Warn("host unreachable", "host", h.Name, "error", err)
				}
			}(&hosts[i])
		}
		for range hosts {
			<-done
		}
		if n, err := s.store.PurgeExpiredSessions(ctx); err == nil && n > 0 {
			s.log.Info("purged expired sessions", "count", n)
		}
	}
	tick()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tick()
		}
	}
}

// ---- users -----------------------------------------------------------------

// UserRequest is the body of user creation and update requests.
type UserRequest struct {
	Username    string  `json:"username"`
	Password    *string `json:"password"`
	DisplayName *string `json:"display_name"`
	Disabled    *bool   `json:"disabled"`
	// Admin grants a global admin permission on creation.
	Admin bool `json:"admin"`
}

func (s *Server) handleAdminListUsers(w http.ResponseWriter, r *Request) {
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *Request) {
	var body UserRequest
	if err := decodeJSON(r.Request, &body); err != nil {
		writeError(w, err)
		return
	}
	err := CreateLocalUser(r.Context(), s.store, body)
	s.adminAudit(r, "user.create", "username="+body.Username, err)
	if err != nil {
		writeError(w, err)
		return
	}
	u, _ := s.store.GetUserByUsername(r.Context(), body.Username)
	writeJSON(w, http.StatusCreated, u)
}

// CreateLocalUser validates and creates a local account.
func CreateLocalUser(ctx context.Context, st *store.Store, body UserRequest) error {
	if !auth.ValidUsername(body.Username) {
		return api.Errorf(api.CodeInvalidArgument, "invalid username")
	}
	if body.Password == nil {
		return api.Errorf(api.CodeInvalidArgument, "password is required")
	}
	hash, err := auth.HashPassword(*body.Password)
	if err != nil {
		return api.Errorf(api.CodeInvalidArgument, "%v", err)
	}
	u := &store.User{Username: body.Username, PasswordHash: hash, AuthSource: "local"}
	if body.DisplayName != nil {
		u.DisplayName = *body.DisplayName
	}
	if err := st.CreateUser(ctx, u); err != nil {
		return storeError(err, "user")
	}
	if body.Admin {
		return st.CreatePermission(ctx, &store.Permission{WebUserID: &u.ID, Role: "admin"})
	}
	return nil
}

func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var body UserRequest
	if err := decodeJSON(r.Request, &body); err != nil {
		writeError(w, err)
		return
	}
	u, err := s.store.GetUser(r.Context(), id)
	if err != nil {
		writeError(w, storeError(err, "user"))
		return
	}
	err = func() error {
		if body.Password != nil {
			if u.AuthSource != "local" {
				return api.Errorf(api.CodeInvalidArgument, "cannot set a password on an OIDC account")
			}
			hash, err := auth.HashPassword(*body.Password)
			if err != nil {
				return api.Errorf(api.CodeInvalidArgument, "%v", err)
			}
			u.PasswordHash = hash
		}
		if body.DisplayName != nil {
			u.DisplayName = *body.DisplayName
		}
		if body.Disabled != nil {
			if *body.Disabled && u.ID == r.User.ID {
				return api.Errorf(api.CodeInvalidArgument, "you cannot disable your own account")
			}
			u.Disabled = *body.Disabled
		}
		if err := s.store.UpdateUser(r.Context(), u); err != nil {
			return err
		}
		if body.Password != nil || u.Disabled {
			return s.store.DeleteUserSessions(r.Context(), u.ID)
		}
		return nil
	}()
	s.adminAudit(r, "user.update", "username="+u.Username, err)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	if id == r.User.ID {
		writeError(w, api.Errorf(api.CodeInvalidArgument, "you cannot delete your own account"))
		return
	}
	u, err := s.store.GetUser(r.Context(), id)
	if err == nil {
		err = s.store.DeleteUser(r.Context(), id)
	}
	err = storeError(err, "user")
	name := ""
	if u != nil {
		name = u.Username
	}
	s.adminAudit(r, "user.delete", "username="+name, err)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// ---- permissions -------------------------------------------------------------

// PermissionRequest is the body of a permission creation.
type PermissionRequest struct {
	Username    string `json:"username"`
	OIDCGroup   string `json:"oidc_group"`
	Host        string `json:"host"`
	LinuxUser   string `json:"linux_user"`
	UnitPattern string `json:"unit_pattern"`
	Role        string `json:"role"`
}

func (s *Server) handleAdminListPermissions(w http.ResponseWriter, r *Request) {
	perms, err := s.store.ListPermissions(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"permissions": perms})
}

// BuildPermission validates a permission request against the store.
func BuildPermission(ctx context.Context, st *store.Store, b PermissionRequest) (*store.Permission, error) {
	p := &store.Permission{LinuxUser: b.LinuxUser, UnitPattern: b.UnitPattern, Role: b.Role}
	if (b.Username == "") == (b.OIDCGroup == "") {
		return nil, api.Errorf(api.CodeInvalidArgument, "exactly one of username and oidc_group is required")
	}
	if b.Username != "" {
		u, err := st.GetUserByUsername(ctx, b.Username)
		if err != nil {
			return nil, storeError(err, "user")
		}
		p.WebUserID = &u.ID
	} else {
		if len(b.OIDCGroup) > 256 {
			return nil, api.Errorf(api.CodeInvalidArgument, "oidc_group is too long")
		}
		p.OIDCGroup = b.OIDCGroup
	}
	if b.Host != "" && b.Host != rbac.Wildcard {
		h, err := st.GetHostByName(ctx, b.Host)
		if err != nil {
			return nil, storeError(err, "host")
		}
		p.HostID = &h.ID
	}
	if p.LinuxUser == "" {
		p.LinuxUser = rbac.Wildcard
	}
	if p.LinuxUser != rbac.Wildcard {
		if err := validate.LinuxUser(p.LinuxUser); err != nil {
			return nil, err
		}
	}
	if p.UnitPattern == "" {
		p.UnitPattern = rbac.Wildcard
	}
	if _, err := path.Match(p.UnitPattern, "x.service"); err != nil || len(p.UnitPattern) > 255 || strings.Contains(p.UnitPattern, "/") {
		return nil, api.Errorf(api.CodeInvalidArgument, "invalid unit_pattern %q", p.UnitPattern)
	}
	if rbac.ParseRole(p.Role) == rbac.None {
		return nil, api.Errorf(api.CodeInvalidArgument, "role must be viewer, operator or admin")
	}
	return p, nil
}

func (s *Server) handleAdminCreatePermission(w http.ResponseWriter, r *Request) {
	var body PermissionRequest
	if err := decodeJSON(r.Request, &body); err != nil {
		writeError(w, err)
		return
	}
	p, err := BuildPermission(r.Context(), s.store, body)
	if err == nil {
		err = s.store.CreatePermission(r.Context(), p)
	}
	subject := "user=" + body.Username
	if body.OIDCGroup != "" {
		subject = "group=" + body.OIDCGroup
	}
	s.adminAudit(r, "permission.create", fmt.Sprintf("%s host=%s linux_user=%s units=%s role=%s", subject, body.Host, body.LinuxUser, body.UnitPattern, body.Role), err)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, p)
}

func (s *Server) handleAdminDeletePermission(w http.ResponseWriter, r *Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, err)
		return
	}
	err = storeError(s.store.DeletePermission(r.Context(), id), "permission")
	s.adminAudit(r, "permission.delete", "id="+strconv.FormatInt(id, 10), err)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// ---- audit -------------------------------------------------------------------

func (s *Server) handleAdminAudit(w http.ResponseWriter, r *Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	entries, total, err := s.store.ListAudit(r.Context(), store.AuditFilter{
		WebUser: q.Get("web_user"), Host: q.Get("host"), Action: q.Get("action"), Result: q.Get("result"), Search: q.Get("q"),
		Limit: limit, Offset: offset,
	})
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries, "total": total})
}
