package httpapi

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/vroncoroni/quadfleet/internal/agent"
	"github.com/vroncoroni/quadfleet/internal/api"
	"github.com/vroncoroni/quadfleet/internal/mask"
	"github.com/vroncoroni/quadfleet/internal/server/rbac"
	"github.com/vroncoroni/quadfleet/internal/server/store"
	"github.com/vroncoroni/quadfleet/internal/validate"
)

// UnitView is a unit annotated with the caller's role.
type UnitView struct {
	api.Unit
	Role string `json:"role"`
}

// HostView is the public view of a host (no connection secrets).
type HostView struct {
	Name          string   `json:"name"`
	ConnectorType string   `json:"connector_type"`
	Status        string   `json:"status"`
	StatusMessage string   `json:"status_message,omitempty"`
	AgentVersion  string   `json:"agent_version,omitempty"`
	LastSeenAt    string   `json:"last_seen_at,omitempty"`
	LinuxUsers    []string `json:"linux_users"`
}

func hostView(h *store.Host, p *rbac.Principal) HostView {
	v := HostView{Name: h.Name, ConnectorType: h.ConnectorType, Status: h.Status, StatusMessage: h.StatusMessage, AgentVersion: h.AgentVersion, LinuxUsers: p.LinuxUsers(h.ID, h.LinuxUsers)}
	if h.LastSeenAt != nil {
		v.LastSeenAt = h.LastSeenAt.Format("2006-01-02T15:04:05Z07:00")
	}
	return v
}

// accessibleHosts returns the hosts the principal has at least one grant on.
func (s *Server) accessibleHosts(ctx context.Context, p *rbac.Principal) ([]store.Host, error) {
	hosts, err := s.store.ListHosts(ctx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(hosts, func(h store.Host) bool { return !p.CanAccessHost(h.ID) }), nil
}

// resolveHost loads a host by name and checks access. Unknown and forbidden
// hosts are indistinguishable.
func (s *Server) resolveHost(r *Request) (*store.Host, error) {
	name := r.PathValue("host")
	if validate.HostName(name) != nil {
		return nil, api.Errorf(api.CodeNotFound, "host not found")
	}
	h, err := s.store.GetHostByName(r.Context(), name)
	if err != nil || !r.Principal.CanAccessHost(h.ID) {
		return nil, api.Errorf(api.CodeNotFound, "host not found")
	}
	return h, nil
}

type target struct {
	host *store.Host
	user string
	unit string
	role rbac.Role
}

// resolveTarget validates host/user/unit path values and computes the role.
func (s *Server) resolveTarget(r *Request, needUnit bool) (*target, error) {
	h, err := s.resolveHost(r)
	if err != nil {
		return nil, err
	}
	t := &target{host: h, user: r.PathValue("user"), unit: r.PathValue("unit")}
	if err := validate.LinuxUser(t.user); err != nil {
		return nil, err
	}
	if !r.Principal.CanAccessLinuxUser(h.ID, t.user) {
		return nil, api.Errorf(api.CodeNotFound, "linux user not found")
	}
	if needUnit {
		if err := validate.UnitName(t.unit); err != nil {
			return nil, err
		}
		t.role = r.Principal.RoleFor(h.ID, t.user, t.unit)
		if t.role < rbac.Viewer {
			return nil, api.Errorf(api.CodeNotFound, "unit not found")
		}
	}
	return t, nil
}

// call executes a request on a host with the configured timeout.
func (s *Server) call(ctx context.Context, h *store.Host, req agent.Request, out any) error {
	c, err := s.conns.For(h)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, s.opts.RequestTimeout)
	defer cancel()
	return c.Do(ctx, req, out)
}

func (s *Server) handleHosts(w http.ResponseWriter, r *Request) {
	hosts, err := s.accessibleHosts(r.Context(), r.Principal)
	if err != nil {
		writeError(w, err)
		return
	}
	out := make([]HostView, 0, len(hosts))
	for i := range hosts {
		out = append(out, hostView(&hosts[i], r.Principal))
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": out})
}

func (s *Server) handleHostUsers(w http.ResponseWriter, r *Request) {
	h, err := s.resolveHost(r)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"host": h.Name, "users": r.Principal.LinuxUsers(h.ID, h.LinuxUsers)})
}

// visibleUnits lists the units of a user filtered by the principal's grants.
func (s *Server) visibleUnits(ctx context.Context, p *rbac.Principal, h *store.Host, user string) ([]UnitView, error) {
	var l api.UnitList
	if err := s.call(ctx, h, agent.Request{Op: agent.OpUnits, User: user}, &l); err != nil {
		return nil, err
	}
	out := []UnitView{}
	for _, u := range l.Units {
		if role := p.RoleFor(h.ID, user, u.UnitName); role >= rbac.Viewer {
			u.QuadletPath = ""
			out = append(out, UnitView{Unit: u, Role: role.String()})
		}
	}
	return out, nil
}

func (s *Server) handleUnits(w http.ResponseWriter, r *Request) {
	t, err := s.resolveTarget(r, false)
	if err != nil {
		writeError(w, err)
		return
	}
	units, err := s.visibleUnits(r.Context(), r.Principal, t.host, t.user)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"host": t.host.Name, "linux_user": t.user, "units": units,
		"can_daemon_reload": r.Principal.CanDaemonReload(t.host.ID, t.user),
	})
}

// OverviewUser groups the units of one Linux user.
type OverviewUser struct {
	LinuxUser       string     `json:"linux_user"`
	CanDaemonReload bool       `json:"can_daemon_reload"`
	Error           string     `json:"error,omitempty"`
	Units           []UnitView `json:"units"`
}

// OverviewHost groups the users of one host.
type OverviewHost struct {
	HostView
	Error string         `json:"error,omitempty"`
	Users []OverviewUser `json:"users"`
}

func (s *Server) handleOverview(w http.ResponseWriter, r *Request) {
	hosts, err := s.accessibleHosts(r.Context(), r.Principal)
	if err != nil {
		writeError(w, err)
		return
	}
	out := make([]OverviewHost, len(hosts))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for i := range hosts {
		h := &hosts[i]
		out[i] = OverviewHost{HostView: hostView(h, r.Principal), Users: []OverviewUser{}}
		users := out[i].LinuxUsers
		if len(h.LinuxUsers) == 0 {
			out[i].Error = "no Linux user reported by the host yet (status: " + h.Status + ")"
			continue
		}
		out[i].Users = make([]OverviewUser, len(users))
		for j, u := range users {
			out[i].Users[j] = OverviewUser{LinuxUser: u, Units: []UnitView{}, CanDaemonReload: r.Principal.CanDaemonReload(h.ID, u)}
			wg.Add(1)
			go func(ou *OverviewUser) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				units, err := s.visibleUnits(r.Context(), r.Principal, h, ou.LinuxUser)
				if err != nil {
					ou.Error = api.AsError(err).Message
					return
				}
				ou.Units = units
			}(&out[i].Users[j])
		}
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"hosts": out})
}

// UnitDetailView adds the caller's role to the detail.
type UnitDetailView struct {
	api.UnitDetail
	Role            string `json:"role"`
	CanDaemonReload bool   `json:"can_daemon_reload"`
}

func (s *Server) handleUnit(w http.ResponseWriter, r *Request) {
	t, err := s.resolveTarget(r, true)
	if err != nil {
		writeError(w, err)
		return
	}
	var d api.UnitDetail
	if err := s.call(r.Context(), t.host, agent.Request{Op: agent.OpUnit, User: t.user, Unit: t.unit}, &d); err != nil {
		writeError(w, err)
		return
	}
	d.Host = t.host.Name
	d.Unit.QuadletPath = ""
	d.Properties = mask.Map(d.Properties)
	writeJSON(w, http.StatusOK, UnitDetailView{UnitDetail: d, Role: t.role.String(), CanDaemonReload: r.Principal.CanDaemonReload(t.host.ID, t.user)})
}

// wantsReveal checks ?reveal=true: only operators may see unmasked secrets,
// and every reveal is audited.
func (s *Server) wantsReveal(r *Request, t *target, what string) (bool, error) {
	if v, _ := strconv.ParseBool(r.URL.Query().Get("reveal")); !v {
		return false, nil
	}
	if t.role < rbac.Operator {
		s.audit(r.Context(), store.AuditEntry{WebUser: r.User.Username, SourceIP: r.IP, Host: t.host.Name, LinuxUser: t.user, Unit: t.unit, Action: "reveal_secrets", Result: store.ResultFailure, Details: what + ": operator role required"})
		return false, api.Errorf(api.CodeForbidden, "operator role required to reveal secrets")
	}
	s.audit(r.Context(), store.AuditEntry{WebUser: r.User.Username, SourceIP: r.IP, Host: t.host.Name, LinuxUser: t.user, Unit: t.unit, Action: "reveal_secrets", Result: store.ResultSuccess, Details: what})
	return true, nil
}

func (s *Server) handleConfig(w http.ResponseWriter, r *Request) {
	t, err := s.resolveTarget(r, true)
	if err != nil {
		writeError(w, err)
		return
	}
	reveal, err := s.wantsReveal(r, t, "config")
	if err != nil {
		writeError(w, err)
		return
	}
	var c api.UnitConfig
	if err := s.call(r.Context(), t.host, agent.Request{Op: agent.OpConfig, User: t.user, Unit: t.unit}, &c); err != nil {
		writeError(w, err)
		return
	}
	c.Host = t.host.Name
	if !reveal {
		c.QuadletSource = mask.Text(c.QuadletSource)
		c.GeneratedUnit = mask.Text(c.GeneratedUnit)
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": c, "masked": !reveal})
}

func (s *Server) handleInspect(w http.ResponseWriter, r *Request) {
	t, err := s.resolveTarget(r, true)
	if err != nil {
		writeError(w, err)
		return
	}
	reveal, err := s.wantsReveal(r, t, "inspect")
	if err != nil {
		writeError(w, err)
		return
	}
	var in api.Inspect
	if err := s.call(r.Context(), t.host, agent.Request{Op: agent.OpInspect, User: t.user, Unit: t.unit}, &in); err != nil {
		writeError(w, err)
		return
	}
	in.Host = t.host.Name
	if !reveal {
		for i, c := range in.Containers {
			in.Containers[i] = mask.JSON(c)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"inspect": in, "masked": !reveal})
}

func (s *Server) handleLogs(w http.ResponseWriter, r *Request) {
	t, err := s.resolveTarget(r, true)
	if err != nil {
		writeError(w, err)
		return
	}
	q := r.URL.Query()
	lq := api.LogQuery{Lines: 200, Since: q.Get("since"), Priority: q.Get("priority")}
	if v := q.Get("lines"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			writeError(w, api.Errorf(api.CodeInvalidArgument, "invalid lines"))
			return
		}
		lq.Lines = validate.Lines(n)
	}
	var l api.Logs
	if err := s.call(r.Context(), t.host, agent.Request{Op: agent.OpLogs, User: t.user, Unit: t.unit, Logs: lq}, &l); err != nil {
		writeError(w, err)
		return
	}
	l.Host = t.host.Name
	if search := strings.ToLower(strings.TrimSpace(q.Get("q"))); search != "" {
		l.Entries = slices.DeleteFunc(l.Entries, func(e api.LogEntry) bool { return !strings.Contains(strings.ToLower(e.Message), search) })
	}
	if l.Entries == nil {
		l.Entries = []api.LogEntry{}
	}
	writeJSON(w, http.StatusOK, l)
}

func (s *Server) handleAction(w http.ResponseWriter, r *Request) {
	t, err := s.resolveTarget(r, true)
	if err != nil {
		writeError(w, err)
		return
	}
	var body api.ActionRequest
	if err := decodeJSON(r.Request, &body); err != nil {
		writeError(w, err)
		return
	}
	if err := validate.Action(body.Action); err != nil {
		writeError(w, err)
		return
	}
	entry := store.AuditEntry{WebUser: r.User.Username, SourceIP: r.IP, Host: t.host.Name, LinuxUser: t.user, Unit: t.unit, Action: body.Action}
	if t.role < rbac.Operator {
		entry.Result, entry.Details = store.ResultFailure, "permission denied (role "+t.role.String()+")"
		s.audit(r.Context(), entry)
		writeError(w, api.Errorf(api.CodeForbidden, "operator role required"))
		return
	}
	var res api.ActionResult
	err = s.call(r.Context(), t.host, agent.Request{Op: agent.OpAction, User: t.user, Unit: t.unit, Action: body.Action}, &res)
	s.finishMutation(w, r, entry, &res, err)
}

func (s *Server) handleDaemonReload(w http.ResponseWriter, r *Request) {
	t, err := s.resolveTarget(r, false)
	if err != nil {
		writeError(w, err)
		return
	}
	entry := store.AuditEntry{WebUser: r.User.Username, SourceIP: r.IP, Host: t.host.Name, LinuxUser: t.user, Action: "daemon-reload"}
	if !r.Principal.CanDaemonReload(t.host.ID, t.user) {
		entry.Result, entry.Details = store.ResultFailure, "permission denied"
		s.audit(r.Context(), entry)
		writeError(w, api.Errorf(api.CodeForbidden, "operator role on all units of the account is required"))
		return
	}
	var res api.ActionResult
	err = s.call(r.Context(), t.host, agent.Request{Op: agent.OpDaemonReload, User: t.user}, &res)
	s.finishMutation(w, r, entry, &res, err)
}

func (s *Server) finishMutation(w http.ResponseWriter, r *Request, entry store.AuditEntry, res *api.ActionResult, err error) {
	if err != nil {
		entry.Result, entry.Details = store.ResultFailure, api.AsError(err).Message
		s.audit(r.Context(), entry)
		writeError(w, err)
		return
	}
	entry.Result = store.ResultSuccess
	if res.Unit != nil {
		entry.Details = "state: " + res.Unit.ActiveState + "/" + res.Unit.SubState
		res.Unit.QuadletPath = ""
	}
	res.Host = entry.Host
	s.audit(r.Context(), entry)
	writeJSON(w, http.StatusOK, res)
}
