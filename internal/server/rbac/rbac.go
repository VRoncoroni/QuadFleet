// Package rbac evaluates the permissions granted to a web user: which hosts,
// Linux accounts and units they can see or operate.
package rbac

import (
	"path"
	"slices"
)

// Role is an ordered access level.
type Role int

// Roles, from least to most privileged. admin implies operator, which implies
// viewer.
const (
	None Role = iota
	Viewer
	Operator
	Admin
)

// ParseRole converts a role name. Unknown names map to None.
func ParseRole(s string) Role {
	switch s {
	case "viewer":
		return Viewer
	case "operator":
		return Operator
	case "admin":
		return Admin
	}
	return None
}

func (r Role) String() string {
	switch r {
	case Viewer:
		return "viewer"
	case Operator:
		return "operator"
	case Admin:
		return "admin"
	}
	return "none"
}

// Wildcard matches any host, Linux user or unit.
const Wildcard = "*"

// Grant is one permission row. HostID == 0 means all hosts.
type Grant struct {
	HostID      int64
	LinuxUser   string
	UnitPattern string
	Role        Role
}

func (g Grant) matchHost(hostID int64) bool { return g.HostID == 0 || g.HostID == hostID }

func (g Grant) matchUser(u string) bool { return g.LinuxUser == Wildcard || g.LinuxUser == u }

func (g Grant) matchUnit(unit string) bool {
	if g.UnitPattern == Wildcard || g.UnitPattern == "" {
		return true
	}
	ok, err := path.Match(g.UnitPattern, unit)
	return err == nil && ok
}

// Principal is an authenticated web user with their effective grants.
type Principal struct {
	UserID   int64
	Username string
	Groups   []string
	Grants   []Grant
}

// IsAdmin reports whether the principal can manage hosts, permissions and read
// the audit log: it requires an admin grant on all hosts.
func (p *Principal) IsAdmin() bool {
	return slices.ContainsFunc(p.Grants, func(g Grant) bool { return g.Role == Admin && g.HostID == 0 })
}

// RoleFor returns the highest role granted on a unit.
func (p *Principal) RoleFor(hostID int64, linuxUser, unit string) Role {
	best := None
	for _, g := range p.Grants {
		if g.matchHost(hostID) && g.matchUser(linuxUser) && g.matchUnit(unit) && g.Role > best {
			best = g.Role
		}
	}
	return best
}

// CanAccessHost reports whether any grant targets the host.
func (p *Principal) CanAccessHost(hostID int64) bool {
	return slices.ContainsFunc(p.Grants, func(g Grant) bool { return g.matchHost(hostID) && g.Role >= Viewer })
}

// CanAccessLinuxUser reports whether any grant targets the host and Linux user.
func (p *Principal) CanAccessLinuxUser(hostID int64, linuxUser string) bool {
	return slices.ContainsFunc(p.Grants, func(g Grant) bool {
		return g.matchHost(hostID) && g.matchUser(linuxUser) && g.Role >= Viewer
	})
}

// LinuxUsers filters the users available on a host down to the visible ones.
func (p *Principal) LinuxUsers(hostID int64, available []string) []string {
	out := []string{}
	for _, u := range available {
		if p.CanAccessLinuxUser(hostID, u) {
			out = append(out, u)
		}
	}
	return out
}

// CanDaemonReload reports whether the principal may run daemon-reload for a
// Linux user. Because a reload affects every unit of the account, it requires
// an operator grant whose unit pattern is "*".
func (p *Principal) CanDaemonReload(hostID int64, linuxUser string) bool {
	return slices.ContainsFunc(p.Grants, func(g Grant) bool {
		return g.matchHost(hostID) && g.matchUser(linuxUser) && g.Role >= Operator && (g.UnitPattern == Wildcard || g.UnitPattern == "")
	})
}
