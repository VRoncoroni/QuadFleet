package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"slices"

	"github.com/vroncoroni/quadfleet/internal/api"
	"github.com/vroncoroni/quadfleet/internal/hostops"
	"github.com/vroncoroni/quadfleet/internal/version"
)

// Agent applies the allow list and dispatches requests to a Backend. It is
// shared by the HTTP agent and the SSH wrapper.
type Agent struct {
	Config  *Config
	Backend Backend
	Log     *slog.Logger
}

// Hostname returns the name reported by the agent.
func (a *Agent) Hostname() string { return hostops.Hostname(a.Config.Hostname) }

// Health returns the agent health document.
func (a *Agent) Health() api.Health {
	users := slices.Clone(a.Config.AllowedUsers)
	if users == nil {
		users = []string{}
	}
	return api.Health{Status: "ok", Version: version.Version, Hostname: a.Hostname(), Mode: a.Backend.Mode(), AllowedUsers: users}
}

// Users returns the allowed Linux users.
func (a *Agent) Users() api.UserList {
	return api.UserList{Host: a.Hostname(), Users: a.Health().AllowedUsers}
}

// Handle validates and executes a request.
func (a *Agent) Handle(ctx context.Context, r Request) (json.RawMessage, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	if !a.Config.UserAllowed(r.User) {
		return nil, api.Errorf(api.CodeForbidden, "linux user %q is not in allowed_users", r.User)
	}
	res, err := a.Backend.Do(ctx, r)
	log := a.logger()
	attrs := []any{"op", r.Op, "user", r.User, "unit", r.Unit}
	if r.Action != "" {
		attrs = append(attrs, "action", r.Action)
	}
	if err != nil {
		log.Warn("operation failed", append(attrs, "error", err)...)
		return nil, err
	}
	if r.Op == OpAction || r.Op == OpDaemonReload {
		log.Info("operation succeeded", attrs...)
	}
	return res, nil
}

func (a *Agent) logger() *slog.Logger {
	if a.Log == nil {
		return slog.Default()
	}
	return a.Log
}
