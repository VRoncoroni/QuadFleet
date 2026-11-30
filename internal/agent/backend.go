package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
	"time"

	"github.com/vroncoroni/quadfleet/internal/api"
	"github.com/vroncoroni/quadfleet/internal/hostops"
)

// Backend executes a validated request in the context of the target user.
type Backend interface {
	Do(ctx context.Context, r Request) (json.RawMessage, error)
	Mode() string
}

// NewBackend builds the backend for a privilege mode. auto resolves to
// setuid when running as root and to fallback otherwise.
func NewBackend(cfg *Config, fallback string) (Backend, error) {
	mode := cfg.PrivilegeMode
	if mode == ModeAuto {
		if os.Geteuid() == 0 {
			mode = ModeSetuid
		} else {
			mode = fallback
		}
	}
	helper := cfg.HelperPath
	if helper == "" && (mode == ModeSetuid || mode == ModeSudo) {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("resolving helper path: %w", err)
		}
		helper = exe
	}
	switch mode {
	case ModeNone:
		return &InProcessBackend{Host: hostops.Hostname(cfg.Hostname), Bins: cfg.Bins, Timeout: cfg.CommandTimeout, QuadletDirs: cfg.QuadletDirs}, nil
	case ModeSetuid:
		if os.Geteuid() != 0 {
			return nil, errors.New("privilege_mode setuid requires the agent to run as root")
		}
		return &HelperBackend{HelperPath: helper, Timeout: cfg.CommandTimeout, Setuid: true}, nil
	case ModeSudo:
		return &HelperBackend{HelperPath: helper, Timeout: cfg.CommandTimeout, SudoPath: cfg.SudoPath}, nil
	}
	return nil, fmt.Errorf("unsupported privilege mode %q", mode)
}

// InProcessBackend runs operations in the agent process. It can only manage
// the user the agent runs as.
type InProcessBackend struct {
	Host        string
	Bins        hostops.Bins
	Timeout     time.Duration
	QuadletDirs []string
}

// Mode implements Backend.
func (b *InProcessBackend) Mode() string { return ModeNone }

// Do implements Backend.
func (b *InProcessBackend) Do(ctx context.Context, r Request) (json.RawMessage, error) {
	cur, err := user.Current()
	if err != nil {
		return nil, api.Errorf(api.CodeInternal, "resolving current user: %v", err)
	}
	if cur.Username != r.User {
		return nil, api.Errorf(api.CodeForbidden, "agent runs as %q without privileges and cannot manage %q", cur.Username, r.User)
	}
	svc, err := NewUserService(cur, b.Host, b.Bins, b.Timeout)
	if err != nil {
		return nil, err
	}
	if len(b.QuadletDirs) > 0 {
		svc.QuadletDirs = nil
		for _, d := range b.QuadletDirs {
			svc.QuadletDirs = append(svc.QuadletDirs, hostops.QuadletDir{Path: d, Recursive: true})
		}
	}
	res, err := Execute(ctx, svc, r)
	if err != nil {
		return nil, err
	}
	return json.Marshal(res)
}

// NewUserService builds a hostops.Service for a user. The caller must run with
// that user's identity.
func NewUserService(u *user.User, host string, bins hostops.Bins, timeout time.Duration) (*hostops.Service, error) {
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return nil, api.Errorf(api.CodeInternal, "invalid uid %q", u.Uid)
	}
	return &hostops.Service{
		Host:         host,
		User:         u.Username,
		Runner:       &hostops.ExecRunner{Env: hostops.UserEnv(u.Username, u.HomeDir, uid), Timeout: timeout},
		Bins:         bins.WithDefaults(),
		QuadletDirs:  hostops.QuadletDirs(u.HomeDir, uid, ""),
		MonotonicNow: hostops.Monotonic,
	}, nil
}

// HelperBackend spawns `<helper> internal ...` as the target user, either
// directly with setuid credentials (agent running as root) or through sudo
// (SSH wrapper running as an unprivileged technical account).
type HelperBackend struct {
	HelperPath string
	SudoPath   string
	Setuid     bool
	Timeout    time.Duration
}

// Mode implements Backend.
func (b *HelperBackend) Mode() string {
	if b.Setuid {
		return ModeSetuid
	}
	return ModeSudo
}

// Do implements Backend.
func (b *HelperBackend) Do(ctx context.Context, r Request) (json.RawMessage, error) {
	u, err := user.Lookup(r.User)
	if err != nil {
		return nil, api.Errorf(api.CodeNotFound, "linux user %q does not exist", r.User)
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil, api.Errorf(api.CodeInternal, "invalid uid %q", u.Uid)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return nil, api.Errorf(api.CodeInternal, "invalid gid %q", u.Gid)
	}
	timeout := b.Timeout
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout+5*time.Second)
	defer cancel()

	args := append([]string{"internal"}, r.Args()...)
	var cmd *exec.Cmd
	if b.Setuid {
		cmd = exec.CommandContext(ctx, b.HelperPath, args...) //nolint:gosec // helper path comes from the root-owned config, arguments are validated
		var groups []uint32
		if gids, err := u.GroupIds(); err == nil {
			for _, g := range gids {
				if n, err := strconv.ParseUint(g, 10, 32); err == nil {
					groups = append(groups, uint32(n))
				}
			}
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: groups}}
		cmd.Env = hostops.UserEnv(u.Username, u.HomeDir, int(uid))
	} else {
		sudoArgs := append([]string{"-n", "-u", u.Username, "--", b.HelperPath}, args...)
		cmd = exec.CommandContext(ctx, b.SudoPath, sudoArgs...) //nolint:gosec // sudo/helper paths come from the root-owned config, arguments are validated
		cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
	}
	cmd.Dir = "/"
	cmd.WaitDelay = 2 * time.Second
	return runHelper(cmd)
}

func runHelper(cmd *exec.Cmd) (json.RawMessage, error) {
	var stdout, stderr limitedWriter
	stdout.limit, stderr.limit = 64<<20, 64<<10
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	out := stdout.Bytes()
	if err == nil {
		if !json.Valid(out) {
			return nil, api.Errorf(api.CodeInternal, "helper returned invalid JSON")
		}
		return out, nil
	}
	var apiErr api.Error
	if json.Unmarshal(out, &apiErr) == nil && apiErr.Code != "" {
		return nil, &apiErr
	}
	return nil, api.Errorf(api.CodeExecFailed, "helper failed: %v: %s", err, stderr.String())
}

type limitedWriter struct {
	buf   []byte
	limit int
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	if room := w.limit - len(w.buf); room > 0 {
		if len(p) > room {
			w.buf = append(w.buf, p[:room]...)
		} else {
			w.buf = append(w.buf, p...)
		}
	}
	return len(p), nil
}

func (w *limitedWriter) Bytes() []byte  { return w.buf }
func (w *limitedWriter) String() string { return string(w.buf) }
