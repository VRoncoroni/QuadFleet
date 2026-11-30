package agent

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/signal"
	"os/user"
	"syscall"
	"time"

	"github.com/vroncoroni/quadfleet/internal/api"
	"github.com/vroncoroni/quadfleet/internal/hostops"
)

// securePath is the PATH used by the helper to resolve systemctl, journalctl
// and podman. It never comes from the caller.
const securePath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// InternalOptions tunes the helper. Production code always uses the zero
// value; tests inject fake binaries.
type InternalOptions struct {
	Bins        hostops.Bins
	QuadletDirs []hostops.QuadletDir
	Timeout     time.Duration
}

// RunInternal is the entry point of `quadfleet-agent internal`. It runs with
// the identity of the target user (spawned by the agent with setuid
// credentials or through sudo), re-validates its arguments, executes the
// operation and writes the JSON result (or an api.Error) to stdout.
func RunInternal(args []string, stdout io.Writer, opts InternalOptions) int {
	enc := json.NewEncoder(stdout)
	fail := func(err error) int {
		_ = enc.Encode(api.AsError(err))
		return 1
	}
	_ = os.Setenv("PATH", securePath)
	req, err := ParseArgs(args)
	if err != nil {
		return fail(err)
	}
	cur, err := user.Current()
	if err != nil {
		return fail(api.Errorf(api.CodeInternal, "resolving current user: %v", err))
	}
	if cur.Username != req.User {
		return fail(api.Errorf(api.CodeForbidden, "helper runs as %q, refusing to act for %q", cur.Username, req.User))
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	svc, err := NewUserService(cur, hostops.Hostname(""), opts.Bins, timeout)
	if err != nil {
		return fail(err)
	}
	if opts.QuadletDirs != nil {
		svc.QuadletDirs = opts.QuadletDirs
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	res, err := Execute(ctx, svc, req)
	if err != nil {
		return fail(err)
	}
	if err := enc.Encode(res); err != nil {
		return 1
	}
	return 0
}
