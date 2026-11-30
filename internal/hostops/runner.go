// Package hostops implements the operations executed on a managed host in the
// context of a single Linux user: Quadlet discovery, systemctl, journalctl and
// podman calls. Commands are always executed without a shell.
package hostops

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

// Runner executes a command and returns its stdout and stderr.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)
}

// ExitError is returned by ExecRunner when the command exits with a non-zero
// status.
type ExitError struct {
	Cmd    string
	Code   int
	Stderr string
}

func (e *ExitError) Error() string {
	msg := strings.TrimSpace(e.Stderr)
	if msg == "" {
		msg = "no output"
	}
	return fmt.Sprintf("%s exited with status %d: %s", e.Cmd, e.Code, msg)
}

// maxOutput bounds how much output is read from a command.
const maxOutput = 32 << 20

// ExecRunner runs commands with os/exec (execve, no shell) and a fixed
// environment.
type ExecRunner struct {
	Env     []string
	Timeout time.Duration
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.limit - l.buf.Len(); room > 0 {
		if len(p) > room {
			l.buf.Write(p[:room])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

var _ io.Writer = (*limitedBuffer)(nil)

// Run implements Runner.
func (r *ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	if r.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.Timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- arguments are validated, no shell involved
	cmd.Env = r.Env
	cmd.WaitDelay = 2 * time.Second
	stdout := &limitedBuffer{limit: maxOutput}
	stderr := &limitedBuffer{limit: 1 << 20}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return stdout.buf.Bytes(), stderr.buf.Bytes(), &ExitError{Cmd: name, Code: ee.ExitCode(), Stderr: stderr.buf.String()}
		}
		if ctx.Err() != nil {
			return nil, nil, fmt.Errorf("%s: %w", name, ctx.Err())
		}
		return nil, nil, fmt.Errorf("%s: %w", name, err)
	}
	return stdout.buf.Bytes(), stderr.buf.Bytes(), nil
}

// UserEnv returns the environment needed to reach the user's systemd manager
// and D-Bus session bus without an interactive session.
func UserEnv(username, home string, uid int) []string {
	runtimeDir := fmt.Sprintf("/run/user/%d", uid)
	return []string{
		"HOME=" + home,
		"USER=" + username,
		"LOGNAME=" + username,
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C.UTF-8",
		"XDG_RUNTIME_DIR=" + runtimeDir,
		"DBUS_SESSION_BUS_ADDRESS=unix:path=" + runtimeDir + "/bus",
		"SYSTEMD_PAGER=",
		"SYSTEMD_COLORS=0",
	}
}
