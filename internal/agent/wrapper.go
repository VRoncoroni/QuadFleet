package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/url"
	"strconv"
	"strings"

	"github.com/vroncoroni/quadfleet/internal/api"
)

// ParseWrapperCommand parses $SSH_ORIGINAL_COMMAND. Supported forms:
//
//	health
//	users
//	units <user>
//	status|show <user> <unit>
//	config <user> <unit>
//	inspect <user> <unit>
//	logs <user> <unit> [lines=N&since=...&priority=...]   (URL query encoding)
//	start|stop|restart <user> <unit>
//	daemon-reload <user>
func ParseWrapperCommand(cmd string) (op string, req Request, err error) {
	f := strings.Fields(cmd)
	if len(f) == 0 {
		return "", req, api.Errorf(api.CodeInvalidArgument, "no command given (interactive sessions are not allowed)")
	}
	want := func(n int) error {
		if len(f) != n {
			return api.Errorf(api.CodeInvalidArgument, "%s expects %d argument(s)", f[0], n-1)
		}
		return nil
	}
	switch f[0] {
	case "health", "users":
		return f[0], req, want(1)
	case "units", "daemon-reload":
		if err := want(2); err != nil {
			return "", req, err
		}
		op = OpUnits
		if f[0] == "daemon-reload" {
			op = OpDaemonReload
		}
		req = Request{Op: op, User: f[1]}
	case "status", "show", "config", "inspect":
		if err := want(3); err != nil {
			return "", req, err
		}
		op = map[string]string{"status": OpUnit, "show": OpUnit, "config": OpConfig, "inspect": OpInspect}[f[0]]
		req = Request{Op: op, User: f[1], Unit: f[2]}
	case "start", "stop", "restart":
		if err := want(3); err != nil {
			return "", req, err
		}
		req = Request{Op: OpAction, User: f[1], Unit: f[2], Action: f[0]}
	case "logs":
		if len(f) != 3 && len(f) != 4 {
			return "", req, api.Errorf(api.CodeInvalidArgument, "logs expects 2 or 3 arguments")
		}
		req = Request{Op: OpLogs, User: f[1], Unit: f[2], Logs: api.LogQuery{Lines: 100}}
		if len(f) == 4 {
			q, perr := url.ParseQuery(f[3])
			if perr != nil {
				return "", req, api.Errorf(api.CodeInvalidArgument, "invalid logs options: %v", perr)
			}
			if v := q.Get("lines"); v != "" {
				n, perr := strconv.Atoi(v)
				if perr != nil {
					return "", req, api.Errorf(api.CodeInvalidArgument, "invalid lines %q", v)
				}
				req.Logs.Lines = n
			}
			req.Logs.Since = q.Get("since")
			req.Logs.Priority = q.Get("priority")
		}
	default:
		return "", req, api.Errorf(api.CodeInvalidArgument, "command %q is not allowed", f[0])
	}
	return req.Op, req, req.Validate()
}

// WrapperCommand builds the SSH command line for a request (the inverse of
// ParseWrapperCommand). It is used by the central SSH connector.
func WrapperCommand(r Request) string {
	switch r.Op {
	case OpUnits:
		return "units " + r.User
	case OpDaemonReload:
		return "daemon-reload " + r.User
	case OpUnit:
		return "status " + r.User + " " + r.Unit
	case OpConfig, OpInspect:
		return r.Op + " " + r.User + " " + r.Unit
	case OpAction:
		return r.Action + " " + r.User + " " + r.Unit
	case OpLogs:
		q := url.Values{}
		q.Set("lines", strconv.Itoa(r.Logs.Lines))
		if r.Logs.Since != "" {
			q.Set("since", r.Logs.Since)
		}
		if r.Logs.Priority != "" {
			q.Set("priority", r.Logs.Priority)
		}
		return "logs " + r.User + " " + r.Unit + " " + q.Encode()
	}
	return r.Op
}

// RunWrapper executes one SSH forced command and writes JSON to stdout. It
// returns the process exit code.
func (a *Agent) RunWrapper(ctx context.Context, cmd string, stdout io.Writer) int {
	enc := json.NewEncoder(stdout)
	fail := func(err error) int {
		_ = enc.Encode(api.AsError(err))
		return 1
	}
	op, req, err := ParseWrapperCommand(cmd)
	if err != nil {
		a.logger().Warn("rejected ssh command", "command", cmd, "error", err)
		return fail(err)
	}
	switch op {
	case "health":
		_ = enc.Encode(a.Health())
		return 0
	case "users":
		_ = enc.Encode(a.Users())
		return 0
	}
	res, err := a.Handle(ctx, req)
	if err != nil {
		return fail(err)
	}
	_, _ = stdout.Write(append(res, '\n'))
	return 0
}
