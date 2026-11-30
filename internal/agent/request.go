package agent

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strconv"

	"github.com/vroncoroni/quadfleet/internal/api"
	"github.com/vroncoroni/quadfleet/internal/hostops"
	"github.com/vroncoroni/quadfleet/internal/validate"
)

// Operation names.
const (
	OpUnits        = "units"
	OpUnit         = "unit"
	OpConfig       = "config"
	OpInspect      = "inspect"
	OpLogs         = "logs"
	OpAction       = "action"
	OpDaemonReload = "daemon-reload"
)

// Request is an operation targeting one Linux user.
type Request struct {
	Op     string
	User   string
	Unit   string
	Action string
	Logs   api.LogQuery
}

// Validate checks every field before anything is executed.
func (r Request) Validate() error {
	if err := validate.LinuxUser(r.User); err != nil {
		return err
	}
	switch r.Op {
	case OpUnits, OpDaemonReload:
		return nil
	case OpUnit, OpConfig, OpInspect:
		return validate.UnitName(r.Unit)
	case OpLogs:
		if err := validate.UnitName(r.Unit); err != nil {
			return err
		}
		if err := validate.Since(r.Logs.Since); err != nil {
			return err
		}
		return validate.Priority(r.Logs.Priority)
	case OpAction:
		if err := validate.UnitName(r.Unit); err != nil {
			return err
		}
		return validate.Action(r.Action)
	}
	return api.Errorf(api.CodeInvalidArgument, "unknown operation %q", r.Op)
}

// Args encodes the request as helper command line flags.
func (r Request) Args() []string {
	args := []string{"--op=" + r.Op, "--user=" + r.User}
	if r.Unit != "" {
		args = append(args, "--unit="+r.Unit)
	}
	if r.Action != "" {
		args = append(args, "--action="+r.Action)
	}
	if r.Op == OpLogs {
		args = append(args, "--lines="+strconv.Itoa(r.Logs.Lines))
		if r.Logs.Since != "" {
			args = append(args, "--since="+r.Logs.Since)
		}
		if r.Logs.Priority != "" {
			args = append(args, "--priority="+r.Logs.Priority)
		}
	}
	return args
}

// ParseArgs decodes helper flags produced by Args and validates them.
func ParseArgs(args []string) (Request, error) {
	fs := flag.NewFlagSet("internal", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var r Request
	fs.StringVar(&r.Op, "op", "", "")
	fs.StringVar(&r.User, "user", "", "")
	fs.StringVar(&r.Unit, "unit", "", "")
	fs.StringVar(&r.Action, "action", "", "")
	fs.IntVar(&r.Logs.Lines, "lines", 100, "")
	fs.StringVar(&r.Logs.Since, "since", "", "")
	fs.StringVar(&r.Logs.Priority, "priority", "", "")
	if err := fs.Parse(args); err != nil {
		return r, api.Errorf(api.CodeInvalidArgument, "%v", err)
	}
	if fs.NArg() != 0 {
		return r, api.Errorf(api.CodeInvalidArgument, "unexpected arguments %v", fs.Args())
	}
	return r, r.Validate()
}

// Execute runs a request against a Service that already runs as the user.
func Execute(ctx context.Context, s *hostops.Service, r Request) (any, error) {
	switch r.Op {
	case OpUnits:
		return s.ListUnits(ctx)
	case OpUnit:
		return s.Unit(ctx, r.Unit)
	case OpConfig:
		return s.Config(ctx, r.Unit)
	case OpInspect:
		return s.Inspect(ctx, r.Unit)
	case OpLogs:
		return s.Logs(ctx, r.Unit, r.Logs)
	case OpAction:
		return s.Action(ctx, r.Unit, r.Action)
	case OpDaemonReload:
		return s.DaemonReload(ctx)
	}
	return nil, fmt.Errorf("unknown operation %q", r.Op)
}
