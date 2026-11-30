// Package validate holds the strict input validation rules used before any
// value reaches a command line.
package validate

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/vroncoroni/quadfleet/internal/api"
)

var (
	nameRe     = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	sinceRe    = regexp.MustCompile(`^[0-9A-Za-z :.+_-]{1,64}$`)
	hostNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
)

// MaxNameLen bounds the length of user and unit names.
const MaxNameLen = 255

// Name checks a generic identifier against ^[a-zA-Z0-9._-]+$ and rejects
// values that could be confused with command line options or paths.
func Name(v string) bool {
	if v == "" || len(v) > MaxNameLen || !nameRe.MatchString(v) {
		return false
	}
	if strings.HasPrefix(v, "-") || v == "." || v == ".." {
		return false
	}
	return true
}

// LinuxUser validates a Linux account name.
func LinuxUser(v string) error {
	if !Name(v) || len(v) > 64 {
		return api.Errorf(api.CodeInvalidArgument, "invalid linux user name %q", v)
	}
	return nil
}

// UnitName validates a systemd service unit name.
func UnitName(v string) error {
	if !Name(v) || !strings.HasSuffix(v, ".service") {
		return api.Errorf(api.CodeInvalidArgument, "invalid unit name %q", v)
	}
	return nil
}

// HostName validates the logical name of a managed host.
func HostName(v string) error {
	if !hostNameRe.MatchString(v) {
		return api.Errorf(api.CodeInvalidArgument, "invalid host name %q", v)
	}
	return nil
}

// Action validates a lifecycle action.
func Action(v string) error {
	switch v {
	case "start", "stop", "restart":
		return nil
	}
	return api.Errorf(api.CodeInvalidArgument, "invalid action %q (allowed: start, stop, restart)", v)
}

// Since validates a journalctl --since expression ("-1h", "today",
// "2024-01-02 10:00:00", ...).
func Since(v string) error {
	if v == "" {
		return nil
	}
	if !sinceRe.MatchString(v) {
		return api.Errorf(api.CodeInvalidArgument, "invalid since expression %q", v)
	}
	return nil
}

// Priority validates a journal priority (0-7 or a syslog level name).
func Priority(v string) error {
	if v == "" {
		return nil
	}
	if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 7 {
		return nil
	}
	switch v {
	case "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug":
		return nil
	}
	return api.Errorf(api.CodeInvalidArgument, "invalid priority %q", v)
}

// Lines clamps a requested number of log lines to [1, 10000], defaulting to 100.
func Lines(n int) int {
	switch {
	case n <= 0:
		return 100
	case n > 10000:
		return 10000
	default:
		return n
	}
}
