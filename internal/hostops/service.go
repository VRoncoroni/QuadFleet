package hostops

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/vroncoroni/quadfleet/internal/api"
	"github.com/vroncoroni/quadfleet/internal/validate"
)

// Bins holds the paths of the external binaries.
type Bins struct {
	Systemctl  string `yaml:"systemctl" json:"systemctl"`
	Journalctl string `yaml:"journalctl" json:"journalctl"`
	Podman     string `yaml:"podman" json:"podman"`
}

// WithDefaults fills empty binary paths.
func (b Bins) WithDefaults() Bins {
	if b.Systemctl == "" {
		b.Systemctl = "systemctl"
	}
	if b.Journalctl == "" {
		b.Journalctl = "journalctl"
	}
	if b.Podman == "" {
		b.Podman = "podman"
	}
	return b
}

// Service runs operations for one Linux user. It must run with the identity
// of that user (the systemd --user manager only accepts its owner).
type Service struct {
	Host        string
	User        string
	Runner      Runner
	Bins        Bins
	QuadletDirs []QuadletDir
	// MonotonicNow returns CLOCK_MONOTONIC; used to compute uptimes.
	MonotonicNow func() time.Duration
}

// ExecFailed wraps a command failure into an api error.
func execFailed(err error) error {
	var ee *ExitError
	if errors.As(err, &ee) {
		return api.Errorf(api.CodeExecFailed, "%s", ee.Error())
	}
	return api.Errorf(api.CodeExecFailed, "%v", err)
}

func (s *Service) systemctl(ctx context.Context, args ...string) ([]byte, error) {
	out, _, err := s.Runner.Run(ctx, s.Bins.Systemctl, append([]string{"--user"}, args...)...)
	if err != nil {
		return out, execFailed(err)
	}
	return out, nil
}

func (s *Service) monoNow() time.Duration {
	if s.MonotonicNow == nil {
		return 0
	}
	return s.MonotonicNow()
}

// quadlets returns the Quadlet files of the user indexed by service name.
func (s *Service) quadlets() ([]QuadletFile, map[string]QuadletFile, error) {
	files, err := ScanQuadlets(s.QuadletDirs)
	if err != nil {
		return nil, nil, api.Errorf(api.CodeInternal, "scanning quadlet directories: %v", err)
	}
	idx := make(map[string]QuadletFile, len(files))
	for _, f := range files {
		idx[f.ServiceName] = f
	}
	return files, idx, nil
}

// lookup returns the Quadlet file generating unit, or a not_found error when
// the unit is not managed by Quadlet. This is the filter that prevents the
// tool from touching non-Quadlet units.
func (s *Service) lookup(unit string) (QuadletFile, error) {
	if err := validate.UnitName(unit); err != nil {
		return QuadletFile{}, err
	}
	_, idx, err := s.quadlets()
	if err != nil {
		return QuadletFile{}, err
	}
	q, ok := idx[unit]
	if !ok {
		return QuadletFile{}, api.Errorf(api.CodeNotFound, "unit %q is not a Quadlet unit of user %q", unit, s.User)
	}
	return q, nil
}

// ListUnits returns all Quadlet units of the user with their state.
func (s *Service) ListUnits(ctx context.Context) (*api.UnitList, error) {
	files, _, err := s.quadlets()
	if err != nil {
		return nil, err
	}
	res := &api.UnitList{Host: s.Host, LinuxUser: s.User, Units: []api.Unit{}}
	if len(files) == 0 {
		return res, nil
	}
	args := []string{"show", "--no-pager", "-p", strings.Join(summaryProperties, ","), "--"}
	for _, f := range files {
		args = append(args, f.ServiceName)
	}
	out, err := s.systemctl(ctx, args...)
	if err != nil {
		return nil, err
	}
	byID := map[string]map[string]string{}
	for _, b := range ParseShow(out) {
		byID[b["Id"]] = b
	}
	mono := s.monoNow()
	for _, f := range files {
		p := byID[f.ServiceName]
		if p == nil {
			p = map[string]string{}
		}
		res.Units = append(res.Units, UnitFromProperties(p, f, mono))
	}
	return res, nil
}

// Unit returns the detailed status of a unit.
func (s *Service) Unit(ctx context.Context, unit string) (*api.UnitDetail, error) {
	q, err := s.lookup(unit)
	if err != nil {
		return nil, err
	}
	return s.unitDetail(ctx, q)
}

func (s *Service) unitDetail(ctx context.Context, q QuadletFile) (*api.UnitDetail, error) {
	out, err := s.systemctl(ctx, "show", "--no-pager", "--", q.ServiceName)
	if err != nil {
		return nil, err
	}
	props := map[string]string{}
	if blocks := ParseShow(out); len(blocks) > 0 {
		props = blocks[0]
	}
	return &api.UnitDetail{
		Host:       s.Host,
		LinuxUser:  s.User,
		Unit:       UnitFromProperties(props, q, s.monoNow()),
		Properties: props,
	}, nil
}

// Config returns the Quadlet source and the generated unit.
func (s *Service) Config(ctx context.Context, unit string) (*api.UnitConfig, error) {
	q, err := s.lookup(unit)
	if err != nil {
		return nil, err
	}
	src, err := readLimited(q.Path)
	if err != nil {
		return nil, api.Errorf(api.CodeInternal, "reading %s: %v", q.Path, err)
	}
	gen, err := s.systemctl(ctx, "cat", "--no-pager", "--", q.ServiceName)
	if err != nil {
		// The unit may not be generated yet (daemon-reload pending).
		gen = []byte("# " + err.Error() + "\n")
	}
	return &api.UnitConfig{
		Host:          s.Host,
		LinuxUser:     s.User,
		UnitName:      q.ServiceName,
		QuadletFile:   q.Name,
		QuadletPath:   q.Path,
		QuadletSource: string(src),
		GeneratedUnit: string(gen),
	}, nil
}

// Inspect returns `podman inspect` for the containers created by the unit.
// Quadlet labels every container with PODMAN_SYSTEMD_UNIT=<service>.
func (s *Service) Inspect(ctx context.Context, unit string) (*api.Inspect, error) {
	q, err := s.lookup(unit)
	if err != nil {
		return nil, err
	}
	res := &api.Inspect{Host: s.Host, LinuxUser: s.User, UnitName: q.ServiceName, Containers: []json.RawMessage{}}
	out, _, err := s.Runner.Run(ctx, s.Bins.Podman, "ps", "--all", "--no-trunc",
		"--filter", "label=PODMAN_SYSTEMD_UNIT="+q.ServiceName, "--format", "{{.ID}}")
	if err != nil {
		return nil, execFailed(err)
	}
	var ids []string
	for _, l := range strings.Split(string(out), "\n") {
		if id := strings.TrimSpace(l); id != "" && validate.Name(id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return res, nil
	}
	out, _, err = s.Runner.Run(ctx, s.Bins.Podman, append([]string{"inspect", "--format", "json", "--"}, ids...)...)
	if err != nil {
		return nil, execFailed(err)
	}
	if err := json.Unmarshal(out, &res.Containers); err != nil {
		return nil, api.Errorf(api.CodeExecFailed, "decoding podman inspect output: %v", err)
	}
	return res, nil
}

// Logs returns journal entries of the unit.
func (s *Service) Logs(ctx context.Context, unit string, q api.LogQuery) (*api.Logs, error) {
	qf, err := s.lookup(unit)
	if err != nil {
		return nil, err
	}
	if err := validate.Since(q.Since); err != nil {
		return nil, err
	}
	if err := validate.Priority(q.Priority); err != nil {
		return nil, err
	}
	args := []string{"--user", "-u", qf.ServiceName, "-n", strconv.Itoa(validate.Lines(q.Lines)), "--output=json", "--no-pager"}
	if q.Since != "" {
		args = append(args, "--since="+q.Since)
	}
	if q.Priority != "" {
		args = append(args, "--priority="+q.Priority)
	}
	out, _, err := s.Runner.Run(ctx, s.Bins.Journalctl, args...)
	if err != nil {
		return nil, execFailed(err)
	}
	return &api.Logs{Host: s.Host, LinuxUser: s.User, UnitName: qf.ServiceName, Entries: ParseJournal(out)}, nil
}

// Action runs start, stop or restart on a unit and returns its new state.
func (s *Service) Action(ctx context.Context, unit, action string) (*api.ActionResult, error) {
	if err := validate.Action(action); err != nil {
		return nil, err
	}
	q, err := s.lookup(unit)
	if err != nil {
		return nil, err
	}
	out, err := s.systemctl(ctx, action, "--", q.ServiceName)
	if err != nil {
		return nil, err
	}
	res := &api.ActionResult{Host: s.Host, LinuxUser: s.User, UnitName: q.ServiceName, Action: action, Success: true, Output: string(out)}
	if d, err := s.unitDetail(ctx, q); err == nil {
		res.Unit = &d.Unit
	}
	return res, nil
}

// DaemonReload reloads the user manager so that Quadlet regenerates units.
func (s *Service) DaemonReload(ctx context.Context) (*api.ActionResult, error) {
	out, err := s.systemctl(ctx, "daemon-reload")
	if err != nil {
		return nil, err
	}
	return &api.ActionResult{Host: s.Host, LinuxUser: s.User, Action: "daemon-reload", Success: true, Output: string(out)}, nil
}

// Hostname returns the configured hostname or the system one.
func Hostname(configured string) string {
	if configured != "" {
		return configured
	}
	h, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return h
}
