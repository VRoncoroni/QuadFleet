package hostops

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/vroncoroni/quadfleet/internal/api"
)

type call struct {
	name string
	args []string
}

type fakeRunner struct {
	calls   []call
	respond func(name string, args []string) ([]byte, error)
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	f.calls = append(f.calls, call{name, args})
	out, err := f.respond(name, args)
	return out, nil, err
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestServiceNameFor(t *testing.T) {
	cases := []struct {
		base, ext, content, want string
	}{
		{"caddy", "container", "[Container]\nImage=x\n", "caddy.service"},
		{"app", "pod", "[Pod]\n", "app-pod.service"},
		{"net", "network", "", "net-network.service"},
		{"data", "volume", "", "data-volume.service"},
		{"k", "kube", "", "k.service"},
		{"img", "image", "", "img-image.service"},
		{"b", "build", "", "b-build.service"},
		{"x", "container", "[Unit]\nServiceName=nope\n[Container]\nServiceName=custom\n", "custom.service"},
		{"x", "container", "[Container]\nServiceName=\"quoted.service\"\n", "quoted.service"},
		{"x", "unknown", "", ""},
	}
	for _, c := range cases {
		if got := ServiceNameFor(c.base, c.ext, []byte(c.content)); got != c.want {
			t.Errorf("ServiceNameFor(%s.%s) = %q, want %q", c.base, c.ext, got, c.want)
		}
	}
}

func TestScanQuadlets(t *testing.T) {
	dir := t.TempDir()
	user := filepath.Join(dir, "user")
	global := filepath.Join(dir, "global")
	writeFile(t, filepath.Join(user, "caddy.container"), "[Container]\nImage=caddy\n")
	writeFile(t, filepath.Join(user, "sub", "app.pod"), "[Pod]\n")
	writeFile(t, filepath.Join(user, "tmpl@.container"), "[Container]\n")
	writeFile(t, filepath.Join(user, "README.md"), "ignored")
	writeFile(t, filepath.Join(user, "bad name.container"), "[Container]\n")
	writeFile(t, filepath.Join(global, "caddy.container"), "[Container]\nServiceName=shadowed\n")
	writeFile(t, filepath.Join(global, "db.volume"), "[Volume]\n")
	writeFile(t, filepath.Join(global, "1000", "deep.container"), "[Container]\n")

	files, err := ScanQuadlets([]QuadletDir{
		{Path: filepath.Join(dir, "missing"), Recursive: true},
		{Path: user, Recursive: true},
		{Path: global, Recursive: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		names = append(names, f.ServiceName+"<-"+f.Name)
	}
	want := []string{"app-pod.service<-app.pod", "caddy.service<-caddy.container", "db-volume.service<-db.volume"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("got %v, want %v", names, want)
	}
}

func TestQuadletDirs(t *testing.T) {
	d := QuadletDirs("/home/a", 1001, "")
	if d[1].Path != "/home/a/.config/containers/systemd" || d[0].Path != "/run/user/1001/containers/systemd" {
		t.Fatalf("unexpected dirs %v", d)
	}
	if d[3].Recursive {
		t.Fatal("global users dir must not be recursive")
	}
	if QuadletDirs("/home/a", 1, "/x")[1].Path != "/x/containers/systemd" {
		t.Fatal("XDG_CONFIG_HOME ignored")
	}
}

func TestParseShowAndUnit(t *testing.T) {
	out := "Id=a.service\nActiveState=active\nSubState=running\nMainPID=42\nMemoryCurrent=1024\nCPUUsageNSec=[not set]\nActiveEnterTimestampMonotonic=1000000\nNRestarts=3\nExecMainStatus=0\n\nId=b.service\nActiveState=failed\nMemoryCurrent=18446744073709551615\n"
	blocks := ParseShow([]byte(out))
	if len(blocks) != 2 {
		t.Fatalf("got %d blocks", len(blocks))
	}
	u := UnitFromProperties(blocks[0], QuadletFile{Name: "a.container", ServiceName: "a.service", Kind: "container"}, 11*time.Second)
	if u.MainPID != 42 || *u.MemoryCurrentBytes != 1024 || u.CPUUsageNSec != nil || *u.UptimeSeconds != 10 || *u.NRestarts != 3 || u.LoadState != "not-found" {
		t.Fatalf("unexpected unit %+v", u)
	}
	u2 := UnitFromProperties(blocks[1], QuadletFile{ServiceName: "b.service"}, time.Second)
	if u2.MemoryCurrentBytes != nil || u2.UptimeSeconds != nil || u2.ActiveState != "failed" {
		t.Fatalf("unexpected unit %+v", u2)
	}
}

func TestParseJournal(t *testing.T) {
	out := `{"__REALTIME_TIMESTAMP":"1700000000000000","PRIORITY":"3","MESSAGE":"boom","_PID":"12","SYSLOG_IDENTIFIER":"caddy"}
{"__REALTIME_TIMESTAMP":"1700000001000000","MESSAGE":[104,105]}
{"MESSAGE":null}
not json
`
	e := ParseJournal([]byte(out))
	if len(e) != 3 {
		t.Fatalf("got %d entries", len(e))
	}
	if e[0].Message != "boom" || e[0].Priority != 3 || e[0].PID != "12" || e[0].Timestamp.Unix() != 1700000000 {
		t.Fatalf("bad entry %+v", e[0])
	}
	if e[1].Message != "hi" || e[1].Priority != 6 {
		t.Fatalf("bad entry %+v", e[1])
	}
}

func newTestService(t *testing.T, r Runner) *Service {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "caddy.container"), "[Container]\nImage=caddy\n")
	writeFile(t, filepath.Join(dir, "db.volume"), "[Volume]\n")
	return &Service{
		Host: "h", User: "u", Runner: r, Bins: Bins{}.WithDefaults(),
		QuadletDirs:  []QuadletDir{{Path: dir, Recursive: true}},
		MonotonicNow: func() time.Duration { return 5 * time.Second },
	}
}

func TestServiceListUnits(t *testing.T) {
	r := &fakeRunner{respond: func(name string, args []string) ([]byte, error) {
		return []byte("Id=caddy.service\nActiveState=active\nSubState=running\nActiveEnterTimestampMonotonic=2000000\n\nId=db-volume.service\nActiveState=inactive\n"), nil
	}}
	s := newTestService(t, r)
	l, err := s.ListUnits(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Units) != 2 || l.Units[0].UnitName != "caddy.service" || *l.Units[0].UptimeSeconds != 3 || l.Units[1].Kind != "volume" {
		t.Fatalf("unexpected list %+v", l)
	}
	args := r.calls[0].args
	if r.calls[0].name != "systemctl" || args[0] != "--user" || args[1] != "show" || args[len(args)-3] != "--" {
		t.Fatalf("unexpected call %v", r.calls[0])
	}
}

func TestServiceRejectsNonQuadletUnits(t *testing.T) {
	r := &fakeRunner{respond: func(string, []string) ([]byte, error) { return nil, nil }}
	s := newTestService(t, r)
	ctx := context.Background()
	if _, err := s.Action(ctx, "sshd.service", "restart"); api.AsError(err).Code != api.CodeNotFound {
		t.Fatalf("expected not_found, got %v", err)
	}
	if _, err := s.Action(ctx, "caddy.service", "kill"); api.AsError(err).Code != api.CodeInvalidArgument {
		t.Fatalf("expected invalid_argument, got %v", err)
	}
	if _, err := s.Logs(ctx, "x;id.service", api.LogQuery{}); api.AsError(err).Code != api.CodeInvalidArgument {
		t.Fatalf("expected invalid_argument, got %v", err)
	}
	if len(r.calls) != 0 {
		t.Fatalf("no command should have run, got %v", r.calls)
	}
}

func TestServiceActionAndReload(t *testing.T) {
	r := &fakeRunner{respond: func(_ string, args []string) ([]byte, error) {
		if args[1] == "show" {
			return []byte("Id=caddy.service\nActiveState=active\n"), nil
		}
		return nil, nil
	}}
	s := newTestService(t, r)
	res, err := s.Action(context.Background(), "caddy.service", "restart")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Success || res.Unit.ActiveState != "active" {
		t.Fatalf("unexpected %+v", res)
	}
	if got := strings.Join(r.calls[0].args, " "); got != "--user restart -- caddy.service" {
		t.Fatalf("unexpected args %q", got)
	}
	if _, err := s.DaemonReload(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(r.calls[len(r.calls)-1].args, " "); got != "--user daemon-reload" {
		t.Fatalf("unexpected args %q", got)
	}
}

func TestServiceActionFailure(t *testing.T) {
	r := &fakeRunner{respond: func(string, []string) ([]byte, error) {
		return nil, &ExitError{Cmd: "systemctl", Code: 1, Stderr: "Job failed"}
	}}
	s := newTestService(t, r)
	_, err := s.Action(context.Background(), "caddy.service", "start")
	e := api.AsError(err)
	if e.Code != api.CodeExecFailed || !strings.Contains(e.Message, "Job failed") {
		t.Fatalf("unexpected error %v", err)
	}
}

func TestServiceLogsArgs(t *testing.T) {
	r := &fakeRunner{respond: func(string, []string) ([]byte, error) {
		return []byte(`{"MESSAGE":"hello","__REALTIME_TIMESTAMP":"1"}` + "\n"), nil
	}}
	s := newTestService(t, r)
	l, err := s.Logs(context.Background(), "caddy.service", api.LogQuery{Lines: 50, Since: "-1h", Priority: "err"})
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Entries) != 1 || l.Entries[0].Message != "hello" {
		t.Fatalf("unexpected logs %+v", l)
	}
	got := strings.Join(r.calls[0].args, " ")
	if got != "--user -u caddy.service -n 50 --output=json --no-pager --since=-1h --priority=err" {
		t.Fatalf("unexpected args %q", got)
	}
}

func TestServiceConfigAndInspect(t *testing.T) {
	r := &fakeRunner{respond: func(name string, args []string) ([]byte, error) {
		switch {
		case name == "systemctl" && args[1] == "cat":
			return []byte("# generated\n[Service]\n"), nil
		case name == "podman" && args[0] == "ps":
			return []byte("abc123\n"), nil
		case name == "podman" && args[0] == "inspect":
			return []byte(`[{"Id":"abc123"}]`), nil
		}
		return nil, errors.New("unexpected")
	}}
	s := newTestService(t, r)
	c, err := s.Config(context.Background(), "caddy.service")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c.QuadletSource, "Image=caddy") || !strings.Contains(c.GeneratedUnit, "generated") {
		t.Fatalf("unexpected config %+v", c)
	}
	in, err := s.Inspect(context.Background(), "caddy.service")
	if err != nil {
		t.Fatal(err)
	}
	if len(in.Containers) != 1 {
		t.Fatalf("unexpected inspect %+v", in)
	}
	ps := strings.Join(r.calls[1].args, " ")
	if !strings.Contains(ps, "label=PODMAN_SYSTEMD_UNIT=caddy.service") {
		t.Fatalf("unexpected ps args %q", ps)
	}
}

func TestExecRunner(t *testing.T) {
	r := &ExecRunner{Env: UserEnv("u", "/tmp", 1000), Timeout: 5 * time.Second}
	out, _, err := r.Run(context.Background(), "sh", "-c", "echo $XDG_RUNTIME_DIR")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(out)) != "/run/user/1000" {
		t.Fatalf("unexpected env %q", out)
	}
	_, _, err = r.Run(context.Background(), "sh", "-c", "echo oops >&2; exit 3")
	var ee *ExitError
	if !errors.As(err, &ee) || ee.Code != 3 || !strings.Contains(ee.Error(), "oops") {
		t.Fatalf("unexpected error %v", err)
	}
}

func TestMonotonic(t *testing.T) {
	if Monotonic() <= 0 {
		t.Fatal("monotonic clock not available")
	}
}
