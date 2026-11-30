// Package testutil provides helpers shared by the test-suites: fake
// systemctl/journalctl/podman binaries and a Quadlet directory.
package testutil

import (
	"embed"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vroncoroni/quadfleet/internal/hostops"
)

//go:embed fakebin/*
var fakebin embed.FS

// Env is a fake host environment.
type Env struct {
	BinDir     string
	QuadletDir string
}

// Bins returns the fake binary paths.
func (e Env) Bins() hostops.Bins {
	return hostops.Bins{
		Systemctl:  filepath.Join(e.BinDir, "systemctl"),
		Journalctl: filepath.Join(e.BinDir, "journalctl"),
		Podman:     filepath.Join(e.BinDir, "podman"),
	}
}

// Calls returns the commands recorded by the fake binaries.
func (e Env) Calls(t testing.TB) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.BinDir, "calls.log"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

// SetState forces the state of a fake unit.
func (e Env) SetState(t testing.TB, unit, state string) {
	t.Helper()
	dir := filepath.Join(e.BinDir, "state")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, unit), []byte(state+"\n"), 0o644); err != nil { // #nosec G306 -- test file
		t.Fatal(err)
	}
}

// State returns the state of a fake unit.
func (e Env) State(t testing.TB, unit string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.BinDir, "state", unit))
	if err != nil {
		return "inactive"
	}
	return strings.TrimSpace(string(b))
}

// NewEnv installs the fake binaries and a Quadlet directory containing
// caddy.container, broken.container, app.pod and data.volume.
func NewEnv(t testing.TB) Env {
	t.Helper()
	root := t.TempDir()
	e := Env{BinDir: filepath.Join(root, "bin"), QuadletDir: filepath.Join(root, "quadlets")}
	for _, d := range []string{e.BinDir, e.QuadletDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Directories must be traversable by other users for the sudo/setuid tests.
	_ = os.Chmod(root, 0o755) // #nosec G302 -- test directory
	entries, err := fakebin.ReadDir("fakebin")
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range entries {
		b, err := fakebin.ReadFile("fakebin/" + ent.Name())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(e.BinDir, ent.Name()), b, 0o755); err != nil { // #nosec G306 -- executable test fixture
			t.Fatal(err)
		}
	}
	files := map[string]string{
		"caddy.container":  "[Unit]\nDescription=Caddy\n\n[Container]\nImage=docker.io/library/caddy\nEnvironment=DB_PASSWORD=hunter2 MODE=prod\nPublishPort=8080:80\n\n[Install]\nWantedBy=default.target\n",
		"broken.container": "[Container]\nImage=docker.io/library/broken\n",
		"app.pod":          "[Pod]\nPodName=app\n",
		"data.volume":      "[Volume]\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(e.QuadletDir, name), []byte(content), 0o644); err != nil { // #nosec G306 -- test fixture
			t.Fatal(err)
		}
	}
	e.SetState(t, "caddy.service", "active")
	return e
}
