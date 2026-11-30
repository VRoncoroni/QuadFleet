package testutil

import (
	"os/exec"
	"strings"
	"testing"
)

func TestFakeSystemctl(t *testing.T) {
	e := NewEnv(t)
	out, err := exec.Command(e.Bins().Systemctl, "--user", "show", "-p", "Id", "--", "caddy.service").Output()
	if err != nil || !strings.Contains(string(out), "ActiveState=active") {
		t.Fatalf("unexpected %s %v", out, err)
	}
	if err := exec.Command(e.Bins().Systemctl, "--user", "stop", "--", "caddy.service").Run(); err != nil {
		t.Fatal(err)
	}
	if e.State(t, "caddy.service") != "inactive" || len(e.Calls(t)) != 2 {
		t.Fatalf("state %s calls %v", e.State(t, "caddy.service"), e.Calls(t))
	}
	if exec.Command(e.Bins().Systemctl, "show").Run() == nil {
		t.Fatal("system manager calls must fail")
	}
}
