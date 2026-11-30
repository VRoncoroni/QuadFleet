package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunDispatch(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "agent.yaml")
	if err := os.WriteFile(cfg, []byte("allowed_users: [app]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		args []string
		code int
	}{
		{[]string{"quadfleet-agent", "version"}, 0},
		{[]string{"quadfleet-agent", "help"}, 0},
		{[]string{"quadfleet-agent", "nope"}, 2},
		{[]string{"quadfleet-agent", "check-config", "--config", cfg}, 0},
		{[]string{"quadfleet-agent", "check-config", "--config", "/does/not/exist"}, 1},
		{[]string{"quadfleet-agent", "serve", "--config", cfg}, 1}, // no TLS material
	}
	for _, c := range cases {
		if got := run(c.args); got != c.code {
			t.Errorf("%v: exit %d, want %d", c.args, got, c.code)
		}
	}
}

func TestWrapperViaSymlinkName(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "agent.yaml")
	_ = os.WriteFile(cfg, []byte("allowed_users: [app]\nprivilege_mode: none\n"), 0o600)
	t.Setenv("SSH_ORIGINAL_COMMAND", "bash")
	if got := run([]string{"/usr/local/bin/quadlet-wrapper", "--config", cfg}); got != 1 {
		t.Fatalf("forbidden command should exit 1, got %d", got)
	}
	t.Setenv("SSH_ORIGINAL_COMMAND", "health")
	if got := run([]string{"/usr/local/bin/quadlet-wrapper", "--config", cfg}); got != 0 {
		t.Fatalf("health should exit 0, got %d", got)
	}
}
