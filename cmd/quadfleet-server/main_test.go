package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vroncoroni/quadfleet/internal/server/auth"
)

func TestMain(m *testing.M) {
	auth.BcryptCost = 4
	os.Exit(m.Run())
}

func cli(t *testing.T, stdin string, args ...string) (int, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String() + errOut.String()
}

func TestCLI(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "q.db")
	pkiDir := filepath.Join(dir, "pki")
	steps := []struct {
		stdin string
		args  []string
		code  int
		want  string
	}{
		{"", []string{"version"}, 0, "quadfleet-server"},
		{"", []string{"help"}, 0, "Commands:"},
		{"", []string{"bogus"}, 2, "unknown command"},
		{"", []string{"user"}, 1, "missing sub-command"},
		{"", []string{"pki", "init", "--dir", pkiDir}, 0, "CA created"},
		{"", []string{"pki", "init", "--dir", pkiDir}, 1, "already exists"},
		{"", []string{"pki", "issue", "--dir", pkiDir}, 1, "--name is required"},
		{"", []string{"pki", "issue", "--dir", pkiDir, "--name", "srv1", "--hosts", "srv1.example,10.0.0.1"}, 0, "srv1.crt"},
		{"", []string{"pki", "issue", "--dir", pkiDir, "--name", "central", "--client"}, 0, "central.key"},
		{"long enough password\n", []string{"user", "add", "--database", db, "--username", "alice", "--admin", "--password-stdin"}, 0, "created (admin=true)"},
		{"short\n", []string{"user", "add", "--database", db, "--username", "bob", "--password-stdin"}, 1, "at least 10"},
		{"another long password\n", []string{"user", "passwd", "--database", db, "--username", "alice", "--password-stdin"}, 0, "updated"},
		{"", []string{"user", "list", "--database", db}, 0, "alice"},
		{"", []string{"host", "add", "--database", db, "--name", "srv1", "--address", "srv1:9443"}, 0, "registered"},
		{"", []string{"host", "add", "--database", db, "--name", "srv2", "--connector", "ssh", "--address", "srv2"}, 1, "ssh_host_key is required"},
		{"", []string{"host", "list", "--database", db}, 0, "srv1"},
		{"", []string{"perm", "add", "--database", db, "--group", "ops", "--host", "srv1", "--role", "operator"}, 0, "permission"},
		{"", []string{"perm", "add", "--database", db, "--group", "ops", "--role", "root"}, 1, "role must be"},
		{"", []string{"perm", "list", "--database", db}, 0, "group:ops"},
		{"", []string{"serve", "--config", filepath.Join(dir, "missing.yaml")}, 1, "no such file"},
	}
	for _, s := range steps {
		code, out := cli(t, s.stdin, s.args...)
		if code != s.code || !strings.Contains(out, s.want) {
			t.Fatalf("%v: exit %d (want %d), output %q (want %q)", s.args, code, s.code, out, s.want)
		}
	}
}
