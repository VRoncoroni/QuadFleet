package rbac

import (
	"reflect"
	"testing"
)

func TestParseRole(t *testing.T) {
	for _, r := range []Role{Viewer, Operator, Admin} {
		if ParseRole(r.String()) != r {
			t.Fatalf("round trip failed for %v", r)
		}
	}
	if ParseRole("root") != None || None.String() != "none" {
		t.Fatal("unknown role should be None")
	}
}

func TestPrincipal(t *testing.T) {
	p := &Principal{Grants: []Grant{
		{HostID: 1, LinuxUser: "app", UnitPattern: "web-*", Role: Operator},
		{HostID: 1, LinuxUser: "app", UnitPattern: "*", Role: Viewer},
		{HostID: 0, LinuxUser: "monitoring", UnitPattern: "*", Role: Viewer},
		{HostID: 2, LinuxUser: "*", UnitPattern: "*", Role: Operator},
	}}
	cases := []struct {
		host int64
		user string
		unit string
		want Role
	}{
		{1, "app", "web-front.service", Operator},
		{1, "app", "db.service", Viewer},
		{1, "other", "web-front.service", None},
		{3, "monitoring", "x.service", Viewer},
		{3, "app", "x.service", None},
		{2, "anyone", "x.service", Operator},
	}
	for _, c := range cases {
		if got := p.RoleFor(c.host, c.user, c.unit); got != c.want {
			t.Errorf("RoleFor(%d,%s,%s) = %v, want %v", c.host, c.user, c.unit, got, c.want)
		}
	}
	if p.IsAdmin() {
		t.Error("principal should not be admin")
	}
	if !p.CanAccessHost(3) || !p.CanAccessHost(1) {
		t.Error("host access expected (wildcard host grant)")
	}
	if got := p.LinuxUsers(1, []string{"app", "other", "monitoring"}); !reflect.DeepEqual(got, []string{"app", "monitoring"}) {
		t.Errorf("LinuxUsers = %v", got)
	}
	if p.CanDaemonReload(1, "app") {
		t.Error("daemon-reload must require operator on all units")
	}
	if !p.CanDaemonReload(2, "x") {
		t.Error("daemon-reload expected on host 2")
	}
}

func TestAdmin(t *testing.T) {
	scoped := &Principal{Grants: []Grant{{HostID: 1, LinuxUser: "*", UnitPattern: "*", Role: Admin}}}
	if scoped.IsAdmin() {
		t.Error("host-scoped admin must not be a global admin")
	}
	if scoped.RoleFor(1, "x", "y.service") != Admin {
		t.Error("admin grant should apply on its scope")
	}
	global := &Principal{Grants: []Grant{{HostID: 0, LinuxUser: "*", UnitPattern: "*", Role: Admin}}}
	if !global.IsAdmin() || !global.CanDaemonReload(5, "u") {
		t.Error("global admin expected")
	}
	empty := &Principal{}
	if empty.CanAccessHost(1) || empty.RoleFor(1, "a", "b") != None {
		t.Error("no grants should mean no access")
	}
}

func TestBadPattern(t *testing.T) {
	p := &Principal{Grants: []Grant{{HostID: 1, LinuxUser: "a", UnitPattern: "[", Role: Viewer}}}
	if p.RoleFor(1, "a", "x.service") != None {
		t.Error("malformed pattern must not match")
	}
}
