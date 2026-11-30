package validate

import "testing"

func TestName(t *testing.T) {
	good := []string{"appuser", "caddy.service", "web-1_a.service", "A.b"}
	bad := []string{"", "-rf", "..", ".", "a b", "a;b", "a/b", "$(id)", "a\nb", "é", "a@b.service"}
	for _, v := range good {
		if !Name(v) {
			t.Errorf("Name(%q) = false, want true", v)
		}
	}
	for _, v := range bad {
		if Name(v) {
			t.Errorf("Name(%q) = true, want false", v)
		}
	}
}

func TestUnitName(t *testing.T) {
	if err := UnitName("caddy.service"); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"caddy", "caddy.socket", "-x.service", "../x.service"} {
		if UnitName(v) == nil {
			t.Errorf("UnitName(%q) accepted", v)
		}
	}
}

func TestLinuxUser(t *testing.T) {
	if LinuxUser("appuser") != nil {
		t.Fatal("appuser rejected")
	}
	if LinuxUser("root;id") == nil {
		t.Fatal("injection accepted")
	}
}

func TestHostName(t *testing.T) {
	if HostName("srv-prod-01") != nil {
		t.Fatal("valid host rejected")
	}
	for _, v := range []string{"", "-a", "a b", "a/b"} {
		if HostName(v) == nil {
			t.Errorf("HostName(%q) accepted", v)
		}
	}
}

func TestAction(t *testing.T) {
	for _, a := range []string{"start", "stop", "restart"} {
		if Action(a) != nil {
			t.Errorf("Action(%q) rejected", a)
		}
	}
	for _, a := range []string{"", "kill", "daemon-reload", "start;id"} {
		if Action(a) == nil {
			t.Errorf("Action(%q) accepted", a)
		}
	}
}

func TestSinceAndPriority(t *testing.T) {
	for _, v := range []string{"", "-1h", "today", "2024-01-02 10:00:00", "2024-01-02T10:00:00+01:00"} {
		if Since(v) != nil {
			t.Errorf("Since(%q) rejected", v)
		}
	}
	for _, v := range []string{"a;b", "$(x)", "a/b", "x\n"} {
		if Since(v) == nil {
			t.Errorf("Since(%q) accepted", v)
		}
	}
	for _, v := range []string{"", "0", "7", "err", "warning"} {
		if Priority(v) != nil {
			t.Errorf("Priority(%q) rejected", v)
		}
	}
	for _, v := range []string{"8", "-1", "loud"} {
		if Priority(v) == nil {
			t.Errorf("Priority(%q) accepted", v)
		}
	}
}

func TestLines(t *testing.T) {
	cases := map[int]int{-5: 100, 0: 100, 1: 1, 500: 500, 99999: 10000}
	for in, want := range cases {
		if got := Lines(in); got != want {
			t.Errorf("Lines(%d) = %d, want %d", in, got, want)
		}
	}
}
