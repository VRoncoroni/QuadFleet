package version

import (
	"strings"
	"testing"
)

func TestString(t *testing.T) {
	if s := String(); !strings.HasPrefix(s, Version) || !strings.Contains(s, Commit) {
		t.Fatalf("unexpected %q", s)
	}
}
