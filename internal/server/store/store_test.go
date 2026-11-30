package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestUsers(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	u := &User{Username: "alice", PasswordHash: "h"}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser(ctx, &User{Username: "alice"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected conflict, got %v", err)
	}
	got, err := s.GetUserByUsername(ctx, "alice")
	if err != nil || got.ID != u.ID || got.AuthSource != "local" {
		t.Fatalf("unexpected %+v %v", got, err)
	}
	got.Disabled = true
	if err := s.UpdateUser(ctx, got); err != nil {
		t.Fatal(err)
	}
	if err := s.TouchLogin(ctx, got.ID); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetUser(ctx, u.ID)
	if !got.Disabled || got.LastLoginAt == nil {
		t.Fatalf("update not saved: %+v", got)
	}
	if _, err := s.UpsertOIDCUser(ctx, "alice", "Alice"); !errors.Is(err, ErrConflict) {
		t.Fatal("OIDC login must not take over a local account")
	}
	o, err := s.UpsertOIDCUser(ctx, "bob", "Bob")
	if err != nil || o.AuthSource != "oidc" {
		t.Fatalf("unexpected %+v %v", o, err)
	}
	o2, err := s.UpsertOIDCUser(ctx, "bob", "Robert")
	if err != nil || o2.ID != o.ID || o2.DisplayName != "Robert" {
		t.Fatalf("unexpected %+v %v", o2, err)
	}
	list, _ := s.ListUsers(ctx)
	if len(list) != 2 {
		t.Fatalf("expected 2 users, got %d", len(list))
	}
	if err := s.DeleteUser(ctx, o.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(ctx, o.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected not found, got %v", err)
	}
}

func TestSessions(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	u := &User{Username: "alice"}
	_ = s.CreateUser(ctx, u)
	now := time.Now()
	sess := &Session{TokenHash: HashToken("tok"), UserID: u.ID, CSRFToken: "c", Groups: []string{"ops"}, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := s.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetSession(ctx, HashToken("tok"))
	if err != nil || got.UserID != u.ID || len(got.Groups) != 1 {
		t.Fatalf("unexpected %+v %v", got, err)
	}
	expired := &Session{TokenHash: HashToken("old"), UserID: u.ID, CSRFToken: "c", CreatedAt: now, ExpiresAt: now.Add(-time.Hour)}
	_ = s.CreateSession(ctx, expired)
	if _, err := s.GetSession(ctx, HashToken("old")); !errors.Is(err, ErrNotFound) {
		t.Fatal("expired session returned")
	}
	if n, _ := s.PurgeExpiredSessions(ctx); n != 1 {
		t.Fatalf("expected 1 purged session, got %d", n)
	}
	_ = s.DeleteUser(ctx, u.ID)
	if _, err := s.GetSession(ctx, HashToken("tok")); !errors.Is(err, ErrNotFound) {
		t.Fatal("session must be deleted with its user")
	}
}

func TestHostsAndPermissions(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	h := &Host{Name: "srv1", Address: "srv1:9443", ConnectorType: ConnectorAgent}
	if err := s.CreateHost(ctx, h); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateHost(ctx, &Host{Name: "srv1", Address: "x", ConnectorType: ConnectorSSH}); !errors.Is(err, ErrConflict) {
		t.Fatal("expected conflict")
	}
	if err := s.CreateHost(ctx, &Host{Name: "bad", Address: "x", ConnectorType: "telnet"}); err == nil {
		t.Fatal("invalid connector accepted")
	}
	if err := s.UpdateHostStatus(ctx, h.ID, "online", "", "1.0.0", []string{"app"}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetHostByName(ctx, "srv1")
	if got.Status != "online" || got.AgentVersion != "1.0.0" || got.LinuxUsers[0] != "app" || got.LastSeenAt == nil {
		t.Fatalf("status not saved: %+v", got)
	}
	_ = s.UpdateHostStatus(ctx, h.ID, "offline", "timeout", "", nil)
	got, _ = s.GetHost(ctx, h.ID)
	if got.Status != "offline" || got.LinuxUsers[0] != "app" || got.LastSeenAt == nil {
		t.Fatalf("offline update lost data: %+v", got)
	}
	got.Address = "srv1.example:9443"
	if err := s.UpdateHost(ctx, got); err != nil {
		t.Fatal(err)
	}

	u := &User{Username: "alice"}
	_ = s.CreateUser(ctx, u)
	p1 := &Permission{WebUserID: &u.ID, HostID: &h.ID, LinuxUser: "app", Role: "operator"}
	p2 := &Permission{OIDCGroup: "ops", Role: "viewer"}
	p3 := &Permission{OIDCGroup: "other", Role: "admin"}
	for _, p := range []*Permission{p1, p2, p3} {
		if err := s.CreatePermission(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.CreatePermission(ctx, &Permission{Role: "viewer"}); err == nil {
		t.Fatal("permission without subject accepted")
	}
	if err := s.CreatePermission(ctx, &Permission{OIDCGroup: "x", Role: "god"}); err == nil {
		t.Fatal("invalid role accepted")
	}
	perms, err := s.PermissionsFor(ctx, u.ID, []string{"ops"})
	if err != nil || len(perms) != 2 {
		t.Fatalf("unexpected %+v %v", perms, err)
	}
	if perms[0].HostName != "srv1" || perms[0].Username != "alice" || perms[1].HostName != "*" || perms[1].UnitPattern != "*" {
		t.Fatalf("unexpected join %+v", perms)
	}
	all, _ := s.ListPermissions(ctx)
	if len(all) != 3 {
		t.Fatalf("expected 3, got %d", len(all))
	}
	if err := s.DeleteHost(ctx, h.ID); err != nil {
		t.Fatal(err)
	}
	all, _ = s.ListPermissions(ctx)
	if len(all) != 2 {
		t.Fatalf("host permissions must cascade, got %d", len(all))
	}
	if err := s.DeletePermission(ctx, p2.ID); err != nil {
		t.Fatal(err)
	}
}

func TestAudit(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		r := ResultSuccess
		if i%2 == 1 {
			r = ResultFailure
		}
		if err := s.AddAudit(ctx, &AuditEntry{WebUser: "alice", Host: "srv1", Unit: "caddy.service", Action: "restart", Result: r}); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.AddAudit(ctx, &AuditEntry{WebUser: "bob", Action: "login", Result: ResultSuccess})
	entries, total, err := s.ListAudit(ctx, AuditFilter{WebUser: "alice", Result: ResultFailure})
	if err != nil || total != 2 || len(entries) != 2 {
		t.Fatalf("unexpected %d %d %v", total, len(entries), err)
	}
	entries, total, _ = s.ListAudit(ctx, AuditFilter{Limit: 2, Offset: 1})
	if total != 6 || len(entries) != 2 || entries[0].ID != 5 {
		t.Fatalf("pagination broken: %d %+v", total, entries)
	}
	_, total, _ = s.ListAudit(ctx, AuditFilter{Search: "caddy"})
	if total != 5 {
		t.Fatalf("search broken: %d", total)
	}
	if err := s.AddAudit(ctx, &AuditEntry{Action: "x", Result: "maybe"}); err == nil {
		t.Fatal("invalid result accepted")
	}
}

func TestFileDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "q.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.CreateUser(context.Background(), &User{Username: "a"})
	_ = s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.GetUserByUsername(context.Background(), "a"); err != nil {
		t.Fatal("data not persisted:", err)
	}
}
