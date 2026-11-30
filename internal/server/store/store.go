// Package store persists users, sessions, hosts, permissions and the audit
// log in SQLite (pure Go driver, no CGO).
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite" // SQLite driver
)

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// ErrConflict is returned on unique constraint violations.
var ErrConflict = errors.New("already exists")

var memCounter atomic.Int64

// Store wraps the database handle.
type Store struct {
	db  *sql.DB
	now func() time.Time
}

var migrations = []string{
	`CREATE TABLE web_users (
		id            INTEGER PRIMARY KEY AUTOINCREMENT,
		username      TEXT NOT NULL UNIQUE,
		password_hash TEXT NOT NULL DEFAULT '',
		auth_source   TEXT NOT NULL DEFAULT 'local' CHECK (auth_source IN ('local','oidc')),
		display_name  TEXT NOT NULL DEFAULT '',
		disabled      INTEGER NOT NULL DEFAULT 0,
		created_at    INTEGER NOT NULL,
		last_login_at INTEGER
	);
	CREATE TABLE sessions (
		token_hash TEXT PRIMARY KEY,
		user_id    INTEGER NOT NULL REFERENCES web_users(id) ON DELETE CASCADE,
		csrf_token TEXT NOT NULL,
		groups     TEXT NOT NULL DEFAULT '[]',
		source_ip  TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL
	);
	CREATE INDEX sessions_expires ON sessions(expires_at);
	CREATE TABLE hosts (
		id              INTEGER PRIMARY KEY AUTOINCREMENT,
		name            TEXT NOT NULL UNIQUE,
		address         TEXT NOT NULL,
		connector_type  TEXT NOT NULL CHECK (connector_type IN ('agent_mtls','ssh')),
		tls_cert_ref    TEXT NOT NULL DEFAULT '',
		tls_server_name TEXT NOT NULL DEFAULT '',
		ssh_key_ref     TEXT NOT NULL DEFAULT '',
		ssh_user        TEXT NOT NULL DEFAULT '',
		ssh_host_key    TEXT NOT NULL DEFAULT '',
		status          TEXT NOT NULL DEFAULT 'unknown',
		status_message  TEXT NOT NULL DEFAULT '',
		agent_version   TEXT NOT NULL DEFAULT '',
		linux_users     TEXT NOT NULL DEFAULT '[]',
		last_seen_at    INTEGER,
		created_at      INTEGER NOT NULL,
		updated_at      INTEGER NOT NULL
	);
	CREATE TABLE permissions (
		id           INTEGER PRIMARY KEY AUTOINCREMENT,
		web_user_id  INTEGER REFERENCES web_users(id) ON DELETE CASCADE,
		oidc_group   TEXT,
		host_id      INTEGER REFERENCES hosts(id) ON DELETE CASCADE,
		linux_user   TEXT NOT NULL DEFAULT '*',
		unit_pattern TEXT NOT NULL DEFAULT '*',
		role         TEXT NOT NULL CHECK (role IN ('viewer','operator','admin')),
		created_at   INTEGER NOT NULL,
		CHECK ((web_user_id IS NULL) <> (oidc_group IS NULL))
	);
	CREATE INDEX permissions_user ON permissions(web_user_id);
	CREATE INDEX permissions_group ON permissions(oidc_group);
	CREATE TABLE audit_logs (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp  INTEGER NOT NULL,
		web_user   TEXT NOT NULL DEFAULT '',
		source_ip  TEXT NOT NULL DEFAULT '',
		host       TEXT NOT NULL DEFAULT '',
		linux_user TEXT NOT NULL DEFAULT '',
		unit       TEXT NOT NULL DEFAULT '',
		action     TEXT NOT NULL,
		result     TEXT NOT NULL CHECK (result IN ('success','failure')),
		details    TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX audit_timestamp ON audit_logs(timestamp);`,
}

// Open opens (and migrates) the database at path. Use ":memory:" for tests.
func Open(path string) (*Store, error) {
	params := "_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"
	var dsn string
	if path == ":memory:" {
		dsn = fmt.Sprintf("file:quadfleet-%d?mode=memory&cache=shared&%s", memCounter.Add(1), params)
	} else {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return nil, err
		}
		dsn = "file:" + path + "?" + params + "&_pragma=journal_mode(WAL)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// A single connection serialises writes and keeps :memory: databases alive.
	db.SetMaxOpenConns(1)
	s := &Store{db: db, now: time.Now}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	if path != ":memory:" {
		_ = os.Chmod(path, 0o600)
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Ping checks the database.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func (s *Store) migrate(ctx context.Context) error {
	var v int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	for i := v; i < len(migrations); i++ {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", i+1)); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func unix(t time.Time) int64 { return t.UTC().Unix() }

func fromUnix(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := time.Unix(v.Int64, 0).UTC()
	return &t
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}
