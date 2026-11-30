package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// User is a web user.
type User struct {
	ID           int64      `json:"id"`
	Username     string     `json:"username"`
	PasswordHash string     `json:"-"`
	AuthSource   string     `json:"auth_source"`
	DisplayName  string     `json:"display_name"`
	Disabled     bool       `json:"disabled"`
	CreatedAt    time.Time  `json:"created_at"`
	LastLoginAt  *time.Time `json:"last_login_at,omitempty"`
}

const userCols = `id, username, password_hash, auth_source, display_name, disabled, created_at, last_login_at`

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	var u User
	var created int64
	var last sql.NullInt64
	if err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.AuthSource, &u.DisplayName, &u.Disabled, &created, &last); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	u.CreatedAt = time.Unix(created, 0).UTC()
	u.LastLoginAt = fromUnix(last)
	return &u, nil
}

// CreateUser inserts a user.
func (s *Store) CreateUser(ctx context.Context, u *User) error {
	if u.AuthSource == "" {
		u.AuthSource = "local"
	}
	u.CreatedAt = s.now().UTC().Truncate(time.Second)
	res, err := s.db.ExecContext(ctx, `INSERT INTO web_users (username, password_hash, auth_source, display_name, disabled, created_at) VALUES (?,?,?,?,?,?)`,
		u.Username, u.PasswordHash, u.AuthSource, u.DisplayName, u.Disabled, unix(u.CreatedAt))
	if isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	u.ID, err = res.LastInsertId()
	return err
}

// GetUser returns a user by ID.
func (s *Store) GetUser(ctx context.Context, id int64) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM web_users WHERE id = ?`, id))
}

// GetUserByUsername returns a user by name.
func (s *Store) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM web_users WHERE username = ?`, username))
}

// ListUsers returns all users.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+userCols+` FROM web_users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

// UpdateUser saves the mutable fields of a user.
func (s *Store) UpdateUser(ctx context.Context, u *User) error {
	res, err := s.db.ExecContext(ctx, `UPDATE web_users SET password_hash = ?, display_name = ?, disabled = ? WHERE id = ?`,
		u.PasswordHash, u.DisplayName, u.Disabled, u.ID)
	return affected(res, err)
}

// TouchLogin records a successful login.
func (s *Store) TouchLogin(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE web_users SET last_login_at = ? WHERE id = ?`, unix(s.now()), id)
	return err
}

// DeleteUser removes a user, their sessions and permissions.
func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM web_users WHERE id = ?`, id)
	return affected(res, err)
}

// UpsertOIDCUser returns the user for an OIDC identity, creating it on first
// login. A local account with the same name is never taken over.
func (s *Store) UpsertOIDCUser(ctx context.Context, username, displayName string) (*User, error) {
	u, err := s.GetUserByUsername(ctx, username)
	if errors.Is(err, ErrNotFound) {
		u = &User{Username: username, AuthSource: "oidc", DisplayName: displayName}
		if err := s.CreateUser(ctx, u); err != nil {
			return nil, err
		}
		return u, nil
	}
	if err != nil {
		return nil, err
	}
	if u.AuthSource != "oidc" {
		return nil, ErrConflict
	}
	if displayName != "" && displayName != u.DisplayName {
		u.DisplayName = displayName
		if err := s.UpdateUser(ctx, u); err != nil {
			return nil, err
		}
	}
	return u, nil
}

func affected(res sql.Result, err error) error {
	if err != nil {
		if isUnique(err) {
			return ErrConflict
		}
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// Session is a server-side web session. Only a hash of the token is stored.
type Session struct {
	TokenHash string
	UserID    int64
	CSRFToken string
	Groups    []string
	SourceIP  string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// HashToken hashes a session token for storage.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// CreateSession stores a session.
func (s *Store) CreateSession(ctx context.Context, sess *Session) error {
	groups, _ := json.Marshal(nonNil(sess.Groups))
	_, err := s.db.ExecContext(ctx, `INSERT INTO sessions (token_hash, user_id, csrf_token, groups, source_ip, created_at, expires_at) VALUES (?,?,?,?,?,?,?)`,
		sess.TokenHash, sess.UserID, sess.CSRFToken, string(groups), sess.SourceIP, unix(sess.CreatedAt), unix(sess.ExpiresAt))
	return err
}

// GetSession returns a non-expired session by token hash.
func (s *Store) GetSession(ctx context.Context, tokenHash string) (*Session, error) {
	var sess Session
	var groups string
	var created, expires int64
	err := s.db.QueryRowContext(ctx, `SELECT token_hash, user_id, csrf_token, groups, source_ip, created_at, expires_at FROM sessions WHERE token_hash = ? AND expires_at > ?`,
		tokenHash, unix(s.now())).Scan(&sess.TokenHash, &sess.UserID, &sess.CSRFToken, &groups, &sess.SourceIP, &created, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(groups), &sess.Groups)
	sess.CreatedAt, sess.ExpiresAt = time.Unix(created, 0).UTC(), time.Unix(expires, 0).UTC()
	return &sess, nil
}

// DeleteSession removes a session.
func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	return err
}

// DeleteUserSessions removes every session of a user.
func (s *Store) DeleteUserSessions(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
	return err
}

// PurgeExpiredSessions removes expired sessions.
func (s *Store) PurgeExpiredSessions(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, unix(s.now()))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Connector types.
const (
	ConnectorAgent = "agent_mtls"
	ConnectorSSH   = "ssh"
)

// Host is a managed server.
type Host struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	Address       string     `json:"address"`
	ConnectorType string     `json:"connector_type"`
	TLSCertRef    string     `json:"tls_cert_ref"`
	TLSServerName string     `json:"tls_server_name"`
	SSHKeyRef     string     `json:"ssh_key_ref"`
	SSHUser       string     `json:"ssh_user"`
	SSHHostKey    string     `json:"ssh_host_key"`
	Status        string     `json:"status"`
	StatusMessage string     `json:"status_message"`
	AgentVersion  string     `json:"agent_version"`
	LinuxUsers    []string   `json:"linux_users"`
	LastSeenAt    *time.Time `json:"last_seen_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

const hostCols = `id, name, address, connector_type, tls_cert_ref, tls_server_name, ssh_key_ref, ssh_user, ssh_host_key, status, status_message, agent_version, linux_users, last_seen_at, created_at, updated_at`

func scanHost(row interface{ Scan(...any) error }) (*Host, error) {
	var h Host
	var users string
	var last sql.NullInt64
	var created, updated int64
	err := row.Scan(&h.ID, &h.Name, &h.Address, &h.ConnectorType, &h.TLSCertRef, &h.TLSServerName, &h.SSHKeyRef, &h.SSHUser,
		&h.SSHHostKey, &h.Status, &h.StatusMessage, &h.AgentVersion, &users, &last, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(users), &h.LinuxUsers)
	h.LinuxUsers = nonNil(h.LinuxUsers)
	h.LastSeenAt = fromUnix(last)
	h.CreatedAt, h.UpdatedAt = time.Unix(created, 0).UTC(), time.Unix(updated, 0).UTC()
	return &h, nil
}

// CreateHost inserts a host.
func (s *Store) CreateHost(ctx context.Context, h *Host) error {
	now := s.now().UTC().Truncate(time.Second)
	h.CreatedAt, h.UpdatedAt = now, now
	if h.Status == "" {
		h.Status = "unknown"
	}
	h.LinuxUsers = nonNil(h.LinuxUsers)
	users, _ := json.Marshal(h.LinuxUsers)
	res, err := s.db.ExecContext(ctx, `INSERT INTO hosts (name, address, connector_type, tls_cert_ref, tls_server_name, ssh_key_ref, ssh_user, ssh_host_key, status, linux_users, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		h.Name, h.Address, h.ConnectorType, h.TLSCertRef, h.TLSServerName, h.SSHKeyRef, h.SSHUser, h.SSHHostKey, h.Status, string(users), unix(now), unix(now))
	if isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	h.ID, err = res.LastInsertId()
	return err
}

// UpdateHost saves the connection settings of a host.
func (s *Store) UpdateHost(ctx context.Context, h *Host) error {
	h.UpdatedAt = s.now().UTC().Truncate(time.Second)
	res, err := s.db.ExecContext(ctx, `UPDATE hosts SET name = ?, address = ?, connector_type = ?, tls_cert_ref = ?, tls_server_name = ?, ssh_key_ref = ?, ssh_user = ?, ssh_host_key = ?, updated_at = ? WHERE id = ?`,
		h.Name, h.Address, h.ConnectorType, h.TLSCertRef, h.TLSServerName, h.SSHKeyRef, h.SSHUser, h.SSHHostKey, unix(h.UpdatedAt), h.ID)
	return affected(res, err)
}

// UpdateHostStatus records the result of a health check.
func (s *Store) UpdateHostStatus(ctx context.Context, id int64, status, message, version string, users []string) error {
	var last any
	q := `UPDATE hosts SET status = ?, status_message = ?, last_seen_at = COALESCE(?, last_seen_at)`
	args := []any{status, message}
	if status == "online" {
		last = unix(s.now())
	}
	args = append(args, last)
	if version != "" {
		q += `, agent_version = ?`
		args = append(args, version)
	}
	if users != nil {
		b, _ := json.Marshal(users)
		q += `, linux_users = ?`
		args = append(args, string(b))
	}
	q += ` WHERE id = ?`
	args = append(args, id)
	res, err := s.db.ExecContext(ctx, q, args...)
	return affected(res, err)
}

// GetHost returns a host by ID.
func (s *Store) GetHost(ctx context.Context, id int64) (*Host, error) {
	return scanHost(s.db.QueryRowContext(ctx, `SELECT `+hostCols+` FROM hosts WHERE id = ?`, id))
}

// GetHostByName returns a host by name.
func (s *Store) GetHostByName(ctx context.Context, name string) (*Host, error) {
	return scanHost(s.db.QueryRowContext(ctx, `SELECT `+hostCols+` FROM hosts WHERE name = ?`, name))
}

// ListHosts returns every host.
func (s *Store) ListHosts(ctx context.Context) ([]Host, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+hostCols+` FROM hosts ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Host{}
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *h)
	}
	return out, rows.Err()
}

// DeleteHost removes a host and its permissions.
func (s *Store) DeleteHost(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM hosts WHERE id = ?`, id)
	return affected(res, err)
}

// Permission grants a role to a user or an OIDC group. A nil HostID means
// every host.
type Permission struct {
	ID          int64     `json:"id"`
	WebUserID   *int64    `json:"web_user_id,omitempty"`
	Username    string    `json:"username,omitempty"`
	OIDCGroup   string    `json:"oidc_group,omitempty"`
	HostID      *int64    `json:"host_id,omitempty"`
	HostName    string    `json:"host"`
	LinuxUser   string    `json:"linux_user"`
	UnitPattern string    `json:"unit_pattern"`
	Role        string    `json:"role"`
	CreatedAt   time.Time `json:"created_at"`
}

// CreatePermission inserts a permission.
func (s *Store) CreatePermission(ctx context.Context, p *Permission) error {
	if p.LinuxUser == "" {
		p.LinuxUser = "*"
	}
	if p.UnitPattern == "" {
		p.UnitPattern = "*"
	}
	p.CreatedAt = s.now().UTC().Truncate(time.Second)
	var group any
	if p.OIDCGroup != "" {
		group = p.OIDCGroup
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO permissions (web_user_id, oidc_group, host_id, linux_user, unit_pattern, role, created_at) VALUES (?,?,?,?,?,?,?)`,
		p.WebUserID, group, p.HostID, p.LinuxUser, p.UnitPattern, p.Role, unix(p.CreatedAt))
	if err != nil {
		return err
	}
	p.ID, err = res.LastInsertId()
	return err
}

const permSelect = `SELECT p.id, p.web_user_id, COALESCE(u.username,''), COALESCE(p.oidc_group,''), p.host_id, COALESCE(h.name,'*'), p.linux_user, p.unit_pattern, p.role, p.created_at
	FROM permissions p LEFT JOIN web_users u ON u.id = p.web_user_id LEFT JOIN hosts h ON h.id = p.host_id`

func scanPermissions(rows *sql.Rows) ([]Permission, error) {
	defer func() { _ = rows.Close() }()
	out := []Permission{}
	for rows.Next() {
		var p Permission
		var uid, hid sql.NullInt64
		var created int64
		if err := rows.Scan(&p.ID, &uid, &p.Username, &p.OIDCGroup, &hid, &p.HostName, &p.LinuxUser, &p.UnitPattern, &p.Role, &created); err != nil {
			return nil, err
		}
		if uid.Valid {
			p.WebUserID = &uid.Int64
		}
		if hid.Valid {
			p.HostID = &hid.Int64
		}
		p.CreatedAt = time.Unix(created, 0).UTC()
		out = append(out, p)
	}
	return out, rows.Err()
}

// ListPermissions returns every permission.
func (s *Store) ListPermissions(ctx context.Context) ([]Permission, error) {
	rows, err := s.db.QueryContext(ctx, permSelect+` ORDER BY p.id`)
	if err != nil {
		return nil, err
	}
	return scanPermissions(rows)
}

// PermissionsFor returns the permissions of a user and of their OIDC groups.
func (s *Store) PermissionsFor(ctx context.Context, userID int64, groups []string) ([]Permission, error) {
	q := permSelect + ` WHERE p.web_user_id = ?`
	args := []any{userID}
	if len(groups) > 0 {
		q += ` OR p.oidc_group IN (?` + strings.Repeat(",?", len(groups)-1) + `)`
		for _, g := range groups {
			args = append(args, g)
		}
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY p.id`, args...)
	if err != nil {
		return nil, err
	}
	return scanPermissions(rows)
}

// DeletePermission removes a permission.
func (s *Store) DeletePermission(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM permissions WHERE id = ?`, id)
	return affected(res, err)
}

// AuditEntry is an audit log record.
type AuditEntry struct {
	ID        int64     `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	WebUser   string    `json:"web_user"`
	SourceIP  string    `json:"source_ip"`
	Host      string    `json:"host"`
	LinuxUser string    `json:"linux_user"`
	Unit      string    `json:"unit"`
	Action    string    `json:"action"`
	Result    string    `json:"result"`
	Details   string    `json:"details"`
}

// Audit results.
const (
	ResultSuccess = "success"
	ResultFailure = "failure"
)

// AddAudit appends an audit record.
func (s *Store) AddAudit(ctx context.Context, e *AuditEntry) error {
	if e.Timestamp.IsZero() {
		e.Timestamp = s.now().UTC()
	}
	if len(e.Details) > 4000 {
		e.Details = e.Details[:4000]
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO audit_logs (timestamp, web_user, source_ip, host, linux_user, unit, action, result, details) VALUES (?,?,?,?,?,?,?,?,?)`,
		unix(e.Timestamp), e.WebUser, e.SourceIP, e.Host, e.LinuxUser, e.Unit, e.Action, e.Result, e.Details)
	if err != nil {
		return err
	}
	e.ID, err = res.LastInsertId()
	return err
}

// AuditFilter narrows ListAudit.
type AuditFilter struct {
	WebUser string
	Host    string
	Action  string
	Result  string
	Search  string
	Limit   int
	Offset  int
}

// ListAudit returns matching audit records (newest first) and their total count.
func (s *Store) ListAudit(ctx context.Context, f AuditFilter) ([]AuditEntry, int, error) {
	var where []string
	var args []any
	add := func(cond string, v any) {
		where = append(where, cond)
		args = append(args, v)
	}
	if f.WebUser != "" {
		add("web_user = ?", f.WebUser)
	}
	if f.Host != "" {
		add("host = ?", f.Host)
	}
	if f.Action != "" {
		add("action = ?", f.Action)
	}
	if f.Result != "" {
		add("result = ?", f.Result)
	}
	if f.Search != "" {
		where = append(where, "(unit LIKE ? OR linux_user LIKE ? OR details LIKE ?)")
		like := "%" + f.Search + "%"
		args = append(args, like, like, like)
	}
	cond := ""
	if len(where) > 0 {
		cond = " WHERE " + strings.Join(where, " AND ")
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs`+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, timestamp, web_user, source_ip, host, linux_user, unit, action, result, details FROM audit_logs`+cond+` ORDER BY id DESC LIMIT ? OFFSET ?`,
		append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		var ts int64
		if err := rows.Scan(&e.ID, &ts, &e.WebUser, &e.SourceIP, &e.Host, &e.LinuxUser, &e.Unit, &e.Action, &e.Result, &e.Details); err != nil {
			return nil, 0, err
		}
		e.Timestamp = time.Unix(ts, 0).UTC()
		out = append(out, e)
	}
	return out, total, rows.Err()
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
