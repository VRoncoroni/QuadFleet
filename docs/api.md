# APIs

Every API exchanges JSON. Errors always have this shape:

```json
{"code": "not_found", "error": "unit \"sshd.service\" is not a Quadlet unit of user \"appuser\""}
```

| `code` | HTTP | Meaning |
| --- | --- | --- |
| `invalid_argument` | 400 | Validation failed |
| `unauthenticated` | 401 | No session, or the session expired |
| `forbidden` | 403 | Role too low, CSRF token missing, Linux user not allowed |
| `not_found` | 404 | Unknown, invisible, or non-Quadlet resource |
| `conflict` | 409 | Name already used |
| `exec_failed` | 422 | `systemctl` / `podman` / `journalctl` returned an error (message included) |
| `rate_limited` | 429 | Too many failed logins |
| `unavailable` | 502 | Host unreachable (network, TLS, SSH) |
| `internal` | 500 | Unexpected error |

## Control plane (`quadfleet-server`)

Authentication uses the `quadfleet_session` cookie. `POST`, `PUT` and `DELETE` requests must also send the `X-CSRF-Token` header with the value returned by `GET /api/auth/me`.

### Authentication

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/auth/config` | `{"local_enabled": true, "oidc_enabled": false}` |
| `POST` | `/api/auth/login` | Body `{"username","password"}`. Sets the session cookie |
| `POST` | `/api/auth/logout` | Ends the session |
| `GET` | `/api/auth/me` | `{username, display_name, auth_source, groups, is_admin, csrf_token, expires_at}` |
| `GET` | `/api/auth/oidc/login` | Redirects to the identity provider |
| `GET` | `/api/auth/oidc/callback` | OIDC redirect URI |

### Hosts and units (filtered by RBAC)

| Method | Path | Minimum role | Description |
| --- | --- | --- | --- |
| `GET` | `/api/overview` | viewer | Every visible host → Linux user → units (queried in parallel). Each unit carries the caller's `role` |
| `GET` | `/api/hosts` | viewer | Visible hosts with status and visible Linux users |
| `GET` | `/api/hosts/{host}/users` | viewer | Visible Linux users of a host |
| `GET` | `/api/hosts/{host}/users/{user}/units` | viewer | Units and `can_daemon_reload` |
| `GET` | `…/units/{unit}` | viewer | Summary plus every `systemctl show` property (masked) |
| `GET` | `…/units/{unit}/config[?reveal=true]` | viewer (operator to reveal) | Quadlet source and generated unit |
| `GET` | `…/units/{unit}/inspect[?reveal=true]` | viewer (operator to reveal) | `podman inspect` documents |
| `GET` | `…/units/{unit}/logs?lines=&since=&priority=&q=` | viewer | Journal entries. `q` is a case-insensitive text filter |
| `POST` | `…/units/{unit}/action` | operator | Body `{"action": "start" \| "stop" \| "restart"}`. Returns the new state |
| `POST` | `/api/hosts/{host}/users/{user}/daemon-reload` | operator on `*` units | `systemctl --user daemon-reload` |

Example:

```bash
curl -c jar -H 'Content-Type: application/json' -d '{"username":"alice","password":"…"}' https://qf/api/auth/login
CSRF=$(curl -sb jar https://qf/api/auth/me | jq -r .csrf_token)
curl -b jar -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
     -d '{"action":"restart"}' https://qf/api/hosts/srv-01/users/appuser/units/caddy.service/action
```

### Administration (`admin` on all hosts)

| Method | Path | Description |
| --- | --- | --- |
| `GET` / `POST` | `/api/admin/hosts` | List / create (`name`, `address`, `connector_type`, `tls_cert_ref`, `tls_server_name`, `ssh_user`, `ssh_key_ref`, `ssh_host_key`) |
| `PUT` / `DELETE` | `/api/admin/hosts/{id}` | Update / delete (permissions on the host are deleted too) |
| `POST` | `/api/admin/hosts/{id}/check` | Immediate health check |
| `GET` / `POST` | `/api/admin/users` | List / create local users (`username`, `password`, `display_name`, `admin`) |
| `PUT` / `DELETE` | `/api/admin/users/{id}` | Update (`password`, `display_name`, `disabled`) / delete |
| `GET` / `POST` | `/api/admin/permissions` | List / create (`username` or `oidc_group`, `host`, `linux_user`, `unit_pattern`, `role`) |
| `DELETE` | `/api/admin/permissions/{id}` | Revoke |
| `GET` | `/api/admin/audit?web_user=&host=&action=&result=&q=&limit=&offset=` | Audit log, newest first, with `total` |

`GET /healthz` (no authentication) returns `{"status":"ok"}` when the database is reachable.

## Host agent (`quadfleet-agent serve`, mTLS)

Base URL: `https://<host>:9443`. A client certificate signed by `client_ca_file` is required, and its name must be in `allowed_client_names`.

| Method | Endpoint | Underlying command (as the target user) |
| --- | --- | --- |
| `GET` | `/api/v1/health` | — (version, hostname, privilege mode, allowed users) |
| `GET` | `/api/v1/users` | — (allowed users) |
| `GET` | `/api/v1/users/{user}/units` | Quadlet scan + `systemctl --user show -p … -- <units>` |
| `GET` | `/api/v1/users/{user}/units/{unit}` | `systemctl --user show --no-pager -- {unit}` |
| `GET` | `/api/v1/users/{user}/units/{unit}/config` | read Quadlet file + `systemctl --user cat -- {unit}` |
| `GET` | `/api/v1/users/{user}/units/{unit}/inspect` | `podman ps -a --filter label=PODMAN_SYSTEMD_UNIT={unit}` + `podman inspect` |
| `GET` | `/api/v1/users/{user}/units/{unit}/logs?lines=100&since=…&priority=…` | `journalctl --user -u {unit} -n {lines} --output=json --no-pager` |
| `POST` | `/api/v1/users/{user}/units/{unit}/action` | `systemctl --user {start\|stop\|restart} -- {unit}` |
| `POST` | `/api/v1/users/{user}/daemon-reload` | `systemctl --user daemon-reload` |

Unit list example:

```json
{
  "host": "srv-prod-01",
  "linux_user": "appuser",
  "units": [
    {
      "unit_name": "caddy.service",
      "quadlet_file": "caddy.container",
      "kind": "container",
      "load_state": "loaded",
      "active_state": "active",
      "sub_state": "running",
      "main_pid": 41289,
      "memory_current_bytes": 48234496,
      "cpu_usage_nsec": 1532000000,
      "uptime_seconds": 86420,
      "n_restarts": 0,
      "exec_main_status": 0
    }
  ]
}
```

## SSH wrapper protocol (`quadfleet-agent ssh-wrapper`)

The command requested by the SSH client (`$SSH_ORIGINAL_COMMAND`) must be one of these. The answer is printed as JSON on stdout, with exit status 0 on success and 1 on error (an error document).

```
health
users
units <user>
status|show <user> <unit>
config <user> <unit>
inspect <user> <unit>
logs <user> <unit> [lines=N&since=…&priority=…]      # URL query encoding
start|stop|restart <user> <unit>
daemon-reload <user>
```

The responses are the same documents as the agent endpoints.
