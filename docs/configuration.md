# Configuration reference

Annotated examples: [`deploy/config/server.yaml`](../deploy/config/server.yaml) and [`deploy/config/agent.yaml`](../deploy/config/agent.yaml). Durations use Go syntax (`90s`, `12h`).

## `server.yaml` (control plane)

| Key | Default | Description |
| --- | --- | --- |
| `listen` | `:8080` | Listen address |
| `tls.cert_file`, `tls.key_file` | — | Serve HTTPS directly. Without them, serve plain HTTP behind a TLS reverse proxy |
| `public_url` | — | Informational public URL |
| `database` | `/var/lib/quadfleet/quadfleet.db` | SQLite file (created with mode 0600, migrated at startup) |
| `session_ttl` | `12h` | Session lifetime |
| `secure_cookies` | `true` | `Secure` cookie flag and HSTS. Disable only for local plain-HTTP tests |
| `trusted_proxies` | `[]` | IPs/CIDRs allowed to set `X-Forwarded-For` (used for the audit source IP and rate limiting) |
| `local_auth` | `true` | Local accounts. At least one of `local_auth` and `oidc.enabled` is required |
| `agent_client.cert_file` / `key_file` | — | Client certificate presented to the agents |
| `agent_client.ca_file` | — | CA used to verify the agent certificates (overridable per host) |
| `ssh.user` | `quadfleet-ctrl` | Default SSH account |
| `ssh.key_file` | — | Default SSH private key |
| `command_timeout` | `60s` | Timeout of a single host operation |
| `health_interval` | `60s` | Host health-check period (also refreshes each host's list of Linux users) |
| `oidc.enabled` | `false` | Enables OpenID Connect |
| `oidc.issuer` | — | Issuer URL (discovery through `/.well-known/openid-configuration`) |
| `oidc.client_id` | — | Client ID |
| `oidc.client_secret` / `oidc.client_secret_file` | — | Client secret. The `QUADFLEET_OIDC_CLIENT_SECRET` environment variable overrides it |
| `oidc.redirect_url` | — | `https://<public host>/api/auth/oidc/callback` |
| `oidc.scopes` | `[openid, profile, email, groups]` | Requested scopes |
| `oidc.username_claim` | `preferred_username` | Claim used as the user name. Falls back to `email` |
| `oidc.groups_claim` | `groups` | Claim holding the groups (string or array) |
| `oidc.display_name_claim` | `name` | Display name |
| `oidc.allowed_groups` | `[]` | When set, only members of these groups can log in |
| `log_level` | `info` | `debug`, `info`, `warn`, `error` |

Environment variables:

| Variable | Effect |
| --- | --- |
| `QUADFLEET_OIDC_CLIENT_SECRET` | OIDC client secret |
| `QUADFLEET_ADMIN_PASSWORD` / `QUADFLEET_ADMIN_USERNAME` | Creates a global administrator (default name `admin`) if the database has no user yet |

## `agent.yaml` (managed hosts)

Used by both `quadfleet-agent serve` and `quadfleet-agent ssh-wrapper`. It must be owned by root and writable by nobody else.

| Key | Default | Description |
| --- | --- | --- |
| `hostname` | system hostname | Name reported in health checks |
| `listen` | `:9443` | Agent listen address |
| `tls.cert_file`, `tls.key_file` | — | Agent server certificate (required by `serve`) |
| `tls.client_ca_file` | — | CA that signs the accepted client certificates (required by `serve`) |
| `tls.allowed_client_names` | `[]` | Accepted client certificate CN/DNS SANs. Empty means any certificate from the CA |
| `allowed_users` | `[]` | Linux accounts that can be managed. Everything else gets `forbidden` |
| `privilege_mode` | `auto` | `auto`, `setuid`, `sudo` or `none`. See [architecture.md](architecture.md#components) |
| `helper_path` | the running binary | Helper executable (`quadfleet-agent internal`) |
| `sudo_path` | `/usr/bin/sudo` | sudo binary (SSH wrapper) |
| `command_timeout` | `90s` | Timeout of each command |
| `bins.systemctl` / `bins.journalctl` / `bins.podman` | from `PATH` | Only used in `privilege_mode: none`. The helper always resolves these binaries from a fixed system `PATH` |
| `quadlet_dirs` | standard search path | Only used in `privilege_mode: none` (development and tests) |

## Command line

### `quadfleet-server`

```
quadfleet-server serve [--config FILE]
quadfleet-server user add    --username NAME [--display-name TEXT] [--admin] [--password-stdin]
quadfleet-server user passwd --username NAME [--password-stdin]
quadfleet-server user list
quadfleet-server host add    --name NAME --address HOST[:PORT] [--connector agent_mtls|ssh]
                             [--tls-server-name NAME] [--tls-ca FILE]
                             [--ssh-user USER] [--ssh-key FILE] [--ssh-host-key-file FILE]
quadfleet-server host list
quadfleet-server perm add    (--username NAME | --group GROUP) [--host NAME|*] [--linux-user USER|*]
                             [--units GLOB] [--role viewer|operator|admin]
quadfleet-server perm list
quadfleet-server pki init    [--dir DIR] [--years N]
quadfleet-server pki issue   [--dir DIR] --name CN [--hosts dns,ip,...] [--client] [--years N]
quadfleet-server version
```

Every `user`, `host` and `perm` sub-command accepts `--config FILE` or `--database FILE`.

### `quadfleet-agent`

```
quadfleet-agent serve        [--config FILE]   # mTLS agent
quadfleet-agent ssh-wrapper  [--config FILE]   # SSH forced command ($SSH_ORIGINAL_COMMAND)
quadfleet-agent check-config [--config FILE]
quadfleet-agent version
quadfleet-agent internal …                     # helper, executed as the target user (not for humans)
```

When called through a symlink named `quadlet-wrapper`, the binary behaves like `ssh-wrapper`.
