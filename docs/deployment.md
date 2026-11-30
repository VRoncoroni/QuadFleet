# Deployment guide

This guide installs:

1. the **control plane** (`quadfleet-server`) on one machine;
2. on each managed host, **one or more Linux accounts** that run rootless Quadlet containers;
3. on each managed host, **a connector**: the **mTLS agent** (recommended for permanent servers) or the **SSH wrapper** (agent-less, for secondary or short-lived hosts).

```
quadfleet.example.com                     srv-01 (agent)              srv-02 (SSH)
┌──────────────────────┐  mTLS :9443   ┌────────────────────┐      ┌────────────────────┐
│ quadfleet-server     │──────────────►│ quadfleet-agent    │      │ sshd :22           │
│  /etc/quadfleet/pki  │               │  appuser (linger)  │      │  quadfleet-ctrl    │
│  /var/lib/quadfleet  │──────────────────────────────────────────►│  appuser (linger)  │
└──────────────────────┘      SSH (forced command + pinned host key)└────────────────────┘
```

All commands below run as root unless stated otherwise. The `deploy/` directory comes from the release archive or the Git repository.

---

## 0. Prerequisites

| Where | Requirement |
| --- | --- |
| Managed hosts | Linux with systemd ≥ 247, Podman ≥ 4.4 (Quadlet), `loginctl`, `sudo` (SSH mode), `sshd` (SSH mode) |
| Control plane | Any Linux amd64/arm64 (static binary), or any OCI runtime for the container image |
| Network | Control plane → hosts on TCP 9443 (agent) and/or 22 (SSH). Users → control plane on HTTPS |

Get the binaries from the [releases](https://github.com/vroncoroni/quadfleet/releases), or build them with `make build` (output in `dist/linux-<arch>/`).

```bash
VERSION=0.1.0; ARCH=amd64
curl -LO https://github.com/vroncoroni/quadfleet/releases/download/v$VERSION/quadfleet_${VERSION}_linux_$ARCH.tar.gz
curl -LO https://github.com/vroncoroni/quadfleet/releases/download/v$VERSION/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
tar xzf quadfleet_${VERSION}_linux_$ARCH.tar.gz && cd quadfleet_${VERSION}_linux_$ARCH
```

---

## 1. Control plane

### 1.1 Binary, account and directories

```bash
install -m 0755 quadfleet-server /usr/local/bin/
useradd --system --home-dir /var/lib/quadfleet --shell /usr/sbin/nologin quadfleet
install -d -m 0750 -o root -g quadfleet /etc/quadfleet
install -d -m 0700 -o quadfleet -g quadfleet /var/lib/quadfleet
install -m 0640 -o root -g quadfleet deploy/config/server.yaml /etc/quadfleet/server.yaml
install -m 0644 deploy/systemd/quadfleet-server.service /etc/systemd/system/
```

### 1.2 Certificate authority for the agents

The control plane and the agents trust each other through a private CA. `ca.key` is only needed to issue certificates: keep it offline, or at least root-only.

```bash
quadfleet-server pki init  --dir /etc/quadfleet/pki
quadfleet-server pki issue --dir /etc/quadfleet/pki --name quadfleet-central --client
chgrp quadfleet /etc/quadfleet/pki /etc/quadfleet/pki/quadfleet-central.key
chmod 0750 /etc/quadfleet/pki && chmod 0640 /etc/quadfleet/pki/quadfleet-central.key
```

The agent configuration accepts the client certificate only when its name is `quadfleet-central` (`allowed_client_names`).

### 1.3 SSH key (only if you use SSH hosts)

```bash
install -d -m 0750 -o root -g quadfleet /etc/quadfleet/ssh
ssh-keygen -t ed25519 -N '' -C quadfleet-central -f /etc/quadfleet/ssh/id_ed25519
chgrp quadfleet /etc/quadfleet/ssh/id_ed25519 && chmod 0640 /etc/quadfleet/ssh/id_ed25519
```

### 1.4 Configuration

Edit `/etc/quadfleet/server.yaml`. Every key is documented in [configuration.md](configuration.md). The defaults expect a TLS reverse proxy on the same machine:

```yaml
listen: "127.0.0.1:8080"
database: /var/lib/quadfleet/quadfleet.db
secure_cookies: true
trusted_proxies: [127.0.0.1]
agent_client:
  cert_file: /etc/quadfleet/pki/quadfleet-central.crt
  key_file: /etc/quadfleet/pki/quadfleet-central.key
  ca_file: /etc/quadfleet/pki/ca.crt
ssh:
  key_file: /etc/quadfleet/ssh/id_ed25519
```

To terminate TLS in QuadFleet itself, set `tls.cert_file` and `tls.key_file` instead.

### 1.5 First administrator and start

```bash
sudo -u quadfleet quadfleet-server user add --username alice --display-name "Alice" --admin
systemctl daemon-reload && systemctl enable --now quadfleet-server
journalctl -u quadfleet-server -f
```

Under automation, use `--password-stdin` (`echo "$PW" | quadfleet-server user add … --password-stdin`). Alternatively, start once with `QUADFLEET_ADMIN_PASSWORD` set: an `admin` account is created if the database is empty.

### 1.6 Reverse proxy (example: Caddy)

```caddyfile
quadfleet.example.com {
	reverse_proxy 127.0.0.1:8080
}
```

With nginx, forward `X-Forwarded-For` and keep the proxy address in `trusted_proxies`, so that the audit log records the real client IP.

### 1.7 Alternative: run the control plane as a container

```bash
podman run -d --name quadfleet -p 127.0.0.1:8080:8080 \
  -v quadfleet-data:/var/lib/quadfleet:Z -v /etc/quadfleet:/etc/quadfleet:ro,Z \
  -e QUADFLEET_ADMIN_PASSWORD='change me please' \
  ghcr.io/vroncoroni/quadfleet-server:latest
```

You can also run it as a Quadlet: see `deploy/quadlet/quadfleet-server.container`. The image runs as UID 65532, so files under `/etc/quadfleet` must be readable by that UID.

---

## 2. Linux accounts that run containers (on each host)

Each application account needs **lingering**: its `systemd --user` manager must keep running without an open session. It also needs subordinate UID/GID ranges for rootless Podman, and a Quadlet directory. The script below does all of that and is idempotent:

```bash
sudo deploy/scripts/create-container-user.sh --user appuser --persistent-journal
```

| Option | Effect |
| --- | --- |
| `--user NAME` | account to create or prepare (required) |
| `--uid N` | fixed UID for a new account |
| `--persistent-journal` | creates `/var/log/journal`. Without a persistent journal, `journalctl --user` cannot read per-user logs |
| `--register` | adds the account to `allowed_users` in `/etc/quadfleet/agent.yaml` and to the SSH sudoers rule, then restarts the agent |

What it does, if you prefer to do it by hand:

```bash
useradd --create-home --shell /bin/bash appuser && passwd --lock appuser
grep -q '^appuser:' /etc/subuid || echo "appuser:200000:65536" >> /etc/subuid
grep -q '^appuser:' /etc/subgid || echo "appuser:200000:65536" >> /etc/subgid
loginctl enable-linger appuser
sudo -u appuser mkdir -p ~appuser/.config/containers/systemd
```

Deploy containers by placing Quadlet files in `~appuser/.config/containers/systemd/` (for example `caddy.container`). Then click **Reload** in QuadFleet, or run `systemctl --user daemon-reload` as that user.

> Ubuntu ≥ 23.10 restricts unprivileged user namespaces with AppArmor. If rootless Podman fails with `newuidmap` / `user namespace` errors, see the Ubuntu documentation (`kernel.apparmor_restrict_unprivileged_userns`).

---

## 3a. Managed host with the mTLS agent (recommended)

On the **control plane**, issue a server certificate for the host. The name must match the address the control plane uses to reach it, or the host's `tls_server_name`.

```bash
quadfleet-server pki issue --dir /etc/quadfleet/pki --name srv-01 --hosts srv-01.example.com,10.0.0.11
scp /etc/quadfleet/pki/{srv-01.crt,srv-01.key,ca.crt} root@srv-01:/root/
```

On the **host**:

```bash
sudo deploy/scripts/install-agent.sh --binary ./quadfleet-agent \
     --cert /root/srv-01.crt --key /root/srv-01.key --ca /root/ca.crt \
     --hostname srv-01 --allowed-users "appuser otherapp"
shred -u /root/srv-01.key
```

The script:

- installs `/usr/local/bin/quadfleet-agent` (with a `quadlet-wrapper` symlink);
- writes `/etc/quadfleet/agent.yaml` (root-owned) and the certificates under `/etc/quadfleet/tls/`;
- validates the configuration;
- enables `quadfleet-agent.service`, which listens on `:9443`.

Then open TCP 9443 **from the control plane only**:

```bash
firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=10.0.0.5/32 port port=9443 protocol=tcp accept' && firewall-cmd --reload
# or: ufw allow from 10.0.0.5 to any port 9443 proto tcp
```

The agent runs as root only to switch to the allowed accounts. Every operation runs in a helper process with the target user's UID/GID.

## 3b. Agent-less host (SSH connector)

On the **host**, install the binary without the service, then create the technical account and its restrictions:

```bash
sudo deploy/scripts/install-agent.sh --binary ./quadfleet-agent --mode ssh --allowed-users "appuser"
sudo deploy/scripts/setup-ssh-access.sh --public-key "$(cat central.pub)" --allow-users "appuser"
```

`setup-ssh-access.sh`:

- creates `quadfleet-ctrl` (no password);
- installs its `authorized_keys` entry: `restrict,command="/usr/local/bin/quadfleet-agent ssh-wrapper --config /etc/quadfleet/agent.yaml" ssh-ed25519 …`. `restrict` disables PTY, agent, X11 and port forwarding;
- installs `/etc/sudoers.d/quadfleet`, checked with `visudo -c`:

  ```
  quadfleet-ctrl ALL=(appuser) NOPASSWD: /usr/local/bin/quadfleet-agent internal *
  ```

  This only lets `quadfleet-ctrl` run the QuadFleet helper as the listed accounts. The helper re-checks its arguments, verifies it runs as the requested user, and only runs `systemctl --user`, `journalctl --user` and `podman ps/inspect`. See [architecture.md](architecture.md#why-sudo-targets-the-helper-and-not-systemctl-directly) for why sudo targets the helper.
- prints the host public key, which you must **pin** in QuadFleet.

Check the restriction from the control plane:

```bash
ssh -i /etc/quadfleet/ssh/id_ed25519 quadfleet-ctrl@srv-02 health      # JSON health document
ssh -i /etc/quadfleet/ssh/id_ed25519 quadfleet-ctrl@srv-02 id          # {"code":"invalid_argument",...}
```

---

## 4. Register hosts and grant access

You can do this in the UI (**Administration** → Hosts / Permissions) or with the CLI on the control plane:

```bash
alias qf='sudo -u quadfleet quadfleet-server'
qf host add --name srv-01 --address srv-01.example.com:9443
qf host add --name srv-02 --connector ssh --address srv-02.example.com \
   --ssh-host-key-file ./srv-02_ssh_host_ed25519_key.pub
qf host list          # status becomes "online" after the first health check (health_interval)
```

### Permission model

| Role | Allows |
| --- | --- |
| `viewer` | status, properties, logs, configuration (secrets masked) |
| `operator` | viewer + start / stop / restart, revealing secrets. With unit pattern `*`, also `daemon-reload` |
| `admin` | operator on its scope. On **all hosts (`*`)**, also host, user and permission management and the audit log |

A permission targets a web user **or** an OIDC group, a host (or `*`), a Linux account (or `*`) and a unit glob pattern (`*`, `web-*`, `caddy.service`…). When several permissions match, the highest role wins.

```bash
qf perm add --username bob   --host srv-01 --linux-user appuser --units 'web-*' --role operator
qf perm add --group  devs    --host '*'    --linux-user appuser --role viewer
qf perm add --group  sre     --host '*'    --role admin
qf perm list
```

---

## 5. Single sign-on (OpenID Connect)

Create a confidential client in your identity provider:

- redirect URI: `https://quadfleet.example.com/api/auth/oidc/callback`;
- scopes `openid profile email` plus a claim that carries the user's groups.

Example with **Keycloak**: create the client `quadfleet` (client authentication on, standard flow). Add a *Group Membership* mapper with token claim name `groups` and *Full group path* off.

```yaml
# server.yaml
oidc:
  enabled: true
  issuer: https://sso.example.com/realms/infra
  client_id: quadfleet
  redirect_url: https://quadfleet.example.com/api/auth/oidc/callback
  groups_claim: groups
  allowed_groups: [sre, devs]     # optional login restriction
```

```bash
echo 'QUADFLEET_OIDC_CLIENT_SECRET=…' > /etc/quadfleet/server.env && chmod 0600 /etc/quadfleet/server.env
systemctl restart quadfleet-server
```

OIDC users are created on their first login. Their groups are refreshed at every login and matched against the group permissions. You can disable local accounts with `local_auth: false`. Keep at least one way to administer QuadFleet: a group with an `admin` permission on `*`.

---

## 6. Operations

**Upgrades.** Replace the binaries and restart the services. Database migrations run automatically at startup. Hosts and control plane can be upgraded independently within the same minor version.

**Backups.** The whole state lives in the SQLite database (users, permissions, hosts, audit) and in `/etc/quadfleet`:

```bash
sqlite3 /var/lib/quadfleet/quadfleet.db ".backup '/backup/quadfleet-$(date +%F).db'"
```

**Certificate renewal.** Certificates are valid for 2 years by default (`--years` to change). Re-issue with `pki issue` and restart the agent.

**Removing access to an account.** Remove it from `allowed_users` (and from the sudoers rule in SSH mode), then restart the agent.

### Troubleshooting

| Symptom | Likely cause / fix |
| --- | --- |
| Host `offline`, `x509: certificate is valid for …` | The agent certificate doesn't contain the address used. Re-issue with `--hosts`, or set the host's TLS server name |
| Host `offline`, `remote error: tls: certificate required / bad certificate` | Wrong `agent_client` certificate, or a CA mismatch |
| `client certificate not allowed` (403) | The client certificate name is not in the agent's `allowed_client_names` |
| `Failed to connect to bus` | The account has no lingering: `loginctl enable-linger <user>` |
| Unit missing from the list | The file isn't in a Quadlet directory, has an unsupported name (templates `foo@.container` aren't managed), or the account isn't in `allowed_users` |
| Logs are empty | Enable the persistent journal (`create-container-user.sh --persistent-journal`) |
| SSH host: `ssh handshake … key mismatch` | The pinned host key is wrong or the host was reinstalled. Update `ssh_host_key` |
| SSH host: `sudo: a password is required` | The account is missing from `/etc/sudoers.d/quadfleet` (`create-container-user.sh --register`) |
| Logs say `newuidmap … operation not permitted` | Missing `/etc/subuid` / `/etc/subgid` ranges, or the AppArmor restriction on Ubuntu |

Agent logs: `journalctl -u quadfleet-agent`. SSH wrapper refusals appear in the sshd logs. Control-plane logs are JSON on stderr (`journalctl -u quadfleet-server`).
