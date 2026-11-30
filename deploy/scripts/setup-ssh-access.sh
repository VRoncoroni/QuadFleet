#!/usr/bin/env bash
# Prepares an agent-less host for the SSH connector:
#   - creates the technical account quadfleet-ctrl (no password),
#   - installs the control-plane public key with a forced command
#     (quadfleet-agent ssh-wrapper) and every forwarding disabled,
#   - installs a sudoers rule that only lets quadfleet-ctrl run the
#     QuadFleet helper as the allowed Linux users.
# quadfleet-agent must be installed first (install-agent.sh --mode ssh).
#
# Usage: sudo setup-ssh-access.sh --public-key "ssh-ed25519 AAAA... quadfleet" --allow-users "app1 app2"
#        sudo setup-ssh-access.sh --public-key-file central.pub --allow-users app1
set -euo pipefail

PUBKEY=""
ALLOW=""
CTRL_USER=quadfleet-ctrl
AGENT=/usr/local/bin/quadfleet-agent
CONFIG=/etc/quadfleet/agent.yaml

usage() {
	sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
	exit "${1:-0}"
}

while [ $# -gt 0 ]; do
	case "$1" in
	--public-key) PUBKEY=$2; shift 2 ;;
	--public-key-file) PUBKEY=$(cat "$2"); shift 2 ;;
	--allow-users) ALLOW=$2; shift 2 ;;
	--ctrl-user) CTRL_USER=$2; shift 2 ;;
	-h | --help) usage 0 ;;
	*) echo "unknown option $1" >&2; usage 2 ;;
	esac
done

[ "$(id -u)" -eq 0 ] || { echo "must run as root" >&2; exit 1; }
[ -x "$AGENT" ] || { echo "$AGENT not found: run install-agent.sh --mode ssh first" >&2; exit 1; }
[[ "$PUBKEY" =~ ^(ssh-ed25519|ecdsa-sha2-nistp[0-9]+|ssh-rsa)\ [A-Za-z0-9+/=]+(\ .*)?$ ]] || { echo "invalid or missing public key" >&2; exit 2; }
[ -n "$ALLOW" ] || { echo "--allow-users is required" >&2; exit 2; }
for u in $ALLOW; do
	[[ "$u" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "invalid user $u" >&2; exit 2; }
	id "$u" >/dev/null 2>&1 || { echo "user $u does not exist (create-container-user.sh)" >&2; exit 2; }
done
log() { printf '==> %s\n' "$*"; }

if ! id "$CTRL_USER" >/dev/null 2>&1; then
	log "creating technical account $CTRL_USER"
	useradd --system --create-home --home-dir "/var/lib/$CTRL_USER" --shell /bin/sh --comment "QuadFleet SSH connector" "$CTRL_USER"
fi
# Unlock the account for public-key logins without setting a password.
usermod -p '*' "$CTRL_USER"
home=$(getent passwd "$CTRL_USER" | cut -d: -f6)
install -d -o "$CTRL_USER" -g "$(id -gn "$CTRL_USER")" -m 0700 "$home/.ssh"
log "installing the forced-command key"
printf 'restrict,command="%s ssh-wrapper --config %s" %s\n' "$AGENT" "$CONFIG" "$PUBKEY" >"$home/.ssh/authorized_keys"
chown "$CTRL_USER":"$(id -gn "$CTRL_USER")" "$home/.ssh/authorized_keys"
chmod 0600 "$home/.ssh/authorized_keys"

read -ra allow_list <<<"$ALLOW"
runas=$(IFS=,; echo "${allow_list[*]}")
tmp=$(mktemp)
cat >"$tmp" <<SUDO
# QuadFleet SSH connector: quadfleet-ctrl may only run the QuadFleet helper as
# the listed Linux users. The helper re-validates its arguments and only runs
# systemctl --user, journalctl --user and podman ps/inspect.
Defaults:$CTRL_USER !requiretty, env_reset
$CTRL_USER ALL=(${runas}) NOPASSWD: $AGENT internal *
SUDO
visudo -cf "$tmp" >/dev/null
install -o root -g root -m 0440 "$tmp" /etc/sudoers.d/quadfleet
rm -f "$tmp"
log "sudoers rule installed for: $runas"

if [ -f "$CONFIG" ]; then
	for u in $ALLOW; do
		grep -Eq "^allowed_users:.*[[ ,]${u}[],]" "$CONFIG" || echo "warning: $u is not in allowed_users of $CONFIG" >&2
	done
fi
for key in /etc/ssh/ssh_host_ed25519_key.pub /etc/ssh/ssh_host_ecdsa_key.pub; do
	if [ -f "$key" ]; then
		log "pin this host key in QuadFleet (ssh_host_key):"
		cat "$key"
		break
	fi
done
