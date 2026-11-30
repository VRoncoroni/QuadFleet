#!/usr/bin/env bash
# Creates (or prepares) a Linux account that runs rootless Podman containers
# through Quadlet, so that QuadFleet can manage them:
#   - creates the account and its subordinate UID/GID ranges,
#   - enables lingering (the user manager runs without an open session),
#   - creates ~/.config/containers/systemd,
#   - optionally enables a persistent journal (needed by `journalctl --user`),
#   - optionally adds the account to allowed_users in /etc/quadfleet/agent.yaml
#     and to the SSH wrapper sudoers rule.
#
# Usage: sudo create-container-user.sh --user appuser [--uid 2001] [--register] [--persistent-journal]
set -euo pipefail

USER_NAME=""
USER_UID=""
REGISTER=0
PERSISTENT_JOURNAL=0
AGENT_CONFIG=/etc/quadfleet/agent.yaml

usage() {
	sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
	exit "${1:-0}"
}

while [ $# -gt 0 ]; do
	case "$1" in
	--user) USER_NAME=$2; shift 2 ;;
	--uid) USER_UID=$2; shift 2 ;;
	--register) REGISTER=1; shift ;;
	--persistent-journal) PERSISTENT_JOURNAL=1; shift ;;
	--agent-config) AGENT_CONFIG=$2; shift 2 ;;
	-h | --help) usage 0 ;;
	*) echo "unknown option $1" >&2; usage 2 ;;
	esac
done

[ "$(id -u)" -eq 0 ] || { echo "must run as root" >&2; exit 1; }
[[ "$USER_NAME" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "invalid or missing --user" >&2; exit 2; }

log() { printf '==> %s\n' "$*"; }

# Per-user XDG variables in /etc/environment are injected by pam_env into
# every systemd --user manager and point Quadlet at another user's directories.
if grep -Eq '^[[:space:]]*(export[[:space:]]+)?XDG_(RUNTIME_DIR|CONFIG_HOME|DATA_HOME)=' /etc/environment 2>/dev/null; then
	echo "warning: /etc/environment sets XDG_RUNTIME_DIR/XDG_CONFIG_HOME/XDG_DATA_HOME; this breaks rootless Quadlet" >&2
	echo "         (the user managers would use those paths). Remove them and run: systemctl restart user@<uid>" >&2
fi

if ! id "$USER_NAME" >/dev/null 2>&1; then
	log "creating user $USER_NAME"
	args=(--create-home --shell /bin/bash --comment "Quadlet containers ($USER_NAME)")
	[ -n "$USER_UID" ] && args+=(--uid "$USER_UID")
	useradd "${args[@]}" "$USER_NAME"
	passwd --lock "$USER_NAME" >/dev/null
else
	log "user $USER_NAME already exists"
fi
uid=$(id -u "$USER_NAME")
home=$(getent passwd "$USER_NAME" | cut -d: -f6)

# Rootless Podman needs subordinate ID ranges.
for f in /etc/subuid /etc/subgid; do
	touch "$f"
	if ! grep -q "^${USER_NAME}:" "$f"; then
		last=$(awk -F: 'BEGIN{m=100000} {e=$2+$3; if (e>m) m=e} END{print m}' "$f")
		log "adding $f range $last:65536 for $USER_NAME"
		echo "${USER_NAME}:${last}:65536" >>"$f"
	fi
done

log "enabling linger for $USER_NAME"
loginctl enable-linger "$USER_NAME"
for _ in $(seq 1 30); do
	[ -S "/run/user/$uid/bus" ] && break
	sleep 1
done
[ -S "/run/user/$uid/bus" ] || { echo "user manager bus /run/user/$uid/bus did not appear" >&2; exit 1; }

log "creating $home/.config/containers/systemd"
install -d -o "$USER_NAME" -g "$(id -gn "$USER_NAME")" -m 0750 \
	"$home/.config" "$home/.config/containers" "$home/.config/containers/systemd"

if [ "$PERSISTENT_JOURNAL" -eq 1 ] && [ ! -d /var/log/journal ]; then
	log "enabling the persistent journal (per-user journals for journalctl --user)"
	mkdir -p /var/log/journal
	systemd-tmpfiles --create --prefix /var/log/journal
	systemctl restart systemd-journald
fi

if [ "$REGISTER" -eq 1 ]; then
	if [ -f "$AGENT_CONFIG" ]; then
		if grep -Eq "^allowed_users:.*[[ ,]${USER_NAME}[],]" "$AGENT_CONFIG"; then
			log "$USER_NAME already in allowed_users"
		elif grep -Eq '^allowed_users: *\[\]' "$AGENT_CONFIG"; then
			sed -i -E "s/^allowed_users: *\[\]/allowed_users: [${USER_NAME}]/" "$AGENT_CONFIG"
		elif grep -Eq '^allowed_users: *\[' "$AGENT_CONFIG"; then
			sed -i -E "s/^allowed_users: *\[(.*)\]/allowed_users: [\1, ${USER_NAME}]/" "$AGENT_CONFIG"
		else
			echo "warning: could not find an inline allowed_users list in $AGENT_CONFIG; add $USER_NAME manually" >&2
		fi
		log "allowed_users is now: $(grep '^allowed_users:' "$AGENT_CONFIG" || true)"
		if systemctl is-active --quiet quadfleet-agent; then
			systemctl restart quadfleet-agent
		fi
	fi
	if [ -f /etc/sudoers.d/quadfleet ]; then
		users=$(sed -n -E 's/^quadfleet-ctrl ALL=\(([^)]*)\).*/\1/p' /etc/sudoers.d/quadfleet)
		case ",$users," in
		*",$USER_NAME,"*) ;;
		*)
			new="${users:+$users,}$USER_NAME"
			tmp=$(mktemp)
			sed -E "s/^quadfleet-ctrl ALL=\([^)]*\)/quadfleet-ctrl ALL=(${new})/" /etc/sudoers.d/quadfleet >"$tmp"
			visudo -cf "$tmp" >/dev/null
			install -m 0440 "$tmp" /etc/sudoers.d/quadfleet
			rm -f "$tmp"
			log "sudoers rule now allows: $new"
			;;
		esac
	fi
fi

log "done: put Quadlet files in $home/.config/containers/systemd/ then reload from QuadFleet (or: systemctl --user daemon-reload)"
