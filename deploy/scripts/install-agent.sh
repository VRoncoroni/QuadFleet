#!/usr/bin/env bash
# Installs the QuadFleet host binary, its configuration and (optionally) the
# mTLS agent service.
#
# Usage: sudo install-agent.sh --binary ./quadfleet-agent [--mode agent|ssh]
#            [--cert agent.crt --key agent.key --ca ca.crt] [--hostname NAME]
#            [--listen :9443] [--allowed-users "app1 app2"]
#
#   --mode agent  (default) install and start the quadfleet-agent service (mTLS)
#   --mode ssh    only install the binary/config, for the SSH connector
#                 (then run setup-ssh-access.sh)
set -euo pipefail

BINARY=""
MODE=agent
CERT=""
KEY=""
CA=""
HOSTNAME_OVERRIDE=""
LISTEN=":9443"
ALLOWED=""
PREFIX=/usr/local/bin
ETC=/etc/quadfleet
HERE=$(cd "$(dirname "$0")" && pwd)

usage() {
	sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
	exit "${1:-0}"
}

while [ $# -gt 0 ]; do
	case "$1" in
	--binary) BINARY=$2; shift 2 ;;
	--mode) MODE=$2; shift 2 ;;
	--cert) CERT=$2; shift 2 ;;
	--key) KEY=$2; shift 2 ;;
	--ca) CA=$2; shift 2 ;;
	--hostname) HOSTNAME_OVERRIDE=$2; shift 2 ;;
	--listen) LISTEN=$2; shift 2 ;;
	--allowed-users) ALLOWED=$2; shift 2 ;;
	-h | --help) usage 0 ;;
	*) echo "unknown option $1" >&2; usage 2 ;;
	esac
done

[ "$(id -u)" -eq 0 ] || { echo "must run as root" >&2; exit 1; }
[ -f "$BINARY" ] || { echo "--binary is required" >&2; exit 2; }
case "$MODE" in agent | ssh) ;; *) echo "invalid --mode" >&2; exit 2 ;; esac
log() { printf '==> %s\n' "$*"; }

log "installing $PREFIX/quadfleet-agent"
install -o root -g root -m 0755 "$BINARY" "$PREFIX/quadfleet-agent"
ln -sf "$PREFIX/quadfleet-agent" "$PREFIX/quadlet-wrapper"
install -d -o root -g root -m 0755 "$ETC"
install -d -o root -g root -m 0700 "$ETC/tls"

if [ "$MODE" = agent ]; then
	if [ ! -f "$CERT" ] || [ ! -f "$KEY" ] || [ ! -f "$CA" ]; then
		echo "--cert, --key and --ca are required in agent mode" >&2
		exit 2
	fi
	install -o root -g root -m 0644 "$CERT" "$ETC/tls/agent.crt"
	install -o root -g root -m 0600 "$KEY" "$ETC/tls/agent.key"
	install -o root -g root -m 0644 "$CA" "$ETC/tls/ca.crt"
fi

read -ra allowed_list <<<"$ALLOWED"
joined=$(IFS=,; echo "${allowed_list[*]}")
users_yaml=${joined//,/, }
if [ ! -f "$ETC/agent.yaml" ]; then
	log "writing $ETC/agent.yaml"
	cat >"$ETC/agent.yaml" <<YAML
# QuadFleet host configuration — see docs/configuration.md
hostname: ${HOSTNAME_OVERRIDE:-$(hostname -f 2>/dev/null || hostname)}
listen: "${LISTEN}"
tls:
  cert_file: $ETC/tls/agent.crt
  key_file: $ETC/tls/agent.key
  client_ca_file: $ETC/tls/ca.crt
  allowed_client_names: [quadfleet-central]
# Linux accounts whose Quadlet units may be managed.
allowed_users: [${users_yaml}]
# auto: setuid when running as root (agent), sudo otherwise (SSH wrapper)
privilege_mode: auto
command_timeout: 90s
YAML
	chmod 0644 "$ETC/agent.yaml"
else
	log "$ETC/agent.yaml already exists, keeping it"
fi
"$PREFIX/quadfleet-agent" check-config --config "$ETC/agent.yaml"

if [ "$MODE" = agent ]; then
	log "installing quadfleet-agent.service"
	install -o root -g root -m 0644 "$HERE/../systemd/quadfleet-agent.service" /etc/systemd/system/quadfleet-agent.service
	systemctl daemon-reload
	systemctl enable --now quadfleet-agent.service
	systemctl restart quadfleet-agent.service
	sleep 1
	systemctl --no-pager --lines=5 status quadfleet-agent.service || true
fi
log "done"
