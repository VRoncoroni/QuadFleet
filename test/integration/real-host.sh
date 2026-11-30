#!/usr/bin/env bash
# Full integration test on a real Linux host with systemd and rootless Podman
# (used by CI on ubuntu-24.04; needs passwordless sudo, curl, jq, sshd).
#
# It provisions the host with the deploy/ scripts exactly as an operator
# would, runs a real Quadlet container, and drives it through the control
# plane via both connectors (mTLS agent and SSH wrapper).
#
# Usage: test/integration/real-host.sh <dir containing quadfleet-agent and quadfleet-server>
set -euo pipefail

BIN_DIR=$(cd "${1:?binary directory required}" && pwd)
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
APP_USER=qfapp
IMAGE=docker.io/library/busybox:1.36
PORT=18080
ADMIN_PW="integration admin pw"
COOKIES="$WORK/cookies"
CSRF=""

log() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
fail() {
	printf '\033[1;31mFAIL: %s\033[0m\n' "$*" >&2
	dump >&2 2>&1
	exit 1
}
dump() {
	echo "---- agent logs"; sudo journalctl -u quadfleet-agent --no-pager -n 50 || true
	echo "---- server logs"; tail -n 50 "$WORK/server.log" 2>/dev/null || true
	echo "---- hello.service"; (cd / && as_app systemctl --user status hello.service --no-pager) || true
	echo "---- quadlet generator"
	ls -la /usr/lib/systemd/user-generators/ /usr/libexec/podman/quadlet 2>&1 || true
	(cd / && as_app /usr/libexec/podman/quadlet -dryrun -user -v) 2>&1 | tail -40 || true
	echo "---- user manager environment"; (cd / && as_app systemctl --user show-environment) 2>&1 | grep -E '^(HOME|XDG_)' || true
	echo "---- user manager journal"; sudo journalctl --no-pager -n 30 _UID="$(id -u "$APP_USER")" 2>&1 || true
}
cleanup() {
	if [ -n "${SERVER_PID:-}" ]; then kill "$SERVER_PID" 2>/dev/null || true; fi
	sudo systemctl stop quadfleet-agent 2>/dev/null || true
}
trap cleanup EXIT

api() { # api METHOD PATH [JSON] -> body on stdout, fails on HTTP >= 400
	local method=$1 path=$2 body=${3:-}
	local args=(-sS -o "$WORK/resp" -w '%{http_code}' -b "$COOKIES" -c "$COOKIES" -X "$method" -H "X-CSRF-Token: $CSRF")
	[ -n "$body" ] && args+=(-H 'Content-Type: application/json' --data "$body")
	local code
	code=$(curl "${args[@]}" "http://127.0.0.1:$PORT$path")
	if [ "$code" -ge 400 ]; then
		cat "$WORK/resp" >&2
		fail "$method $path returned HTTP $code"
	fi
	cat "$WORK/resp"
}
api_status() { # api_status METHOD PATH [JSON] -> HTTP code only
	local method=$1 path=$2 body=${3:-}
	local args=(-sS -o /dev/null -w '%{http_code}' -b "$COOKIES" -X "$method" -H "X-CSRF-Token: $CSRF")
	[ -n "$body" ] && args+=(-H 'Content-Type: application/json' --data "$body")
	curl "${args[@]}" "http://127.0.0.1:$PORT$path"
}

log "host prerequisites"
# GitHub runner images put the runner's XDG_* paths in /etc/environment; pam_env
# would inject them into every user manager (see create-container-user.sh).
grep -E '^XDG_' /etc/environment || true
sudo sed -i -E '/^XDG_(RUNTIME_DIR|CONFIG_HOME|DATA_HOME|CACHE_HOME|STATE_HOME)=/d' /etc/environment
# Ubuntu >= 23.10 restricts unprivileged user namespaces through AppArmor.
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null 2>&1 || true
command -v podman >/dev/null || { sudo apt-get update -qq && sudo apt-get install -y -qq podman; }
command -v sshd >/dev/null || [ -x /usr/sbin/sshd ] || { sudo apt-get update -qq && sudo apt-get install -y -qq openssh-server; }
podman --version

log "create the container account with deploy/scripts/create-container-user.sh"
sudo "$ROOT/deploy/scripts/create-container-user.sh" --user "$APP_USER" --persistent-journal
APP_UID=$(id -u "$APP_USER")
APP_HOME=$(getent passwd "$APP_USER" | cut -d: -f6)
as_app() { sudo -u "$APP_USER" env HOME="$APP_HOME" XDG_CONFIG_HOME="$APP_HOME/.config" XDG_RUNTIME_DIR="/run/user/$APP_UID" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$APP_UID/bus" "$@"; }
(cd / && as_app podman pull -q "$IMAGE")
sudo -u "$APP_USER" tee "$APP_HOME/.config/containers/systemd/hello.container" >/dev/null <<Q
[Unit]
Description=QuadFleet integration test container

[Container]
Image=$IMAGE
Exec=sh -c 'echo hello-from-quadfleet; while true; do echo tick; sleep 2; done'
Environment=API_TOKEN=supersecret-value MODE=ci

[Install]
WantedBy=default.target
Q

log "PKI bootstrap"
S="$BIN_DIR/quadfleet-server"
"$S" pki init --dir "$WORK/pki"
"$S" pki issue --dir "$WORK/pki" --name agent-host --hosts 127.0.0.1,localhost
"$S" pki issue --dir "$WORK/pki" --name quadfleet-central --client

log "install the agent with deploy/scripts/install-agent.sh"
sudo "$ROOT/deploy/scripts/install-agent.sh" --binary "$BIN_DIR/quadfleet-agent" --mode agent \
	--cert "$WORK/pki/agent-host.crt" --key "$WORK/pki/agent-host.key" --ca "$WORK/pki/ca.crt" \
	--hostname agent-host --allowed-users "$APP_USER"
sudo systemctl is-active --quiet quadfleet-agent || fail "quadfleet-agent is not running"

log "set up SSH access with deploy/scripts/setup-ssh-access.sh"
ssh-keygen -q -t ed25519 -N '' -C quadfleet-central -f "$WORK/id_ed25519"
sudo "$ROOT/deploy/scripts/setup-ssh-access.sh" --public-key-file "$WORK/id_ed25519.pub" --allow-users "$APP_USER"
sudo systemctl start ssh 2>/dev/null || sudo systemctl start sshd
cp /etc/ssh/ssh_host_ed25519_key.pub "$WORK/host_key.pub"
# A plain SSH session must be refused (forced command only).
out=$(ssh -i "$WORK/id_ed25519" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes quadfleet-ctrl@127.0.0.1 id 2>/dev/null || true)
echo "$out" | grep -q 'not allowed' || fail "forced command not enforced: $out"

log "start the control plane"
cat >"$WORK/server.yaml" <<Y
listen: 127.0.0.1:$PORT
database: $WORK/quadfleet.db
secure_cookies: false
health_interval: 3s
agent_client:
  cert_file: $WORK/pki/quadfleet-central.crt
  key_file: $WORK/pki/quadfleet-central.key
  ca_file: $WORK/pki/ca.crt
ssh:
  key_file: $WORK/id_ed25519
Y
echo "$ADMIN_PW" | "$S" user add --config "$WORK/server.yaml" --username admin --admin --password-stdin
"$S" host add --config "$WORK/server.yaml" --name agent-host --address 127.0.0.1:9443
"$S" host add --config "$WORK/server.yaml" --name ssh-host --connector ssh --address 127.0.0.1:22 --ssh-host-key-file "$WORK/host_key.pub"
"$S" serve --config "$WORK/server.yaml" >"$WORK/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 50); do curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && break; sleep 0.2; done

log "login"
api POST /api/auth/login "{\"username\":\"admin\",\"password\":\"$ADMIN_PW\"}" >/dev/null
CSRF=$(api GET /api/auth/me | jq -r .csrf_token)

log "wait for both hosts to be online"
for _ in $(seq 1 40); do
	online=$(api GET /api/admin/hosts | jq '[.hosts[] | select(.status == "online")] | length')
	[ "$online" = 2 ] && break
	sleep 1
done
api GET /api/admin/hosts | jq -c '.hosts[] | {name, status, status_message, linux_users, agent_version}'
[ "$online" = 2 ] || fail "hosts are not online"

for HOST in agent-host ssh-host; do
	U="/api/hosts/$HOST/users/$APP_USER"
	log "[$HOST] daemon-reload so that Quadlet generates hello.service"
	api POST "$U/daemon-reload" | jq -c .
	if [ "$HOST" = agent-host ]; then
		echo "quadlet dry-run:"
		(cd / && as_app /usr/libexec/podman/quadlet -dryrun -user) 2>&1 | head -30 || true
		(cd / && as_app systemctl --user status hello.service --no-pager) 2>&1 | head -5 || true
	fi
	api GET "$U/units" | jq -c '.units[] | {unit_name, quadlet_file, active_state}'
	[ "$(api GET "$U/units" | jq -r '.units[] | select(.unit_name == "hello.service") | .quadlet_file')" = hello.container ] ||
		fail "[$HOST] hello.service not discovered"

	log "[$HOST] start"
	api POST "$U/units/hello.service/action" '{"action":"start"}' | jq -c '{action, success, state: .unit.active_state, sub: .unit.sub_state}'
	sleep 4
	state=$(api GET "$U/units/hello.service" | jq -r .unit.active_state)
	[ "$state" = active ] || fail "[$HOST] hello.service is $state"
	api GET "$U/units/hello.service" | jq -c '.unit | {main_pid, memory_current_bytes, uptime_seconds}'

	log "[$HOST] logs"
	api GET "$U/units/hello.service/logs?lines=50" | jq -r '.entries[].message' | tail -5
	api GET "$U/units/hello.service/logs?lines=200&q=hello-from-quadfleet" | jq -e '.entries | length > 0' >/dev/null ||
		fail "[$HOST] container output not found in the journal"

	log "[$HOST] config (masked) and inspect"
	cfg=$(api GET "$U/units/hello.service/config")
	echo "$cfg" | jq -r .config.quadlet_source | grep -q 'API_TOKEN=\*\*\*\*\*\*\*\*' || fail "[$HOST] quadlet source not masked"
	echo "$cfg" | jq -r .config.generated_unit | grep -q 'podman' || fail "[$HOST] generated unit missing"
	echo "$cfg" | grep -q supersecret-value && fail "[$HOST] secret leaked in config"
	ins=$(api GET "$U/units/hello.service/inspect")
	[ "$(echo "$ins" | jq '.inspect.containers | length')" -ge 1 ] || fail "[$HOST] podman inspect returned no container"
	echo "$ins" | jq -c '.inspect.containers[0] | {Name, Image: .ImageName, Status: .State.Status}'
	echo "$ins" | grep -q supersecret-value && fail "[$HOST] secret leaked in inspect"
	api GET "$U/units/hello.service/inspect?reveal=true" | grep -q supersecret-value || fail "[$HOST] reveal did not work"

	log "[$HOST] restart then stop"
	api POST "$U/units/hello.service/action" '{"action":"restart"}' | jq -c '{action, success, state: .unit.active_state}'
	api POST "$U/units/hello.service/action" '{"action":"stop"}' | jq -c '{action, success, state: .unit.active_state}'
	state=$(api GET "$U/units/hello.service" | jq -r .unit.active_state)
	[ "$state" = inactive ] || [ "$state" = failed ] || fail "[$HOST] hello.service still $state after stop"

	log "[$HOST] security checks"
	code=$(api_status GET "$U/units/ssh.service")
	[ "$code" = 404 ] || fail "[$HOST] non-Quadlet unit reachable (HTTP $code)"
	# The admin's wildcard grant lets the request through; the host refuses it.
	code=$(api_status GET "/api/hosts/$HOST/users/root/units")
	[ "$code" = 403 ] || fail "[$HOST] root account not refused by the host (HTTP $code)"
	code=$(api_status POST "$U/units/ssh.service/action" '{"action":"stop"}')
	[ "$code" = 404 ] || fail "[$HOST] action on a non-Quadlet unit not refused (HTTP $code)"
done

log "audit log"
api GET '/api/admin/audit?limit=200' | jq -r '.entries[] | "\(.timestamp) \(.web_user) \(.host) \(.unit) \(.action) \(.result)"' | head -20
n=$(api GET '/api/admin/audit?limit=200&result=success' | jq '[.entries[] | select(.action == "start" or .action == "stop" or .action == "restart" or .action == "daemon-reload")] | length')
[ "$n" -ge 8 ] || fail "expected at least 8 audited lifecycle actions, got $n"

log "ALL INTEGRATION CHECKS PASSED"
