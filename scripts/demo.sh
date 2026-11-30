#!/usr/bin/env bash
# Starts a local, self-contained QuadFleet demo: a control plane plus one
# mTLS agent backed by fake systemctl/journalctl/podman binaries. Nothing is
# executed on the real systemd. Stop with Ctrl-C.
#
#   ./scripts/demo.sh            # UI on http://127.0.0.1:8080 (admin / demo-password)
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=${QUADFLEET_DEMO_DIR:-$(mktemp -d -t quadfleet-demo.XXXXXX)}
PORT=${QUADFLEET_DEMO_PORT:-8080}
AGENT_PORT=${QUADFLEET_DEMO_AGENT_PORT:-9443}
ME=$(id -un)

echo "==> building into $WORK/bin"
mkdir -p "$WORK/bin" "$WORK/fake" "$WORK/quadlets"
(cd "$ROOT" && go build -o "$WORK/bin/" ./cmd/quadfleet-agent ./cmd/quadfleet-server)
cp "$ROOT"/internal/testutil/fakebin/* "$WORK/fake/"

cat >"$WORK/quadlets/caddy.container" <<'Q'
[Unit]
Description=Caddy web server

[Container]
Image=docker.io/library/caddy:2
PublishPort=8080:80
Environment=DB_PASSWORD=hunter2 MODE=prod
Volume=caddy-data.volume:/data

[Install]
WantedBy=default.target
Q
printf '[Container]\nImage=docker.io/library/postgres:16\nEnvironment=POSTGRES_PASSWORD=secret\n' >"$WORK/quadlets/postgres.container"
printf '[Container]\nImage=docker.io/library/broken\n' >"$WORK/quadlets/broken.container"
printf '[Pod]\nPodName=web\n' >"$WORK/quadlets/web.pod"
printf '[Volume]\n' >"$WORK/quadlets/caddy-data.volume"
mkdir -p "$WORK/fake/state"
echo active >"$WORK/fake/state/caddy.service"
echo active >"$WORK/fake/state/postgres.service"
echo failed >"$WORK/fake/state/broken.service"

S="$WORK/bin/quadfleet-server"
A="$WORK/bin/quadfleet-agent"
if [ ! -f "$WORK/pki/ca.crt" ]; then
	"$S" pki init --dir "$WORK/pki"
	"$S" pki issue --dir "$WORK/pki" --name demo-host --hosts 127.0.0.1,localhost
	"$S" pki issue --dir "$WORK/pki" --name quadfleet-central --client
fi

cat >"$WORK/agent.yaml" <<Y
hostname: demo-host
listen: 127.0.0.1:$AGENT_PORT
tls:
  cert_file: $WORK/pki/demo-host.crt
  key_file: $WORK/pki/demo-host.key
  client_ca_file: $WORK/pki/ca.crt
  allowed_client_names: [quadfleet-central]
allowed_users: [$ME]
privilege_mode: none
bins: {systemctl: $WORK/fake/systemctl, journalctl: $WORK/fake/journalctl, podman: $WORK/fake/podman}
quadlet_dirs: [$WORK/quadlets]
Y
cat >"$WORK/server.yaml" <<Y
listen: 127.0.0.1:$PORT
database: $WORK/quadfleet.db
secure_cookies: false
health_interval: 10s
agent_client:
  cert_file: $WORK/pki/quadfleet-central.crt
  key_file: $WORK/pki/quadfleet-central.key
  ca_file: $WORK/pki/ca.crt
Y

if ! "$S" user list --config "$WORK/server.yaml" | grep -q '^admin '; then
	echo "demo-password" | "$S" user add --config "$WORK/server.yaml" --username admin --admin --password-stdin
	echo "viewer-password" | "$S" user add --config "$WORK/server.yaml" --username viewer --password-stdin
	"$S" host add --config "$WORK/server.yaml" --name demo-host --address "127.0.0.1:$AGENT_PORT"
	"$S" perm add --config "$WORK/server.yaml" --username viewer --host demo-host --role viewer
fi

trap 'kill $(jobs -p) 2>/dev/null || true' EXIT
"$A" serve --config "$WORK/agent.yaml" &
"$S" serve --config "$WORK/server.yaml" &
echo
echo "QuadFleet demo running on http://127.0.0.1:$PORT"
echo "  admin  / demo-password   (global admin)"
echo "  viewer / viewer-password (read-only on demo-host)"
echo "Working directory: $WORK"
wait
