#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Does what the homepage tells a visitor to do, with a trial that is unpacked already, on a computer
# that has none: starts it, sends the samples, reads the tests, adds an agent of its own, goes on with it from
# another folder and takes it away again.
#
#   scripts/trial_drill.sh FOLDER   FOLDER is what probectl-trial.tar.gz unpacks to
#
# CI runs it on the images of every build, before anything is released, and
# replay-release-install.yml runs it on what a release published. It removes the trial of the
# computer it runs on, so it refuses to start where there is one.
set -euo pipefail

trial="$(cd "${1:?usage: scripts/trial_drill.sh FOLDER}" && pwd)"
version="$(cat "$trial/deploy/compose/release")"
work="$(mktemp -d)"
[ -z "$(docker ps -aq --filter label=com.docker.compose.project=probectl-eval)$(docker network ls -q --filter name=probectl-eval)" ] ||
  { echo "trial_drill: this computer has a trial. Take it away first: $trial/trial.sh down" >&2; exit 2; }
finish() {
  local code=$?
  if [ "$code" != 0 ]; then
    docker ps -a --filter label=com.docker.compose.project=probectl-eval --format '{{.Names}} {{.Status}}' >&2 || true
    docker compose -p probectl-eval logs --no-color --tail 25 >&2 || true
    docker logs --tail 25 trial-drill-agent >&2 || true
  fi
  docker rm -fv trial-drill-agent >/dev/null 2>&1 || true
  docker volume rm trial-drill-agent >/dev/null 2>&1 || true
  [ -z "${squatter:-}" ] || kill "$squatter" 2>/dev/null || true
  "$trial/trial.sh" down >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap finish EXIT
cp -R "$trial" "$work/again" # before the first start leaves its keys in the folder

# Like a computer that also runs Kubernetes: the kernel filters what crosses a bridge.
if command -v modprobe >/dev/null && sudo -n true 2>/dev/null; then
  sudo modprobe br_netfilter
  sudo sysctl -w net.bridge.bridge-nf-call-iptables=1
fi

# Like many computers: something else has the port on which agents usually report.
python3 -m http.server 9443 --bind 127.0.0.1 >/dev/null 2>&1 &
squatter=$!

time "$trial/trial.sh" | tee "$work/started.txt"
grep -q "Downloading probectl $version" "$work/started.txt"
time "$trial/trial.sh" samples
tests="$("$trial/trial.sh" cli test list)"
echo "$tests"
grep -q 'Branch to HQ .*passing' <<<"$tests"

# An agent of one's own on the same computer: the program that the agents of the trial run, in a plain Linux, with what
# the console's command holds.
docker cp "$(docker ps -q --filter label=com.docker.compose.project=probectl-eval --filter label=com.docker.compose.service=agent-hq):/usr/local/bin/app" "$work/agent"
cli() { "$trial/trial.sh" cli --json "$@"; }
field() { python3 -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
key="$(cli agent enroll-token --body '{"name":"trial-drill-agent","ttl_seconds":600}')"
token="$("$trial/trial.sh" token)"
port="$(curl -fsSk --retry 8 --retry-all-errors -K - "https://localhost:8443/v1/agents?limit=1" <<<"header = \"Authorization: Bearer $token\"" | field agent_port)"
[ "$port" != 9443 ] || { echo "trial_drill: port 9443 is taken, and the console sends agents there" >&2; exit 1; }
PROBECTL_AGENT_JOIN_TOKEN="$(field token <<<"$key")" docker run -d --name trial-drill-agent --network host --user 0:0 --cap-drop ALL --cap-add NET_RAW \
  -v trial-drill-agent:/state -e PROBECTL_AGENT_JOIN_TOKEN -e PROBECTL_AGENT_STATE_DIR=/state -e PROBECTL_AGENT_HOSTNAME=trial-drill-agent \
  -e PROBECTL_AGENT_ENROLL_SERVER=https://localhost:8443 -e "PROBECTL_AGENT_GRPC_ADDR=localhost:$port" \
  -e "PROBECTL_AGENT_ENROLL_CA_PIN=$(field server_cert_pin <<<"$key")" -e "PROBECTL_AGENT_ENROLL_EXPECTED_TENANT=$(field tenant_id <<<"$key")" \
  -v "$work/agent:/usr/local/bin/probectl-agent:ro" alpine:3.22.6@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8 /usr/local/bin/probectl-agent >/dev/null
for _ in $(seq 1 45); do
  "$trial/trial.sh" cli agent list | grep -E 'trial-drill-agent.* online' && break
  sleep 2
done
grep -qE 'trial-drill-agent.* online' <<<"$("$trial/trial.sh" cli agent list)"
docker rm -fv trial-drill-agent >/dev/null

# The computer is switched off and on: Docker starts everything at once, and nobody repairs anything. Only where
# a build runs, because this restarts whatever else the computer has in Docker.
if [ "${CI:-}" = true ]; then
  sudo systemctl restart docker
  back() {
    curl -fsSk -o /dev/null https://localhost:8443/readyz && curl -fsSk -o /dev/null https://localhost:5556/dex/.well-known/openid-configuration &&
      [ "$(docker compose -p probectl-eval ps --status running --services | grep -cxE 'control|dex|metrics|kafka|postgres|agent-hq|agent-branch')" = 7 ]
  }
  for _ in $(seq 1 60); do back 2>/dev/null && break; sleep 3; done
  back || { echo "trial_drill: the trial does not come back by itself after a restart" >&2; exit 1; }
fi

# The same two lines in another folder go on with that trial and its data.
"$work/again/trial.sh"
id_of() { awk '/Branch to HQ/ {print $1}'; }
test "$("$work/again/trial.sh" cli test list | id_of)" = "$(id_of <<<"$tests")"

"$work/again/trial.sh" down
left="$(docker ps -aq --filter label=com.docker.compose.project=probectl-eval; docker network ls -q --filter name=probectl-eval; docker volume ls -q --filter name=probectl-eval)"
test -z "$left"
echo "TRIAL DRILL PASSED for probectl $version"
