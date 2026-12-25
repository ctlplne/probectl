#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Does what the homepage tells a visitor to do, with a trial that is unpacked already, on a computer
# that has none: starts it, sends the samples, reads the tests, goes on with it from another folder
# and takes it away again.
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
  fi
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

time "$trial/trial.sh" | tee "$work/started.txt"
grep -q "Downloading probectl $version" "$work/started.txt"
time "$trial/trial.sh" samples
tests="$("$trial/trial.sh" cli test list)"
echo "$tests"
grep -q 'Branch to HQ .*passing' <<<"$tests"

# The same two lines in another folder go on with that trial and its data.
"$work/again/trial.sh"
id_of() { awk '/Branch to HQ/ {print $1}'; }
test "$("$work/again/trial.sh" cli test list | id_of)" = "$(id_of <<<"$tests")"

"$work/again/trial.sh" down
left="$(docker ps -aq --filter label=com.docker.compose.project=probectl-eval; docker network ls -q --filter name=probectl-eval; docker volume ls -q --filter name=probectl-eval)"
test -z "$left"
echo "TRIAL DRILL PASSED for probectl $version"
