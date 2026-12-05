#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# A whole rollout inside an air gap, from a PUBLISHED air-gap bundle:
#
#   airgap-rollout.sh <version> <sites>
#
# Needs PROBECTL_INSTALL_LAB_DIR holding the extracted bundle for this Docker
# host's architecture (probectl-airgap-<version> for amd64,
# probectl-airgap-<version>-arm64 for arm64), checked with cosign first.
# The control plane is loaded from the bundle's own image archive and every
# container sits on one --internal network: no registry, Sigstore or GitHub.
# The rollout runs in the installer's three waves with two injected failures:
# the first site is down during wave 1, and the last site's service is masked
# during wave 3. Each is fixed and retried; only the failed host is touched.
# Evidence lands in $PROBECTL_INSTALL_LAB_DIR/evidence. Exits non-zero unless
# every site is proven by the control plane's API.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
version="${1:?version, e.g. 0.7.6}"
count="${2:?site count (at least 3)}"
[ "$count" -ge 3 ] || { echo "airgap-rollout: needs at least 3 sites for three waves" >&2; exit 2; }
LAB="${PROBECTL_INSTALL_LAB_DIR:?set PROBECTL_INSTALL_LAB_DIR}"
export PROBECTL_INSTALL_LAB_PROJECT="${PROBECTL_INSTALL_LAB_PROJECT:-probectl-install-lab}"
P="$PROBECTL_INSTALL_LAB_PROJECT"
arch="$(docker info --format '{{.Architecture}}')"
case "$arch" in x86_64|amd64) bundle="probectl-airgap-${version}"; arch=amd64 ;;
  aarch64|arm64) bundle="probectl-airgap-${version}-arm64"; arch=arm64 ;;
  *) echo "airgap-rollout: unsupported Docker host architecture ${arch}" >&2; exit 2 ;; esac
[ -d "$LAB/$bundle" ] || { echo "airgap-rollout: extract ${bundle}.tar.gz into ${LAB} first" >&2; exit 2; }
export PROBECTL_INSTALL_LAB_AIRGAP=1
export PROBECTL_INSTALL_LAB_CONTROL_ARCHIVE="$LAB/$bundle/images/probectl-control_linux_${arch}.tar"
EV="$LAB/evidence"; mkdir -p "$EV"
ctr="${P}-controller"; NET="${P}_probectl"
site() { printf 'site-%03d' "$1"; }
first="$(site 1)"; last="$(site "$count")"

inst() { # <evidence-name> <install args...>; prints the tail, returns the installer's exit status
  local out="$EV/$1.out" rc; shift
  set +e
  docker exec -e PROBECTL_TENANT=00000000-0000-0000-0000-000000000001 -w "/lab/$bundle" "$ctr" \
    bash -c 'export PROBECTL_API_TOKEN="$(cat /lab/private/api-token)"; exec ./probectl install "$@"' _ "$@" > "$out" 2>&1
  rc=$?
  set -e
  { echo "### $(date -u +%Y-%m-%dT%H:%M:%SZ) probectl install $* (exit ${rc})"; cat "$out"; } >> "$EV/install.log"
  tail -3 "$out"
  return "$rc"
}
expect_failure() { # <evidence-name> <text the failure must name> <install args...>
  local name="$1" text="$2"; shift 2
  if inst "$name" "$@"; then echo "airgap-rollout: ${name} succeeded; the injected failure was not caught" >&2; exit 1; fi
  grep -qF "$text" "$EV/$name.out" || { echo "airgap-rollout: ${name} did not name the failure '${text}'" >&2; exit 1; }
}
advance() { # <evidence-name>: install run that must finish its wave; exit 3 means the next wave awaits approval
  local name="$1" rc=0
  inst "$name" "${run[@]}" || rc=$?
  case "$rc" in
    0) ;;
    3) grep -qF "waiting for approval of wave" "$EV/$name.out" || { echo "airgap-rollout: ${name} exited 3 without waiting for a wave" >&2; exit 1; } ;;
    *) echo "airgap-rollout: ${name} failed (exit ${rc})" >&2; exit 1 ;;
  esac
}
diagnose() { # <evidence-name>: for each host the step named FAILED, show why
  local name
  for name in $(grep -oE '^  site-[0-9]+ \(site-[0-9]+\): FAILED' "$EV/$1.out" | awk '{print $1}' | sort -u); do
    echo "--- ${name}" >&2
    docker inspect "${P}-${name}" --format 'container: {{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}}' >&2 || true
    docker exec "${P}-${name}" sh -c 'systemctl is-system-running; systemctl --failed --no-pager; systemctl status sshd ssh --no-pager 2>&1 | tail -15' >&2 2>&1 || true
    docker exec "$ctr" sh -c "grep -h '${name}' /lab/deployment/logs/*.log | tail -12" >&2 2>&1 || true
  done
}
booted() { # <site container> <tries>: systemd in the host reached running/degraded
  local i
  for i in $(seq 1 "$2"); do
    state="$(docker exec "$1" systemctl is-system-running 2>/dev/null || true)"
    case "$state" in running|degraded) return 0 ;; esac
    sleep 5
  done
  return 1
}
settle() { # <site container>: wait for a stand-in host to boot. On a small runner a
  # privileged systemd container now and then hangs early in boot (a mount job that
  # never starts); that is the stand-in host, not the installer, so restart it once.
  local state=""
  booted "$1" 36 && return 0
  echo "airgap-rollout: $1 still booting after 3 minutes (systemd: ${state:-no answer}); restarting it once" >&2
  docker inspect "$1" --format 'container: {{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}}' >&2 || true
  docker exec "$1" systemctl list-jobs --no-pager 2>&1 | head -12 >&2 || true
  docker restart "$1" >/dev/null
  booted "$1" 36 && return 0
  echo "airgap-rollout: $1 never settled (systemd: ${state:-no answer})" >&2
  docker inspect "$1" --format 'container: {{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}} error={{.State.Error}}' >&2 || true
  docker logs --tail 25 "$1" >&2 2>&1 || true
  docker exec "$1" systemctl list-jobs --no-pager >&2 2>&1 || true
  exit 1
}

echo "== control plane from ${PROBECTL_INSTALL_LAB_CONTROL_ARCHIVE##*/}"
"$here/lab.sh" control "$version" | tee "$EV/lab-control.log"
"$here/lab.sh" controller
echo "== ${count} sites in batches of 20"
n=0
while [ "$n" -lt "$count" ]; do
  n=$((n + 20)); [ "$n" -gt "$count" ] && n="$count"
  "$here/lab.sh" sites "$n"
  for i in $(seq $((n > 20 ? n - 19 : 1)) "$n"); do settle "${P}-$(site "$i")"; done
done
cp "$here/api_evidence.py" "$LAB/api_evidence.py"
python3 - "$LAB/intent.json" "$count" "$version" <<'PY'
import json, sys
out, n, version = sys.argv[1], int(sys.argv[2]), sys.argv[3]
sites = [{"name": "site-%03d" % i, "host": "site-%03d" % i, "environment": "linux", "telemetry": ["synthetic"],
          "target": "https://control:8443/readyz", "target_ca_file": "./control-ca.pem",
          "allow_private_target": True, "ssh_user": "root"} for i in range(1, n + 1)]
with open(out, "w") as f:
    json.dump({"version": version, "tenant_id": "00000000-0000-0000-0000-000000000001",
               "control_url": "https://control:8443", "agent_address": "control:9443",
               "control_ca_file": "./control-ca.pem", "mode": "airgap",
               "control": {"environment": "existing"}, "sites": sites}, f, indent=1)
PY

echo "== rollout"
inst bundle-verify bundle verify
inst plan plan --file /lab/intent.json --out /lab/deployment
inst preflight preflight --dir /lab/deployment || { diagnose preflight; exit 1; }
run=(run --dir /lab/deployment --token-dir /root/enroll-tokens)
docker stop "${P}-${first}" >/dev/null
inst approve-1 approve --dir /lab/deployment --wave 1 --by lab-operator --reason "air-gap canary"
expect_failure run-1 "${first} (${first}): FAILED: unreachable over SSH" "${run[@]}"
docker start "${P}-${first}" >/dev/null; settle "${P}-${first}"
advance run-1-retry
inst approve-2 approve --dir /lab/deployment --wave 2 --by lab-operator --reason "air-gap early wave"
advance run-2
docker exec "${P}-${last}" systemctl mask probectl-agent.service >/dev/null 2>&1
inst approve-3 approve --dir /lab/deployment --wave 3 --by lab-operator --reason "air-gap rest of fleet"
expect_failure run-3 "${last} (${last}): FAILED" "${run[@]}"
grep -qF "is masked" "$EV/run-3.out" || { echo "airgap-rollout: run-3 did not say the unit is masked" >&2; exit 1; }
docker exec "${P}-${last}" systemctl unmask probectl-agent.service >/dev/null 2>&1
advance run-3-retry
grep -qF "1 to deploy" "$EV/run-3-retry.out" || { echo "airgap-rollout: the retry touched more than the failed host" >&2; exit 1; }
inst status status --dir /lab/deployment

echo "== evidence"
{
  echo "network ${NET} internal=$(docker network inspect -f '{{.Internal}}' "$NET")"
  echo "lab containers by network:"
  for c in $(docker ps --format '{{.Names}}' | grep "^${P}-"); do
    docker inspect "$c" --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}'
  done | sort | uniq -c
  echo "outbound from the controller (each must fail):"
  for u in https://github.com https://ghcr.io/v2/ https://tuf-repo-cdn.sigstore.dev https://1.1.1.1; do
    if docker exec "$ctr" curl -s -o /dev/null -m 5 "$u"; then echo "airgap-rollout: ${u} was reachable" >&2; exit 1; fi
    echo "  ${u}: no route"
  done
  control="$(docker ps --format '{{.Names}}' | grep "^${P}-control-1$")"
  docker image inspect "$(docker inspect "$control" --format '{{.Image}}')" \
    --format "control plane image {{.Id}} {{.Os}}/{{.Architecture}}, loaded from ${PROBECTL_INSTALL_LAB_CONTROL_ARCHIVE##*/}"
  if grep -rlF "$(cat "$LAB/private/api-token")" "$LAB/deployment" "$EV" >/dev/null 2>&1; then
    echo "airgap-rollout: the API token appears in the plan or its logs" >&2; exit 1
  fi
  echo "API token in the plan or its logs: none"
} | tee "$EV/airgap.txt"
docker exec "$ctr" python3 /lab/api_evidence.py https://control:8443 /lab/control-ca.pem /lab/private/api-token \
  /lab/deployment "$version" | tee "$EV/api-evidence.txt" | tail -3
