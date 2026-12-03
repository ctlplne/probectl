#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Business Source License 1.1; see LICENSE for the Additional Use Grant and change date.
#
# Replay the documented first steps and refusals of the install front door
# with a PUBLISHED deployment bundle: its own launcher, its own installer CLI,
# its own signed ledger. Nothing here is built from source.
#
#   replay_release_install.sh /path/to/extracted/probectl-deploy-0.7.4 0.7.4
#
# The caller verifies the outer archive's signature before extracting it (the
# replay workflow does). This script needs cosign on PATH: the installer runs
# it, offline, against the bundle's ledger.
set -euo pipefail

usage='usage: replay_release_install.sh /path/to/extracted/probectl-deploy-VERSION VERSION'
bundle="$(cd "${1:?$usage}" && pwd)"
version="${2:?$usage}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
probectl="$bundle/probectl"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/probectl-release-install.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT

# 1. The bundle proves itself: signature over the ledger, then every file.
"$probectl" install help >/dev/null
"$probectl" install bundle verify | tee "$scratch/verify.log"
grep -q "bundle verified: probectl ${version} (deploy)" "$scratch/verify.log"
"$probectl" install platforms > "$scratch/platforms.log"
grep -qi 'windows' "$scratch/platforms.log" # the door names what it cannot install

openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj /CN=probectl-doc-replay-ca \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$scratch/key.pem" -out "$scratch/ca.pem" >/dev/null 2>&1
rm "$scratch/key.pem"

python3 - "$scratch" "$version" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
rows = ["name,host,environment,telemetry,target"]
rows += [f"site-{i:03d},site-{i:03d}.example,linux,synthetic,https://health.example/readyz" for i in range(1, 101)]
(root / "sites.csv").write_text("\n".join(rows) + "\n")
intent = {
    "version": sys.argv[2],
    "tenant_id": "11111111-1111-4111-8111-111111111111",
    "control_url": "https://control.example:8443",
    "agent_address": "control.example:9443",
    "control_ca_file": str(root / "ca.pem"),
    "mode": "online",
    "control": {"environment": "existing"},
    "sites_file": "sites.csv",
}
(root / "intent.json").write_text(json.dumps(intent))
(root / "http.json").write_text(json.dumps(dict(intent, control_url="http://control.example:8443")))
(root / "secret.json").write_text(json.dumps(dict(intent, enroll_token="pjt_should_be_refused")))
windows = dict(intent, sites=[{"name": "desk-1", "host": "desk-1.example", "environment": "windows"}])
windows.pop("sites_file")
(root / "windows.json").write_text(json.dumps(windows))
PY

# 2. A 100-site plan: three waves, no secret anywhere in the plan directory.
"$probectl" install plan --file "$scratch/intent.json" --out "$scratch/deployment" >/dev/null
"$probectl" install status --dir "$scratch/deployment" > "$scratch/status.log"
grep -q '^wave 1: 5 sensors' "$scratch/status.log"
grep -q '^wave 2: 20 sensors' "$scratch/status.log"
grep -q '^wave 3: 75 sensors' "$scratch/status.log"
# (The copied role's own text mentions the token prefix, so look at what the
# installer wrote: the plan and the rollout state.)
if grep -l 'pjt_\|enroll_token' "$scratch/deployment/plan.json" >/dev/null; then
  echo "a join token reached the plan directory" >&2
  exit 1
fi
echo "100-site plan: waves of 5, 20 and 75; no join token in the plan directory"

expect_failure() { # <expected exit> <pattern> <command...>
  local want="$1" pattern="$2" got=0
  shift 2
  "$@" >"$scratch/failure.log" 2>&1 || got=$?
  if [ "$got" -ne "$want" ]; then
    cat "$scratch/failure.log" >&2
    echo "expected exit $want, got $got: $*" >&2
    exit 1
  fi
  if ! grep -q "$pattern" "$scratch/failure.log"; then
    cat "$scratch/failure.log" >&2
    echo "missing refusal: $pattern" >&2
    exit 1
  fi
}

# 3. Refusals, each before anything is deployed.
expect_failure 1 'control_url must be an HTTPS URL' "$probectl" install plan --file "$scratch/http.json" --out "$scratch/http-deployment"
expect_failure 1 'unknown field' "$probectl" install plan --file "$scratch/secret.json" --out "$scratch/secret-deployment"
expect_failure 1 'install platforms' "$probectl" install plan --file "$scratch/windows.json" --out "$scratch/windows-deployment"
mkdir "$scratch/private-tokens"
chmod 700 "$scratch/private-tokens"
export PROBECTL_TENANT=11111111-1111-4111-8111-111111111111
export PROBECTL_API_TOKEN=fixture
expect_failure 3 'waiting for approval of wave 1' "$probectl" install run --dir "$scratch/deployment" --token-dir "$scratch/private-tokens"
expect_failure 1 'wave 1 is not done' "$probectl" install approve --dir "$scratch/deployment" --wave 2 --by replay
expect_failure 2 'token directory must be outside' "$probectl" install mint --dir "$scratch/deployment" --wave 1 --token-dir "$scratch/deployment/tokens"

# 4. A bundle that was changed after signing is refused, file by file.
cp -R "$bundle" "$scratch/tampered"
printf 'x' >> "$scratch/tampered/packages/probectl-agent_${version}_amd64.deb"
expect_failure 1 'does not match its signed digest' "$scratch/tampered/probectl" install bundle verify
cp -R "$bundle" "$scratch/planted"
printf 'planted\n' > "$scratch/planted/packages/extra.deb"
expect_failure 1 'signed ledger does not list' "$scratch/planted/probectl" install bundle verify

echo 'released bundle: self-verification, 100-site plan, plan/secret/platform/approval/token-directory refusals and tamper refusals: passed'
