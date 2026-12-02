#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Business Source License 1.1; see LICENSE for the Additional Use Grant and change date.
# Replay the documented first-plan and refusal paths with a published Linux CLI.
set -euo pipefail

bin="${1:?usage: replay_release_install.sh /path/to/probectl /path/to/deploy/ansible 0.7.2}"
assets="${2:?usage: replay_release_install.sh /path/to/probectl /path/to/deploy/ansible 0.7.2}"
version="${3:?usage: replay_release_install.sh /path/to/probectl /path/to/deploy/ansible 0.7.2}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
scratch="$(mktemp -d "${TMPDIR:-/tmp}/probectl-release-install.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT

"$bin" install help >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj /CN=probectl-doc-replay-ca \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$scratch/key.pem" -out "$scratch/ca.pem" >/dev/null 2>&1
rm "$scratch/key.pem"

python3 - "$scratch" "$version" <<'PY'
import json, pathlib, sys, uuid
root = pathlib.Path(sys.argv[1])
intent = {
    "version": sys.argv[2],
    "tenant_id": "11111111-1111-4111-8111-111111111111",
    "control_url": "https://control.example:8443",
    "agent_address": "control.example:9443",
    "control_ca_file": str(root / "ca.pem"),
    "mode": "online",
    "control": {"environment": "existing"},
    "sites": [{"name": f"site-{i:03d}", "host": f"site-{i:03d}.example",
               "environment": "linux", "agent_id": str(uuid.UUID(int=i+1)),
               "target": "https://health.example/readyz"} for i in range(100)],
}
(root / "intent.json").write_text(json.dumps(intent))
(root / "http.json").write_text(json.dumps(dict(intent, control_url="http://control.example:8443")))
(root / "secret.json").write_text(json.dumps(dict(intent, enroll_token="pjt_should_be_refused")))
PY

"$bin" install plan --file "$scratch/intent.json" --out "$scratch/deployment" --assets "$assets" >/dev/null
python3 - "$scratch/deployment" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
counts = [len(json.loads((root / f"wave-{i}.json").read_text())["all"]["children"]["probectl_agents"]["hosts"]) for i in (1,2,3)]
assert counts == [5, 20, 75], counts
plan = json.loads((root / "plan.json").read_text())
assert "enroll_token" not in plan
print("100-site inventories:", counts, "no join token field in plan")
PY

expect_failure() {
  local pattern="$1"
  shift
  if "$@" >"$scratch/failure.log" 2>&1; then
    echo "unexpected success: $*" >&2
    exit 1
  fi
  if ! grep -q "$pattern" "$scratch/failure.log"; then
    cat "$scratch/failure.log" >&2
    echo "missing refusal: $pattern" >&2
    exit 1
  fi
}
expect_failure 'control_url must be an HTTPS URL' "$bin" install plan --file "$scratch/http.json" --out "$scratch/http-deployment" --assets "$assets"
expect_failure 'unknown field' "$bin" install plan --file "$scratch/secret.json" --out "$scratch/secret-deployment" --assets "$assets"
expect_failure 'assets must contain roles/probectl_agents' "$bin" install plan --file "$scratch/intent.json" --out "$scratch/no-assets" --assets "$scratch/absent"
mkdir "$scratch/private-tokens"
chmod 700 "$scratch/private-tokens"
export PROBECTL_TENANT=11111111-1111-4111-8111-111111111111
export PROBECTL_API_TOKEN=fixture
expect_failure 'previous wave has not passed' "$bin" install apply --dir "$scratch/deployment" --wave 2 --token-dir "$scratch/private-tokens"
expect_failure 'token directory must be outside' "$bin" install mint --dir "$scratch/deployment" --wave 1 --token-dir "$scratch/deployment/tokens"
echo 'negative plan, secret-field, missing-assets, stage-order, and token-directory checks: passed'
