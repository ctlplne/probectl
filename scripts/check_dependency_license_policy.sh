#!/usr/bin/env bash
# Enforce the commercial/self-hosted dependency boundary without adding a
# license-scanner dependency. The generated inventory remains the detailed
# source of truth; this gate catches license families that always require an
# explicit architecture + legal decision before they can ship.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
inventory="$root/docs/third-party-licenses.md"

inventory_violations() {
  local source="${1:?inventory path}"
  awk -F '|' '
    function trim(value) {
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
      return value
    }
    /^\|/ {
      ecosystem = trim($2)
      package_name = trim($3)
      scope = tolower(trim($5))
      license_name = toupper(trim($6))
      if (scope !~ /runtime/) next
      if (license_name ~ /UNKNOWN|AGPL|(^|[^A-Z])GPL|LGPL|SSPL|BUSL|(^|[^A-Z])BSL|COMMONS CLAUSE|ELASTIC LICENSE|PROPRIETARY/) {
        print ecosystem " " package_name " (" trim($6) ")"
      }
    }
  ' "$source"
}

# DPR-208: without this the gate FAILS OPEN. runtime_ref_violations swallows
# stderr and falls back to `|| true`, so on a machine with no ripgrep it returned
# no violations and the policy passed having scanned nothing at all. That is how
# a supply-chain license gate stops being a gate. The selftest caught it as
# "Grafana runtime was not rejected" — the planted violation could not be seen
# either — and the same absence takes delivery-audit-gate down.
require_ripgrep() {
  command -v rg >/dev/null 2>&1 || {
    echo "dependency-license-policy: ripgrep (rg) is required and not installed — refusing to report a clean scan it never ran" >&2
    exit 127
  }
}

runtime_ref_violations() {
  local scan_root="${1:?scan root}"
  rg -n -i \
    --glob '!check_dependency_license_policy.sh' \
    --glob '!**/test/grafana/compose.yml' \
    'grafana/(grafana|grafana-enterprise)(:|@|[[:space:]"'\''])' \
    "$scan_root/.github" "$scan_root/deploy" "$scan_root/scripts" "$scan_root/Makefile" \
    "$scan_root/test" \
    2>/dev/null || true
}

# The one approved Grafana reference (docs/dependency-policy.md, "Test
# counterparties") lives in test/grafana/compose.yml and must be a digest pin:
# a tag there could silently become a different program.
test_pin_violations() {
  local pin="${1:?scan root}/test/grafana/compose.yml"
  [ -f "$pin" ] || return 0
  rg -n -i 'grafana/(grafana|grafana-enterprise)' "$pin" 2>/dev/null \
    | grep -Ev 'image:[[:space:]]*grafana/grafana@sha256:[0-9a-f]{64}[[:space:]]*$' \
    | grep -Ev '^[0-9]+:[[:space:]]*#' || true
}

# Top level on purpose: runtime_ref_violations runs inside a pipeline, and an
# exit from there ends only that subshell — the caller would carry on and report
# a misleading "not rejected" instead of "the tool is missing".
require_ripgrep

if [ "${SELFTEST:-0}" = "1" ]; then
  fixture="$(mktemp -d "${TMPDIR:-/tmp}/probectl-license-policy.XXXXXX")"
  trap 'rm -rf "$fixture"' EXIT
  mkdir -p "$fixture/deploy"
  printf '%s\n' \
    '| Ecosystem | Package / module | Version | Scope | License (detected) | Evidence |' \
    '| go | `safe` | v1 | runtime | MIT | fixture |' \
    > "$fixture/inventory.md"
  [ -z "$(inventory_violations "$fixture/inventory.md")" ] || {
    echo "dependency-license-policy SELFTEST: permissive runtime was rejected" >&2
    exit 1
  }
  printf '%s\n' '| go | `bad` | v1 | runtime | AGPL-3.0 | fixture |' >> "$fixture/inventory.md"
  inventory_violations "$fixture/inventory.md" | grep -q 'bad' || {
    echo "dependency-license-policy SELFTEST: AGPL runtime was not rejected" >&2
    exit 1
  }
  printf '%s\n' 'services: { dashboard: { image: "grafana/grafana:latest" } }' \
    > "$fixture/deploy/compose.yml"
  runtime_ref_violations "$fixture" | grep -q 'grafana/grafana' || {
    echo "dependency-license-policy SELFTEST: Grafana runtime was not rejected" >&2
    exit 1
  }
  mkdir -p "$fixture/test/grafana" "$fixture/test/other"
  : > "$fixture/deploy/compose.yml"
  digest="$(printf '%064d' 0)"
  printf '%s\n' 'services:' '  grafana:' "    image: grafana/grafana@sha256:$digest" \
    > "$fixture/test/grafana/compose.yml"
  [ -z "$(runtime_ref_violations "$fixture")$(test_pin_violations "$fixture")" ] || {
    echo "dependency-license-policy SELFTEST: the approved digest-pinned test counterparty was rejected" >&2
    exit 1
  }
  printf '%s\n' "    image: grafana/grafana@sha256:$digest" > "$fixture/test/other/compose.yml"
  runtime_ref_violations "$fixture" | grep -q 'test/other' || {
    echo "dependency-license-policy SELFTEST: a second Grafana reference under test/ was not rejected" >&2
    exit 1
  }
  printf '%s\n' 'services:' '  grafana:' '    image: grafana/grafana:latest' \
    > "$fixture/test/grafana/compose.yml"
  test_pin_violations "$fixture" | grep -q 'latest' || {
    echo "dependency-license-policy SELFTEST: a tag-pinned test counterparty was not rejected" >&2
    exit 1
  }
  echo "dependency-license-policy SELFTEST: OK (planted AGPL + Grafana runtime rejected; only the digest-pinned test counterparty is allowed)"
  exit 0
fi

if [ ! -f "$inventory" ]; then
  echo "dependency-license-policy: missing generated inventory: $inventory" >&2
  exit 1
fi

violations="$(inventory_violations "$inventory")"
if [ -n "$violations" ]; then
  echo "dependency-license-policy: runtime dependency requires explicit product-owner + legal approval:" >&2
  printf '%s\n' "$violations" >&2
  exit 1
fi

# Grafana-compatible HTTP is first-party code. A Grafana runtime is not. Keep
# container/image references out of every build, packaging, deployment and
# workflow surface; optional operator configuration examples under
# deploy/grafana remain valid. The single exception is the digest-pinned test
# counterparty in test/grafana/compose.yml.
runtime_ref="$(runtime_ref_violations "$root")"
if [ -n "$runtime_ref" ]; then
  echo "dependency-license-policy: Grafana runtime/container reference is forbidden by the native-surface contract:" >&2
  printf '%s\n' "$runtime_ref" >&2
  exit 1
fi

test_pin="$(test_pin_violations "$root")"
if [ -n "$test_pin" ]; then
  echo "dependency-license-policy: test/grafana/compose.yml must name only a digest-pinned grafana/grafana image:" >&2
  printf '%s\n' "$test_pin" >&2
  exit 1
fi

echo "dependency-license-policy: OK (no unapproved strong-copyleft runtime; no Grafana runtime outside the pinned test counterparty)"
