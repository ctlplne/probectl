#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.
#
# check_compose_render.sh: every compose file we ship parses and resolves under
# "docker compose config" (OPS-006). It starts nothing.
set -euo pipefail

# OPS-006: some shipped compose files intentionally REQUIRE secrets and
# immutable image references via
# ${VAR:?...} (no default ships — SEC-006/OPS-003), so a bare `config`
# errors before it can validate structure. Provide throwaway
# render-time values so interpolation resolves and we still catch real
# YAML/interpolation typos; the :? guards keep protecting actual
# deployments (operators must set these in .env).
export POSTGRES_PASSWORD="ci-render-only"
export POSTGRES_APP_PASSWORD="ci-render-only"  # TEN-01 pg-appuser one-shot
export POSTGRES_KEY_PASSWORD="ci-render-only"  # online key login one-shot
export POSTGRES_AUDIT_MAINTENANCE_PASSWORD="ci-render-only"  # render-only placeholder
export POSTGRES_ENVELOPE_MAINTENANCE_PASSWORD="ci-render-only"  # render-only placeholder
export PROBECTL_JOIN_TOKEN="pjt_ci-render-only"
export PROBECTL_SESSION_HMAC_KEY="ci-render-only"
export PROBECTL_IMAGE="ghcr.io/ctlplne/probectl-control:v0.4.0@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
export PROBECTL_LICENSE_PATH="/ci-render-only/license.json"
export DEX_CLIENT_SECRET="ci-render-only"
export DEX_DEMO_PASSWORD_HASH="ci-render-only"
export PROBECTL_TRIAL_CHANGE_SECRET="ci-render-only"
export PROBECTL_TRIAL_METRICS_PASSWORD="ci-render-only"
export PROBECTL_TRIAL_METRICS_HASH="ci-render-only"
# completeness-audit.yml is normally driven by
# scripts/run_completeness_audit.sh, which generates every one of
# these; render-only placeholders let the gate parse it too (DPR-009).
for v in AUDIT_ARTIFACT_DIR AUDIT_BIN_DIR AUDIT_BROWSER_SCRIPT AUDIT_CERT_DIR \
         AUDIT_DRIVER_DIR AUDIT_PRIVATE_DIR AUDIT_RUNTIME_DIR; do
  export "$v=/ci-render-only/$v"
done
export AUDIT_BROWSER_IMAGE="probectl/browser:ci-render-only"
export AUDIT_CLI_IMAGE="probectl/cli:ci-render-only"
export AUDIT_CONTROL_IMAGE="probectl/control:ci-render-only"
export AUDIT_HOST_UID=1000 AUDIT_HOST_GID=1000
export AUDIT_TENANT_A=tenant-a AUDIT_TENANT_B=tenant-b
export CLICKHOUSE_USER=ci CLICKHOUSE_PASSWORD=ci-render-only
export DEX_AUDIT_PASSWORD=ci-render-only DEX_AUDIT_PASSWORD_HASH=ci-render-only
export KAFKA_SASL_PASSWORD=ci-render-only KAFKA_STORE_PASSWORD=ci-render-only
export PROMETHEUS_USER=ci PROMETHEUS_PASSWORD=ci-render-only
# probectl.prod.yml (beta gate G2, the durable production profile)
# requires its backing-service credentials and the SIEM endpoint the
# multi-tenant profile prunes audit rows against.
export NATS_PASSWORD=ci-render-only PROMETHEUS_CONTROL_PASSWORD=ci-render-only
export CLICKHOUSE_ADMIN_PASSWORD=ci-render-only CLICKHOUSE_CONTROL_PASSWORD=ci-render-only
export CLICKHOUSE_READER_PASSWORD=ci-render-only
export PROBECTL_SIEM_ENDPOINT="https://siem.ci-render-only.example/ingest"
# server.yml: scripts/server.sh asks for the name and makes the key.
export PROBECTL_SERVER_NAME="probectl.ci-render-only.example" PROBECTL_TLS_HOSTS="probectl.ci-render-only.example"
export PROBECTL_ENVELOPE_KEY="ci-render-only"
cd "$(dirname "$0")/../deploy/compose"
# Overlays are validated MERGED with the base they extend (each file's
# header documents the `-f <base> -f <overlay>` invocation): they
# reference the base's networks/services and CANNOT render standalone.
base_of() {
  case "$1" in
    dr-drill.yml) echo dev.yml ;;
    eval-synthetic.yml | eval-sso.yml) echo eval.yml ;;
    # The trial is never started from fewer files than these: scripts/trial.sh names the same ones.
    trial.yml) echo eval.yml eval-synthetic.yml eval-sso.yml ;;
    trial-samples.yml) echo eval.yml eval-synthetic.yml eval-sso.yml trial.yml ;;
    # The same for one server, which scripts/server.sh starts.
    server.yml) echo probectl.yml probectl.prod.yml agents.yml ;;
    mcp.yml) echo probectl.yml probectl.prod.yml agents.yml server.yml ;;
    license.yml | dex-demo.yml | provider.yml | agents.yml | probectl.prod.yml) echo probectl.yml ;;
  esac
}
for f in *.yml; do
  # Only real docker-compose files have a top-level `services:` key.
  # eval-agent.yml (agent canary config) and prometheus.yml (prometheus
  # config) live here but are service CONFIGS, not compose files — skip.
  grep -qE '^services:' "$f" || { echo "skip (not a compose file): $f"; continue; }
  base="$(base_of "$f")"
  if [ -n "$base" ]; then
    echo "rendering $base + $f (overlay)"
    # shellcheck disable=SC2046,SC2086 # a base is one or more file names
    docker compose $(printf -- '-f %s ' $base) -f "$f" config >/dev/null
  else
    echo "rendering $f"
    docker compose -f "$f" config >/dev/null
  fi
done
echo "all compose files render"
