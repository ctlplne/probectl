#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.
#
# FX-45: the DDoS lab in one command (`make ddos-lab`). It starts the services
# the shipped stack needs in throwaway containers, replays an attack through
# the shipped collector, detector, FlowSpec review and a pinned FRRouting
# receiver (TestDDoSLabTimeline in internal/flow), and writes the measured
# timeline to PROBECTL_DDOS_LAB_OUT (default ./ddos-lab). Everything it starts
# is removed when it exits. Walkthrough: docs/ddos-lab.md.
#
# PROBECTL_DDOS_LAB_HOLD=<file> pauses the lab twice for a UI walkthrough:
# while the proposal waits for review, and at the end. Each time the file names
# the stage, the URL and the reviewer's lab session; removing it resumes the
# lab (each pause lasts at most 30 minutes).
#
# The shipped stack serves the real web UI, so the lab builds web/ and embeds
# it the way CI does, then puts back what internal/webui/dist held before. Its
# setup renders UI receipts in a Chromium-family browser:
# PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH names one, else the lab looks for a local
# Chrome, Chromium or Brave, else browser-worker's Playwright Chromium.
#
# Needs docker with compose, go, node with npm, python3, openssl and curl,
# and these free local ports: 5432 (Postgres; PROBECTL_PG_TLS_PORT moves it),
# 9092 (Kafka), 8123 and 9000 (ClickHouse), 9090 (Prometheus), 5556 (Dex) and
# 18443 (the control plane).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out="${PROBECTL_DDOS_LAB_OUT:-${root}/ddos-lab}"
work="$(mktemp -d "${TMPDIR:-/tmp}/probectl-ddos-lab.XXXXXX")"
project=probectl-ddos-lab
pg=probectl-ddos-lab-pg
prom=probectl-ddos-lab-prom
dex=probectl-ddos-lab-dex
pg_port="${PROBECTL_PG_TLS_PORT:-5432}"
compose=(docker compose -p "${project}" -f "${root}/deploy/compose/dev.yml")

embedded="${root}/internal/webui/dist"

cleanup() {
  docker rm -f "${pg}" "${prom}" "${dex}" >/dev/null 2>&1 || true
  "${compose[@]}" down -v >/dev/null 2>&1 || true
  if [ -d "${work}/webui-dist" ]; then
    rm -rf "${embedded}" && cp -R "${work}/webui-dist" "${embedded}"
  fi
  rm -rf "${work}"
}

for tool in docker go node npm python3 openssl curl; do
  command -v "${tool}" >/dev/null || { echo "ddos-lab needs ${tool}" >&2; exit 1; }
done
for port in "${pg_port}" 9092 8123 9000 9090 5556 18443; do
  if (exec 3<>"/dev/tcp/127.0.0.1/${port}") 2>/dev/null; then
    echo "ddos-lab needs local port ${port}, which something else is using" >&2
    exit 1
  fi
done
if [ -z "${PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH:-}" ]; then
  for candidate in "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
    "/Applications/Chromium.app/Contents/MacOS/Chromium" "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser" \
    "$(command -v google-chrome || true)" "$(command -v chromium || true)" "$(command -v chromium-browser || true)"; do
    if [ -n "${candidate}" ] && [ -x "${candidate}" ]; then
      export PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH="${candidate}"
      break
    fi
  done
fi
[ -d "${root}/browser-worker/node_modules/playwright" ] || npm --prefix "${root}/browser-worker" ci >/dev/null
if [ -z "${PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH:-}" ] &&
  ! (cd "${root}/browser-worker" && node -e 'process.exit(require("fs").existsSync(require("playwright").chromium.executablePath()) ? 0 : 1)'); then
  echo "ddos-lab needs a Chromium-family browser: set PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH," >&2
  echo "or run: (cd browser-worker && npx playwright install chromium)" >&2
  exit 1
fi
trap cleanup EXIT
mkdir -p "${out}"

echo ">> Building the web UI the control plane embeds"
cp -R "${embedded}" "${work}/webui-dist"
npm --prefix "${root}/web" ci >"${out}/web-build.log" 2>&1
npm --prefix "${root}/web" run build >>"${out}/web-build.log" 2>&1
cp -R "${root}/web/dist/." "${embedded}/"

echo ">> Starting Postgres (TLS), Prometheus, Kafka, ClickHouse and Dex"
GITHUB_ENV="${work}/env" PROBECTL_PG_TLS_CONTAINER="${pg}" PROBECTL_PG_TLS_PORT="${pg_port}" \
  "${root}/scripts/ci_pg_tls.sh" "${work}/pg" >/dev/null
docker run -d --name "${prom}" -p 127.0.0.1:9090:9090 \
  prom/prometheus:v3.1.0@sha256:6559acbd5d770b15bb3c954629ce190ac3cbbdb2b7f1c30f0385c4e05104e218 \
  --config.file=/etc/prometheus/prometheus.yml --web.enable-remote-write-receiver --web.enable-admin-api >/dev/null
"${compose[@]}" up -d --wait kafka clickhouse >/dev/null 2>&1
GITHUB_ENV="${work}/env" PROBECTL_TEST_DEX_CONTAINER="${dex}" "${root}/scripts/ci_dex.sh" "${work}/dex" >/dev/null
for i in $(seq 1 30); do
  curl -fsS http://127.0.0.1:9090/-/ready >/dev/null 2>&1 && break
  [ "${i}" = 30 ] && { echo "Prometheus did not become ready" >&2; exit 1; }
  sleep 1
done

# The env file holds a DSN with '&' in it: export it line by line.
while IFS= read -r line; do
  [ -n "${line}" ] && export "${line?}"
done <"${work}/env"
export PROBECTL_TEST_REQUIRE_SERVICES=1 PROBECTL_TEST_KAFKA=localhost:9092 PROBECTL_PROM_URL=http://localhost:9090 \
  PROBECTL_TEST_CLICKHOUSE_URL=http://probectl:probectl@localhost:8123 \
  PROBECTL_FLOWSTORE_URL=http://probectl:probectl@localhost:8123 PROBECTL_DDOS_LAB_OUT="${out}"

echo ">> Replaying the attack through the shipped stack (about three minutes)"
if [ -n "${PROBECTL_DDOS_LAB_HOLD:-}" ]; then
  echo "   pausing at review and at the end: ${PROBECTL_DDOS_LAB_HOLD} names the stack; remove it to resume"
fi
if ! (cd "${root}" && go test -tags=integration -count=1 -timeout 75m -run '^TestDDoSLabTimeline$' -v ./internal/flow/) >"${out}/run.log" 2>&1; then
  tail -40 "${out}/run.log" >&2
  echo "The lab failed. Full log: ${out}/run.log" >&2
  exit 1
fi
cat "${out}/timeline.md"
echo "Timeline: ${out}/timeline.md and ${out}/timeline.json. Full log: ${out}/run.log"
