#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# soak.sh — SCALE-020 long-running soak recorder.
#
# Samples the leak and health signals of a stack that something else is loading,
# on an interval, for a configurable duration (default 24h), and writes a CSV.
# It sends no load itself: `make soak` builds the load and judges this CSV
# (docs/scale-gate.md).
#
#   DURATION=2h INTERVAL=60 TARGET=https://localhost:8443 \
#     METRICS_TOKEN_FILE=token METRICS_CA_FILE=ca.crt ./scripts/soak.sh
#
# METRICS_TOKEN_FILE holds PROBECTL_METRICS_SCRAPE_TOKEN: without it a control
# plane refuses the scrape. A cell stays empty when its signal could not be read,
# so nothing that was not measured looks like a healthy zero.
#
# Optional inputs for richer rows:
#   CONTROL_PID=<pid>                      # true process RSS + fd count
#   CLICKHOUSE_URL=http://user:pass@h:8123 # active part count from system.parts
#   SOAK_QUERY_P95_METRIC=<metric_name>    # p95/query tail gauge exposed on /metrics
set -euo pipefail

DURATION="${DURATION:-24h}"
INTERVAL="${INTERVAL:-300}"          # sample period, seconds
TARGET="${TARGET:-https://localhost:8443}"
OUT="${OUT:-soak-$(date -u +%Y%m%dT%H%M%SZ).csv}"
TIER="${PROBECTL_SCALE_TIER:-reduced-L}"
CONTROL_PID="${CONTROL_PID:-}"
CLICKHOUSE_URL="${CLICKHOUSE_URL:-}"
SOAK_QUERY_P95_METRIC="${SOAK_QUERY_P95_METRIC:-}"
METRICS_TOKEN_FILE="${METRICS_TOKEN_FILE:-}"
METRICS_CA_FILE="${METRICS_CA_FILE:-}"

end=$(( $(date +%s) + $(python3 - "$DURATION" <<'PY'
import sys,re
m=re.fullmatch(r'(\d+)([smhd])', sys.argv[1])
mult={'s':1,'m':60,'h':3600,'d':86400}[m.group(2)]
print(int(m.group(1))*mult)
PY
) ))

# scrape reads the control plane's own gauges. The token goes in on stdin, never
# on the command line.
scrape() {
  {
    [ -z "$METRICS_TOKEN_FILE" ] || printf 'header = "Authorization: Bearer %s"\n' "$(cat "$METRICS_TOKEN_FILE")"
    [ -z "$METRICS_CA_FILE" ] || printf 'cacert = "%s"\n' "$METRICS_CA_FILE"
  } | curl -fsS --max-time 20 -K - "${TARGET}/metrics"
}

metric_or_blank() {
  awk -v k="$1" '$1==k && !found{print $2; found=1} END{if(!found)print ""}'
}

process_rss_bytes() {
  [ -n "$CONTROL_PID" ] || return 0
  ps -o rss= -p "$CONTROL_PID" 2>/dev/null | awk 'NF{print $1 * 1024}' || true
}

open_fds() {
  [ -n "$CONTROL_PID" ] || return 0
  if [ -d "/proc/$CONTROL_PID/fd" ]; then
    find "/proc/$CONTROL_PID/fd" -maxdepth 1 -type l 2>/dev/null | wc -l | tr -d ' '
  elif command -v lsof >/dev/null; then
    # Numbered descriptors only: lsof also lists mapped files.
    lsof -nP -a -p "$CONTROL_PID" -d 0-1048576 -F f 2>/dev/null | grep -c '^f' || true
  fi
}

clickhouse_active_parts() {
  [ -n "$CLICKHOUSE_URL" ] || return 0
  curl -fsS --max-time 20 --data-binary "SELECT count() FROM system.parts WHERE active" "$CLICKHOUSE_URL" 2>/dev/null | tr -d '[:space:]' || true
}

# The load average tells a slow control plane from a busy machine.
load_average() { uptime | sed 's/.*load averages*: *//; s/[ ,].*//'; }

scrape >/dev/null || {
  echo "soak: cannot read ${TARGET}/metrics. Set METRICS_TOKEN_FILE and METRICS_CA_FILE" >&2
  exit 1
}

echo "ts_unix,go_heap_bytes,go_sys_bytes,go_goroutines,go_threads,process_rss_bytes,open_fds,bus_buffered,bus_shed,bus_handler_errors,tsdb_rejected,ch_active_parts,consumer_lag,query_p95_ms,load1" > "$OUT"
echo "soak: tier=$TIER duration=$DURATION interval=${INTERVAL}s -> $OUT" >&2

while [ "$(date +%s)" -lt "$end" ]; do
  m="$(scrape 2>/dev/null || true)"
  value() { printf '%s\n' "$m" | metric_or_blank "$1"; }
  # A broker that has not said how far behind a consumer is has said nothing.
  consumer_lag=""
  [ "$(value probectl_bus_consumer_lag_unavailable)" = 1 ] || consumer_lag="$(value probectl_bus_consumer_lag_max)"
  query_p95=""
  [ -z "$SOAK_QUERY_P95_METRIC" ] || query_p95="$(value "$SOAK_QUERY_P95_METRIC")"
  printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
    "$(date +%s)" "$(value go_memstats_heap_alloc_bytes)" "$(value go_memstats_sys_bytes)" \
    "$(value go_goroutines)" "$(value go_threads)" "$(process_rss_bytes)" "$(open_fds)" \
    "$(value probectl_bus_buffered)" "$(value probectl_bus_shed)" \
    "$(value probectl_bus_handler_errors)" "$(value probectl_tsdb_remote_write_rejected)" \
    "$(clickhouse_active_parts)" "$consumer_lag" "$query_p95" "$(load_average)" >> "$OUT"
  sleep "$INTERVAL"
done

echo "soak complete: $OUT" >&2
