#!/usr/bin/env bash
#
# restore_clickhouse.sh <backup-zip-or-zip.pbk> — restore a
# scripts/backup_clickhouse.sh artifact (U-030). Verifies the SHA-256 manifest,
# authenticates .zip.pbk through `probectl-control backup-open` by default,
# or requires an explicit raw-restore acknowledgment for an unsealed .zip,
# copies the resulting zip back into the server's /backups disk, drops the
# database, and runs `RESTORE DATABASE <db> FROM File(...)` (schema + data +
# the migration ledger).
#
# DESTRUCTIVE: the existing database is dropped. The full procedure and RTO
# expectations are in docs/ops/backup-restore.md.
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/compose/dev.yml}"
CH_SERVICE="${CH_SERVICE:-clickhouse}"
CH_USER="${CH_USER:-probectl}"
CH_PASSWORD="${CH_PASSWORD:-probectl}"
CH_DB="${CH_DB:-probectl}"
# Defaults retain the dev-stack transport; production selects TLS explicitly.
CH_SECURE="${CH_SECURE:-false}"
CH_HOST="${CH_HOST:-localhost}"
ch_transport=(--host "${CH_HOST}")
case "${CH_SECURE}" in
  true) ch_transport+=(--secure --port "${CH_PORT:-9440}") ;;
  false) ch_transport+=(--port "${CH_PORT:-9000}") ;;
  *) echo "${0##*/}: CH_SECURE must be true or false" >&2; exit 1 ;;
esac
# clickhouse-client reads its normal config.xml trust settings. Never disable
# certificate verification; the production profile mounts strict CA trust.
PCTL_BIN="${PROBECTL_CONTROL_BIN:-probectl-control}"
KEY_FILE="${PROBECTL_BACKUP_KEY_FILE:-${PROBECTL_ENVELOPE_KEY_FILE:-}}"
ZIP="${1:?usage: restore_clickhouse.sh <backup-zip-or-zip.pbk>}"
ZIP_NAME="$(basename "${ZIP}")"
# The host filename is not authenticated by the backup envelope. It reaches a
# root chmod command and ClickHouse File(...), so accept only the names the
# backup script emits (docs/guardrails.md G7-6, G7-12).
if [[ ! "${ZIP_NAME}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*\.zip(\.pbk)?$ ]]; then
  echo "restore_clickhouse: unsafe artifact filename" >&2
  exit 1
fi
if [[ ! "${CH_DB}" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
  echo "restore_clickhouse: CH_DB must be an unquoted ClickHouse identifier" >&2
  exit 1
fi
if [[ "${ZIP_NAME}" == *.zip && "${PROBECTL_CLICKHOUSE_RESTORE_ACK:-}" != "accept-unsealed-clickhouse-artifact" ]]; then
  echo "restore_clickhouse: refusing unauthenticated raw ClickHouse .zip; use a sealed .zip.pbk or set PROBECTL_CLICKHOUSE_RESTORE_ACK=accept-unsealed-clickhouse-artifact for an operator-reviewed raw restore" >&2
  exit 1
fi

test -s "${ZIP}" || { echo "restore_clickhouse: no artifact at ${ZIP}" >&2; exit 1; }
test -s "${ZIP}.sha256" || { echo "restore_clickhouse: missing checksum sidecar ${ZIP}.sha256" >&2; exit 1; }
(cd "$(dirname "${ZIP}")" && sha256sum -c "${ZIP_NAME}.sha256" >/dev/null)
echo "restore_clickhouse: checksum verified"

ch() {
  CLICKHOUSE_USER="${CH_USER}" CLICKHOUSE_PASSWORD="${CH_PASSWORD}" \
    docker compose -f "${COMPOSE_FILE}" exec -e CLICKHOUSE_USER -e CLICKHOUSE_PASSWORD -T "${CH_SERVICE}" \
      clickhouse-client "${ch_transport[@]}" --query "$1"
}

RESTORE_ZIP="${ZIP}"
TMP_DIR=""
if [[ "${ZIP}" == *.pbk ]]; then
  if [ -z "${PROBECTL_ENVELOPE_KEY:-}" ] && [ -z "${KEY_FILE}" ]; then
    echo "restore_clickhouse: sealed .zip.pbk requires PROBECTL_ENVELOPE_KEY or PROBECTL_BACKUP_KEY_FILE/PROBECTL_ENVELOPE_KEY_FILE" >&2
    exit 1
  fi
  if ! command -v "${PCTL_BIN}" >/dev/null 2>&1; then
    echo "restore_clickhouse: ${PCTL_BIN} not found; set PROBECTL_CONTROL_BIN so backup-open can run" >&2
    exit 1
  fi
  open_cmd=("${PCTL_BIN}" backup-open)
  if [ -n "${KEY_FILE}" ]; then
    open_cmd+=(--key-file "${KEY_FILE}")
  fi
  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/probectl-ch-restore.XXXXXX")"
  trap 'rm -rf "${TMP_DIR:-}"' EXIT
  RESTORE_ZIP="${TMP_DIR}/${ZIP_NAME%.pbk}"
  "${open_cmd[@]}" < "${ZIP}" > "${RESTORE_ZIP}"
  test -s "${RESTORE_ZIP}" || { echo "restore_clickhouse: backup-open produced an empty zip" >&2; exit 1; }
  echo "restore_clickhouse: opened sealed ClickHouse backup ${ZIP}"
fi

BASE="restore-${ZIP_NAME%.pbk}"
docker compose -f "${COMPOSE_FILE}" cp "${RESTORE_ZIP}" "${CH_SERVICE}:/backups/${BASE}"

# The ClickHouse server (uid 101) must be able to write its lock in /backups
# and READ the artifact docker cp just placed there as root (see the backup
# script's note; managed prod uses the pod's fsGroup instead).
docker compose -f "${COMPOSE_FILE}" exec -u 0 -T "${CH_SERVICE}" \
  sh -c 'mkdir -p /backups && chmod 1777 /backups && chmod a+r "$1"' sh "/backups/${BASE}" 2>/dev/null || true

ch "DROP DATABASE IF EXISTS ${CH_DB} SYNC"
ch "RESTORE DATABASE ${CH_DB} FROM File('/backups/${BASE}')" > /dev/null

echo "restore_clickhouse: restored ${CH_DB} from ${ZIP}"
