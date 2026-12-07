#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Reject secret-bearing --set flags in documented Helm install recipes. Helm
# persists supplied values in release metadata, and the shell may expose them
# in argv/history/logs. The recipes must pass only external Secret names.
set -euo pipefail

check_cmd() {
  local cmd="$1" key
  while IFS= read -r key; do
    case "$key" in
      database.url|database.replicaURL|oidc.clientSecret|control.extraEnv.PROBECTL_DATABASE_READ_URL|secrets.*)
        if [ "$key" != secrets.existingSecret ]; then
          echo "Helm docs secret gate: $key must come from an external Secret, not --set" >&2
          return 1
        fi
        ;;
    esac
  done < <(printf '%s\n' "$cmd" \
    | grep -Eo -- '--set(-string|-file|-json|-literal)?([[:space:]]+|=)[A-Za-z0-9_.-]+=' \
    | sed -E 's/^--set(-string|-file|-json|-literal)?([[:space:]]+|=)//; s/=$//')
  if printf '%s\n' "$cmd" | grep -Eq -- '--set-json([[:space:]]+|=)'; then
    echo "Helm docs secret gate: --set-json is not allowed in install examples" >&2
    return 1
  fi
}

if [ "${1:-}" = SELFTEST ]; then
  for flag in --set --set-string --set-file --set-json --set-literal; do
    for key in database.url database.replicaURL oidc.clientSecret control.extraEnv.PROBECTL_DATABASE_READ_URL secrets.envelopeKey secrets.sessionHMACKey secrets.testSyncSigningKey; do
      if printf 'helm install p chart %s %s=SECRET\n' "$flag" "$key" | "$0" >/dev/null 2>&1; then
        echo "Helm docs secret gate SELFTEST failed: $flag $key was accepted" >&2
        exit 1
      fi
    done
  done
  printf 'helm install p chart --set secrets.existingSecret=probectl-runtime\n' | "$0"
  echo "Helm docs secret gate SELFTEST OK"
  exit 0
fi

check_cmd "$(cat)"
