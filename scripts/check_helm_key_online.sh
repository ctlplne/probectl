#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.
set -euo pipefail

chart=deploy/helm/probectl
args=(
  -f "$chart/values-multitenant.yaml"
  -f test/fixtures/helm-control-egress.yaml
  --set replicaCount=1
  --set image.digest=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  --set control.tls.existingSecret=test-tls
  --set ingress.backendTLS.trustSecret=test-backend
  --set ingress.backendTLS.serverName=probectl.msp.example
  --set ingress.host=probectl.msp.example
  --set 'control.trustedProxies={10.244.0.0/16}'
  --set-string control.extraEnv.PROBECTL_SIEM_ENABLED=true
  --set-string control.extraEnv.PROBECTL_SIEM_ENDPOINT=https://siem.example/ingest
)
key_url='postgres://probectl_key_online_login@db:5432/probectl?sslmode=verify-full&sslrootcert=/certs/ca.crt'
flags=(--set-string "database.keyOnline.url=$key_url" --set database.keyOnline.passwordExistingSecret=online-key-secret)
rendered="$(helm template probectl "$chart" "${args[@]}" "${flags[@]}")"
config="$(awk '/^# Source: probectl\/templates\/configmap.yaml/{p=1} p{print} p&&/^---$/{exit}' <<<"$rendered")"
control="$(awk '/^# Source: probectl\/templates\/deployment.yaml/{p=1} p{print} p&&/^---$/{exit}' <<<"$rendered")"
grep -Fq "PROBECTL_KEY_DATABASE_URL: \"$key_url\"" <<<"$config" || { echo 'online key URL missing from config' >&2; exit 1; }
grep -Fq 'name: PROBECTL_KEY_DATABASE_PASSWORD' <<<"$control" || { echo 'online key password missing from control' >&2; exit 1; }
grep -Fq 'name: "online-key-secret"' <<<"$control" || { echo 'online key password wrong Secret' >&2; exit 1; }
if grep -Fq 'PROBECTL_KEY_DATABASE_PASSWORD' <<<"$config"; then
  echo 'online key password leaked into ConfigMap' >&2; exit 1
fi
for bad in \
  'database.keyOnline.url=postgres://probectl_key_online_login@db:5432/probectl?sslmode=disable' \
  'database.keyOnline.url=postgres://probectl_runtime@db:5432/probectl?sslmode=verify-full&sslrootcert=/certs/ca.crt' \
  'database.keyOnline.url=postgres://probectl_key_online_login:secret@db:5432/probectl?sslmode=verify-full&sslrootcert=/certs/ca.crt'; do
  if helm template probectl "$chart" "${args[@]}" "${flags[@]}" --set-string "$bad" >/dev/null 2>&1; then
    echo "online key chart accepted unsafe URL: $bad" >&2; exit 1
  fi
done
if helm template probectl "$chart" "${args[@]}" --set-string "database.keyOnline.url=$key_url" >/dev/null 2>&1; then
  echo 'online key chart accepted missing password Secret' >&2; exit 1
fi
if helm template probectl "$chart" "${args[@]}" --set database.keyOnline.passwordExistingSecret=online-key-secret >/dev/null 2>&1; then
  echo 'online key chart accepted missing URL' >&2; exit 1
fi
echo 'Helm online key login: isolated Secret, verified URL and fail-closed render pass'
