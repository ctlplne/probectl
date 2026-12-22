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
rendered="$(helm template probectl "$chart" "${args[@]}")"
worker="$(awk '/^# Source: probectl\/templates\/audit-maintenance-deployment.yaml/{p=1} p{print} p&&/^---$/{exit}' <<<"$rendered")"
control="$(awk '/^# Source: probectl\/templates\/deployment.yaml/{p=1} p{print} p&&/^---$/{exit}' <<<"$rendered")"
[ -n "$worker" ] && [ -n "$control" ] || { echo "audit maintenance render missing" >&2; exit 1; }
for required in 'type: Recreate' 'automountServiceAccountToken: false' 'PROBECTL_AUDIT_MAINTENANCE_PASSWORD' 'name: "probectl-audit-maintenance"' 'PROBECTL_WORM_SIGNING_KEY' 'name: "probectl-provider-runtime"' 'subPath: "ir-keys"' 'readOnly: true'; do
  grep -Fq "$required" <<<"$worker" || { echo "audit worker lacks $required" >&2; exit 1; }
done
if grep -Eq 'envFrom:|PROBECTL_SESSION_HMAC_KEY|PROBECTL_ENVELOPE_KEY|PROBECTL_DATABASE_URL' <<<"$worker"; then
  echo "audit worker received broad control credentials" >&2
  exit 1
fi
if grep -Fq 'PROBECTL_AUDIT_MAINTENANCE_PASSWORD' <<<"$control"; then
  echo "control received audit maintenance password" >&2
  exit 1
fi
for bad in \
  '--set audit.maintenance.enabled=false' \
  '--set audit.maintenance.passwordExistingSecret=' \
  '--set-string audit.maintenance.databaseURL=postgres://probectl_audit_maintenance@db/probectl?sslmode=disable'; do
  # shellcheck disable=SC2206
  flags=( $bad )
  if helm template probectl "$chart" "${args[@]}" "${flags[@]}" >/dev/null 2>&1; then
    echo "audit maintenance render accepted $bad" >&2
    exit 1
  fi
done
# A worker gone bad must not pick its own DNS server to carry data out through.
policy() { helm template probectl "$chart" "${args[@]}" "$@" -s templates/audit-maintenance-networkpolicy.yaml; }
dns_named() { awk -v peer="$1" '/^  egress:/{e=1} e&&/- to:/{t=1;k=0} t&&index($0,peer){k=1} e&&/port: 53/{n++; if(!k)exit 1} END{exit n==2?0:1}'; }
policy | dns_named 'kubernetes.io/metadata.name: kube-system' || { echo "the audit worker may ask any DNS server" >&2; exit 1; }
policy --set-json 'audit.maintenance.dnsPeers=[{"ipBlock":{"cidr":"169.254.20.10/32"}}]' | dns_named 'cidr: 169.254.20.10/32' ||
  { echo "audit.maintenance.dnsPeers is not honored" >&2; exit 1; }
echo "Helm audit maintenance: isolated password, key projection, named DNS and fail-closed render pass"
