#!/usr/bin/env bash
# docs/guardrails.md G7-12: standalone backup examples must require verified
# database TLS before they send credentials or tenant data over the pod network.
set -euo pipefail

dir="${STANDALONE_BACKUP_DIR:-deploy/backup}"
pg="$dir/k8s-cronjob-postgres.yaml"
ch="$dir/k8s-cronjob-clickhouse.yaml"

fail() { echo "standalone backup TLS: FAIL - $*" >&2; exit 1; }
need() {
  grep -Fq -- "$2" "$1" || fail "$1 missing $2"
}

need "$pg" 'name: PGSSLMODE'
need "$pg" 'value: verify-full'
need "$pg" 'name: PGSSLROOTCERT'
need "$pg" 'value: /etc/probectl/database-trust/ca.crt'
need "$pg" 'name: database-trust'
need "$pg" 'mountPath: /etc/probectl/database-trust, readOnly: true'
need "$pg" 'key: ca.crt, path: ca.crt'

need "$ch" 'clickhouse-client --host probectl-clickhouse --port 9440'
need "$ch" '--secure --config-file=/etc/probectl/ch/client.xml'
need "$ch" '<caConfig>/etc/probectl/database-trust/ca.crt</caConfig>'
need "$ch" '<verificationMode>strict</verificationMode>'
need "$ch" '<extendedVerification>true</extendedVerification>'
need "$ch" '<name>RejectCertificateHandler</name>'
need "$ch" 'mountPath: /etc/probectl/database-trust, readOnly: true'
need "$ch" 'mountPath: /etc/probectl/ch, readOnly: true'
need "$ch" 'key: ca.crt, path: ca.crt'
need "$ch" 'key: client.xml, path: client.xml'

for file in "$pg" "$ch"; do
  need "$file" 'automountServiceAccountToken: false'
done
echo 'standalone backup TLS: OK'
