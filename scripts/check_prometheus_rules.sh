#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
scratch="$(mktemp -d /tmp/probectl-promtool.XXXXXX)"
trap 'rm -rf "$scratch"' EXIT

helm template probectl "$root/deploy/helm/probectl" \
  -f "$root/test/fixtures/helm-control-egress.yaml" \
  --show-only templates/prometheusrule.yaml \
  --set metrics.prometheusRule.enabled=true \
  --set ingress.host=h.example.com \
  --set ingress.tlsSecretName=probectl-tls \
  --set 'control.trustedProxies={10.244.0.0/16}' \
  --set ingress.backendTLS.trustSecret=probectl-backend-ca \
  --set ingress.backendTLS.serverName=control.probectl.svc \
  --set control.tls.existingSecret=probectl-control-tls \
  --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 \
  --set secrets.existingSecret=probectl-runtime \
  --set 'database.url=postgres://probectl:s3cret-not-default@db:5432/probectl?sslmode=require' \
  --set objectStore.enabled=true \
  --set-string objectStore.mountPath=/var/lib/probectl/objects \
  --set-string objectStore.existingClaim=probectl-objects \
  --set audit.worm.enabled=true \
  --set-string audit.worm.mountPath=/var/lib/probectl/audit-worm \
  --set-string audit.worm.existingClaim=probectl-audit-worm \
  --set-string control.extraEnv.PROBECTL_SIEM_ENABLED=true \
  --set-string control.extraEnv.PROBECTL_SIEM_ENDPOINT=https://siem.example/ingest \
  > "$scratch/rendered.yaml"

# The PrometheusRule CRD nests the ordinary Prometheus rule file under spec.
# Preserve the rendered rule bytes while removing only that YAML indentation.
awk '/^  groups:$/ { found = 1 } found { sub(/^  /, ""); print } END { if (!found) exit 1 }' \
  "$scratch/rendered.yaml" > "$scratch/probectl-runops.rules.yaml"

docker run --rm --network none --entrypoint /bin/promtool \
  -v "$scratch/probectl-runops.rules.yaml:/tmp/probectl-runops.rules.yaml:ro" \
  -v "$root/deploy/helm/probectl/tests/prometheusrule-runops.promtool.yaml:/tmp/probectl-runops.test.yaml:ro" \
  prom/prometheus:v3.1.0@sha256:6559acbd5d770b15bb3c954629ce190ac3cbbdb2b7f1c30f0385c4e05104e218 \
  test rules /tmp/probectl-runops.test.yaml

helm template agent "$root/deploy/helm/probectl-agent" \
  --set tenantID=t --set agentID=a --set 'bus.brokers={kafka:9093}' \
  --set-string image.tag=0.4.0@sha256:0000000000000000000000000000000000000000000000000000000000000000 \
  --set metrics.enabled=true --set metrics.tls.existingSecret=agent-metrics-tls \
  --set metrics.prometheusRule.enabled=true \
  --show-only templates/prometheusrule.yaml > "$scratch/agent-rendered.yaml"
awk '/^  groups:$/ { found = 1 } found { sub(/^  /, ""); print } END { if (!found) exit 1 }' \
  "$scratch/agent-rendered.yaml" > "$scratch/probectl-agent.rules.yaml"

docker run --rm --network none --entrypoint /bin/promtool \
  -v "$scratch/probectl-agent.rules.yaml:/tmp/probectl-agent.rules.yaml:ro" \
  -v "$root/deploy/helm/probectl-agent/tests/prometheusrule.promtool.yaml:/tmp/probectl-agent.test.yaml:ro" \
  prom/prometheus:v3.1.0@sha256:6559acbd5d770b15bb3c954629ce190ac3cbbdb2b7f1c30f0385c4e05104e218 \
  test rules /tmp/probectl-agent.test.yaml
