#!/usr/bin/env bash
# Helm hardening gate (S35, F29): render the chart and assert the secure-by-default
# invariants hold. This is a security surface — a regression here (a dropped
# securityContext, a re-introduced default credential, a missing NetworkPolicy in
# the large profile) must fail CI. Requires `helm` on PATH.
set -euo pipefail

CHART="${CHART:-deploy/helm/probectl}"
AGENT_CHART="${AGENT_CHART:-deploy/helm/probectl-agent}"
CI_WORKFLOW=".github/workflows/ci.yml"
ANSIBLE_AGENT_TASKS="deploy/ansible/roles/probectl_agents/tasks/main.yml"
ANSIBLE_AGENT_DEFAULTS="deploy/ansible/roles/probectl_agents/defaults/main.yml"
# A throwaway base64 32-byte key just to let rendering proceed.
KEY="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
# A throwaway hex 32-byte key for keyed session-token hashing.
SESSION_KEY="000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
# Throwaway name only: Helm checks that an operator-owned TLS Secret is named;
# Kubernetes resolves the actual Secret at install time.
CONTROL_TLS_SECRET="probectl-control-tls"
# Throwaway ingress-nginx proxy-ssl trust contract. The real Secret is
# operator-managed and contains tls.crt, tls.key, and ca.crt; the expected name
# must match the serving certificate.
BACKEND_TLS_SECRET="probectl-backend-ca"
BACKEND_TLS_SERVER_NAME="probectl-control.probectl.svc"
# Throwaway immutable digest for render-only tests.
CONTROL_IMAGE_DIGEST="sha256:0000000000000000000000000000000000000000000000000000000000000000"
# Throwaway names for operator-created shared runtime state. Kubernetes resolves
# the actual Secret/PVC at install time; render tests assert the references.
RUNTIME_SECRET="probectl-provider-runtime"
OBJECTSTORE_CLAIM="probectl-provider-objects-rwx"
OBJECTSTORE_MOUNT="/var/lib/probectl/objects"
# DPR-116: WORM segments have their own object-lock claim, independent of the
# tenant artifact store (which may be S3).
WORM_MOUNT="/var/lib/probectl/audit-worm"
WORM_CLAIM="probectl-audit-worm"

fail() {
  echo "helm hardening gate: FAIL — $*" >&2
  exit 1
}

render() {
  helm template probectl "$CHART" \
    -f test/fixtures/helm-control-egress.yaml \
    --set ingress.host=h.example.com \
    --set ingress.tlsSecretName=probectl-tls --set 'control.trustedProxies={10.244.0.0/16}' \
    --set ingress.backendTLS.trustSecret="$BACKEND_TLS_SECRET" \
    --set ingress.backendTLS.serverName="$BACKEND_TLS_SERVER_NAME" \
    --set control.tls.existingSecret="$CONTROL_TLS_SECRET" \
    --set image.digest="$CONTROL_IMAGE_DIGEST" \
    --set secrets.existingSecret="$RUNTIME_SECRET" \
    --set database.url="postgres://probectl:s3cret-not-default@db:5432/probectl?sslmode=require" \
    --set objectStore.enabled=true \
    --set-string objectStore.mountPath="$OBJECTSTORE_MOUNT" \
    --set-string objectStore.existingClaim="$OBJECTSTORE_CLAIM" \
    --set audit.worm.enabled=true \
    --set-string audit.worm.mountPath="$WORM_MOUNT" \
    --set-string audit.worm.existingClaim="$WORM_CLAIM" \
    --set-string control.extraEnv.PROBECTL_SIEM_ENABLED="true" \
    --set-string control.extraEnv.PROBECTL_SIEM_ENDPOINT="https://siem.example/ingest" \
    "$@"
}

# PLAT-02: a multi-replica deployment is read-coherent only on SHARED durable
# backends, so the chart refuses replicaCount>1 unless the bus, the TSDB and
# every telemetry store are durable and point at real endpoints. These flags
# supply exactly that, so the HA reference profiles (medium/large/multitenant)
# render a COMPLETE, coherent deployment. (A store-URL flag given later on a
# render line overrides its entry here — the WIRE-001 negative tests rely on
# that to still exercise their plaintext rejection.)
HA_DURABLE=(
  --set-string control.extraEnv.PROBECTL_BUS_MODE=kafka
  --set-string control.extraEnv.PROBECTL_BUS_BROKERS=kafka.probectl.svc:9093
  --set-string control.extraEnv.PROBECTL_BUS_TLS_ENABLED=true
  --set-string control.extraEnv.PROBECTL_TSDB_MODE=prometheus
  --set-string control.extraEnv.PROBECTL_TSDB_URL=https://prometheus.probectl.svc:9090
  --set-string control.extraEnv.PROBECTL_PATHSTORE_MODE=clickhouse
  --set-string control.extraEnv.PROBECTL_PATHSTORE_URL=https://clickhouse.probectl.svc:8443
  --set-string control.extraEnv.PROBECTL_FLOWSTORE_MODE=clickhouse
  --set-string control.extraEnv.PROBECTL_FLOWSTORE_URL=https://clickhouse.probectl.svc:8443
  --set-string control.extraEnv.PROBECTL_OTELSTORE_MODE=clickhouse
  --set-string control.extraEnv.PROBECTL_OTELSTORE_URL=https://clickhouse.probectl.svc:8443
  --set-string control.extraEnv.PROBECTL_EBPFSTORE_MODE=clickhouse
  --set-string control.extraEnv.PROBECTL_EBPFSTORE_URL=https://clickhouse.probectl.svc:8443
  --set-string control.extraEnv.PROBECTL_ENDPOINTSTORE_MODE=clickhouse
  --set-string control.extraEnv.PROBECTL_ENDPOINTSTORE_URL=https://clickhouse.probectl.svc:8443
)

render_agent() {
  helm template probectl-agent "$AGENT_CHART" "$@" \
    --set-string tenantID=t-hardening \
    --set-string agentID=a-hardening \
    --set-string image.tag="0.0.0@sha256:0000000000000000000000000000000000000000000000000000000000000000" \
    --set-json 'bus.brokers=["kafka.probectl.svc:9093"]'
}

need() { grep -q -- "$1" <<<"$2" || fail "$3"; }
need_fixed() { grep -Fq -- "$1" <<<"$2" || fail "$3"; }
need_file() { grep -q -- "$1" "$2" || fail "$3"; }

need_digest_pinned_control_images() {
  local label="$1"
  local body="$2"
  local minimum="$3"
  local refs count

  refs="$(grep -E '^[[:space:]]*image: ghcr.io/ctlplne/probectl-control' <<<"$body" || true)"
  count="$(grep -c . <<<"$refs" || true)"
  [ "$count" -ge "$minimum" ] \
    || fail "$label rendered $count primary control image references; expected at least $minimum"
  if grep -vF "@$CONTROL_IMAGE_DIGEST" <<<"$refs" >/dev/null; then
    fail "$label rendered a non-digest primary control image (SUPPLY-deb3c967)"
  fi
}

control_stager_blocks() {
  awk '
    function leading_spaces(line, trimmed) {
      trimmed = line
      sub(/^ */, "", trimmed)
      return length(line) - length(trimmed)
    }
    {
      trimmed = $0
      sub(/^[[:space:]]*/, "", trimmed)
      if (capturing && trimmed != "" && trimmed !~ /^#/ && leading_spaces($0) <= base_indent) {
        capturing = 0
      }
      if (!capturing && trimmed == "- name: stage-probectl") {
        capturing = 1
        base_indent = leading_spaces($0)
      }
      if (capturing) {
        print
      }
    }
  '
}

need_shellless_control_stagers() {
  local label="$1"
  local body="$2"
  local expected="$3"
  local blocks stage_count command_count args_count

  blocks="$(control_stager_blocks <<<"$body")"
  stage_count="$(grep -F -c -- '- name: stage-probectl' <<<"$blocks" || true)"
  command_count="$(grep -F -c -- 'command: ["/usr/local/bin/app"]' <<<"$blocks" || true)"
  args_count="$(grep -F -c -- 'args: ["stage-binary", ' <<<"$blocks" || true)"
  [ "$stage_count" -eq "$expected" ] \
    || fail "$label rendered $stage_count stage-probectl init containers; expected $expected"
  [ "$command_count" -eq "$expected" ] \
    || fail "$label stage-probectl containers must directly execute /usr/local/bin/app"
  [ "$args_count" -eq "$expected" ] \
    || fail "$label stage-probectl containers must use the app-native stage-binary helper"
  if grep -Fq '/bin/sh' <<<"$blocks"; then
    fail "$label stage-probectl invokes /bin/sh from the shell-free distroless control image (CONFIG-03870cbe)"
  fi
}

# OPS-005: the Ansible role's final health proof must not regress to local
# systemd-only liveness. It must fail closed unless the operator supplies the
# tenant-scoped control-plane API endpoint, an agent.read token, and the expected
# agent id, then query /v1/agents/{id} for id/version/status/last_seen_at.
need_file "probectl_verify_registry_heartbeat: true" "$ANSIBLE_AGENT_DEFAULTS" "Ansible registry heartbeat verification is not default-on (OPS-005)"
need_file "probectl_control_api_url" "$ANSIBLE_AGENT_DEFAULTS" "Ansible role has no control-plane API URL variable (OPS-005)"
need_file "probectl_control_api_token" "$ANSIBLE_AGENT_DEFAULTS" "Ansible role has no control-plane API token variable (OPS-005)"
need_file "probectl_registry_agent_id" "$ANSIBLE_AGENT_DEFAULTS" "Ansible role has no expected registry agent id variable (OPS-005)"
need_file "probectl_control_api_url" "$ANSIBLE_AGENT_TASKS" "Ansible role does not require the control-plane API URL (OPS-005)"
need_file "probectl_control_api_token" "$ANSIBLE_AGENT_TASKS" "Ansible role does not require the control-plane API token (OPS-005)"
need_file "probectl_registry_agent_id" "$ANSIBLE_AGENT_TASKS" "Ansible role does not require the expected agent id (OPS-005)"
need_file "ansible.builtin.uri" "$ANSIBLE_AGENT_TASKS" "Ansible role does not query the control-plane registry (OPS-005)"
need_file "/v1/agents/{{ probectl_registry_agent_id }}" "$ANSIBLE_AGENT_TASKS" "Ansible role does not query the expected agent registry row (OPS-005)"
need_file "agent_version" "$ANSIBLE_AGENT_TASKS" "Ansible registry verification does not check agent_version (OPS-005)"
need_file "last_seen_at" "$ANSIBLE_AGENT_TASKS" "Ansible registry verification does not check heartbeat last_seen_at (OPS-005)"
need_file "no_log: true" "$ANSIBLE_AGENT_TASKS" "Ansible registry verification could log the bearer token (OPS-005)"
local_line="$(grep -n 'Verify local agent service liveness' "$ANSIBLE_AGENT_TASKS" | head -n1 | cut -d: -f1 || true)"
registry_line="$(grep -n 'Read the tenant-scoped agent registry heartbeat' "$ANSIBLE_AGENT_TASKS" | head -n1 | cut -d: -f1 || true)"
if [[ -z "$local_line" || -z "$registry_line" || "$registry_line" -le "$local_line" ]]; then
  fail "Ansible registry heartbeat proof must run after the local liveness precheck (OPS-005)"
fi

# DPR-006: a licensed (Enterprise/MSP) install has a first-class chart path —
# the offline-signed file arrives from an operator-created Secret, mounted
# read-only, and PROBECTL_LICENSE_FILE points at it. Community renders no
# license plumbing at all, and extraEnv cannot smuggle a different path in.
licensed="$(render --set license.existingSecret=probectl-license)"
need_fixed 'name: PROBECTL_LICENSE_FILE' "$licensed" "licensed render must set PROBECTL_LICENSE_FILE (DPR-006)"
need_fixed 'value: "/etc/probectl/license/license.json"' "$licensed" "licensed render must point PROBECTL_LICENSE_FILE at the mounted Secret key (DPR-006)"
need_fixed 'secretName: "probectl-license"' "$licensed" "licensed render must mount the operator-created license Secret (DPR-006)"
license_mount="$(grep -A2 -F -- '- name: license' <<<"$licensed" | grep -F 'mountPath: "/etc/probectl/license"' || true)"
[ -n "$license_mount" ] || fail "licensed render must mount the license Secret at /etc/probectl/license (DPR-006)"
grep -A3 -F -- '- name: license' <<<"$licensed" | grep -Fq 'readOnly: true' \
  || fail "the license mount must be read-only (DPR-006)"
community="$(render)"
if grep -Fq 'PROBECTL_LICENSE_FILE' <<<"$community"; then
  fail "Community render must carry no license plumbing (DPR-006)"
fi
if render --set-string control.extraEnv.PROBECTL_LICENSE_FILE=/tmp/x >/dev/null 2>&1; then
  fail "control.extraEnv.PROBECTL_LICENSE_FILE must be rejected as reserved (DPR-006)"
fi

# OPS-003: kubeconform must render the same fail-closed chart shape the hardening
# gate renders. The chart requires envelope, session-HMAC, and database DSN
# values; CI cannot omit two of them and still claim Kubernetes manifest proof.
need_file "PROBECTL_HELM_TEST_ENVELOPE_KEY" "$CI_WORKFLOW" "CI kubeconform render must set the dummy envelope key (OPS-003)"
need_file "PROBECTL_HELM_TEST_SESSION_HMAC_KEY" "$CI_WORKFLOW" "CI kubeconform render must set the dummy session-HMAC key (OPS-003)"
need_file "PROBECTL_HELM_TEST_DATABASE_URL" "$CI_WORKFLOW" "CI kubeconform render must set the dummy database URL (OPS-003)"
need_file "PROBECTL_HELM_TEST_IMAGE_DIGEST" "$CI_WORKFLOW" "CI kubeconform render must set the immutable control image digest (SUPPLY-deb3c967)"
need_file "control.tls.existingSecret" "$CI_WORKFLOW" "CI kubeconform render must name the required control-listener TLS Secret (CONFIG-aa08042e)"
need_file "ingress.backendTLS.trustSecret" "$CI_WORKFLOW" "CI kubeconform render must name the backend CA Secret (CRYPTO-bced5da5)"
need_file "ingress.backendTLS.serverName" "$CI_WORKFLOW" "CI kubeconform render must name the expected backend certificate identity (CRYPTO-bced5da5)"
need_file "image.digest" "$CI_WORKFLOW" "CI kubeconform render must pass image.digest to Helm (SUPPLY-deb3c967)"
need_file "secrets.sessionHMACKey" "$CI_WORKFLOW" "CI kubeconform render must pass secrets.sessionHMACKey to helm template (OPS-003)"
need_file "database.url" "$CI_WORKFLOW" "CI kubeconform render must pass database.url to helm template (OPS-003)"

# CONFIG-dc29d726: the annotation alone does not make verified backend TLS
# deployable. Keep every operator surface aligned with ingress-nginx's complete
# proxy-ssl-secret data contract, and retain one copy/pasteable creation example.
for contract_file in \
  deploy/helm/README.md \
  deploy/helm/probectl/values.yaml \
  deploy/gitops/argocd/application.yaml \
  deploy/gitops/flux/helmrelease.yaml \
  deploy/terraform/modules/probectl/variables.tf \
  deploy/terraform/README.md \
  docs/iac-gitops.md
do
  need_file "tls\\.crt.*tls\\.key.*ca\\.crt" "$contract_file" \
    "$contract_file omits the complete ingress-nginx proxy-ssl Secret contract (CONFIG-dc29d726)"
done
need_file "--from-file=tls.crt=ingress-client.crt" deploy/helm/README.md \
  "Helm README lacks the backend proxy-ssl client certificate creation step (CONFIG-dc29d726)"
need_file "--from-file=tls.key=ingress-client.key" deploy/helm/README.md \
  "Helm README lacks the backend proxy-ssl client key creation step (CONFIG-dc29d726)"
need_file "--from-file=ca.crt=control-listener-ca.crt" deploy/helm/README.md \
  "Helm README lacks the backend proxy-ssl CA creation step (CONFIG-dc29d726)"

bash scripts/check_clickhouse_restore_contract.sh

# W1: the optional analyzer must remain listener-free, tenant-configured,
# immutable-image pinned, and default-deny on ingress/egress. Exercise the
# disabled-by-default branch AND the enabled render so this component cannot
# silently rot behind a values flag.
if render --set bgpAnalyzer.enabled=true \
  --set bgpAnalyzer.configSecret=bgp-config \
  --set bgpAnalyzer.source=mrt \
  --set bgpAnalyzer.sourceFile=/fixtures/routes.mrt \
  --set bgpAnalyzer.image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 \
  --set-string bgpAnalyzer.extraEnv.PROBECTL_BUS_BROKERS=kafka.probectl.svc:9093 \
  >/dev/null 2>&1; then
  fail "BGP analyzer rendered without an explicit egress allow-list (W1)"
fi
analyzer_render="$(render \
  --set bgpAnalyzer.enabled=true \
  --set bgpAnalyzer.configSecret=bgp-config \
  --set bgpAnalyzer.source=mrt \
  --set bgpAnalyzer.sourceFile=/fixtures/routes.mrt \
  --set bgpAnalyzer.image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 \
  --set-string bgpAnalyzer.extraEnv.PROBECTL_BUS_BROKERS=kafka.probectl.svc:9093 \
  --set-json 'bgpAnalyzer.networkPolicy.egressTo=[{"to":[{"ipBlock":{"cidr":"10.0.0.0/8"}}],"ports":[{"protocol":"TCP","port":9093}]}]')"
need_fixed "name: probectl-bgp-analyzer" "$analyzer_render" "BGP analyzer Deployment/NetworkPolicy did not render (W1)"
need_fixed "ghcr.io/ctlplne/probectl-bgp-analyzer@sha256:0000000000000000000000000000000000000000000000000000000000000000" "$analyzer_render" "BGP analyzer image is not digest-pinned (W1)"
need_fixed "automountServiceAccountToken: false" "$analyzer_render" "BGP analyzer received a Kubernetes API token (W1)"
need_fixed "PROBECTL_BGP_ANALYZER_CONFIG" "$analyzer_render" "BGP analyzer has no tenant config binding (W1)"
need_fixed "ingress: []" "$analyzer_render" "BGP analyzer NetworkPolicy admits inbound traffic despite having no listener (W1)"
# DPR-059: a finite artifact (mrt/replay) runs once as a Job; only the live
# stream is a Deployment that Kubernetes keeps running.
need_fixed "kind: Job"               "$analyzer_render" "BGP analyzer with an MRT artifact did not render as a Job (DPR-059)"
need_fixed "restartPolicy: Never"    "$analyzer_render" "BGP analyzer Job pod may be restarted and would re-publish the artifact (DPR-059)"
grep -q "kind: Deployment" <<<"$(awk '/bgp-analyzer/' <<<"$analyzer_render")" && fail "BGP analyzer with an MRT artifact also rendered a Deployment (DPR-059)"
analyzer_live="$(render \
  --set bgpAnalyzer.enabled=true \
  --set bgpAnalyzer.configSecret=bgp-config \
  --set bgpAnalyzer.source=ris-live \
  --set bgpAnalyzer.image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 \
  --set-string bgpAnalyzer.extraEnv.PROBECTL_BUS_BROKERS=kafka.probectl.svc:9093 \
  --set-json 'bgpAnalyzer.networkPolicy.egressTo=[{"to":[{"ipBlock":{"cidr":"10.0.0.0/8"}}],"ports":[{"protocol":"TCP","port":9093}]}]')"
need_fixed "name: probectl-bgp-analyzer" "$analyzer_live" "BGP analyzer live Deployment did not render (DPR-059)"
grep -q "kind: Job" <<<"$analyzer_live" && fail "BGP analyzer live stream rendered as a one-shot Job (DPR-059)"

# W2: the rendered-browser agent is a listener-free, tenant-bound DaemonSet.
# Exercise the enabled branch and require explicit egress rather than letting a
# Chromium workload inherit the control plane's allow-all fallback.
if render --set browserAgent.enabled=true \
  --set browserAgent.configSecret=browser-agent-config \
  --set browserAgent.image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 \
  >/dev/null 2>&1; then
  fail "browser agent rendered without an explicit egress allow-list (W2)"
fi
browser_render="$(render \
  --set browserAgent.enabled=true \
  --set browserAgent.configSecret=browser-agent-config \
  --set browserAgent.image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 \
  --set-json 'browserAgent.networkPolicy.egressTo=[{"to":[{"ipBlock":{"cidr":"203.0.113.0/24"}}],"ports":[{"protocol":"TCP","port":443}]}]')"
need_fixed "kind: DaemonSet" "$browser_render" "browser agent DaemonSet did not render (W2)"
need_fixed "name: probectl-browser-agent" "$browser_render" "browser agent workload/NetworkPolicy is missing (W2)"
need_fixed "ghcr.io/ctlplne/probectl-browser-agent@sha256:0000000000000000000000000000000000000000000000000000000000000000" "$browser_render" "browser agent image is not digest-pinned (W2)"
need_fixed "automountServiceAccountToken: false" "$browser_render" "browser agent received a Kubernetes API token (W2)"
need_fixed "readOnlyRootFilesystem: true" "$browser_render" "browser agent root filesystem is writable (W2)"
need_fixed "PROBECTL_AGENT_BROWSER_WORKER_PATH" "$browser_render" "browser agent is not pinned to the packaged worker (W2)"
need_fixed "ingress: []" "$browser_render" "browser agent NetworkPolicy admits inbound traffic (W2)"
# DPR-174: the browser agent's SVID has to be rotatable, and rotation is an HTTP
# call to the control plane's API port. Both ends of that hop are the chart's, so
# both are asserted: the agent may egress to it, and the control plane admits it.
need_fixed "app.kubernetes.io/component: browser-agent" "$browser_render" "control NetworkPolicy does not admit this release's own browser agent to the enrollment/rotation endpoint (DPR-174)"
browser_np="$(awk '/-browser-agent$/,/^---/' <<<"$browser_render")"
need "port: 8080" "$browser_np" "browser agent NetworkPolicy has no egress to the control API port, so its identity cannot be rotated (DPR-174)"

# EBPF-001: every shipped eBPF config generator must include the schema version
# accepted by the strict agent loader. The agent should keep failing closed on
# missing/unknown config, while Helm/install/e2e never generate an old headerless
# file that dies before startup.
agent_base="$(render_agent)"
agent_config="$(awk '/ebpf-agent.yaml: \|/,/^---/' <<<"$agent_base")"
need_fixed "apiVersion: probectl.io/ebpf-agent/v1" "$agent_config" "probectl-agent Helm ConfigMap omitted eBPF apiVersion (EBPF-001)"
need_file "apiVersion: probectl.io/ebpf-agent/v1" "deploy/agent/install.sh" "install.sh generated eBPF config omitted apiVersion (EBPF-001)"
need_file "apiVersion: probectl.io/ebpf-agent/v1" "test/e2e/e2e_test.go" "e2e fixture generated eBPF config omitted apiVersion (EBPF-001)"

# AUTHZ-04: behind the shipped ingress every client arrives as the ingress pod
#    IP, so the per-IP auth throttle must key on the forwarded client — which
#    needs control.trustedProxies. Rendering with ingress enabled (the default)
#    and NO trustedProxies must FAIL closed, with every other required input
#    supplied so the ONLY missing piece is the trusted-proxy declaration.
if helm template probectl "$CHART" \
  -f test/fixtures/helm-control-egress.yaml \
  --set ingress.host=h.example.com --set ingress.tlsSecretName=probectl-tls \
  --set ingress.backendTLS.trustSecret="$BACKEND_TLS_SECRET" \
  --set ingress.backendTLS.serverName="$BACKEND_TLS_SERVER_NAME" \
  --set control.tls.existingSecret="$CONTROL_TLS_SECRET" \
  --set image.digest="$CONTROL_IMAGE_DIGEST" \
  --set secrets.envelopeKey="$KEY" \
  --set secrets.sessionHMACKey="$SESSION_KEY" \
  --set database.url="postgres://probectl:s3cret-not-default@db:5432/probectl?sslmode=require" >/dev/null 2>&1; then
  fail "chart rendered behind an ingress with no control.trustedProxies — the auth throttle would key every user on the ingress IP (AUTHZ-04)"
fi
# ...and with trustedProxies declared it renders and binds PROBECTL_TRUSTED_PROXIES
#    (a ConfigMap data entry the control plane reads at startup).
authz04_render="$(render --set 'control.trustedProxies={10.244.0.0/16}')"
need_fixed 'PROBECTL_TRUSTED_PROXIES: "10.244.0.0/16"' "$authz04_render" "trustedProxies render must bind PROBECTL_TRUSTED_PROXIES to the declared proxy CIDR (AUTHZ-04)"
# DPR-1350: the way in through a Gateway keeps the same promises as the ingress: HTTPS only, a backend whose
#    certificate is checked, and the real address of the client.
behind_gateway() { render --set ingress.enabled=false --set gateway.enabled=true --set gateway.name=public --set gateway.namespace=gateways \
  --set gateway.listener=https --set gateway.httpListener=http --set gateway.host=h.example.com --set gateway.backendTLS.caConfigMap=control-ca \
  --set gateway.backendTLS.serverName=control.example.com "$@"; }
gateway_render="$(behind_gateway)"
need_fixed 'kind: BackendTLSPolicy' "$gateway_render" "a Gateway in front must check the certificate of the control plane (DPR-1350)"
need_fixed 'hostname: "control.example.com"' "$gateway_render" "the policy of the Gateway must name whom it expects (DPR-1350)"
need_fixed 'requestRedirect: { scheme: https, statusCode: 301 }' "$gateway_render" "plain HTTP at a Gateway must be sent on to HTTPS (DPR-1350)"
need_fixed 'sectionName: "https"' "$gateway_render" "the route must be bound to the HTTPS listener (DPR-1350)"
! grep -q '^kind: Ingress$' <<<"$gateway_render" || fail "a Gateway and an Ingress were rendered together (DPR-1350)"
for refused in "gateway.listener=" "gateway.listener=http" "gateway.backendTLS.serverName=" "gateway.backendTLS.caConfigMap=" "gateway.name=" "ingress.enabled=true" "control.trustedProxies=null"; do
  if behind_gateway --set "$refused" >/dev/null 2>&1; then fail "the chart rendered behind a Gateway with $refused (DPR-1350)"; fi
done
# ...and disabling the ingress lifts the requirement (operator fronts it themselves).
if ! helm template probectl "$CHART" --set ingress.enabled=false \
  -f test/fixtures/helm-control-egress.yaml \
  --set control.tls.existingSecret="$CONTROL_TLS_SECRET" \
  --set image.digest="$CONTROL_IMAGE_DIGEST" \
  --set secrets.envelopeKey="$KEY" \
  --set secrets.sessionHMACKey="$SESSION_KEY" \
  --set database.url="postgres://probectl:s3cret-not-default@db:5432/probectl?sslmode=require" >/dev/null 2>&1; then
  fail "chart with ingress.enabled=false and no trustedProxies must still render (AUTHZ-04)"
fi

# 1. No default credentials: rendering without required secret material (and no
#    existingSecret) must FAIL closed.
if helm template probectl "$CHART" \
  -f test/fixtures/helm-control-egress.yaml \
  --set ingress.host=h.example.com --set ingress.tlsSecretName=probectl-tls --set 'control.trustedProxies={10.244.0.0/16}' \
  --set ingress.backendTLS.trustSecret="$BACKEND_TLS_SECRET" \
  --set ingress.backendTLS.serverName="$BACKEND_TLS_SERVER_NAME" \
  --set control.tls.existingSecret="$CONTROL_TLS_SECRET" \
  --set image.digest="$CONTROL_IMAGE_DIGEST" >/dev/null 2>&1; then
  fail "chart rendered with no secrets.envelopeKey — that would be a default credential"
fi

# 1a. CONFIG-aa08042e: the pod listener is HTTPS by default and its certificate
#     is operator-owned. A complete application configuration without the
#     serving-certificate Secret must fail during rendering, before any pod can
#     start or expose a plaintext fallback.
if helm template probectl "$CHART" \
  -f test/fixtures/helm-control-egress.yaml \
  --set ingress.host=h.example.com --set ingress.tlsSecretName=probectl-tls --set 'control.trustedProxies={10.244.0.0/16}' \
  --set ingress.backendTLS.trustSecret="$BACKEND_TLS_SECRET" \
  --set ingress.backendTLS.serverName="$BACKEND_TLS_SERVER_NAME" \
  --set image.digest="$CONTROL_IMAGE_DIGEST" \
  --set secrets.envelopeKey="$KEY" \
  --set secrets.sessionHMACKey="$SESSION_KEY" \
  --set database.url="postgres://probectl:s3cret-not-default@db:5432/probectl?sslmode=require" >/dev/null 2>&1; then
  fail "chart rendered without control.tls.existingSecret (CONFIG-aa08042e)"
fi

# 1b. OPS-001: no default DATABASE credential. Rendering with NO database.url must
#     fail closed, and rendering WITH the shipped dev credential (probectl:probectl)
#     must fail too — an operator who forgets to override must never materialize a
#     known password into a Kubernetes Secret.
if helm template probectl "$CHART" \
  -f test/fixtures/helm-control-egress.yaml \
  --set ingress.host=h.example.com --set ingress.tlsSecretName=probectl-tls --set 'control.trustedProxies={10.244.0.0/16}' \
  --set ingress.backendTLS.trustSecret="$BACKEND_TLS_SECRET" \
  --set ingress.backendTLS.serverName="$BACKEND_TLS_SERVER_NAME" \
  --set control.tls.existingSecret="$CONTROL_TLS_SECRET" \
  --set image.digest="$CONTROL_IMAGE_DIGEST" \
  --set secrets.envelopeKey="$KEY" >/dev/null 2>&1; then
  fail "chart rendered with no database.url — that would be a blank/default DB credential (OPS-001)"
fi
if helm template probectl "$CHART" \
  -f test/fixtures/helm-control-egress.yaml \
  --set ingress.host=h.example.com --set ingress.tlsSecretName=probectl-tls --set 'control.trustedProxies={10.244.0.0/16}' \
  --set ingress.backendTLS.trustSecret="$BACKEND_TLS_SECRET" \
  --set ingress.backendTLS.serverName="$BACKEND_TLS_SERVER_NAME" \
  --set control.tls.existingSecret="$CONTROL_TLS_SECRET" \
  --set image.digest="$CONTROL_IMAGE_DIGEST" \
  --set secrets.envelopeKey="$KEY" \
  --set database.url="postgres://probectl:s3cret-not-default@db:5432/probectl?sslmode=require" >/dev/null 2>&1; then
  fail "chart rendered with no secrets.sessionHMACKey — production sessions would lose keyed hashing (KEYS-002/OPS-006)"
fi
if helm template probectl "$CHART" \
  -f test/fixtures/helm-control-egress.yaml \
  --set ingress.host=h.example.com --set ingress.tlsSecretName=probectl-tls --set 'control.trustedProxies={10.244.0.0/16}' \
  --set ingress.backendTLS.trustSecret="$BACKEND_TLS_SECRET" \
  --set ingress.backendTLS.serverName="$BACKEND_TLS_SERVER_NAME" \
  --set control.tls.existingSecret="$CONTROL_TLS_SECRET" \
  --set image.digest="$CONTROL_IMAGE_DIGEST" \
  --set secrets.envelopeKey="$KEY" \
  --set secrets.sessionHMACKey="not-a-32-byte-hex-key" \
  --set database.url="postgres://probectl:s3cret-not-default@db:5432/probectl?sslmode=require" >/dev/null 2>&1; then
  fail "chart rendered an invalid secrets.sessionHMACKey (KEYS-002/OPS-006)"
fi
if helm template probectl "$CHART" \
  -f test/fixtures/helm-control-egress.yaml \
  --set ingress.host=h.example.com --set ingress.tlsSecretName=probectl-tls --set 'control.trustedProxies={10.244.0.0/16}' \
  --set ingress.backendTLS.trustSecret="$BACKEND_TLS_SECRET" \
  --set ingress.backendTLS.serverName="$BACKEND_TLS_SERVER_NAME" \
  --set control.tls.existingSecret="$CONTROL_TLS_SECRET" \
  --set image.digest="$CONTROL_IMAGE_DIGEST" \
  --set secrets.envelopeKey="$KEY" \
  --set secrets.sessionHMACKey="$SESSION_KEY" \
  --set database.url="postgres://probectl:probectl@db:5432/probectl?sslmode=require" >/dev/null 2>&1; then
  fail "chart rendered with the dev credential probectl:probectl (OPS-001)"
fi
# The rendered manifests must never carry the dev credential.
if grep -q "probectl:probectl@" <<<"$(render)"; then
  fail "rendered manifests contain the dev credential probectl:probectl (OPS-001)"
fi
# 1c. Static: no values file may SHIP the dev credential as a default — a render
#     override can't paper over a committed default, so catch it in source.
if grep -rnE 'probectl:probectl@' "$CHART"/values*.yaml 2>/dev/null; then
  fail "a values file ships the dev credential probectl:probectl as a default (OPS-001)"
fi

# 2. Default profile: the hardened pod posture + HTTPS-by-default.
base="$(render)"
need "runAsNonRoot: true"              "$base" "missing runAsNonRoot"
need "readOnlyRootFilesystem: true"    "$base" "root filesystem not read-only"
need "allowPrivilegeEscalation: false" "$base" "privilege escalation not disabled"
need "runAsUser: 65532"                "$base" "non-root uid not pinned"
need "drop:"                           "$base" "capabilities not dropped"
need "automountServiceAccountToken: false" "$base" "service-account token automount not disabled"
need "path: /readyz"                   "$base" "missing /readyz readiness probe (S34 drain)"
need "path: /healthz"                  "$base" "missing /healthz liveness probe"
# CONFIG-aa08042e: the default Service, container, probes, ingress backend, and
# application config must all describe one HTTPS listener. This is intentionally
# repeated here rather than inferred from a single values flag.
base_svc="$(awk '/kind: Service$/,/^---/' <<<"$base")"
base_dep="$(awk '/kind: Deployment$/,/^---/' <<<"$base")"
base_cm="$(awk '/kind: ConfigMap$/,/^---/' <<<"$base")"
base_ing="$(awk '/kind: Ingress$/,/^---/' <<<"$base")"
need "name: https" "$base_svc" "default Service does not expose a named https port (CONFIG-aa08042e)"
need "targetPort: https" "$base_svc" "default Service does not target the https listener (CONFIG-aa08042e)"
need "name: https" "$base_dep" "default Deployment has no named https listener (CONFIG-aa08042e)"
need "scheme: HTTPS" "$base_dep" "default health probes are not HTTPS (CONFIG-aa08042e)"
need_fixed 'PROBECTL_ALLOW_PLAINTEXT_HTTP: "false"' "$base_cm" "default ConfigMap permits plaintext HTTP (CONFIG-aa08042e)"
need "PROBECTL_TLS_CERT_FILE" "$base_cm" "default ConfigMap lacks the TLS certificate path (CONFIG-aa08042e)"
need "PROBECTL_TLS_KEY_FILE" "$base_cm" "default ConfigMap lacks the TLS key path (CONFIG-aa08042e)"
need_fixed "secretName: \"$CONTROL_TLS_SECRET\"" "$base_dep" "default Deployment does not mount the required TLS Secret (CONFIG-aa08042e)"
need_fixed 'nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"' "$base_ing" "default ingress backend is not HTTPS (CONFIG-aa08042e)"
need_fixed 'nginx.ingress.kubernetes.io/proxy-ssl-verify: "on"' "$base_ing" "default ingress does not verify the backend certificate (CRYPTO-bced5da5)"
need_fixed "nginx.ingress.kubernetes.io/proxy-ssl-secret: \"default/$BACKEND_TLS_SECRET\"" "$base_ing" "default ingress does not use the backend CA Secret (CRYPTO-bced5da5)"
need_fixed 'nginx.ingress.kubernetes.io/proxy-ssl-server-name: "on"' "$base_ing" "default ingress does not send SNI to the verified backend (CRYPTO-bced5da5)"
need_fixed "nginx.ingress.kubernetes.io/proxy-ssl-name: \"$BACKEND_TLS_SERVER_NAME\"" "$base_ing" "default ingress does not verify the expected backend name (CRYPTO-bced5da5)"
need "name: https" "$base_ing" "default ingress does not route to the https Service port (CONFIG-aa08042e)"

# F54: customer hostnames retain their own public TLS certificates while
# sharing the same verified probectl backend and the original Host header.
customer_hosts='[{"host":"north.example.com","tlsSecretName":"north-tls"},{"host":"south.example.com","tlsSecretName":"south-tls"}]'
customer_ingress="$(render --show-only templates/ingress.yaml --set-json "ingress.additionalHosts=$customer_hosts")"
for binding in 'north.example.com north-tls' 'south.example.com south-tls' 'h.example.com probectl-tls'; do
  read -r host secret <<<"$binding"
  need_fixed "- host: \"$host\"" "$customer_ingress" "customer ingress omitted the route for $host (F54)"
  need_fixed "secretName: \"$secret\"" "$(grep -A1 -F -- "- \"$host\"" <<<"$customer_ingress" || true)" \
    "customer ingress did not bind $host to its configured TLS Secret (F54)"
done
need_fixed 'nginx.ingress.kubernetes.io/force-ssl-redirect: "true"' "$customer_ingress" "customer ingress lost its HTTPS redirect (F54)"
need_fixed 'nginx.ingress.kubernetes.io/proxy-ssl-verify: "on"' "$customer_ingress" "customer ingress lost backend TLS verification (F54)"
if [[ $(grep -cE '^ +name: https$' <<<"$customer_ingress") -ne 3 ]]; then
  fail "the shared console and both customer routes must use the HTTPS Service port (F54)"
fi
if render --set-json 'ingress.additionalHosts=[{"host":"north.example.com"}]' >/dev/null 2>&1; then
  fail "chart accepted a customer hostname without its TLS Secret (F54)"
fi
if render --set-json 'ingress.additionalHosts=[{"host":"h.example.com","tlsSecretName":"north-tls"}]' >/dev/null 2>&1; then
  fail "chart accepted a customer hostname that duplicates the shared console (F54)"
fi
if render --set-json "ingress.additionalHosts=$customer_hosts" \
    --set-string 'ingress.annotations.nginx\.ingress\.kubernetes\.io/upstream-vhost=h.example.com' >/dev/null 2>&1; then
  fail "chart accepted an annotation that replaces all customer Host headers (F54)"
fi

# CRYPTO-bced5da5: HTTPS without CA/name verification is not an authenticated
# channel. Both trust inputs are mandatory, and generic annotations cannot turn
# the chart-owned verification controls off.
if helm template probectl "$CHART" \
  -f test/fixtures/helm-control-egress.yaml \
  --set ingress.host=h.example.com --set ingress.tlsSecretName=probectl-tls --set 'control.trustedProxies={10.244.0.0/16}' \
  --set control.tls.existingSecret="$CONTROL_TLS_SECRET" \
  --set image.digest="$CONTROL_IMAGE_DIGEST" \
  --set secrets.envelopeKey="$KEY" \
  --set secrets.sessionHMACKey="$SESSION_KEY" \
  --set database.url="postgres://probectl:s3cret-not-default@db:5432/probectl?sslmode=require" >/dev/null 2>&1; then
  fail "chart rendered an HTTPS backend without ingress.backendTLS trust/name (CRYPTO-bced5da5)"
fi
if render --set ingress.backendTLS.trustSecret= >/dev/null 2>&1; then
  fail "chart rendered an HTTPS backend without a CA Secret (CRYPTO-bced5da5)"
fi
if render --set ingress.backendTLS.serverName= >/dev/null 2>&1; then
  fail "chart rendered an HTTPS backend without an expected certificate name (CRYPTO-bced5da5)"
fi
for reserved_annotation in \
  nginx.ingress.kubernetes.io/ssl-redirect \
  nginx.ingress.kubernetes.io/force-ssl-redirect \
  nginx.ingress.kubernetes.io/backend-protocol \
  nginx.ingress.kubernetes.io/proxy-ssl-verify \
  nginx.ingress.kubernetes.io/proxy-ssl-secret \
  nginx.ingress.kubernetes.io/proxy-ssl-server-name \
  nginx.ingress.kubernetes.io/proxy-ssl-name; do
  escaped_annotation="${reserved_annotation//./\\.}"
  if render --set-string "ingress.annotations.${escaped_annotation}=planted-override" >/dev/null 2>&1; then
    fail "chart accepted reserved ingress annotation $reserved_annotation (CRYPTO-bced5da5)"
  fi
done
# CONFIG-11b3ac1d: generic extraEnv remains useful for optional subsystems, but
# it must never replace a key whose authoritative value comes from a typed chart
# value or the chart Secret.
for reserved_env in \
  PROBECTL_REQUIRE_AT_REST_ENCRYPTION PROBECTL_PUBLIC_TLS \
  PROBECTL_ALLOW_PLAINTEXT_HTTP PROBECTL_HTTP_ADDR \
  PROBECTL_TLS_CERT_FILE PROBECTL_TLS_KEY_FILE \
  PROBECTL_HSTS_ENABLED PROBECTL_HSTS_MAX_AGE \
  PROBECTL_LOG_FORMAT PROBECTL_LOG_LEVEL PROBECTL_AUTH_MODE \
  PROBECTL_SECURITY_CONTACT PROBECTL_OBJECTSTORE_DIR \
  PROBECTL_OIDC_ISSUER PROBECTL_OIDC_CLIENT_ID PROBECTL_OIDC_REDIRECT_URL \
  PROBECTL_ENVELOPE_KEY PROBECTL_SESSION_HMAC_KEY PROBECTL_DATABASE_URL \
  PROBECTL_OIDC_CLIENT_SECRET PROBECTL_WORM_SIGNING_KEY \
  PROBECTL_IR_UNLOCK_KEY PROBECTL_OBJECTSTORE_MODE PROBECTL_OBJECTSTORE_DIR \
  PROBECTL_OBJECTSTORE_S3_ENDPOINT PROBECTL_OBJECTSTORE_S3_BUCKET \
  PROBECTL_OBJECTSTORE_S3_REGION PROBECTL_OBJECTSTORE_S3_ACCESS_KEY \
  PROBECTL_OBJECTSTORE_S3_SECRET_KEY PROBECTL_OBJECTSTORE_S3_SESSION_TOKEN \
  PROBECTL_OBJECTSTORE_S3_PREFIX; do
  if render --show-only templates/configmap.yaml \
    --set-string "control.extraEnv.${reserved_env}=planted-override" >/dev/null 2>&1; then
    fail "chart accepted reserved control.extraEnv.${reserved_env} (CONFIG-11b3ac1d)"
  fi
done
ordinary_cm="$(render --show-only templates/configmap.yaml \
  --set-string control.extraEnv.PROBECTL_BUS_MODE=memory \
  --set-string control.extraEnv.PROBECTL_REGION=local)"
duplicate_env="$(
  awk '/^  PROBECTL_[A-Z0-9_]+:/ { key=$1; sub(/:$/, "", key); count[key]++ }
       END { for (key in count) if (count[key] != 1) print key }' <<<"$ordinary_cm"
)"
[ -z "$duplicate_env" ] \
  || fail "ConfigMap rendered duplicate environment keys: $duplicate_env (CONFIG-11b3ac1d)"
need_fixed 'PROBECTL_BUS_MODE: "memory"' "$ordinary_cm" "ordinary control.extraEnv key was not preserved (CONFIG-11b3ac1d)"
need_fixed 'PROBECTL_REGION: "local"' "$ordinary_cm" "second ordinary control.extraEnv key was not preserved (CONFIG-11b3ac1d)"
# AUTHZ-27: control.extraEnv renders verbatim into a plaintext ConfigMap, so a
# key whose NAME looks like a secret (token/password/secret/key) must be refused
# at render time — a short-lived typed value or a Secret is the only safe home.
# PROBECTL_OTLP_TOKENS is the motivating case: it is NOT in the reserved list,
# so before this guard it rendered a never-expiring bearer token in cleartext.
for secret_env in \
  PROBECTL_OTLP_TOKENS PROBECTL_BUS_SASL_PASSWORD PROBECTL_AI_MODEL_TOKEN \
  PROBECTL_OUTAGE_RADAR_TOKEN FOO_API_KEY SOME_SECRET DB_PASSWORD; do
  if render --show-only templates/configmap.yaml \
    --set-string "control.extraEnv.${secret_env}=plaintext-secret-value" >/dev/null 2>&1; then
    fail "chart rendered a secret-bearing control.extraEnv.${secret_env} into a plaintext ConfigMap (AUTHZ-27)"
  fi
done
# The guard keys on the NAME, not the value, and must not break legitimate
# non-secret keys — including the *_FILE / *_DIR path references that POINT at a
# mounted Secret (the secure pattern the guard steers operators toward). The
# multi-tenant reference profile sets control.extraEnv.PROBECTL_IR_PUBLIC_KEY_DIR.
ref_cm="$(render --show-only templates/configmap.yaml \
  --set-string control.extraEnv.PROBECTL_IR_PUBLIC_KEY_DIR=/var/lib/probectl/ir-keys \
  --set-string control.extraEnv.PROBECTL_WORM_SIGNING_KEY_FILE=/etc/probectl/worm/signing.key)"
need_fixed 'PROBECTL_IR_PUBLIC_KEY_DIR: "/var/lib/probectl/ir-keys"' "$ref_cm" \
  "a *_DIR path-reference control.extraEnv key (name contains 'key') must still render (AUTHZ-27 must not over-match)"
need_fixed 'PROBECTL_WORM_SIGNING_KEY_FILE: "/etc/probectl/worm/signing.key"' "$ref_cm" \
  "a *_FILE secret-reference control.extraEnv key (name contains 'key') must still render (AUTHZ-27 must not over-match)"
# BL-026: durable S3/MinIO mode renders only non-secret coordinates into the
# ConfigMap, assumes signing material comes from the runtime Secret, and does
# not mount the filesystem fallback volume.
s3_args=(
  --set objectStore.mode=s3
  --set-string objectStore.s3.endpoint=https://minio.example
  --set-string objectStore.s3.bucket=probectl-artifacts
  --set-string objectStore.s3.region=us-east-1
  --set-string objectStore.s3.accessKey=AKID
  --set-string objectStore.s3.prefix=probectl
  --set audit.worm.enabled=false
)
s3_cm="$(render --show-only templates/configmap.yaml "${s3_args[@]}")"
s3_deploy="$(render --show-only templates/deployment.yaml "${s3_args[@]}")"
need_fixed 'PROBECTL_OBJECTSTORE_MODE: "s3"' "$s3_cm" "S3 object-store mode did not render"
need_fixed 'PROBECTL_OBJECTSTORE_S3_ENDPOINT: "https://minio.example"' "$s3_cm" "S3 endpoint did not render"
if grep -q 'PROBECTL_OBJECTSTORE_S3_SECRET_KEY\|PROBECTL_OBJECTSTORE_S3_SESSION_TOKEN' <<<"$s3_cm"; then
  fail "S3 object-store secret material was rendered into ConfigMap"
fi
if grep -q 'name: tenant-objects' <<<"$s3_deploy"; then
  fail "S3 object-store mode mounted the filesystem fallback volume"
fi
# SUPPLY-deb3c967: migration and server must resolve to the signed digest, while
# the old tag-only input and malformed digests must fail before rendering.
need_digest_pinned_control_images "default chart" "$base" 2
if helm template probectl "$CHART" \
  -f test/fixtures/helm-control-egress.yaml \
  --set ingress.host=h.example.com --set ingress.tlsSecretName=probectl-tls --set 'control.trustedProxies={10.244.0.0/16}' \
  --set ingress.backendTLS.trustSecret="$BACKEND_TLS_SECRET" \
  --set ingress.backendTLS.serverName="$BACKEND_TLS_SERVER_NAME" \
  --set control.tls.existingSecret="$CONTROL_TLS_SECRET" \
  --set-string image.tag=0.6.0 \
  --set secrets.envelopeKey="$KEY" \
  --set secrets.sessionHMACKey="$SESSION_KEY" \
  --set database.url="postgres://probectl:s3cret-not-default@db:5432/probectl?sslmode=require" >/dev/null 2>&1; then
  fail "chart rendered a tag-only primary control image (SUPPLY-deb3c967)"
fi
if helm template probectl "$CHART" \
  -f test/fixtures/helm-control-egress.yaml \
  --set ingress.host=h.example.com --set ingress.tlsSecretName=probectl-tls --set 'control.trustedProxies={10.244.0.0/16}' \
  --set ingress.backendTLS.trustSecret="$BACKEND_TLS_SECRET" \
  --set ingress.backendTLS.serverName="$BACKEND_TLS_SERVER_NAME" \
  --set control.tls.existingSecret="$CONTROL_TLS_SECRET" \
  --set image.digest="$CONTROL_IMAGE_DIGEST" \
  --set-string image.tag=0.6.0 \
  --set secrets.envelopeKey="$KEY" \
  --set secrets.sessionHMACKey="$SESSION_KEY" \
  --set database.url="postgres://probectl:s3cret-not-default@db:5432/probectl?sslmode=require" >/dev/null 2>&1; then
  fail "chart accepted obsolete image.tag alongside image.digest; migrate values with --reset-values (SUPPLY-deb3c967)"
fi
if helm template probectl "$CHART" \
  -f test/fixtures/helm-control-egress.yaml \
  --set ingress.host=h.example.com --set ingress.tlsSecretName=probectl-tls --set 'control.trustedProxies={10.244.0.0/16}' \
  --set ingress.backendTLS.trustSecret="$BACKEND_TLS_SECRET" \
  --set ingress.backendTLS.serverName="$BACKEND_TLS_SERVER_NAME" \
  --set control.tls.existingSecret="$CONTROL_TLS_SECRET" \
  --set image.digest=sha256:1234 \
  --set secrets.envelopeKey="$KEY" \
  --set secrets.sessionHMACKey="$SESSION_KEY" \
  --set database.url="postgres://probectl:s3cret-not-default@db:5432/probectl?sslmode=require" >/dev/null 2>&1; then
  fail "chart rendered a malformed primary control image digest (SUPPLY-deb3c967)"
fi
# OPS-009: HSTS is delivered by the APPLICATION (PROBECTL_HSTS_ENABLED), not via
# a configuration-snippet annotation that modern ingress-nginx disables by
# default. Assert the app-HSTS env is rendered on; and that the ingress does NOT
# fall back to a snippet-delivered header (which would silently vanish).
need 'PROBECTL_HSTS_ENABLED: "true"'   "$base" "app HSTS not enabled (HTTPS-by-default, OPS-009)"
need "PROBECTL_HSTS_MAX_AGE"           "$base" "app HSTS max-age not set (OPS-009)"
if grep -q "configuration-snippet" <<<"$base" && grep -q "Strict-Transport-Security" <<<"$base"; then
  fail "HSTS delivered via configuration-snippet — disabled by default in ingress-nginx >=1.9 (OPS-009)"
fi
need "kind: NetworkPolicy"             "$base" "default profile missing NetworkPolicy (default-on, U-086)"
base_np="$(awk '/kind: NetworkPolicy/,/^---/' <<<"$base")"
need "from:"                           "$base_np" "default profile NetworkPolicy has no ingress source selector (WIRE-002)"
need "ingress-nginx"                   "$base_np" "default profile NetworkPolicy does not restrict API ingress to the ingress controller (WIRE-002)"
# DPR-174: agents enroll and ROTATE their identity over the API port, and
# rotation cannot use the mTLS listener because the certificate it replaces is
# the one about to expire. A policy that admits only the ingress controller
# kills every in-cluster agent one identity lifetime after it enrolls — silently,
# because an established stream keeps working until the control plane restarts.
need "app.kubernetes.io/name: probectl-agent" "$base_np" "default profile NetworkPolicy gives the product's own agents no path to the enrollment/rotation endpoints (DPR-174)"
# RTO-13: admitting the agents by pod label is not enough — the label is
# self-applied, so a bare podSelector (or an empty namespaceSelector, {} = ALL
# namespaces) lets ANY pod in ANY namespace self-label and reach the full
# control API port. The agent-enrollment peer MUST combine the pod label with a
# namespaceSelector scoping to the namespace where agents run (default: this
# release's namespace, rendered here as "default"), both in ONE `from` entry.
need_fixed "kubernetes.io/metadata.name: default" "$base_np" "default profile NetworkPolicy agent-enrollment peer is not scoped to the agent namespace — a labelled pod in any namespace could reach the control API port (RTO-13)"
if grep -qE 'namespaceSelector:[[:space:]]*\{\}' <<<"$base_np"; then
  fail "default profile NetworkPolicy has an all-namespaces agent peer (namespaceSelector: {}) — a labelled pod in any namespace could reach the control API port (RTO-13)"
fi
# SELFTEST (non-vacuity): the RTO-13 matchers must flag the pre-fix all-namespaces
# shape and accept the namespace-scoped fixed shape — otherwise the assertions
# above would pass against a reintroduced hole.
rto13_bad=$'      from:\n        - namespaceSelector: {}\n          podSelector:\n            matchLabels:\n              app.kubernetes.io/name: probectl-agent'
rto13_good=$'      from:\n        - namespaceSelector:\n            matchLabels:\n              kubernetes.io/metadata.name: default\n          podSelector:\n            matchLabels:\n              app.kubernetes.io/name: probectl-agent'
grep -qE 'namespaceSelector:[[:space:]]*\{\}' <<<"$rto13_bad" || fail "RTO-13 selftest: the empty-namespaceSelector matcher failed to flag the pre-fix shape"
if grep -qE 'namespaceSelector:[[:space:]]*\{\}' <<<"$rto13_good"; then fail "RTO-13 selftest: the empty-namespaceSelector matcher false-positived on the namespace-scoped shape"; fi
grep -Fq 'kubernetes.io/metadata.name: default' <<<"$rto13_good" || fail "RTO-13 selftest: the namespace-scope matcher failed on the fixed shape"
if grep -Fq 'kubernetes.io/metadata.name: default' <<<"$rto13_bad"; then fail "RTO-13 selftest: the namespace-scope matcher matched the pre-fix shape"; fi
grep -q "ALL" <<<"$base" || fail "capabilities drop ALL not present"
# A complete install with no explicit control egress destination must fail at
# render time. Reject an explicit empty rule too: Kubernetes treats it as allow-all.
for bad_egress in '[]' '[{}]' '[{"to":[{}],"ports":[{"protocol":"TCP","port":5432}]}]' '[{"to":[{"ipBlock":{"cidr":"10.0.0.0/8"}}],"ports":[{}]}]'; do
  if render --set-json "networkPolicy.egressTo=$bad_egress" >/dev/null 2>&1; then
    fail "chart accepted networkPolicy.egressTo=$bad_egress (arbitrary egress)"
  fi
done
network_policy="$(render --show-only templates/networkpolicy.yaml)"
need_fixed 'cidr: 10.0.0.0/8' "$network_policy" "explicit control egress peer missing"
if grep -qE '^    - \{\}$' <<<"$network_policy"; then
  fail "control NetworkPolicy contains an allow-all egress rule"
fi
if helm template probectl "$CHART" \
  -f test/fixtures/helm-control-egress.yaml \
  --set ingress.host=h.example.com --set ingress.tlsSecretName=probectl-tls --set 'control.trustedProxies={10.244.0.0/16}' \
  --set ingress.backendTLS.trustSecret="$BACKEND_TLS_SECRET" \
  --set ingress.backendTLS.serverName="$BACKEND_TLS_SERVER_NAME" \
  --set control.tls.existingSecret="$CONTROL_TLS_SECRET" \
  --set image.digest="$CONTROL_IMAGE_DIGEST" \
  --set secrets.envelopeKey="$KEY" \
  --set secrets.sessionHMACKey="$SESSION_KEY" \
  --set database.url="postgres://probectl:s3cret-not-default@db:5432/probectl?sslmode=require" \
  --set-json 'networkPolicy.ingressFrom=[]' >/dev/null 2>&1; then
  fail "chart rendered with NetworkPolicy enabled and empty ingressFrom (WIRE-002)"
fi

# 3. Large profile: NetworkPolicy + PodDisruptionBudget + HPA all present.
large="$(render -f "$CHART/values-large.yaml" "${HA_DURABLE[@]}")"
need "kind: NetworkPolicy"          "$large" "large profile missing NetworkPolicy"
need "kind: PodDisruptionBudget"    "$large" "large profile missing PodDisruptionBudget"
need "kind: HorizontalPodAutoscaler" "$large" "large profile missing HorizontalPodAutoscaler"

# 3a. STRICT profile (OPS-004): full default-deny — a NAMED ingress selector
#     and an explicit egress allow-list, with NO allow-all holes. Plus the
#     regulated-profile ops surfaces (OPS-005/009): ServiceMonitor + backups.
#     RTO-14: the regulated profile also requires the durable bus/TSDB/stores
#     the control plane validates at startup, so render with them supplied (the
#     operator-supplied durable backends documented in values-strict.yaml).
strict_egress_err="$(render -f "$CHART/values-strict.yaml" "${HA_DURABLE[@]}" 2>&1 >/dev/null || true)"
need_fixed "networkPolicy.egressTo must name at least one explicit destination" "$strict_egress_err" \
  "strict profile rendered without an operator-supplied egress allow-list"
strict="$(render -f "$CHART/values-strict.yaml" -f test/fixtures/helm-control-egress.yaml "${HA_DURABLE[@]}")"
need "kind: NetworkPolicy"          "$strict" "strict profile missing NetworkPolicy"
need "ingress-nginx"                "$strict" "strict profile: ingress selector hole not closed (HOLE 1)"
need "port: 5432"                   "$strict" "strict profile: datastore egress allow-list missing (HOLE 2)"
need "port: 8443"                   "$strict" "strict profile: ClickHouse HTTPS egress missing (WIRE-010)"
need "port: 9440"                   "$strict" "strict profile: ClickHouse native TLS egress missing (WIRE-010)"
need "port: 9093"                   "$strict" "strict profile: Kafka TLS egress missing (WIRE-010)"
for plain_port in 8123 9000 9092 9009; do
  grep -qE "port: ${plain_port}([[:space:]]|$)" <<<"$strict" \
    && fail "strict profile still permits plaintext datastore/broker egress port ${plain_port} (WIRE-010)"
done
# The default profile's allow-all egress rule ("- {}") must NOT survive in strict.
strict_np="$(awk '/kind: NetworkPolicy/,/^---/' <<<"$strict")"
grep -qE '^[[:space:]]*-[[:space:]]*\{\}[[:space:]]*$' <<<"$strict_np" \
  && fail "strict profile still has an allow-all egress rule (a HOLE) — default-deny not achieved"
need "kind: ServiceMonitor"         "$strict" "strict profile missing ServiceMonitor (OPS-005)"
# RUNOPS-004/WIRE-003: the strict ServiceMonitor asks Prometheus to use HTTPS.
# Prove that this is not just a scrape setting: the Service target, container
# listener, probes, ConfigMap TLS env, mounted Secret, and ingress backend all
# render as the same HTTPS transport. The negative assertions make the regulated
# profile fail closed if it drifts back to plaintext.
strict_svc="$(awk '/kind: Service$/,/^---/' <<<"$strict")"
strict_dep="$(awk '/kind: Deployment$/,/^---/' <<<"$strict")"
strict_cm="$(awk '/kind: ConfigMap$/,/^---/' <<<"$strict")"
strict_sm="$(awk '/kind: ServiceMonitor$/,/^---/' <<<"$strict")"
strict_ing="$(awk '/kind: Ingress$/,/^---/' <<<"$strict")"
need_fixed 'PROBECTL_DEPLOYMENT_PROFILE: "regulated"' "$strict_cm" "strict/regulated profile did not render PROBECTL_DEPLOYMENT_PROFILE=regulated (RUNOPS-003)"
need "name: https" "$strict_svc" "strict Service does not expose a named https port (RUNOPS-004)"
need "targetPort: https" "$strict_svc" "strict Service https port does not target the https container listener (RUNOPS-004)"
need "name: https" "$strict_dep" "strict Deployment does not expose a named https container port (RUNOPS-004)"
need "scheme: HTTPS" "$strict_dep" "strict Deployment probes do not use HTTPS against the HTTPS listener (RUNOPS-004)"
need_fixed "PROBECTL_ALLOW_PLAINTEXT_HTTP: \"false\"" "$strict_cm" "strict ConfigMap still permits plaintext HTTP (RUNOPS-004)"
if grep -q 'PROBECTL_ALLOW_PLAINTEXT_HTTP: "true"' <<<"$strict_cm"; then
  fail "strict/regulated profile rendered PROBECTL_ALLOW_PLAINTEXT_HTTP=true (WIRE-003)"
fi
need "PROBECTL_TLS_CERT_FILE" "$strict_cm" "strict ConfigMap missing TLS cert env (RUNOPS-004)"
need "PROBECTL_TLS_KEY_FILE" "$strict_cm" "strict ConfigMap missing TLS key env (RUNOPS-004)"
need "control-tls" "$strict_dep" "strict Deployment does not mount the control TLS secret (RUNOPS-004)"
need "port: https" "$strict_sm" "strict ServiceMonitor endpoint does not select the https Service port (RUNOPS-004)"
need "scheme: https" "$strict_sm" "strict ServiceMonitor endpoint does not scrape with HTTPS (RUNOPS-004)"
need "type: Bearer" "$strict_sm" "strict ServiceMonitor lacks bearer authorization (AUTHZ-25)"
need 'name: "probectl-metrics-scrape"' "$strict_sm" "strict ServiceMonitor does not read the scrape Secret (AUTHZ-25)"
need 'key: "token"' "$strict_sm" "strict ServiceMonitor lacks the scrape Secret key (AUTHZ-25)"
need "PROBECTL_METRICS_SCRAPE_TOKEN" "$strict_dep" "strict control container lacks the scrape token (AUTHZ-25)"
if grep -qE '^[[:space:]]*scheme:[[:space:]]*http[[:space:]]*$' <<<"$strict_sm"; then
  fail "strict/regulated ServiceMonitor rendered scheme=http (WIRE-003)"
fi
need_fixed 'nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"' "$strict_ing" "strict ingress does not use HTTPS to the backend Service (RUNOPS-004)"
need_fixed 'nginx.ingress.kubernetes.io/proxy-ssl-verify: "on"' "$strict_ing" "strict ingress does not verify the backend certificate (CRYPTO-bced5da5)"
need_fixed "nginx.ingress.kubernetes.io/proxy-ssl-secret: \"default/$BACKEND_TLS_SECRET\"" "$strict_ing" "strict ingress does not use the backend CA Secret (CRYPTO-bced5da5)"
need_fixed "nginx.ingress.kubernetes.io/proxy-ssl-name: \"$BACKEND_TLS_SERVER_NAME\"" "$strict_ing" "strict ingress does not verify the backend name (CRYPTO-bced5da5)"
need "name: https" "$strict_ing" "strict ingress backend does not route to the https Service port (RUNOPS-004)"
if render -f "$CHART/values-strict.yaml" -f test/fixtures/helm-control-egress.yaml "${HA_DURABLE[@]}" --set control.tls.enabled=false >/dev/null 2>&1; then
  fail "strict ServiceMonitor rendered an HTTPS scrape without an HTTPS control listener (RUNOPS-004)"
fi
need "kind: PrometheusRule"         "$strict" "strict profile missing self-alert PrometheusRule (OPS-004)"
need "alert: ProbectlSelfMetricsMissing" "$strict" "strict profile missing self-metrics-missing alert (OPS-004)"
need "alert: ProbectlWritesPaused"  "$strict" "strict profile missing cluster writes-paused alert (OPS-004)"
need "alert: ProbectlDLQGrowth"     "$strict" "strict profile missing DLQ growth alert (RUNOPS-003)"
need "alert: ProbectlBusShedOrHandlerErrors" "$strict" "strict profile missing bus shed/handler-error alert (RUNOPS-003)"
need "alert: ProbectlClickHouseWriteOrBreakerFailures" "$strict" "strict profile missing ClickHouse write/breaker alert (RUNOPS-003)"
need "alert: ProbectlAgentDarkFleet" "$strict" "strict profile missing dark-fleet alert (RUNOPS-003)"
need "alert: ProbectlFairnessShedOrRejected" "$strict" "strict profile missing fairness shed/reject alert (RUNOPS-003)"
need "alert: ProbectlWORMExportGap" "$strict" "strict profile missing WORM export gap alert (RUNOPS-003)"
need "alert: ProbectlWORMExportFailures" "$strict" "strict profile missing WORM export-failure alert"
need "alert: ProbectlBusConsumerLag" "$strict" "strict profile missing bus consumer lag alert"
need "alert: ProbectlWORMSignatureFailures" "$strict" "strict profile missing WORM signature/chain verification alert (RUNOPS-003)"
need "alert: ProbectlTenantQuarantined" "$strict" "strict profile missing tenant quarantine alert (D-62)"
need "kind: CronJob"                "$strict" "strict profile missing backup CronJob (OPS-009)"
if [ "$(grep -c '^kind: CronJob$' <<<"$strict")" -ne 3 ]; then
  fail "strict profile must render exactly Postgres + ClickHouse + object-store backup CronJobs (H8)"
fi

# 3a-i. RTO-14: a BARE `helm template -f values-strict.yaml` (no operator values)
#   must FAIL with ONE message that enumerates EVERY operator-supplied value — not
#   a partial Helm JSON-schema error, not a cascade of one-at-a-time template
#   failures, and never a successful render the pod then rejects at boot
#   ("deployed" → CrashLoopBackOff). The regulated preflight is the single source.
strict_bare_err="$(helm template probectl "$CHART" -f "$CHART/values-strict.yaml" 2>&1 >/dev/null || true)"
need_fixed "cannot be installed without operator-supplied values" "$strict_bare_err" \
  "bare strict render must fail with the aggregated regulated preflight message, not a partial/cryptic error (RTO-14)"
if grep -q "don't meet the specifications of the schema" <<<"$strict_bare_err"; then
  fail "bare strict render still fails with a cryptic partial Helm schema error instead of the aggregated preflight (RTO-14)"
fi
for required_value in \
  "image.digest" \
  "ingress.backendTLS.trustSecret" \
  "ingress.backendTLS.serverName" \
  "control.trustedProxies" \
  "secrets.existingSecret" \
  "audit.worm.enabled" \
  "audit.worm.existingClaim" \
  "PROBECTL_SIEM_ENABLED" \
  "PROBECTL_SIEM_ENDPOINT" \
  "PROBECTL_BUS_MODE" \
  "PROBECTL_BUS_BROKERS" \
  "PROBECTL_BUS_TLS_ENABLED" \
  "PROBECTL_TSDB_MODE" \
  "PROBECTL_TSDB_URL" \
  "PROBECTL_PATHSTORE_MODE" \
  "PROBECTL_FLOWSTORE_MODE" \
  "PROBECTL_OTELSTORE_MODE" \
  "PROBECTL_EBPFSTORE_MODE" \
  "PROBECTL_ENDPOINTSTORE_MODE" \
  "PROBECTL_ENDPOINTSTORE_URL"; do
  need_fixed "$required_value" "$strict_bare_err" \
    "bare strict render message must list the required value $required_value (RTO-14)"
done
# Supplying only SOME of them must still fail with the same aggregated message
# (a cascade would instead surface a different single value each time).
strict_partial_err="$(helm template probectl "$CHART" -f "$CHART/values-strict.yaml" \
  --set-string image.digest="$CONTROL_IMAGE_DIGEST" \
  --set secrets.existingSecret="$RUNTIME_SECRET" 2>&1 >/dev/null || true)"
need_fixed "cannot be installed without operator-supplied values" "$strict_partial_err" \
  "a partially-configured strict render must still fail with the aggregated preflight (RTO-14)"
need_fixed "PROBECTL_BUS_MODE" "$strict_partial_err" \
  "a partially-configured strict render must still list the remaining durable-backend values (RTO-14)"
# GREEN: with the documented durable backends + secrets supplied the strict
# profile renders ($strict above). That rendered config also PASSES control-plane
# startup validation — proven by `go test ./internal/config -run
# TestStrictProfileRenderedConfigPassesStartupValidation` (no deployed-then-crashloop).

# 3b. /metrics + backup are chart-managed and gated. Default profile must
#     NOT ship the operator-CRD ServiceMonitor or the opt-in CronJobs.
grep -q "kind: ServiceMonitor" <<<"$base" && fail "ServiceMonitor must be OFF by default (Prometheus-Operator CRD gate)"
grep -q "kind: PrometheusRule" <<<"$base" && fail "PrometheusRule must be OFF by default (Prometheus-Operator CRD gate)"
grep -q "kind: CronJob" <<<"$base" && fail "backup CronJobs must be OFF by default (backup.enabled)"
if render --set backup.enabled=true >/dev/null 2>&1; then
  fail "chart rendered ClickHouse backup without backup.clickhouse.encryptedTargetAck (RED-004)"
fi
backup_render="$(render --set backup.enabled=true --set backup.clickhouse.encryptedTargetAck=encrypted-clickhouse-backup-target)"
need_digest_pinned_control_images "backup chart" "$backup_render" 5
need "kind: CronJob" "$backup_render" "backup.enabled=true must render the backup CronJobs (OPS-009)"
if [ "$(grep -c '^kind: CronJob$' <<<"$backup_render")" -ne 3 ]; then
  fail "backup.enabled=true must render exactly three backup CronJobs (Postgres + ClickHouse + object store, H8)"
fi
need_shellless_control_stagers "backup CronJobs" "$backup_render" 3
if [ "$(grep -F -c 'args: ["stage-binary", "/tools/probectl-control"]' <<<"$backup_render" || true)" -ne 3 ]; then
  fail "all three backup stage-probectl containers must stage /tools/probectl-control"
fi
need ".dump.pbk" "$backup_render" "default Postgres backup must render sealed .dump.pbk artifact (RUNOPS-002)"
need "backup-seal" "$backup_render" "default Postgres backup must stream through backup-seal (RUNOPS-002)"
need "backup.clickhouse.encryptedTargetAck=encrypted-clickhouse-backup-target" "$backup_render" "ClickHouse backup render must carry exact encrypted-target ack (RED-004)"
need 'name}.pbk' "$backup_render" "default ClickHouse backup must render sealed .zip.pbk artifact (CRYPTO-001)"
need "rm -f.*server_backup_path.*name" "$backup_render" "ClickHouse backup must remove raw staging zip after sealing (CRYPTO-001)"
need_fixed "probectl-objectstore-backup" "$backup_render" "object-store backup CronJob is missing (H8)"
need_fixed ".tar.pbk" "$backup_render" "default object-store backup must render a sealed .tar.pbk artifact (H8)"
need_fixed "claimName: \"probectl-objects\"" "$backup_render" "object-store backup must read the operator-supplied source PVC (H8)"
need_fixed "readOnly: true" "$backup_render" "object-store source PVC must be mounted read-only (H8)"
need_fixed "refusing symlink/special object-store entry" "$backup_render" "object-store backup must reject symlinks/special files before archiving (H8)"
# A GitOps values edit must never become Bash source or ClickHouse SQL. A
# harmless command-substitution marker is rendered only, never executed.
unsafe_backup_value='$(printf HELM_INJECTION)'
for field in backup.clickhouse.host backup.clickhouse.database \
    backup.clickhouse.serverBackupPath backup.objectStore.mountPath; do
  if render --set backup.enabled=true \
      --set backup.clickhouse.encryptedTargetAck=encrypted-clickhouse-backup-target \
      --set-string "${field}=${unsafe_backup_value}" >/dev/null 2>&1; then
    fail "chart accepted shell syntax in ${field}"
  fi
done
for field in backup.clickhouse.serverBackupPath backup.objectStore.mountPath; do
  if render --set backup.enabled=true \
      --set backup.clickhouse.encryptedTargetAck=encrypted-clickhouse-backup-target \
      --set-string "${field}=/backups/../escape" >/dev/null 2>&1; then
    fail "chart accepted path traversal in ${field}"
  fi
done
need_fixed 'clickhouse-client --host "$CH_HOST"' "$backup_render" "ClickHouse backup host must be passed as one env-sourced argv value"
need_fixed 'server_backup_path="$SERVER_BACKUP_PATH"' "$backup_render" "ClickHouse backup path must come from env"
need_fixed 'tar -C "$OBJECTSTORE_MOUNT_PATH"' "$backup_render" "object-store backup path must come from env"
if render --set backup.enabled=true --set backup.clickhouse.encryptedTargetAck=encrypted-clickhouse-backup-target --set backup.objectStore.sourceClaim='' >/dev/null 2>&1; then
  fail "chart rendered object-store backup without backup.objectStore.sourceClaim (H8)"
fi
if render --set backup.enabled=true --set backup.clickhouse.encryptedTargetAck=encrypted-clickhouse-backup-target --set backup.encryption.enabled=false >/dev/null 2>&1; then
  fail "chart rendered plaintext Postgres backup without backup.plaintextAck (RUNOPS-002)"
fi
if render --set backup.enabled=true --set backup.clickhouse.encryptedTargetAck=encrypted-clickhouse-backup-target --set backup.encryption.enabled=false --set backup.plaintextAck=allow-plain >/dev/null 2>&1; then
  fail "chart rendered plaintext Postgres backup with misspelled backup.plaintextAck (RUNOPS-002)"
fi
plaintext_backup="$(render --set backup.enabled=true --set backup.clickhouse.encryptedTargetAck=encrypted-clickhouse-backup-target --set backup.encryption.enabled=false --set backup.plaintextAck=allow-plaintext-tenant-backup)"
need ".dump" "$plaintext_backup" "plaintext break-glass render must write .dump artifact (RUNOPS-002)"
need "WARNING writing PLAINTEXT tenant backup" "$plaintext_backup" "plaintext break-glass render must emit warning (RUNOPS-002)"
need "WARNING writing PLAINTEXT object-store/WORM backup" "$plaintext_backup" "plaintext object-store break-glass render must emit warning (H8)"
need "backup.plaintextAck=allow-plaintext-tenant-backup" "$plaintext_backup" "plaintext break-glass render must be searchable by exact ack (RUNOPS-002)"
if render --set metrics.serviceMonitor.enabled=true >/dev/null 2>&1; then
  fail "ServiceMonitor enabled without an authorization Secret (AUTHZ-25)"
fi
default_sm="$(render --set metrics.serviceMonitor.enabled=true \
  --set metrics.serviceMonitor.authorizationSecret.name=probectl-metrics-scrape \
  --set metrics.serviceMonitor.authorizationSecret.key=token)"
need "kind: ServiceMonitor" "$default_sm" "metrics.serviceMonitor.enabled=true must render the ServiceMonitor (OPS-005)"
need "port: https" "$default_sm" "default ServiceMonitor must target the default https Service port (CONFIG-aa08042e)"
need "scheme: https" "$default_sm" "default ServiceMonitor must scrape the HTTPS control listener (CONFIG-aa08042e)"
need "type: Bearer" "$default_sm" "default ServiceMonitor lacks bearer authorization (AUTHZ-25)"
need "PROBECTL_METRICS_SCRAPE_TOKEN" "$default_sm" "control container lacks the scrape token (AUTHZ-25)"
if render --set metrics.serviceMonitor.enabled=true --set metrics.serviceMonitor.scheme=http \
  --set metrics.serviceMonitor.authorizationSecret.name=probectl-metrics-scrape \
  --set metrics.serviceMonitor.authorizationSecret.key=token >/dev/null 2>&1; then
  fail "chart rendered an HTTP ServiceMonitor against the default HTTPS listener (CONFIG-aa08042e)"
fi
need "alert: ProbectlHighGoroutines" "$(render --set metrics.prometheusRule.enabled=true)" "metrics.prometheusRule.enabled=true must render self-alert rules (OPS-004)"
need "alert: ProbectlWORMExportGap" "$(render --set metrics.prometheusRule.enabled=true)" "metrics.prometheusRule.enabled=true must render RUNOPS WORM alert (RUNOPS-003)"
need "alert: ProbectlTenantQuarantined" "$(render --set metrics.prometheusRule.enabled=true)" "metrics.prometheusRule.enabled=true must render the tenant quarantine alert (D-62)"

# CONFIG-03870cbe: restore Jobs use the same shell-free distroless control image
# for staging. Render both restore paths so this opt-in surface cannot hide a
# /bin/sh dependency behind its values gates.
restore_render="$(render \
  --set restore.enabled=true \
  --set restore.backupFile=postgres-probectl-test.dump.pbk \
  --set restore.clickhouse.enabled=true \
  --set restore.clickhouse.backupFile=clickhouse-probectl-test.zip.pbk)"
need_digest_pinned_control_images "restore chart" "$restore_render" 4
need_shellless_control_stagers "restore Jobs" "$restore_render" 2
if [ "$(grep -F -c 'args: ["stage-binary", "/shared/probectl-control"]' <<<"$restore_render" || true)" -ne 1 ]; then
  fail "Postgres restore must stage /shared/probectl-control"
fi
if [ "$(grep -F -c 'args: ["stage-binary", "/tools/probectl-control"]' <<<"$restore_render" || true)" -ne 1 ]; then
  fail "ClickHouse restore must stage /tools/probectl-control"
fi
for field in restore.backupFile restore.host restore.database \
    restore.clickhouse.backupFile restore.clickhouse.serverBackupPath \
    restore.clickhouse.host restore.clickhouse.database; do
  if render --set restore.enabled=true \
      --set restore.backupFile=postgres-probectl-test.dump.pbk \
      --set restore.clickhouse.enabled=true \
      --set restore.clickhouse.backupFile=clickhouse-probectl-test.zip.pbk \
      --set-string "${field}=${unsafe_backup_value}" >/dev/null 2>&1; then
    fail "chart accepted shell syntax in ${field}"
  fi
done
for field in restore.backupFile restore.clickhouse.backupFile \
    restore.clickhouse.serverBackupPath; do
  traversal='../escape'
  [ "$field" != restore.clickhouse.serverBackupPath ] || traversal='/backups/../escape'
  if render --set restore.enabled=true \
      --set restore.backupFile=postgres-probectl-test.dump.pbk \
      --set restore.clickhouse.enabled=true \
      --set restore.clickhouse.backupFile=clickhouse-probectl-test.zip.pbk \
      --set-string "${field}=${traversal}" >/dev/null 2>&1; then
    fail "chart accepted traversal in ${field}"
  fi
done
if render --set restore.enabled=true \
    --set restore.backupFile=postgres-probectl-test.dump.pbk \
    --set restore.sslmode=disable >/dev/null 2>&1; then
  fail "Postgres restore accepted a plaintext migration URL"
fi
need_fixed 'backup_file="$RESTORE_BACKUP_FILE"' "$restore_render" "Postgres restore filename must come from env"
need_fixed 'ch=(clickhouse-client --host "$CH_HOST"' "$restore_render" "ClickHouse restore host must come from env"
need_fixed 'DROP DATABASE IF EXISTS ${CH_DATABASE}' "$restore_render" "ClickHouse restore database must come from validated env"
restore_ipv6="$(render --set restore.enabled=true \
  --set restore.backupFile=postgres-probectl-test.dump.pbk \
  --set-string restore.host=2001:db8::1)"
need_fixed 'value: "2001:db8::1"' "$restore_ipv6" "Postgres restore must retain a bare IPv6 host for pg_restore"
need_fixed 'case "$uri_host" in *:*) uri_host="[$uri_host]"' "$restore_ipv6" "Postgres migration URL must bracket IPv6"

# 3c. CONFIG-09e06212: enabling WORM export always means one persistent claim
# mounted at a canonical path. HA additionally means one externally managed
# signing key shared through the runtime Secret; a per-pod key file is invalid.
if render --set-string audit.worm.existingClaim= >/dev/null 2>&1; then
  fail "chart rendered WORM export with no claim (CONFIG-09e06212)"
fi
# DPR-116: WORM is independent of where tenant artifacts live — an S3
# artifact store must still render signed write-once segments onto their claim.
s3_worm="$(render --set objectStore.mode=s3 \
  --set-string objectStore.s3.endpoint=https://minio.example:9000 \
  --set-string objectStore.s3.bucket=artifacts \
  --set-string objectStore.s3.accessKey=key \
  --set-string secrets.objectStoreS3SecretKey=secret 2>&1)" || fail "chart refused an S3 artifact store with WORM audit segments (DPR-116)"
need_fixed "claimName: \"$WORM_CLAIM\"" "$s3_worm" "S3 artifact store must still mount the WORM claim (DPR-116)"
if render --set replicaCount=3 "${HA_DURABLE[@]}" \
    --set-string control.extraEnv.PROBECTL_WORM_SIGNING_KEY_FILE="$OBJECTSTORE_MOUNT/audit-worm/worm-ed25519.pem" \
    >/dev/null 2>&1; then
  fail "chart rendered multi-replica WORM with a pod-local signing-key file (CONFIG-09e06212)"
fi
if render --set replicaCount=1 --set autoscaling.enabled=true "${HA_DURABLE[@]}" \
    --set autoscaling.minReplicas=1 --set autoscaling.maxReplicas=3 \
    --set-string secrets.existingSecret= \
    --set-string control.extraEnv.PROBECTL_WORM_SIGNING_KEY_FILE="$OBJECTSTORE_MOUNT/audit-worm/worm-ed25519.pem" \
    >/dev/null 2>&1; then
  fail "chart rendered autoscaled WORM with no shared Secret and a pod-local signing-key file (CONFIG-09e06212)"
fi
# Keys given as Helm values stay readable in the release record. The regulated
# profile refuses them, the multi-tenant one names a Secret by default, and any
# other install says so in its notes.
grep -Eq '^  existingSecret: [a-z]' "$CHART/values-multitenant.yaml" || fail "the multi-tenant profile no longer names a Secret"
awk '/if not .Values.secrets.existingSecret/{e=1} e&&/helm get values/{ok=1} e&&/{{- end }}/{exit} END{exit ok?0:1}' "$CHART/templates/NOTES.txt" ||
  fail "the install notes no longer warn about keys given as Helm values"
if render --set replicaCount=3 "${HA_DURABLE[@]}" --set-string secrets.existingSecret= >/dev/null 2>&1; then
  fail "chart rendered multi-replica WORM without secrets.existingSecret (CONFIG-09e06212)"
fi
# 3d. G9: every replica signs central test bundles with ONE key, or agents
# refuse the bundles of all but one pod. The shared key comes from the Secret;
# a per-pod key file is refused whenever more than one replica can run, the
# inline key cannot ride the plaintext ConfigMap, a value the chart would
# silently ignore (existingSecret) is refused, and a malformed key fails closed.
# The throwaway PEM is shape-only (the chart checks the PEM header, the control
# plane checks the key) and deliberately not key-shaped.
TESTSYNC_PEM_B64="$(printf -- '-----BEGIN PRIVATE KEY-----\nshape-only\n-----END PRIVATE KEY-----\n' | base64 | tr -d '\n')"
if render --set replicaCount=3 "${HA_DURABLE[@]}" \
    --set-string control.extraEnv.PROBECTL_TESTSYNC_SIGNING_KEY_FILE=/var/lib/probectl/testsync-ed25519.pem >/dev/null 2>&1; then
  fail "chart rendered a multi-replica control plane with a per-pod test-bundle signing-key file (G9)"
fi
if render --set replicaCount=1 --set autoscaling.enabled=true "${HA_DURABLE[@]}" \
    --set autoscaling.minReplicas=1 --set autoscaling.maxReplicas=3 \
    --set-string control.extraEnv.PROBECTL_TESTSYNC_SIGNING_KEY_FILE=/var/lib/probectl/testsync-ed25519.pem >/dev/null 2>&1; then
  fail "chart rendered an autoscaled control plane with a per-pod test-bundle signing-key file (G9)"
fi
if render --set-string control.extraEnv.PROBECTL_TESTSYNC_SIGNING_KEY="$TESTSYNC_PEM_B64" >/dev/null 2>&1; then
  fail "chart accepted the test-bundle signing key in the plaintext ConfigMap (G9)"
fi
if render --set-string secrets.testSyncSigningKey="$TESTSYNC_PEM_B64" >/dev/null 2>&1; then
  fail "chart accepted secrets.testSyncSigningKey alongside secrets.existingSecret, where it would be silently ignored (G9)"
fi
testsync_inline=(--set-string secrets.existingSecret= --set audit.worm.enabled=false \
  --set secrets.envelopeKey="$KEY" --set secrets.sessionHMACKey="$SESSION_KEY")
if render "${testsync_inline[@]}" --set-string secrets.testSyncSigningKey="c2hhcGUtb25seQ==" >/dev/null 2>&1; then
  fail "chart rendered a secrets.testSyncSigningKey that is not a base64 PKCS#8 PEM (G9)"
fi
testsync_ha="$(render "${testsync_inline[@]}" --set replicaCount=3 "${HA_DURABLE[@]}" \
  --set-string secrets.testSyncSigningKey="$TESTSYNC_PEM_B64")" || fail "chart refused a multi-replica control plane with one shared test-bundle signing key (G9)"
testsync_secret="$(awk '/kind: Secret$/,/^---/' <<<"$testsync_ha")"
need_fixed "PROBECTL_TESTSYNC_SIGNING_KEY: \"$TESTSYNC_PEM_B64\"" "$testsync_secret" \
  "the shared test-bundle signing key must ride the chart Secret every replica reads (G9)"
if grep -Fq "PROBECTL_TESTSYNC_SIGNING_KEY" <<<"$(awk '/kind: ConfigMap$/,/^---/' <<<"$testsync_ha")"; then
  fail "the test-bundle signing key leaked into the plaintext ConfigMap (G9)"
fi
if render --set-string control.extraEnv.PROBECTL_AUDIT_WORM_DIR=/var/lib/probectl/audit-worm >/dev/null 2>&1; then
  fail "chart accepted a hand-set PROBECTL_AUDIT_WORM_DIR (DPR-116: audit.worm.* owns it)"
fi
if render --set-string audit.worm.mountPath="$WORM_MOUNT/../escape" >/dev/null 2>&1; then
  fail "chart rendered a traversal-bearing WORM directory (CONFIG-09e06212)"
fi
if render --set-string audit.worm.mountPath=audit-worm >/dev/null 2>&1; then
  fail "chart rendered a relative WORM directory (CONFIG-09e06212)"
fi

ha_worm="$(render --set replicaCount=3 "${HA_DURABLE[@]}")"
ha_worm_dep="$(awk '/kind: Deployment$/,/^---/' <<<"$ha_worm")"
ha_worm_cm="$(awk '/kind: ConfigMap$/,/^---/' <<<"$ha_worm")"
need_fixed "name: $RUNTIME_SECRET" "$ha_worm_dep" "HA WORM Deployment did not read the shared runtime Secret (CONFIG-09e06212)"
need_fixed "mountPath: \"$OBJECTSTORE_MOUNT\"" "$ha_worm_dep" "HA WORM Deployment did not mount objectStore.mountPath (CONFIG-09e06212)"
need_fixed "claimName: \"$OBJECTSTORE_CLAIM\"" "$ha_worm_dep" "HA WORM Deployment did not mount objectStore.existingClaim (CONFIG-09e06212)"
need_fixed "PROBECTL_AUDIT_WORM_DIR: \"$WORM_MOUNT\"" "$ha_worm_cm" "HA WORM ConfigMap did not name the WORM volume (CONFIG-09e06212)"
need_fixed "claimName: \"$WORM_CLAIM\"" "$ha_worm_dep" "HA WORM Deployment did not mount the WORM claim (CONFIG-09e06212/DPR-116)"
if grep -q "PROBECTL_WORM_SIGNING_KEY_FILE" <<<"$ha_worm_cm"; then
  fail "HA WORM ConfigMap still contains a per-pod signing-key file (CONFIG-09e06212)"
fi

# A sovereign single replica may still generate/reuse a stable key file, but
# only while the WORM directory itself is on the required persistent claim.
single_worm_keyfile="$(render --set replicaCount=1 --set-string secrets.existingSecret= \
  --set secrets.envelopeKey="$KEY" --set secrets.sessionHMACKey="$SESSION_KEY" \
  --set-string control.extraEnv.PROBECTL_WORM_SIGNING_KEY_FILE="$OBJECTSTORE_MOUNT/audit-worm/worm-ed25519.pem")"
need_fixed "PROBECTL_WORM_SIGNING_KEY_FILE: \"$OBJECTSTORE_MOUNT/audit-worm/worm-ed25519.pem\"" "$single_worm_keyfile" "single-replica persistent signing-key file support regressed (CONFIG-09e06212)"

# 4. Medium + multi-tenant profiles ship a PodDisruptionBudget (zero-downtime, S34).
for f in values-medium.yaml values-multitenant.yaml; do
  need "kind: PodDisruptionBudget" "$(render -f "$CHART/$f" "${HA_DURABLE[@]}")" "$f missing PodDisruptionBudget"
done

# PLAT-02: the single-tenant HA references (replicaCount>1) MUST refuse to render
# on the in-memory defaults — per-pod RAM bus/TSDB/stores make /v1/results/latest,
# topology, TLS and endpoint reads diverge pod-to-pod behind the Service. The
# durable renders above (with ${HA_DURABLE[@]}) prove they render once shared
# backends are supplied.
for f in values-medium.yaml values-large.yaml; do
  if ha_mem_out="$(render -f "$CHART/$f" 2>&1)"; then
    fail "$f rendered a multi-replica deployment on in-memory stores (PLAT-02)"
  fi
  grep -q "multi-replica HA" <<<"$ha_mem_out" || fail "$f render refusal did not cite the PLAT-02 HA-durability guard: $ha_mem_out"
done

# 4a. TENANT-002: the multi-tenant reference profile must render the
# ClickHouse scoped-reader envs. The binary fails closed without these in
# ClickHouse-backed multi-tenant/regulated profiles; the chart must not make
# operators discover that only at pod startup.
multitenant="$(render -f "$CHART/values-multitenant.yaml" "${HA_DURABLE[@]}")"
need_fixed 'PROBECTL_DEPLOYMENT_PROFILE: "multi-tenant"' "$multitenant" "multi-tenant profile did not render PROBECTL_DEPLOYMENT_PROFILE=multi-tenant (TENANT-002)"
for env in PROBECTL_PATHSTORE_READER_USER PROBECTL_FLOWSTORE_READER_USER PROBECTL_OTELSTORE_READER_USER PROBECTL_EBPFSTORE_READER_USER; do
  need_fixed "$env: \"probectl_reader\"" "$multitenant" "multi-tenant profile did not render $env scoped reader user (TENANT-002)"
done
for env in PROBECTL_AUDIT_WORM_DIR PROBECTL_SIEM_ENABLED PROBECTL_SIEM_ENDPOINT; do
  need_fixed "$env:" "$multitenant" "multi-tenant profile did not render $env audit-retention watermark config (PRIVACY-001)"
done
need_fixed 'PROBECTL_IR_PUBLIC_KEY_DIR: "/var/lib/probectl/objects/ir-keys"' "$multitenant" "multi-tenant profile did not render the IR public keyring the provider plane requires for admission (DPR-011)"
need_fixed "name: $RUNTIME_SECRET" "$multitenant" "multi-tenant profile did not reference the shared runtime Secret (CONFIG-09e06212)"
# The render helper pins the WORM claim, so assert the mount exists here and
# that the profile itself ships a WORM claim of its own (DPR-116).
need_fixed "claimName: \"$WORM_CLAIM\"" "$multitenant" "multi-tenant profile did not mount a WORM claim (CONFIG-09e06212/DPR-116)"
need_fixed "existingClaim: probectl-provider-audit-worm" "$(cat "$CHART/values-multitenant.yaml")" "multi-tenant profile must declare its own WORM claim (DPR-116)"
if grep -q "PROBECTL_WORM_SIGNING_KEY_FILE" <<<"$multitenant"; then
  fail "multi-tenant profile rendered a per-pod WORM signing-key file (CONFIG-09e06212)"
fi

# 4b. WIRE-001: production-like profiles fail closed on plaintext datastore
#     transport. The config loader enforces this at boot; the chart catches the
#     same operator mistakes while rendering so a bad Secret/ConfigMap is never
#     applied.
if helm template probectl "$CHART" -f "$CHART/values-multitenant.yaml" \
  -f test/fixtures/helm-control-egress.yaml \
  "${HA_DURABLE[@]}" \
  --set ingress.host=h.example.com \
  --set ingress.tlsSecretName=probectl-tls --set 'control.trustedProxies={10.244.0.0/16}' \
  --set ingress.backendTLS.trustSecret="$BACKEND_TLS_SECRET" \
  --set ingress.backendTLS.serverName="$BACKEND_TLS_SERVER_NAME" \
  --set control.tls.existingSecret="$CONTROL_TLS_SECRET" \
  --set image.digest="$CONTROL_IMAGE_DIGEST" \
  --set secrets.envelopeKey="$KEY" \
  --set secrets.sessionHMACKey="$SESSION_KEY" \
  --set database.url="postgres://probectl:s3cret-not-default@db:5432/probectl?sslmode=disable" >/dev/null 2>&1; then
  fail "chart rendered plaintext multi-tenant database.url (WIRE-001)"
fi
if render -f "$CHART/values-multitenant.yaml" "${HA_DURABLE[@]}" \
     --set replicaCount=1 --set secrets.existingSecret= \
     --set secrets.envelopeKey="$KEY" --set secrets.sessionHMACKey="$SESSION_KEY" \
     --set-string control.extraEnv.PROBECTL_WORM_SIGNING_KEY_FILE=/tmp/render-only.key \
     --set database.url="postgres://probectl:s3cret-not-default@db:5432/probectl?sslmode=require" >/dev/null 2>&1; then
  fail "chart rendered unverified multi-tenant database.url (WIRE-001)"
fi
if render -f "$CHART/values-multitenant.yaml" "${HA_DURABLE[@]}" \
     --set replicaCount=1 --set secrets.existingSecret= \
     --set secrets.envelopeKey="$KEY" --set secrets.sessionHMACKey="$SESSION_KEY" \
     --set-string control.extraEnv.PROBECTL_WORM_SIGNING_KEY_FILE=/tmp/render-only.key \
     --set database.url="postgres://probectl:s3cret-not-default@db:5432/probectl?sslmode=verify-ca&sslrootcert=/etc/ssl/certs/ca-certificates.crt" >/dev/null 2>&1; then
  fail "chart rendered multi-tenant database.url without PostgreSQL hostname verification (WIRE-001)"
fi
if render -f "$CHART/values-multitenant.yaml" "${HA_DURABLE[@]}" \
     --set replicaCount=1 --set secrets.existingSecret= \
     --set secrets.envelopeKey="$KEY" --set secrets.sessionHMACKey="$SESSION_KEY" \
     --set-string control.extraEnv.PROBECTL_WORM_SIGNING_KEY_FILE=/tmp/render-only.key \
     --set database.url="postgres://probectl:s3cret-not-default@db:5432/probectl?sslmode=verify-full&sslrootcert=/etc/ssl/certs/ca-certificates.crt&sslmode=disable" >/dev/null 2>&1; then
  fail "chart rendered multi-tenant database.url with an overriding sslmode (WIRE-001)"
fi
if render -f "$CHART/values-multitenant.yaml" "${HA_DURABLE[@]}" \
     --set replicaCount=1 --set secrets.existingSecret= \
     --set secrets.envelopeKey="$KEY" --set secrets.sessionHMACKey="$SESSION_KEY" \
     --set-string control.extraEnv.PROBECTL_WORM_SIGNING_KEY_FILE=/tmp/render-only.key \
     --set database.url="postgres://probectl:s3cret-not-default@db:5432/probectl?sslmode=verify-full&sslrootcert=/etc/ssl/certs/ca-certificates.crt&ssl=true" >/dev/null 2>&1; then
  fail "chart rendered multi-tenant database.url with an overriding ssl alias (WIRE-001)"
fi
if render -f "$CHART/values-multitenant.yaml" "${HA_DURABLE[@]}" \
     --set replicaCount=1 --set secrets.existingSecret= \
     --set secrets.envelopeKey="$KEY" --set secrets.sessionHMACKey="$SESSION_KEY" \
     --set-string control.extraEnv.PROBECTL_WORM_SIGNING_KEY_FILE=/tmp/render-only.key \
     --set database.url="postgres://probectl:s3cret-not-default@db:5432/probectl?sslmode=verify-full" >/dev/null 2>&1; then
  fail "chart rendered multi-tenant database.url without sslrootcert (WIRE-001)"
fi
render -f "$CHART/values-multitenant.yaml" "${HA_DURABLE[@]}" \
  --set replicaCount=1 --set secrets.existingSecret= \
  --set secrets.envelopeKey="$KEY" --set secrets.sessionHMACKey="$SESSION_KEY" \
  --set-string control.extraEnv.PROBECTL_WORM_SIGNING_KEY_FILE=/tmp/render-only.key \
  --set database.url="postgres://probectl:s3cret-not-default@db:5432/probectl?sslmode=verify-full&sslrootcert=/etc/ssl/certs/ca-certificates.crt" >/dev/null
if render -f "$CHART/values-multitenant.yaml" "${HA_DURABLE[@]}" \
     --set-string control.extraEnv.PROBECTL_DATABASE_READ_URL="postgres://probectl_reader:s3cret-not-default@db-ro:5432/probectl?sslmode=prefer" >/dev/null 2>&1; then
  fail "chart rendered plaintext multi-tenant PROBECTL_DATABASE_READ_URL (WIRE-001)"
fi
if render -f "$CHART/values-multitenant.yaml" "${HA_DURABLE[@]}" \
     --set-string control.extraEnv.PROBECTL_DATABASE_READ_URL="postgres://probectl_reader:s3cret-not-default@db-ro:5432/probectl?sslmode=require" >/dev/null 2>&1; then
  fail "chart rendered unverified multi-tenant PROBECTL_DATABASE_READ_URL (WIRE-001)"
fi
if render -f "$CHART/values-multitenant.yaml" "${HA_DURABLE[@]}" \
     --set-string control.extraEnv.PROBECTL_DATABASE_READ_URL="postgres://probectl_reader:s3cret-not-default@db-ro:5432/probectl?sslmode=verify-ca&sslrootcert=/etc/ssl/certs/ca-certificates.crt" >/dev/null 2>&1; then
  fail "chart rendered multi-tenant PROBECTL_DATABASE_READ_URL without PostgreSQL hostname verification (WIRE-001)"
fi
if render -f "$CHART/values-multitenant.yaml" "${HA_DURABLE[@]}" \
     --set-string control.extraEnv.PROBECTL_DATABASE_READ_URL="postgres://probectl_reader:s3cret-not-default@db-ro:5432/probectl?sslmode=verify-full" >/dev/null 2>&1; then
  fail "chart rendered multi-tenant PROBECTL_DATABASE_READ_URL without sslrootcert (WIRE-001)"
fi
if read_url_error="$(render -f "$CHART/values-multitenant.yaml" "${HA_DURABLE[@]}" \
     --set-string control.extraEnv.PROBECTL_DATABASE_READ_URL="postgres://probectl_reader:FAKE_REPLICA_SECRET@db-ro:5432/probectl?sslmode=verify-full&sslrootcert=/etc/ssl/certs/ca-certificates.crt" 2>&1 >/dev/null)"; then
  fail "chart rendered a credential-bearing replica DSN into a plaintext ConfigMap (G7-6)"
fi
need_fixed 'control.extraEnv.PROBECTL_DATABASE_READ_URL is reserved' "$read_url_error" "replica DSN refusal came from an unrelated render error"
if render -f "$CHART/values-multitenant.yaml" "${HA_DURABLE[@]}" \
     --set-string control.extraEnv.PROBECTL_FLOWSTORE_URL="http://clickhouse:8123" >/dev/null 2>&1; then
  fail "chart rendered plaintext multi-tenant PROBECTL_FLOWSTORE_URL (WIRE-001)"
fi
if render -f "$CHART/values-multitenant.yaml" "${HA_DURABLE[@]}" \
     --set-string control.extraEnv.PROBECTL_DATAPLANES="us=http://clickhouse-us:8123" >/dev/null 2>&1; then
  fail "chart rendered plaintext multi-tenant PROBECTL_DATAPLANES (WIRE-001)"
fi
multitenant_tls="$(render -f "$CHART/values-multitenant.yaml" "${HA_DURABLE[@]}" \
  --set-string control.extraEnv.PROBECTL_FLOWSTORE_URL="https://clickhouse:8443" \
  --set-string control.extraEnv.PROBECTL_DATAPLANES="us=https://clickhouse-us:8443")"
need_fixed 'name: "probectl-provider-runtime"' "$multitenant_tls" "multi-tenant profile omitted its external runtime Secret reference"
need_fixed 'PROBECTL_FLOWSTORE_URL: "https://clickhouse:8443"' "$multitenant_tls" "multi-tenant profile rejected/rendered wrong TLS ClickHouse URL (WIRE-001)"
need_fixed 'PROBECTL_DATAPLANES: "us=https://clickhouse-us:8443"' "$multitenant_tls" "multi-tenant profile rejected/rendered wrong TLS dataplane URL (WIRE-001)"

# 5. Every profile lints clean — EVERY values-*.yaml in the chart, so a new
# profile can never ship un-linted by being forgotten here (the strict and
# multiregion profiles once were).
for f in values.yaml $(cd "$CHART" && ls values-*.yaml); do
  # PLAT-02: HA profiles (replicaCount>1) now require durable bus/TSDB/stores;
  # supply them so lint renders a complete deployment (harmless at replicaCount=1).
  lint_values=(-f test/fixtures/helm-control-egress.yaml -f "$CHART/$f")
  if [ "$f" = values.yaml ] || [ "$f" = values-strict.yaml ]; then
    lint_values=(-f "$CHART/$f" -f test/fixtures/helm-control-egress.yaml)
  fi
  helm lint "$CHART" "${lint_values[@]}" "${HA_DURABLE[@]}" \
    --set ingress.host=h.example.com --set ingress.tlsSecretName=probectl-tls --set 'control.trustedProxies={10.244.0.0/16}' \
    --set ingress.backendTLS.trustSecret="$BACKEND_TLS_SECRET" \
    --set ingress.backendTLS.serverName="$BACKEND_TLS_SERVER_NAME" \
    --set control.tls.existingSecret="$CONTROL_TLS_SECRET" \
    --set image.digest="$CONTROL_IMAGE_DIGEST" \
    --set secrets.existingSecret="$RUNTIME_SECRET" \
    --set database.url="postgres://probectl:s3cret-not-default@db:5432/probectl?sslmode=require" \
    --set objectStore.enabled=true \
    --set-string objectStore.mountPath="$OBJECTSTORE_MOUNT" \
    --set-string objectStore.existingClaim="$OBJECTSTORE_CLAIM" \
    --set audit.worm.enabled=true \
    --set-string audit.worm.existingClaim="$WORM_CLAIM" \
    --set-string control.extraEnv.PROBECTL_SIEM_ENABLED=true \
    --set-string control.extraEnv.PROBECTL_SIEM_ENDPOINT=https://siem.example/ingest \
    >/dev/null || fail "$f failed helm lint"
done

echo "helm hardening gate: OK (default + every values-* profile)"

# ── Agent chart (U-016): the eBPF agent's privilege contract is EXPLICIT ────
AGENT="${AGENT_CHART:-deploy/helm/probectl-agent}"
AGENT_IMAGE_TAG="0.4.0@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
helm lint "$AGENT" --set tenantID=gate --set agentID=gate --set 'bus.brokers={kafka:9093}' --set-string image.tag="$AGENT_IMAGE_TAG" >/dev/null \
  || fail "agent chart does not lint"

arender() { helm template agent "$AGENT" --set tenantID=gate --set agentID=gate --set 'bus.brokers={kafka:9093}' --set-string image.tag="$AGENT_IMAGE_TAG" "$@"; }
agent="$(arender)"
need "kind: DaemonSet"                  "$agent" "agent: not a DaemonSet"
need "@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" "$agent" "agent: digest-pinned image did not render"
# SUPPLY-001: this privileged chart must render the deployment-time signature
# verifier by default. Digest pinning alone is not provenance; the Kyverno
# ImageValidatingPolicy (policies.kyverno.io/v1; Kyverno 1.19 deprecates the
# kyverno.io/v1 ClusterPolicy verifyImages form) requires the image digest and
# the keyless release-workflow signature before a Pod is admitted.
# agent_kyverno_checks <render> — prints the first violation, returns 1.
agent_kyverno_checks() {
  local r="$1" ivp vp
  ivp="$(awk '/^---/{ if (keep) printf "%s", buf; buf=""; keep=0; next } { buf = buf $0 "\n" } $0 == "kind: ImageValidatingPolicy" { keep=1 } END { if (keep) printf "%s", buf }' <<<"$r")"
  vp="$(awk '/^---/{ if (keep) printf "%s", buf; buf=""; keep=0; next } { buf = buf $0 "\n" } $0 == "kind: ValidatingPolicy" { keep=1 } END { if (keep) printf "%s", buf }' <<<"$r")"
  [ -n "$ivp" ] || { echo "agent: image-integrity ImageValidatingPolicy missing (SUPPLY-001)"; return 1; }
  grep -qx "apiVersion: policies.kyverno.io/v1" <<<"$ivp" || { echo "agent: image-integrity policy is not policies.kyverno.io/v1 (RTO-12)"; return 1; }
  grep -Eq "^kind: ClusterPolicy$" <<<"$r" && { echo "agent: a deprecated kyverno.io/v1 ClusterPolicy is rendered (RTO-12)"; return 1; }
  grep -q "probectl-agent-image-integrity" <<<"$ivp" || { echo "agent: image-integrity policy name missing (SUPPLY-001)"; return 1; }
  grep -q "verifyImageSignatures(i, \[attestors.probectl\]) > 0" <<<"$ivp" || { echo "agent: Kyverno image signature validation missing (SUPPLY-001)"; return 1; }
  grep -qx "    required: true" <<<"$ivp" || { echo "agent: image signature verification is not required (SUPPLY-001)"; return 1; }
  grep -qx "    verifyDigest: true" <<<"$ivp" || { echo "agent: image digest verification is not enforced (SUPPLY-001)"; return 1; }
  [ "$(grep -A1 -x "  validationActions:" <<<"$ivp" | tail -1)" = "    - Deny" ] || { echo "agent: image-integrity policy is not enforcing (validationActions [Deny]) (SUPPLY-001/RTO-12)"; return 1; }
  grep -qx "  failurePolicy: Fail" <<<"$ivp" || { echo "agent: image-integrity policy does not fail closed when Kyverno is unreachable (RTO-12)"; return 1; }
  grep -q "validationFailureAction" <<<"$r" && { echo "agent: a policy renders Kyverno's deprecated validationFailureAction (RTO-12)"; return 1; }
  grep -Fq -- '- glob: "ghcr.io/ctlplne/probectl-ebpf-agent*"' <<<"$ivp" || { echo "agent: matchImageReferences not derived from image.repository (RTO-12)"; return 1; }
  grep -Fq 'release\\.yml@refs/tags' <<<"$ivp" || { echo "agent: release workflow OIDC subject is not pinned (SUPPLY-001)"; return 1; }
  grep -q "probectl-agent-capability-posture" <<<"$vp" || { echo "agent: capability posture ValidatingPolicy missing (EBPF-007)"; return 1; }
  [ "$(grep -A1 -x "  validationActions:" <<<"$vp" | tail -1)" = "    - Audit" ] || { echo "agent: capability posture policy must report, not hide, legacy/extra capabilities (EBPF-007)"; return 1; }
  [ "$(grep -A2 -x "  evaluation:" <<<"$vp" | tail -1)" = "      enabled: true" ] || { echo "agent: capability posture policy must scan existing pods (EBPF-007)"; return 1; }
  grep -Fq "'ALL' in caps.?drop.orValue([])" <<<"$vp" && grep -Fq "caps.?add.orValue([]).all(k, k in ['BPF', 'PERFMON'])" <<<"$vp" \
    || { echo "agent: capability posture policy does not check added/dropped capabilities (EBPF-007)"; return 1; }
  grep -q "SYS_ADMIN is legacy break-glass" <<<"$vp" || { echo "agent: capability posture policy does not report legacy SYS_ADMIN (EBPF-007)"; return 1; }
  return 0
}
why="$(agent_kyverno_checks "$agent")" || fail "$why"
# RTO-12: Kyverno deletes its webhooks when scaled to zero, while the policy
# still reads Ready. The observe-only admission-check CronJob detects it: the
# agent image, get-only RBAC on two named objects, no automounted token.
agent_cronjob="$(awk '/^kind: CronJob$/,/^---/' <<<"$agent")"
agent_check_role="$(awk '/^kind: ClusterRole$/,/^---/' <<<"$agent")"
need "- admission-check" "$agent_cronjob" "agent: no observe-only admission-check CronJob for vanished Kyverno webhooks (RTO-12)"
need "automountServiceAccountToken: false" "$agent_cronjob" "agent: admission-check pod automounts a long-lived SA token (RTO-12)"
need "expirationSeconds: 600" "$agent_cronjob" "agent: admission-check pod token is not short-lived (RTO-12)"
need "runAsNonRoot: true" "$agent_cronjob" "agent: admission-check pod is not non-root (RTO-12)"
[ "$(grep -c '^    verbs:' <<<"$agent_check_role")" -eq 2 ] && [ -z "$(grep '^    verbs:' <<<"$agent_check_role" | grep -vx '    verbs: \["get"\]')" ] \
  || fail "agent: admission-check ClusterRole can do more than get two named objects (observe-only, G7-8)"
# Non-vacuity: each planted regression of the rendered policies must be caught.
for plant in 's/^    - Deny$/    - Audit/' 's/^  failurePolicy: Fail$/  failurePolicy: Ignore/' \
    's/^kind: ImageValidatingPolicy$/kind: ClusterPolicy/' 's/^    verifyDigest: true$/    verifyDigest: false/' \
    "s/'ALL' in caps/'NONE' in caps/" 's/^      enabled: true$/      enabled: false/'; do
  agent_kyverno_checks "$(sed "$plant" <<<"$agent")" >/dev/null && fail "agent: planted policy regression '$plant' was not caught (gate is vacuous)"
done
need 'drop: \["ALL"\]'                  "$agent" "agent: capabilities not dropped to ALL"
need '"BPF", "PERFMON"'                 "$agent" "agent: minimal capability pair not declared"
need "seccompProfile"                   "$agent" "agent: no seccomp profile"
# EBPF-003: the strict default-deny profile is the DEFAULT for this privileged
# agent — not RuntimeDefault — and the chart installs it onto the node itself.
need "type: Localhost"                  "$agent" "agent: seccomp not Localhost by default (EBPF-003)"
need "localhostProfile: probectl/seccomp.json" "$agent" "agent: strict seccomp profile path missing"
need "install-seccomp-profile"          "$agent" "agent: no initContainer installing the strict seccomp profile (EBPF-003)"
need "kind: ConfigMap"                  "$agent" "agent: bundled seccomp ConfigMap missing"
grep -q "type: RuntimeDefault" <<<"$(awk '/- name: agent$/,/volumeMounts:/' <<<"$agent")" && fail "agent: RuntimeDefault on the agent container in the DEFAULT profile — strict Localhost is the hardened default (EBPF-003)"
# The opt-out portable baseline still renders cleanly.
need "type: RuntimeDefault" "$(awk '/- name: agent$/,/volumeMounts:/' <<<"$(arender --set seccomp.type=RuntimeDefault)")" "agent: RuntimeDefault opt-out broken"
need "readOnlyRootFilesystem: true"     "$agent" "agent: root filesystem not read-only"
need "allowPrivilegeEscalation: false"  "$agent" "agent: privilege escalation not disabled"
need "automountServiceAccountToken: false" "$agent" "agent: SA token automounted"
need "/sys/kernel/btf/vmlinux"          "$agent" "agent: BTF host mount missing"
# DPR-345: L4 attaches a raw tracepoint (no tracefs), so the default render
# mounts no tracefs; only the consented L7 render does (checked below).
grep -qF "/sys/kernel/tracing" <<<"$agent" && fail "agent: default render mounts tracefs, which only the consented L7 path uses (DPR-345)"
need "limits:"                          "$agent" "agent: no resource limits"
# OPS-001/WIRE-004: the DaemonSet ships real liveness + readiness probes
# without opening a plaintext health listener by default.
need "livenessProbe:"                   "$agent" "agent: no liveness probe (OPS-001)"
need "readinessProbe:"                  "$agent" "agent: no readiness probe (OPS-001)"
need "exec:"                            "$agent" "agent: default health probe is not exec-based (WIRE-004)"
need "healthcheck"                      "$agent" "agent: exec healthcheck command missing (WIRE-004)"
need "--live"                           "$agent" "agent: liveness exec probe missing --live (WIRE-004)"
need "--ready"                          "$agent" "agent: readiness exec probe missing --ready (WIRE-004)"
need "health_state_dir:"                "$agent" "agent: health state directory not rendered (WIRE-004)"
if grep -q "httpGet:" <<<"$agent"; then
  fail "agent: default chart renders plaintext httpGet health probes (WIRE-004)"
fi
if grep -q "containerPort: 9090" <<<"$agent"; then
  fail "agent: default chart opens plaintext health port 9090 (WIRE-004)"
fi
if arender --set health.mode=http --set health.allowPlaintextHTTP=true >/dev/null 2>&1; then
  fail "agent chart rendered removed HTTP health mode (WIRE-004)"
fi
if arender --set health.allowPlaintextHTTP=true >/dev/null 2>&1; then
  fail "agent chart accepted removed plaintext health acknowledgment (WIRE-004)"
fi
# H6: /metrics stays disabled unless an operator explicitly enables pod
# scraping with a TLS Secret. A remote plaintext metrics port must never render.
if grep -q "prometheus.io/scrape" <<<"$agent"; then
  fail "agent: default chart advertises a pod-network metrics scrape without TLS opt-in (H6/WIRE-004)"
fi
if grep -q 'kind: PodMonitor' <<<"$agent"; then
  fail "agent: default chart renders an unconfigured PodMonitor"
fi
if helm template agent "$AGENT" --set tenantID=gate --set agentID=gate --set 'bus.brokers={kafka:9093}' \
     --set-string image.tag="$AGENT_IMAGE_TAG" --set metrics.enabled=true >/dev/null 2>&1; then
  fail "agent chart rendered pod-network metrics without metrics.tls.existingSecret (H6/WIRE-004)"
fi
metrics_agent="$(arender --set metrics.enabled=true --set metrics.tls.existingSecret=agent-metrics-tls)"
need 'prometheus.io/scrape: "true"'      "$metrics_agent" "agent: metrics scrape annotation missing (H6)"
need 'prometheus.io/scheme: "https"'     "$metrics_agent" "agent: metrics scrape is not HTTPS (H6/WIRE-004)"
need 'containerPort: 9467'                "$metrics_agent" "agent: metrics port missing (H6)"
need 'PROBECTL_EBPF_METRICS_ADDR'         "$metrics_agent" "agent: metrics bind configuration missing (H6)"
need 'PROBECTL_EBPF_METRICS_TLS_CERT_FILE' "$metrics_agent" "agent: metrics TLS certificate not wired (H6)"
need 'PROBECTL_EBPF_METRICS_TLS_KEY_FILE' "$metrics_agent" "agent: metrics TLS key not wired (H6)"
need 'secretName: agent-metrics-tls'      "$metrics_agent" "agent: metrics TLS Secret not mounted (H6)"
if arender --set metrics.podMonitor.enabled=true >/dev/null 2>&1; then
  fail "agent chart rendered a PodMonitor without metrics.enabled"
fi
if arender --set metrics.enabled=true --set metrics.podMonitor.enabled=true >/dev/null 2>&1; then
  fail "agent chart rendered a PodMonitor without the TLS Secret"
fi
if arender --set metrics.enabled=true --set metrics.tls.existingSecret=agent-metrics-tls \
     --set metrics.podMonitor.enabled=true >/dev/null 2>&1; then
  fail "agent chart rendered a PodMonitor without a CA ConfigMap"
fi
if arender --set metrics.enabled=true --set metrics.tls.existingSecret=agent-metrics-tls \
     --set metrics.podMonitor.enabled=true --set metrics.podMonitor.caConfigMap.name=agent-metrics-ca \
     --set metrics.podMonitor.caConfigMap.key= >/dev/null 2>&1; then
  fail "agent chart rendered a PodMonitor without a CA ConfigMap key"
fi
if arender --set metrics.enabled=true --set metrics.tls.existingSecret=agent-metrics-tls \
     --set metrics.podMonitor.enabled=true --set metrics.podMonitor.caConfigMap.name=agent-metrics-ca >/dev/null 2>&1; then
  fail "agent chart rendered a PodMonitor without a certificate server name"
fi
monitored_agent="$(arender --set metrics.enabled=true --set metrics.tls.existingSecret=agent-metrics-tls \
  --set metrics.podMonitor.enabled=true --set metrics.podMonitor.caConfigMap.name=agent-metrics-ca \
  --set metrics.podMonitor.serverName=agent-metrics.example.internal)"
need 'kind: PodMonitor' "$monitored_agent" "agent: configured PodMonitor missing"
need 'port: metrics' "$monitored_agent" "agent: PodMonitor must use the named TLS port"
need 'scheme: https' "$monitored_agent" "agent: PodMonitor must scrape over HTTPS"
need 'name: "agent-metrics-ca"' "$monitored_agent" "agent: PodMonitor CA ConfigMap missing"
need 'key: "ca.crt"' "$monitored_agent" "agent: PodMonitor CA key missing"
need 'configMap:' "$monitored_agent" "agent: PodMonitor must not read the private-key Secret"
need 'serverName: "agent-metrics.example.internal"' "$monitored_agent" "agent: PodMonitor certificate name missing"
need 'insecureSkipVerify: false' "$monitored_agent" "agent: PodMonitor must verify the server certificate"
if grep -q 'prometheus.io/scrape' <<<"$monitored_agent"; then
  fail "agent: PodMonitor and legacy annotation would cause duplicate scrapes"
fi
if grep -q 'insecureSkipVerify: true\|scheme: http$' <<<"$monitored_agent"; then
  fail "agent: PodMonitor weakened TLS verification"
fi
# D-43 R3: the opt-in agent alert pack watches the channel certificate's expiry;
# it is off by default and needs the agent's scraped metrics.
grep -q "kind: PrometheusRule" <<<"$agent" && fail "agent: default render ships a PrometheusRule nobody enabled (D-43 R3)"
if helm template agent "$AGENT" --set tenantID=gate --set agentID=gate --set 'bus.brokers={kafka:9093}' \
     --set-string image.tag="$AGENT_IMAGE_TAG" --set metrics.prometheusRule.enabled=true >/dev/null 2>&1; then
  fail "agent chart rendered the alert pack without metrics.enabled (D-43 R3)"
fi
agent_rules="$(arender --set metrics.enabled=true --set metrics.tls.existingSecret=agent-metrics-tls --set metrics.prometheusRule.enabled=true)"
need "alert: ProbectlEBPFChannelCertExpiring" "$agent_rules" "agent: no alert on the channel certificate's expiry (D-43 R3)"
need "probectl_ebpf_control_plane_cert_not_after_unix_seconds > 0" "$agent_rules" "agent: the expiry alert would fire for agents with no channel (D-43 R3)"
# EBPF-002: L7 capture must render the full runtime contract, and enabled
# capture without scope must fail at template time.
if helm template agent "$AGENT" --set tenantID=gate --set agentID=gate --set 'bus.brokers={kafka:9093}' \
     --set-string image.tag="$AGENT_IMAGE_TAG" \
     --set l7Capture.enabled=true \
     --set l7Capture.consentTenant=gate >/dev/null 2>&1; then
  fail "agent chart rendered L7 capture without l7Capture.scope (EBPF-002)"
fi
l7="$(arender --set l7Capture.enabled=true --set l7Capture.consentTenant=gate --set controlPlane.grpcAddr=control:9443 --set controlPlane.apiURL=https://control:8080 --set controlPlane.identity.existingSecret=ebpf-identity \
       --set-json 'l7Capture.scope=["exe:/usr/bin/nginx"]' \
       --set l7Capture.redaction=length --set l7Capture.kernelWindow=0)"
need "l7_capture_scope:"                "$l7" "agent: L7 scope not rendered (EBPF-002)"
need "exe:/usr/bin/nginx"               "$l7" "agent: L7 scoped workload not rendered (EBPF-002)"
need "l7_capture_redaction: \"length\"" "$l7" "agent: L7 redaction not rendered (EBPF-002)"
need "l7_capture_kernel_window: 0"      "$l7" "agent: L7 kernel window not rendered (EBPF-002)"

# D-43 S1: consented capture never runs unfloored or unaudited — enabling it
# without the control-plane policy channel refuses to render.
if helm template agent "$AGENT" --set tenantID=gate --set agentID=gate --set 'bus.brokers={kafka:9093}' \
     --set-string image.tag="$AGENT_IMAGE_TAG" --set l7Capture.enabled=true --set l7Capture.consentTenant=gate \
     --set-json 'l7Capture.scope=["exe:/usr/bin/nginx"]' >/dev/null 2>&1; then
  fail "agent chart rendered consented L7 capture without the control-plane policy channel (D-43 S1)"
fi

# D-43 regression test (a), helm half: the DEFAULT render grants no capture
# privilege and states no capture. hostPID, the node cgroupfs mount, the node
# library mount and CAP_SYS_PTRACE exist only on the consented L7 path
# (D-02/D-02a); a default install must carry none of them.
agent_default_ds="$(awk '/kind: DaemonSet$/,/^---/' <<<"$agent")"
for priv in "hostPID: true" "SYS_PTRACE" "name: hostcgroup" "name: node-lib-" "l7_capture_enabled: true" "l7_capture_consent_tenant"; do
  grep -qF "$priv" <<<"$agent_default_ds$(awk '/kind: ConfigMap$/,/^---/' <<<"$agent")" \
    && fail "agent: default render carries L7 capture privilege or consent '$priv' (D-43 (a), D-02/D-02a)"
done
# The consented render carries them (so the absence above is not vacuous) and
# defaults its redaction to metadata (D-43 refinement 2).
l7_default="$(arender --set l7Capture.enabled=true --set l7Capture.consentTenant=gate --set controlPlane.grpcAddr=control:9443 --set controlPlane.apiURL=https://control:8080 --set controlPlane.identity.existingSecret=ebpf-identity \
       --set-json 'l7Capture.scope=["exe:/usr/bin/nginx"]')"
need "hostPID: true"                      "$l7_default" "agent: consented L7 render lost hostPID (D-02a)"
need "SYS_PTRACE"                         "$l7_default" "agent: consented L7 render lost CAP_SYS_PTRACE (D-02a)"
need "l7_capture_redaction: \"metadata\"" "$l7_default" "agent: consented L7 capture must default to metadata redaction (D-43)"
need "name: hostcgroup"                   "$l7_default" "agent: consented L7 render lost the node cgroupfs mount (DPR-127)"
need "name: node-lib-0"                   "$l7_default" "agent: consented L7 render lost the node library mount (DPR-124)"
need "mountPath: /sys/kernel/tracing"     "$l7_default" "agent: consented L7 render lost the tracefs mount the uprobe attach writes (DPR-125)"
# D-43 refinement 3: the policy channel to the control plane is mTLS-only — an
# address without the identity Secret refuses to render; with it, the identity
# is mounted read-only and the agent config names it.
if helm template agent "$AGENT" --set tenantID=gate --set agentID=gate --set 'bus.brokers={kafka:9093}' \
     --set-string image.tag="$AGENT_IMAGE_TAG" --set controlPlane.grpcAddr=control:9443 >/dev/null 2>&1; then
  fail "agent chart rendered the control-plane policy channel without an mTLS identity Secret (D-43)"
fi
# D-43 R2: the channel certificate lives a day, so the channel also needs the
# rotation endpoint — an address without an https:// apiURL refuses to render.
for bad in "" "http://control:8080"; do
  if helm template agent "$AGENT" --set tenantID=gate --set agentID=gate --set 'bus.brokers={kafka:9093}' \
       --set-string image.tag="$AGENT_IMAGE_TAG" --set controlPlane.grpcAddr=control:9443 \
       --set controlPlane.identity.existingSecret=ebpf-identity --set "controlPlane.apiURL=$bad" >/dev/null 2>&1; then
    fail "agent chart rendered the control-plane policy channel without an https rotation endpoint ('$bad', D-43 R2)"
  fi
done
cp_render="$(helm template agent "$AGENT" --namespace obs --set tenantID=gate --set agentID=gate --set 'bus.brokers={kafka:9093}' \
  --set-string image.tag="$AGENT_IMAGE_TAG" --set controlPlane.grpcAddr=control:9443 \
  --set controlPlane.apiURL=https://control:8080 --set controlPlane.identity.existingSecret=ebpf-identity)"
need 'grpc_addr: "control:9443"'           "$cp_render" "agent: control-plane policy channel not rendered (D-43)"
need "ca_file: /etc/probectl/identity-seed/server-ca.pem" "$cp_render" "agent: control-plane channel does not verify the server (D-43)"
need "secretName: ebpf-identity"           "$cp_render" "agent: control-plane identity Secret not mounted (D-43)"
grep -A2 "name: control-plane-identity$" <<<"$cp_render" | grep -q "readOnly: true" \
  || fail "agent: control-plane identity must be mounted read-only (D-43)"
# D-43 R2: the Secret seeds a writable node-local identity the agent rotates
# through the API; it survives pod recreation and is this release's alone.
need 'rotate_url: "https://control:8080"'   "$cp_render" "agent: the channel certificate is never rotated (D-43 R2)"
need "identity_seed_dir: /etc/probectl/identity-seed" "$cp_render" "agent: the registered identity does not seed the rotated one (D-43 R2)"
need "cert_file: /var/lib/probectl-ebpf-agent/identity/cert.pem" "$cp_render" "agent: the channel certificate is not the rotated one (D-43 R2)"
need 'path: "/var/lib/probectl-ebpf-agent/obs/agent-probectl-agent"' "$cp_render" "agent: rotated identity is not a per-namespace, per-release node directory (D-43 R2)"
grep -A3 "name: control-plane-identity-state$" <<<"$(awk '/^      volumes:/,0' <<<"$cp_render")" | grep -q "type: DirectoryOrCreate" \
  || fail "agent: rotated identity is not kept on the node across pod recreation (D-43 R2)"
grep -A2 "name: control-plane-identity-state$" <<<"$(awk '/volumeMounts:/,/^      volumes:/' <<<"$cp_render")" | grep -q "readOnly: true" \
  && fail "agent: the rotated identity directory is read-only — rotation cannot write (D-43 R2)"
grep -q "control-plane-identity-state" <<<"$agent" && fail "agent: default render mounts a node identity directory nobody configured (D-43 R2)"
grep -q "control_plane:" <<<"$agent" && fail "agent: default render opened a control-plane channel nobody configured (D-43)"

# F28: Kubernetes rollout evidence is off by default. On, each Pod gets a token
# for that one purpose, and the collector is a separate identity that may only
# list Pods in its own namespace.
grep -qi "rollout" <<<"$agent" && fail "agent: default render carries Kubernetes rollout evidence nobody turned on"
rollout_args=(--namespace obs --set tenantID=gate --set agentID=gate --set 'bus.brokers={kafka:9093}' --set-string image.tag="$AGENT_IMAGE_TAG"
  --set rolloutEvidence.kubernetes.enabled=true --set rolloutEvidence.kubernetes.collector.agentID=collector
  --set rolloutEvidence.kubernetes.collector.bindingID=binding --set rolloutEvidence.kubernetes.collector.identity.existingSecret=evidence-identity
  --set controlPlane.grpcAddr=control:9443 --set controlPlane.apiURL=https://control:8080 --set controlPlane.identity.existingSecret=ebpf-identity)
rollout="$(helm template agent "$AGENT" "${rollout_args[@]}")"
for refused in controlPlane.grpcAddr= rolloutEvidence.kubernetes.collector.agentID= rolloutEvidence.kubernetes.collector.agentID=gate \
  rolloutEvidence.kubernetes.collector.bindingID= rolloutEvidence.kubernetes.collector.identity.existingSecret=; do
  if helm template agent "$AGENT" "${rollout_args[@]}" --set "$refused" >/dev/null 2>&1; then
    fail "agent chart rendered rollout evidence with $refused"
  fi
done
rollout_ds="$(awk '/kind: DaemonSet$/,/^---/' <<<"$rollout")"
need 'probectl.dev/agent-id: "gate"' "$rollout_ds" "agent: the Pods do not say which agent they are"
need "audience: probectl-rollout" "$rollout_ds" "agent: the Pod token is not limited to rollout evidence"
need "expirationSeconds: 600" "$rollout_ds" "agent: the Pod token does not expire within ten minutes"
need "automountServiceAccountToken: false" "$rollout_ds" "agent: rollout evidence gave the agent a token for the Kubernetes API"
need "token_file: /var/run/secrets/probectl-rollout/token" "$rollout" "agent: the agent does not present its Pod token"
rollout_role="$(awk '/^kind: Role$/,/^---/' <<<"$rollout")"
[ "$(sed -n '/^rules:/,$p' <<<"$rollout_role" | grep -v -- '^---' | tr -d ' \n')" = 'rules:-apiGroups:[""]resources:["pods"]verbs:["list"]' ] \
  || fail "agent: the evidence collector may do more than list Pods"
[ "$(grep -cE "^kind: ClusterRole" <<<"$rollout")" = "$(grep -cE "^kind: ClusterRole" <<<"$agent")" ] \
  || fail "agent: the evidence collector reaches beyond its namespace"
rollout_deploy="$(awk '/^kind: Deployment$/,0' <<<"$rollout")"
for hardened in "runAsNonRoot: true" "readOnlyRootFilesystem: true" "allowPrivilegeEscalation: false" 'drop: ["ALL"]' '"--rollout-evidence-only"'; do
  need_fixed "$hardened" "$rollout_deploy" "agent: the evidence collector lacks $hardened"
done
need "app.kubernetes.io/instance: agent-rollout-evidence" "$rollout_deploy" "agent: the DaemonSet's selectors match the evidence collector"

# EBPF-004: legacy SYS_ADMIN is fenced behind an explicit acknowledgment.
agent_ds="$(awk '/kind: DaemonSet$/,/^---/' <<<"$agent")"
grep -q "SYS_ADMIN" <<<"$agent_ds" && fail "agent: SYS_ADMIN in the DEFAULT DaemonSet (legacy mode only)"
if helm template agent "$AGENT" --set tenantID=gate --set agentID=gate --set 'bus.brokers={kafka:9093}' \
     --set-string image.tag="$AGENT_IMAGE_TAG" --set capabilityMode=legacy >/dev/null 2>&1; then
  fail "agent chart rendered legacy SYS_ADMIN without legacyKernelRingBufferAck (EBPF-004)"
fi
legacy="$(arender --set capabilityMode=legacy --set legacyKernelRingBufferAck=i-confirm-runtime-ring-buffer-support)"
need "SYS_ADMIN" "$legacy" "agent: acknowledged legacy mode missing SYS_ADMIN"
need "probectl-agent-capability-posture" "$legacy" "agent: acknowledged legacy mode lost capability posture audit policy (EBPF-007)"
need "kind: ValidatingPolicy" "$legacy" "agent: acknowledged legacy mode must still report capability posture (EBPF-007)"
[ "$(grep -A1 -x "  validationActions:" <<<"$(awk '/^kind: ValidatingPolicy$/,0' <<<"$legacy")" | sed -n 2p)" = "    - Audit" ] \
  || fail "agent: acknowledged legacy mode must still report capability posture (EBPF-007)"

# fail-closed rendering: no tenant, or plaintext kafka without the explicit
# dev override, must refuse (guardrail 1 / U-010).
if helm template agent "$AGENT" --set agentID=t --set 'bus.brokers={k:9093}' --set-string image.tag="$AGENT_IMAGE_TAG" >/dev/null 2>&1; then
  fail "agent chart rendered WITHOUT a tenantID"
fi
# DPR-051: without the registered collector identity the control plane
# rejects every batch (TENANT-101), so the chart must refuse to render.
if helm template agent "$AGENT" --set tenantID=t --set 'bus.brokers={k:9093}' --set-string image.tag="$AGENT_IMAGE_TAG" >/dev/null 2>&1; then
  fail "agent chart rendered WITHOUT an agentID (DPR-051)"
fi
if helm template agent "$AGENT" --set tenantID=t --set agentID=t --set 'bus.brokers={k:9093}' --set-string image.tag="0.4.0" >/dev/null 2>&1; then
  fail "agent chart rendered a privileged tag-only image without image.allowTagOnly=true (RED-003)"
fi
if helm template agent "$AGENT" --set tenantID=t --set agentID=t --set 'bus.brokers={k:9093}' \
     --set image.allowTagOnly=true --set-string image.tag=0.4.0 >/dev/null 2>&1; then
  fail "agent chart rendered tag-only break-glass while image-integrity admission stayed enabled (SUPPLY-001)"
fi
if helm template agent "$AGENT" --set tenantID=t --set agentID=t --set 'bus.brokers={k:9093}' \
     --set admission.imageIntegrity.enabled=false --set-string image.tag="$AGENT_IMAGE_TAG" >/dev/null 2>&1; then
  fail "agent chart disabled image-integrity admission without admission.imageIntegrity.acceptedRisk (SUPPLY-001)"
fi
if helm template agent "$AGENT" --set tenantID=t --set agentID=t --set 'bus.brokers={k:9093}' \
     --set admission.imageIntegrity.failureAction=Audit \
     --set-string image.tag="$AGENT_IMAGE_TAG" >/dev/null 2>&1; then
  fail "agent chart rendered non-enforcing image-integrity admission without admission.imageIntegrity.acceptedRisk (RED-003)"
fi
tag_break_glass="$(arender \
  --set image.allowTagOnly=true \
  --set-string image.tag=0.4.0 \
  --set admission.imageIntegrity.enabled=false \
  --set-string admission.imageIntegrity.acceptedRisk=dev-registry-has-equivalent-admission-control)"
need "probectl-ebpf-agent:0.4.0" "$tag_break_glass" "agent: tag-only break-glass render failed"
grep -q "probectl-agent-image-integrity" <<<"$tag_break_glass" && fail "agent: accepted tag-only break-glass still rendered the image-integrity Kyverno verifier"
need "probectl-agent-capability-posture" "$tag_break_glass" "agent: tag-only break-glass lost capability posture audit policy (EBPF-007)"
audit_break_glass="$(arender \
  --set admission.imageIntegrity.failureAction=Audit \
  --set-string admission.imageIntegrity.acceptedRisk=dev-registry-has-equivalent-admission-control)"
[ "$(grep -A1 -x "  validationActions:" <<<"$(awk '/name: "probectl-agent-image-integrity"/,0' <<<"$audit_break_glass")" | sed -n 2p)" = "    - Audit" ] \
  || fail "agent: accepted non-enforcing image-integrity render failed"
if helm template agent "$AGENT" --set tenantID=t --set agentID=t --set 'bus.brokers={k:9092}' \
     --set-string image.tag="$AGENT_IMAGE_TAG" --set bus.tls.enabled=false >/dev/null 2>&1; then
  fail "agent chart rendered plaintext kafka without bus.allowPlaintext"
fi

# DPR-051: the DaemonSet carries the registered identity, the tenant's bus
# lane and bus client auth (SASL from a Secret / broker mTLS) — the three
# settings a production control plane needs before it accepts a batch.
need 'PROBECTL_EBPF_AGENT_ID'            "$agent" "agent: registered collector identity not rendered (DPR-051)"
need 'agent_id: "gate"'                  "$agent" "agent: agent_id missing from the agent ConfigMap (DPR-051)"
lane="$(arender --set bus.namespace=t-acme)"
need 'PROBECTL_EBPF_BUS_NAMESPACE'       "$lane"  "agent: bus lane env not rendered (DPR-049/051)"
need 'namespace: "t-acme"'               "$lane"  "agent: bus lane missing from the agent ConfigMap (DPR-049/051)"
sasl="$(arender --set bus.tls.existingSecret=bus-ca --set bus.sasl.mechanism=scram-sha-512 --set bus.sasl.existingSecret=bus-sasl)"
need 'PROBECTL_EBPF_BUS_SASL_MECHANISM'  "$sasl"  "agent: SASL mechanism not rendered (DPR-051)"
need 'name: "bus-sasl"'                  "$sasl"  "agent: SASL credentials not read from the Secret (DPR-051)"
grep -A1 'name: PROBECTL_EBPF_BUS_SASL_PASSWORD$' <<<"$sasl" | grep -q 'value:' && fail "agent: SASL password rendered inline (DPR-051)"
if helm template agent "$AGENT" --set tenantID=t --set agentID=t --set 'bus.brokers={k:9093}' \
     --set-string image.tag="$AGENT_IMAGE_TAG" --set bus.sasl.mechanism=plain >/dev/null 2>&1; then
  fail "agent chart rendered SASL without bus.sasl.existingSecret (DPR-051)"
fi
mtls="$(arender --set bus.tls.existingSecret=bus-tls --set bus.tls.clientAuth=true)"
need 'PROBECTL_EBPF_BUS_TLS_CERT_FILE'   "$mtls"  "agent: broker mTLS client certificate not wired (DPR-051)"
need 'PROBECTL_EBPF_BUS_TLS_KEY_FILE'    "$mtls"  "agent: broker mTLS client key not wired (DPR-051)"
if helm template agent "$AGENT" --set tenantID=t --set agentID=t --set 'bus.brokers={k:9093}' \
     --set-string image.tag="$AGENT_IMAGE_TAG" --set bus.tls.clientAuth=true >/dev/null 2>&1; then
  fail "agent chart rendered bus.tls.clientAuth without a Secret to read the client pair from (DPR-051)"
fi
# DPR-052: the seccomp profile governs the agent container; the installer
# initContainer that writes the Localhost profile must not run under it, or
# a fresh node can never start the pod.
agent_ctr="$(awk '/- name: agent$/,/volumeMounts:/' <<<"$agent")"
need "type: Localhost"                   "$agent_ctr" "agent: the agent container does not carry the strict Localhost seccomp profile (EBPF-003/DPR-052)"
installer_ctr="$(awk '/- name: install-seccomp-profile$/,/volumeMounts:/' <<<"$agent")"
need "type: RuntimeDefault"              "$installer_ctr" "agent: the seccomp installer initContainer runs under the profile it installs (DPR-052)"
# RTO-12: the installer is the signed agent image (install-seccomp-profile),
# which the image-integrity policy verifies — never a separate unsigned image.
need_fixed "image: \"ghcr.io/ctlplne/probectl-ebpf-agent:$AGENT_IMAGE_TAG\"" "$installer_ctr" "agent: the seccomp installer initContainer does not run the verified agent image (RTO-12)"
need "- install-seccomp-profile"         "$installer_ctr" "agent: the seccomp installer does not run the agent's install-seccomp-profile (RTO-12)"
[ -z "$(grep -E '^ +image: ' <<<"$agent" | grep -vF "image: \"ghcr.io/ctlplne/probectl-ebpf-agent:$AGENT_IMAGE_TAG\"")" ] \
  || fail "agent: the chart renders an image other than the verified agent image (RTO-12)"
grep -q "type: Localhost" <<<"$installer_ctr" && fail "agent: installer initContainer carries the Localhost profile it has not written yet (DPR-052)"
pod_sc="$(awk '/^    spec:$/,/initContainers:|containers:/' <<<"$(awk '/kind: DaemonSet$/,/^---/' <<<"$agent")")"
grep -q "seccompProfile" <<<"$pod_sc" && fail "agent: pod-level seccompProfile would govern the installer initContainer too (DPR-052)"


# DPR-064: OpenSLO definitions reach the control plane through a typed
# ConfigMap mount (PROBECTL_SLO_DIR had no chart-level counterpart, so the
# documented SLO engine could not be configured on Kubernetes), and the control
# container accepts operator volumes like the other workloads.
slo_render="$(render --set control.slo.existingConfigMap=slo-defs)"
need 'name: PROBECTL_SLO_DIR'            "$slo_render" "control: PROBECTL_SLO_DIR not rendered for the SLO ConfigMap (DPR-064)"
need 'value: "/etc/probectl/slo"'        "$slo_render" "control: SLO definitions mount path not named to the control plane (DPR-064)"
need 'mountPath: "/etc/probectl/slo"'    "$slo_render" "control: SLO definitions not mounted (DPR-064)"
need 'name: "slo-defs"'                  "$slo_render" "control: SLO ConfigMap not referenced (DPR-064)"
extra_render="$(render --set-json 'control.extraVolumes=[{"name":"ops","configMap":{"name":"ops-files"}}]' --set-json 'control.extraVolumeMounts=[{"name":"ops","mountPath":"/etc/probectl/ops","readOnly":true}]')"
need 'mountPath: /etc/probectl/ops'      "$extra_render" "control: extraVolumeMounts not rendered (DPR-064)"
need 'name: ops-files'                   "$extra_render" "control: extraVolumes not rendered (DPR-064)"
if render --set-string control.extraEnv.PROBECTL_SLO_DIR=/tmp >/dev/null 2>&1; then
  fail "control.extraEnv accepted the chart-owned PROBECTL_SLO_DIR (DPR-064)"
fi

# DPR-026: an operator CA bundle for OUTBOUND TLS (private-PKI IdP, SIEM, CMDB,
# managed Postgres with sslmode=verify-*) is a typed value, mounted read-only
# into both the migrate init container and control, and absent by default.
base_tb="$(render)"
if grep -q 'SSL_CERT_FILE' <<<"$base_tb"; then
  fail "SSL_CERT_FILE must not be set unless control.trustBundle.existingConfigMap is named (DPR-026)"
fi
tb="$(render --set control.trustBundle.existingConfigMap=probectl-trust-bundle)"
[ "$(grep -c 'name: SSL_CERT_FILE' <<<"$tb")" -eq 2 ] \
  || fail "control.trustBundle must set SSL_CERT_FILE on the migrate init container AND the control container (DPR-026)"
need_fixed 'value: "/etc/probectl/trust/ca-bundle.crt"' "$tb" "control.trustBundle must point SSL_CERT_FILE at <mountPath>/<key> (DPR-026)"
[ "$(grep -c 'name: trust-bundle' <<<"$tb")" -eq 3 ] \
  || fail "control.trustBundle must render two mounts and one ConfigMap volume named trust-bundle (DPR-026)"
need_fixed 'name: "probectl-trust-bundle"' "$tb" "control.trustBundle volume must reference the named ConfigMap (DPR-026)"
[ "$(grep -c 'mountPath: "/etc/probectl/trust"' <<<"$tb")" -eq 2 ] \
  || fail "control.trustBundle mounts must use the configured mountPath on both containers (DPR-026)"
if render --set-string control.extraEnv.SSL_CERT_FILE=/tmp/x >/dev/null 2>&1; then
  fail "control.extraEnv.SSL_CERT_FILE must be rejected: the trust bundle is a typed value (DPR-026)"
fi

# DPR-032: the backend hop must negotiate TLS 1.3, the only version the control
# listener accepts; without the annotation ingress-nginx offers TLS 1.2 and
# every request through the chart's own ingress is a 502.
need_fixed 'nginx.ingress.kubernetes.io/proxy-ssl-protocols: "TLSv1.3"' "$base_tb" "ingress must pin the backend hop to TLS 1.3, the control listener minimum (DPR-032)"

# DPR-030: credential FILES (basic-auth JSON, broker client keys) are staged by
# the binary into a private in-memory volume as 0600 regular files before
# migrate and control start; absent by default.
if grep -q 'stage-credentials' <<<"$base_tb"; then
  fail "stage-credentials must not render unless control.credentialFiles.existingSecret is named (DPR-030)"
fi
cf="$(render --set control.credentialFiles.existingSecret=probectl-store-credentials)"
need_fixed 'args: ["stage-credentials", "/etc/probectl/credentials-source", "/etc/probectl/credentials"]' "$cf" "control.credentialFiles must render the stage-credentials init container (DPR-030)"
need_fixed 'secretName: "probectl-store-credentials"' "$cf" "control.credentialFiles must mount the named Secret as the staging source (DPR-030)"
need_fixed 'medium: Memory' "$cf" "staged credentials must live in a memory-backed volume (DPR-030)"
[ "$(grep -c 'mountPath: "/etc/probectl/credentials"' <<<"$cf")" -eq 3 ] \
  || fail "credential volume must be mounted by stage-credentials (rw), migrate and control (ro) (DPR-030)"
if ! grep -B4 'name: stage-credentials' <<<"$cf" | grep -q 'initContainers:'; then
  fail "stage-credentials must be the first init container so migrate can already read the files (DPR-030)"
fi

echo "helm hardening gate: OK (control plane + agent charts)"
