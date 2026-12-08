#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# The real role assertion and endpoint template must use their own transport
# inputs. Runs locally with Ansible; no package, host or network is touched.
set -euo pipefail
cd "$(dirname "$0")/.."

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export ANSIBLE_ROLES_PATH="$PWD/deploy/ansible/roles"
export ANSIBLE_LOCAL_TEMP="$tmp/ansible-local"
mkdir -p "$ANSIBLE_LOCAL_TEMP"
cat > "$tmp/preflight.yml" <<'YAML'
---
- hosts: localhost
  gather_facts: false
  roles:
    - probectl_agents
YAML

case_passes() {
  ansible-playbook -i 'localhost,' -c local "$tmp/preflight.yml" \
    --tags probectl_transport_preflight -e "$1" > "$tmp/result.log" 2>&1 || {
      cat "$tmp/result.log" >&2
      return 1
    }
}
case_fails() {
  if ansible-playbook -i 'localhost,' -c local "$tmp/preflight.yml" \
    --tags probectl_transport_preflight -e "$1" > "$tmp/result.log" 2>&1; then
    echo "ansible preflight accepted invalid transport inputs: $2" >&2
    return 1
  fi
}

case_passes '{"probectl_agent_type":"flow-agent","probectl_version":"0.7.7","probectl_verify_registry_heartbeat":false}'
case_passes '{"probectl_agent_type":"endpoint","probectl_version":"0.7.7","probectl_verify_registry_heartbeat":false}'
case_passes '{"probectl_agent_type":"endpoint","probectl_endpoint_transport":"control","probectl_version":"0.7.7","probectl_verify_registry_heartbeat":false,"probectl_tenant_id":"11111111-1111-4111-8111-111111111111","probectl_endpoint_grpc_address":"control.example:9443","probectl_control_api_url":"https://control.example:8443","probectl_endpoint_enroll_ca_file":"/etc/probectl/control-ca.pem"}'
case_fails '{"probectl_agent_type":"endpoint","probectl_endpoint_transport":"control","probectl_version":"0.7.7","probectl_verify_registry_heartbeat":false,"probectl_tenant_id":"11111111-1111-4111-8111-111111111111","probectl_endpoint_grpc_address":"control.example:9443","probectl_control_api_url":"control.example:8443","probectl_endpoint_enroll_ca_file":"/etc/probectl/control-ca.pem"}' 'managed endpoint without HTTPS origin'
case_fails '{"probectl_agent_type":"agent","probectl_version":"0.7.7","probectl_verify_registry_heartbeat":false}' 'canary without gRPC address'
case_passes '{"probectl_agent_type":"agent","probectl_version":"0.7.7","probectl_control_grpc_addr":"control.example:9443","probectl_verify_registry_heartbeat":false}'

cat > "$tmp/render.yml" <<YAML
---
- hosts: localhost
  gather_facts: false
  tasks:
    - ansible.builtin.template:
        src: "$PWD/deploy/ansible/roles/probectl_agents/templates/endpoint-managed.yaml.j2"
        dest: "$tmp/endpoint.yaml"
YAML
ansible-playbook -i 'localhost,' -c local "$tmp/render.yml" \
  -e '{"probectl_tenant_id":"11111111-1111-4111-8111-111111111111","probectl_agent_id":"endpoint-a","probectl_endpoint_grpc_address":"control.example:9443","probectl_control_api_url":"https://control.example:8443","probectl_control_grpc_addr":"","probectl_state_dir":"/var/lib/probectl-endpoint","probectl_endpoint_interval":"60s","probectl_endpoint_targets":["https://app.example"],"probectl_endpoint_max_hops":20,"probectl_endpoint_probes":3,"probectl_endpoint_session_timeout":"15s"}' \
  > "$tmp/render.log" 2>&1 || { cat "$tmp/render.log" >&2; exit 1; }
grep -Fqx '  address: "control.example:9443"' "$tmp/endpoint.yaml"
grep -Fqx '  enrollment_url: "https://control.example:8443"' "$tmp/endpoint.yaml"
echo 'ansible transport preflight: OK'
