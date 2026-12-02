# Install a branch probe with the customer CLI

This workflow turns a site inventory into one version-pinned Ansible deployment.
Each site installs **only `probectl-agent`** and runs its own HTTPS canary. The
agent has no self-update channel. Flow, device, endpoint, and eBPF collectors
remain separate programs with separate privileges; select and register them
through [Deploying agents](../deploying-agents.md) when their telemetry is
needed. A synthetic-only control plane needs Postgres and the mTLS agent
listener, not Kafka or ClickHouse.

This is the recommended customer path for branch probes. Download the signed
`probectl` CLI for your Linux architecture from the
[v0.7.2 release](https://github.com/ctlplne/probectl/releases/tag/v0.7.2),
and follow [artifact verification](verify-artifacts.md#verify-copy-paste)
before running it. After verification, place the binary on your path:

```sh
mkdir -p "$HOME/.local/bin"
install -m 0755 "${BIN:?set BIN to the verified probectl download}" "$HOME/.local/bin/probectl"
export PATH="$HOME/.local/bin:$PATH"
probectl install help
```

The `version` in an intent names the **signed agent package** to deploy; it is
independent of the installer CLI version. The example below pins both to
v0.7.2, whose release includes this command and the agent packages. Older
v0.7.0 CLI downloads do not contain `probectl install`.

## Prerequisites

1. Deploy the control plane with TLS and the agent listener enabled. For a
   Kubernetes control plane, use the [signed, digest-pinned Helm chart](../install.md).
   Initialize its agent CA, and keep the public control-plane TLS CA PEM. The
   Ansible role copies that public CA to each agent host. It never copies a
   private key. `control_url` is the HTTPS enrollment/API listener (often
   `:8443`); `agent_address` is the separate mTLS result listener as
   `host:port` (often `:9443`, with no URL scheme). Both must present a
   certificate trusted by that CA.
2. On a Linux/amd64 or Linux/arm64 deployment controller, install
   `ansible-playbook` and the signed `probectl` CLI containing `install`. The
   release publishes the CLI for those two Linux architectures. Connect by SSH
   to Linux hosts with privilege escalation. Debian/Ubuntu and RHEL-family
   x86-64/ARM64 hosts are supported.
   Obtain the matching v0.7.2 Ansible role as well: use `deploy/ansible` from a
   trusted v0.7.2 source checkout or `packaging/ansible` from the verified
   signed v0.7.2 air-gap bundle. The CLI needs this role at plan time; the
   binary does not embed it.
   Hosts need `cosign` on `PATH`; signed packages are verified on each host
   before installation. Online hosts also need HTTPS access to the exact
   GitHub release assets and Sigstore verification services. The air-gap path
   stages the bundle's package, signature, and certificate from the controller.
   For `control.environment: kubernetes`, the controller also needs `cosign`,
   `helm`, and `kubectl` on `PATH` and access to the selected Kubernetes context.
3. Give the operator an API token with `agent.read`, `agent.write`, and
   `test.read` in the intended tenant.
   Set `PROBECTL_API_TOKEN` and `PROBECTL_TENANT` in the controller's private
   environment. The token never goes into an intent file or generated plan.
4. Choose one agent UUID and one HTTPS target per site. The target must respond
   successfully from that site; the final gate requires a **new, successful
   measurement** from that exact agent and target, after deployment began.

## First install

Write an intent file, with no credentials:

```json
{
  "version": "0.7.2",
  "tenant_id": "11111111-1111-4111-8111-111111111111",
  "control_url": "https://control.example:8443",
  "agent_address": "control.example:9443",
  "control_ca_file": "./control-ca.pem",
  "mode": "online",
  "control": {"environment": "existing"},
  "sites": [
    {
      "name": "branch-mumbai-01",
      "host": "branch-mumbai-01.example",
      "environment": "linux",
      "agent_id": "00000000-0000-4000-8000-000000000001",
      "target": "https://checkout.example/health"
    }
  ]
}
```

For a service on a private address, explicitly set
`"allow_private_target": true` on that site. If it uses a private PKI, also
set `"target_ca_file": "/private/ca/service-ca.pem"`. The plan copies only
that **public** CA into its own directory, Ansible stages it to the agent, and
the agent allowlists that CA directory for its one HTTPS canary. Without the
explicit private-target choice, the probe refuses private and link-local
destinations. Neither option disables TLS verification.

Replace the example host, agent ID, target, and CA path with your site's real
values. The CA file contains only the public trust certificate. Then generate
the version-pinned deployment. For an online install, `--assets` points to
`deploy/ansible` from a trusted checkout of the matching release tag. The CLI
copies this role into the plan; it checks that the role exists but does not
cryptographically verify an arbitrary `--assets` directory. For a verified
signed bundle, use its `packaging/ansible` directory instead. Set `ASSETS` to
the actual trusted directory before running the commands below. Run them in
Bash; the silent token prompt uses Bash's `read -s`.

```sh
ASSETS=/path/to/trusted/probectl-v0.7.2/deploy/ansible
probectl install plan --file intent.json --out deployment --assets "$ASSETS"
TOKEN_DIR="$HOME/.local/share/probectl/enroll-tokens"
mkdir -p -m 700 "$TOKEN_DIR"
export PROBECTL_TENANT=11111111-1111-4111-8111-111111111111
printf 'Paste tenant operator API token, then press Enter: ' >&2
read -rs PROBECTL_API_TOKEN
printf '\n'
export PROBECTL_API_TOKEN
probectl install mint --dir deployment --wave 1 --token-dir "$TOKEN_DIR"
probectl install apply --dir deployment --wave 1 --token-dir "$TOKEN_DIR"
probectl install verify --dir deployment --wave 1
```

`mint` writes one single-use token per site to a mode-0600 file in the private
directory. It does not print tokens. For unattended automation, inject the API
token from your secret manager into `PROBECTL_API_TOKEN` instead of using the
interactive prompt. `apply` passes each join token to agent enrollment
through standard input. The agent checks the token's tenant before redemption
and the returned SVID's tenant before writing identity; it never puts the join
token on a process command line
or in an Ansible log. The rendered config uses `control_url` for automatic
SVID rotation and `agent_address` for mTLS results. An existing identity is
retained on a safe rerun. If a
host is replaced, remove only its old token file and mint a fresh one.

For 100 sites, the plan creates a five-site canary, a twenty-site early wave,
and the remaining seventy-five sites. Apply the next wave only after the
previous wave passes both the fresh tenant-scoped registry heartbeat and the
matching fresh HTTPS result. The CLI records a non-secret receipt for each
verified wave and refuses to advance without it. `apply` performs this
verification before it succeeds; `verify` rechecks the receipt. For a 100-site
plan, continue only after wave 1 passes:

```sh
probectl install mint --dir deployment --wave 2 --token-dir "$TOKEN_DIR"
probectl install apply --dir deployment --wave 2 --token-dir "$TOKEN_DIR"
probectl install mint --dir deployment --wave 3 --token-dir "$TOKEN_DIR"
probectl install apply --dir deployment --wave 3 --token-dir "$TOKEN_DIR"
unset PROBECTL_API_TOKEN
```

## Air-gap install

On the connected side, download and verify the signed outer
`probectl-airgap-<version>.tar.gz` as described in
[Air-gapped install](air-gap.md). Transfer and extract it on the deployment
controller inside the isolated network. Set `mode` to `airgap` and
`bundle_directory` to the extracted directory in the intent; use
`--assets <bundle_directory>/packaging/ansible`. The CLI stages only the
selected architecture's `.deb` or `.rpm`, its standard Sigstore offline bundle,
and the TUF-verified public trust root to each host. The role checks the
identity, transparency proof, and package signature with `cosign --offline`
before the package manager sees it. The v0.7.2 bundle includes these offline
proof files. The older v0.7.0 bundle does not; do not use it for this path or
disable `probectl_verify_cosign` to force an install.

Air-gap site installation uses `control.environment: existing`: install the
control plane from the verified bundled chart using the
[offline Helm steps](air-gap.md#installing-air-gapped-side) first. The CLI's
`control.environment: kubernetes` phase currently requires online signature
verification and rejects an air-gap intent.

## Kubernetes control plane

Set `control.environment` to `kubernetes` to make the same deployment plan
install the control plane before enrolling branch agents. Supply the signed
`probectl-<version>.tgz` chart with its adjacent `.sig` and `.pem`, an immutable
`probectl-control` image digest, and a values file that refers to **existing**
Kubernetes Secrets for TLS, database credentials, and encryption keys:

```json
"control": {
  "environment": "kubernetes",
  "chart": "/release/probectl-0.7.2.tgz",
  "values": "/private/probectl-values.yaml",
  "image_digest": "sha256:<64 lowercase hex characters>",
  "namespace": "probectl",
  "release": "probectl",
  "kube_context": "my-production-cluster",
  "root_key_out": "/private/probectl-ca/agent-ca-root.pem"
}
```

Create the `root_key_out` parent as an owner-only directory before this step.
Check that `kube_context` names the intended cluster; the CLI gives that exact
context to Helm and kubectl.
After `install plan`, run `probectl install control --dir deployment`. It
verifies the chart and image against the exact release workflow identity,
renders the chart with HTTPS/mTLS enabled, applies the control plane with the
listener off, initializes the agent CA, captures its root private key directly
into `root_key_out` (0600, outside the plan), then enables the listener with
Helm `--atomic --wait` and checks `/readyz` through the configured CA. Move
that root key to offline custody; it is needed for future CA renewal and is
never saved in Kubernetes or the generated plan. Then
mint and apply site wave 1. The values file stays outside the generated plan;
the command strips `PROBECTL_*` credentials from the Helm/Cosign process
environment. The agent itself is still one unprivileged Linux program per
branch site. The privileged Kubernetes eBPF DaemonSet is an explicit separate
sensor choice documented in [Deploying agents](../deploying-agents.md).

Cloud-hosted branch vantage points use the existing
[`probectl vantage deploy`](../../deploy/terraform/README.md) Terraform path with
cloud-secret references; it is an explicit site variant, not an agent update
channel.

## Upgrade

Upgrade the control plane first, within its supported N/N-1 agent skew window.
Create a **new** intent and plan with the target agent version, then apply the
same staged waves. Existing tenant-bound identities are reused, so no new
enrollment tokens are needed; pass an empty private token directory. The role
verifies the new package, restarts its own service, checks the reported version
and fresh heartbeat, and the CLI waits for a new matching measurement. If a
wave fails, stop there and inspect that site's signed package verification,
agent service, control-plane reachability, and target reachability before
repeating the same wave. No agent downloads or applies its own update.

The 100-site fixture test verifies inventory generation and stage ordering. It
is an **automation exercise**, not a 100-site throughput, latency, or hardware
performance proof. The reference-hardware performance gate remains separate
in [Scale gate](../scale-gate.md).
