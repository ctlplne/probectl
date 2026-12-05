# Install probectl: start here

There is one way in: **one signed deployment bundle** and **one command,
`probectl install`**. You describe your environment, your sites and the
telemetry you want. The installer picks the matching signed artifacts and the
matching deployment path (Helm, Ansible, Terraform or an RMM job), checks the
prerequisites, waits for a named human to approve each rollout wave, and does
not call a site installed until the control plane shows a fresh connection and
a real measurement from it.

You do not browse release assets, and you do not fetch the Ansible role, the
Helm chart or any package separately. They are all inside the bundle, and the
installer verifies every one of them before it uses it.

Manual, per-tool procedures still exist for operators who need them. They are
listed in [Advanced operations](../advanced-operations.md). Start here first.

## What you download

| You are | Download | It contains |
| --- | --- | --- |
| Connected to the internet | `probectl-deploy-<version>.tar.gz` | The installer CLI, the Helm charts, every sensor package (deb and rpm, amd64 and arm64), the Ansible role and playbooks, the cloud Terraform modules, the RMM site script, the offline Sigstore proofs and trust root, and a signed ledger of all of it. A few hundred MB. |
| Installing inside an isolated network | `probectl-airgap-<version>.tar.gz` | Everything above, plus the container image archives. Its image archives are amd64; for arm64 nodes download `probectl-airgap-<version>-arm64.tar.gz` (from v0.7.6), the same bundle with arm64 image archives. Several GB. See [air-gap](#air-gap-install). |

Each archive has a `.sig` and a `.pem` beside it on the
[release page](https://github.com/ctlplne/probectl/releases). Verify the
archive once, on a connected machine, with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/):

```sh
VERSION=0.7.4
ARCHIVE="probectl-deploy-${VERSION}.tar.gz"
cosign verify-blob \
  --certificate "${ARCHIVE}.pem" --signature "${ARCHIVE}.sig" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "https://github.com/ctlplne/probectl/.github/workflows/release.yml@refs/tags/v${VERSION}" \
  "$ARCHIVE"
tar -xzf "$ARCHIVE"
cd "probectl-deploy-${VERSION}"
./probectl install bundle verify
```

That one `cosign verify-blob` is your trust anchor: it proves the archive came
from probectl's release workflow at that tag. `install bundle verify` then
proves the extracted tree is what the archive carried. It checks the
signature on the bundle's file ledger (`bundle.json`), offline, and then the
SHA-256 of **every** file. A changed file, a missing file and an extra file
are each refused by name. Every later `install` step repeats this check before
it touches a bundle file, so a bundle edited after planning is refused too.

`./probectl` is a small launcher. It runs the installer built for this
machine's architecture and tells it where the bundle is.

## What it can install

Run `./probectl install platforms` for the live table. In this release:

| Environment | Telemetry | Program | Path | Runs with |
| --- | --- | --- | --- | --- |
| Kubernetes | control plane | `probectl-control` | Helm (signed chart, digest-pinned image) | chart defaults |
| Linux host | synthetic | `probectl-agent` | Ansible | own account, no capabilities |
| Linux host | flow | `probectl-flow-agent` | Ansible | own account, no capabilities, UDP listeners |
| Linux host | device | `probectl-device-agent` | Ansible | own account, no capabilities |
| Linux host | eBPF | `probectl-ebpf-agent` | Ansible | own account, `CAP_BPF` and `CAP_PERFMON` only |
| Linux host | endpoint | `probectl-endpoint` | Ansible | own account, `CAP_NET_RAW` only |
| Kubernetes | eBPF | `probectl-ebpf-agent` | Helm (DaemonSet chart) | own account, `CAP_BPF` and `CAP_PERFMON` only |
| AWS, Azure, GCP | synthetic | `probectl-agent` | Terraform kit (prepared for you; you run it) | own account, no capabilities |
| RMM (MSP tier) | synthetic | `probectl-agent` | RMM job kit (prepared for you; you run it) | own account, no capabilities |

Each telemetry type is its **own program, with its own package, its own
service, its own account and its own privileges**. Asking for `synthetic` and
`flow` at one site installs two separate sensors. There is no combined agent
and no sensor is given another sensor's privileges. No sensor updates itself.

On a Linux host each package runs as its own system account named after it
(`probectl-agent`, `probectl-flow-agent`, `probectl-device-agent`,
`probectl-ebpf-agent`, `probectl-endpoint`). One sensor therefore cannot read
another's identity, state or config: a flow collector parsing untrusted
exports cannot reach the synthetic agent's mTLS key. Each config file is owned
by root and readable only by its sensor's group. Sensors that need no
capability have an empty capability bounding set. Releases up to v0.7.6
ran every sensor as one shared `probectl` account; upgrading a package moves
its config, state and identity to the new account, and the old account is left
unused for you to remove.

### Not yet installable through this door

The installer refuses these at plan time and tells you where to go instead.

| Environment | Telemetry | Why | What to do |
| --- | --- | --- | --- |
| Windows, macOS | endpoint | No signed Windows MSI or macOS pkg is published yet. | Build and sign per [Endpoint DEM](../endpoint-dem.md). |
| Windows, macOS | synthetic, flow, device, eBPF | Sensor packages are Linux only. | Run the sensor on a Linux host at the site. |
| Kubernetes | synthetic, flow, device, endpoint | Only the eBPF host agent ships a Helm chart. | Run them on a Linux host. |
| AWS, Azure, GCP | flow, device, eBPF, endpoint | The cloud modules deploy the synthetic agent only. | Run them on a Linux host. |
| RMM | flow, device, eBPF, endpoint | The RMM site script enrolls the synthetic agent only. | Run them on a Linux host. |
| Linux without systemd, or outside the Debian and RHEL families | all | Packages need systemd and `dpkg` or `rpm`. | [Advanced operations](../advanced-operations.md). |
| Docker Compose host | control plane | The installer deploys the control plane to Kubernetes only. | [Install](../install.md). |
| any | BGP/BMP, cloud metrics, browser synthetics | These run from the control plane or from their own images. | [Advanced operations](../advanced-operations.md). |

## What you need

**A deployment controller.** One Linux machine (amd64 or arm64; a VM or a
container is fine) that can reach your sites. It needs `cosign`, plus the tool
for each path you use: `ansible-playbook` and `ssh` for Linux hosts, `helm` and
`kubectl` for Kubernetes, `terraform` or `tofu` for cloud. `install preflight`
tells you which are missing.

**Linux site hosts.** Debian/Ubuntu or RHEL-family, amd64 or arm64, with
systemd, reachable over SSH with privilege escalation, and able to open TCP
connections to the control plane. Hosts download nothing: the controller
copies the package to each host and the host checks its SHA-256 against the
signed ledger before the package tool sees it.

**A tenant API token.** It needs `agent.read` and `agent.write`, plus the read
permission for the telemetry you deploy (`test.read` for synthetic, `flow.read`
for flow, `topology.read` for device and eBPF). Put it and the tenant in the
controller's private environment. They are never written to an intent, a plan,
a log or a host:

```sh
export PROBECTL_TENANT=11111111-1111-4111-8111-111111111111
printf 'Paste the tenant operator API token, then press Enter: ' >&2
read -rs PROBECTL_API_TOKEN; printf '\n'; export PROBECTL_API_TOKEN
```

**For flow, device and eBPF sensors:** these publish to your message bus. Put
the bus brokers in the intent (`"bus": {"brokers": ["kafka.example:9093"]}`)
and stage the bus credentials on each host yourself as a systemd drop-in
(see [Deploying agents](../deploying-agents.md)). The installer checks the
drop-in exists; it never handles a bus credential.

## Describe what you want

Write an intent file. It holds no credentials; an unknown field is refused, so
a token pasted into it by mistake stops the plan.

```json
{
  "version": "0.7.4",
  "tenant_id": "11111111-1111-4111-8111-111111111111",
  "control_url": "https://control.example:8443",
  "agent_address": "control.example:9443",
  "control_ca_file": "./control-ca.pem",
  "mode": "online",
  "control": {"environment": "existing"},
  "sites_file": "sites.csv"
}
```

`control_url` is the HTTPS API listener. `agent_address` is the separate mTLS
listener for sensors, as `host:port`. `control_ca_file` is the **public** CA
certificate both present. `control.environment` is `existing` when the control
plane is already running, or `kubernetes` to have the installer deploy it
([below](#deploy-the-control-plane)).

List the sites inline as `"sites": [...]` or, for a fleet, in a CSV:

```csv
name,host,environment,telemetry,target
branch-mumbai-01,branch-mumbai-01.example,linux,synthetic,https://checkout.example/health
branch-pune-02,branch-pune-02.example,linux,synthetic+flow,https://checkout.example/health
```

`telemetry` is one or more of `synthetic`, `flow`, `device`, `ebpf`,
`endpoint`, joined with `+`; it defaults to `synthetic`. `target` is the HTTPS
URL a synthetic sensor measures from that site. Optional columns are
`target_ca_file`, `allow_private_target` and `ssh_user`. A site in the JSON
form can also carry `agent_id` (to keep an existing identity), `ssh_port`, and
the `device`, `flow`, `kubernetes`, `cloud` and `rmm` settings its path needs.

A target on a private address needs `allow_private_target` set to `true`, and
`target_ca_file` when it uses a private PKI. Neither disables TLS
verification.

## Install

```sh
./probectl install plan --file intent.json --out deployment
./probectl install preflight --dir deployment
./probectl install approve --dir deployment --wave 1 --by "Your Name" --reason "canary sites"
./probectl install run --dir deployment --token-dir "$HOME/.local/share/probectl/enroll-tokens"
```

**`plan`** verifies the bundle, refuses anything it cannot install, splits the
sites into waves, and writes a plan directory. The plan is **secret-free**: it
holds the sites, the public CA, a copy of the verified role, and the digest of
the bundle it was made from. It is safe to review and to keep in version
control.

**`preflight`** changes nothing. It checks the controller's tools, the bundle,
that the control plane answers over HTTPS with your CA, that the token belongs
to the plan's tenant and can read the evidence, that no site name is already
taken by another identity, and, over SSH, each host: operating system,
architecture, systemd, privilege escalation, disk space, clock, and a route to
the control plane. Every failure names the host and the fix.

**`approve`** records that a named person allowed a wave: who, when and why.
Nothing is deployed to a wave without it, and a wave cannot be approved until
the one before it is finished. Waves are roughly 5%, 20% and the rest: for 100
sites, 5, then 20, then 75.

**`run`** is the one command you repeat. For each approved wave it mints
single-use enrollment tokens into the private token directory (mode 0600,
outside the plan, never printed), deploys, and then waits for proof. It prints
progress as hosts finish and writes the full tool output to
`deployment/logs/`. Exit code 0 means every wave is done, 3 means it is
waiting for a human approval or for a deployment you run yourself, and 1 means
something failed and was named.

### What "installed" means

A site is `verified` only when the control plane, asked with **your tenant's
token**, shows all of these, each newer than this run:

- the sensor's own identity connected (so it is this tenant's sensor, not just
  a process that started),
- it reports the version the plan pins,
- and it delivered a real measurement: a successful result for the site's
  target for synthetic, an endpoint session, a valid flow record, a successful
  device poll, or an eBPF service-map window.

A package that installed but never connected is a failure, with the reason.

### When a host fails

`run` keeps going past a failed host and reports each one with the step that
failed. `./probectl install status --dir deployment` shows every sensor and its
last error at any time. Then:

- **Fix and retry.** Fix the host and run the same `run` command. Verified
  sensors are skipped; only failed ones are retried. Running it again when
  nothing is left to do changes nothing.
- **Defer.** `./probectl install defer --dir deployment --unit NAME --reason "..."`
  takes one sensor out of the rollout so the wave can finish. Status keeps
  saying it is not installed.
- **Blast radius.** If more than 20% of a batch fails, the run stops before
  the remaining hosts of that wave, which are reported as not attempted. Set
  `"rollout": {"max_failed_percent": 10}` in the intent to change the limit,
  and `"verify_minutes"` to change how long a wave waits for proof (5 by
  default).
- **A replaced host.** `./probectl install token --dir deployment --unit NAME --token-dir ...`
  replaces one enrollment token.

## Deploy the control plane

To have the installer deploy the control plane to Kubernetes, describe it:

```json
"control": {
  "environment": "kubernetes",
  "values": "/private/probectl-values.yaml",
  "namespace": "probectl",
  "release": "probectl",
  "kube_context": "my-production-cluster",
  "root_key_out": "/private/probectl-ca/agent-ca-root.pem"
}
```

Check that `kube_context` names the cluster you mean: the installer gives
exactly that context to Helm and kubectl. The values file stays outside the
plan and refers to things that must **already exist**. The installer creates
none of them and never sees their contents:

- the **namespace**;
- a **TLS Secret** for the control plane whose certificate covers the hosts in
  `control_url` and `agent_address`, issued by the CA you give as
  `control_ca_file`;
- **Postgres, with two logins**: a schema owner for migrations, and an
  ordinary runtime login with no superuser or policy-bypass rights. The
  control plane refuses to start on a superuser login; this is the most common
  reason a first install rolls back. The runtime login also needs two roles the
  migrations would create, granted before the first start: the
  [Helm guide](../../deploy/helm/README.md#install-single-tenant--sovereign)
  gives the SQL to run once as the schema owner;
- a **runtime Secret** with the envelope key, the session key and the runtime
  database URL, and a **migration Secret** with the schema owner's URL;
- a route to both listeners from where sensors and this controller are: an
  ingress or a load balancer for the API, and a NodePort or LoadBalancer
  Service for the sensor listener, which is cluster-internal by default.

[Install](../install.md) describes each of these and the chart values that
name them. `root_key_out` must be an absolute path outside the plan whose
parent directory exists and is owner-only (mode 0700).

`./probectl install run` deploys the control plane first when the plan asks
for it (or run `./probectl install control --dir deployment` on its own). It
uses the chart from the bundle and pins the control-plane image to the digest
recorded in the signed ledger. It applies the chart with the sensor listener
off, initializes the agent CA, writes the CA root key straight to
`root_key_out` (mode 0600, outside the plan and never stored in the cluster),
then enables the listener and checks `/readyz` through your CA, so
`control_url` must be reachable from the controller. Move the root key to
offline custody. Running the step again, or upgrading, leaves a live sensor
listener on and does not ask for the root key.

### First run with a Kubernetes control plane

Preflight checks each site's route to the control plane and the scope of your
API token, and neither exists until the control plane is running. So the first
run goes in this order (the plan prints it too):

1. `./probectl install plan --file intent.json --out deployment`
2. `./probectl install control --dir deployment` deploys the control plane.
3. Create the first admin and an API token on it. The control image is
   distroless (no shell and no `env`), so run the binary directly and keep
   only the token line: the command also writes a JSON log line to the same
   output.

   ```sh
   pod="$(kubectl -n probectl get pod -l app.kubernetes.io/component=control \
     -o jsonpath='{.items[0].metadata.name}')"
   kubectl -n probectl exec -c control "$pod" -- /usr/local/bin/app \
     bootstrap-admin -tenant "$PROBECTL_TENANT" -email you@example.com
   umask 077
   kubectl -n probectl exec -c control "$pod" -- /usr/local/bin/app \
     mcp-token -tenant "$PROBECTL_TENANT" -user "$USER_ID" -name installer \
     | grep -v '^{' > "$HOME/.probectl-api-token"
   export PROBECTL_API_TOKEN="$(cat "$HOME/.probectl-api-token")"
   ```

   `USER_ID` is the admin's user id; [Install](../install.md) and
   [Getting started](../getting-started.md) show how to look it up.
4. `./probectl install preflight --dir deployment`, then `approve` and `run`
   as below.

Running `install run` before step 3 also deploys the control plane, then
stops with `PROBECTL_API_TOKEN is required`. That is expected: create the
token and run it again.

## Cloud and RMM sites

For `aws`, `azure` and `gcp` sites the installer prepares a Terraform root from
the bundle's verified modules and tells you the three things left: store the
one-time token in the cloud secret you named, run `probectl vantage deploy`,
and run `install run` again. For `rmm` sites it prepares the job script and its
variables for your RMM. In both cases the installer does not hold your cloud or
RMM credentials, so it does not run the deployment; it does wait for the same
proof, and the site stays unverified until the sensor connects and measures.

## Upgrade

Download and verify the new bundle, then, from the new bundle:

```sh
./probectl install upgrade --from deployment --out deployment-next
./probectl install preflight --dir deployment-next
./probectl install approve --dir deployment-next --wave 1 --by "Your Name" --reason "upgrade canary"
./probectl install run --dir deployment-next --token-dir "$HOME/.local/share/probectl/enroll-tokens"
```

`upgrade` plans the same sites at the new bundle's version, in the same waves.
Every sensor keeps its identity, so no new enrollment tokens are minted. Each
wave again needs approval and again needs fresh proof, this time at the new
version. Upgrade the control plane first and stay within its supported N/N-1
sensor skew.

## Air-gap install

On a connected machine, download `probectl-airgap-<version>.tar.gz` with its
`.sig` and `.pem`, verify it with the same `cosign verify-blob` command as
above, and carry it across. Inside the isolated network, extract it on the
controller and set `"mode": "airgap"` in the intent. Everything else is the
same four commands.

Nothing in an air-gap install reaches outside. The ledger signature is checked
offline against the trust root shipped in the bundle. Hosts receive their
package from the controller and check it against the signed ledger. With
`"host_cosign": true` each host also verifies the package's Sigstore signature
and transparency proof offline, using the bundle's trust root; this needs
`cosign` on the hosts. An air-gap Kubernetes control plane needs the
control-plane image loaded into your registry and its digest in
`control.image_digest`; see [Air-gapped install](air-gap.md).

## What this has been proven on

The release is exercised with its **published** bundle, not a source build:
a cold one-site install, a 100-site rollout in waves of 5, 20 and 75 with dead,
unroutable and misconfigured hosts, recovery and deferral, an upgrade that
keeps identities, and an install on a network with no route out. The harness
is in [`test/install-lab`](../../test/install-lab/README.md).

With the published v0.7.4 bundles: 98 of 100 sites verified (the other two
deliberately deferred: no route, and a failing target), each retry touching
only the failed host; 10 sites upgraded into 0.7.4, including five that the
installer had not deployed, with every certificate identity kept and no new
enrollment token; a Kubernetes control plane deployed by the installer on a
single-node kind cluster running the exact image digest in the signed ledger,
with a site verified and a repeat run changing nothing; and an air-gap install
whose bundle verified offline on a network with no route out. That last run
was on arm64, and the v0.7.4 air-gap images are amd64 only, so its control
plane ran from the bundle's arm64 binary instead.

With the published v0.7.6 arm64 air-gap bundle, the arm64 images ran
themselves: the control-plane image was loaded only from the bundle's archive
(the arm64 entry of the image index in the signed ledger), and the control
plane, deployment controller and site sat on a network with no route out.
The bundle verified offline, and the site was verified at 0.7.6 by a fresh
tenant-scoped connection and a successful measurement. No file in the plan
or its logs held the API token.

The same bundle then ran a 100-site rollout inside the air gap, with
[`test/install-lab/airgap-rollout.sh`](../../test/install-lab/airgap-rollout.sh):
103 containers on one network with no route out, the control plane loaded
from the bundle's archive, waves of 5, 20 and 75, a host down in wave 1 and a
masked service in wave 3, each named, fixed and retried alone. The control
plane's API proved all 100 sites at 0.7.6.

The amd64 air-gap bundle ran the same way on an x86 GitHub runner (the
manual `replay-release-install` workflow): its linux/amd64 control-plane
image loaded from the bundle's archive, 20 sites in three waves with the same
two failures, nothing reachable outside, and all 20 proven at 0.7.6.

With the published v0.7.6 and v0.7.7 arm64 air-gap bundles, an upgrade ran
inside the air gap: 10 sites installed at 0.7.6, the control plane moved to
the 0.7.7 image from the new bundle's archive, then `install upgrade` from
the 0.7.7 bundle in three approved waves. The control plane's API proved all
10 sites at 0.7.7 under the same agent ids, with no new enrollment token. On
a host that also ran the flow collector, the 0.7.6 packages let the
collector's account read the synthetic agent's mTLS key; after the upgrade
each sensor ran as its own account and the collector's account could read
neither the agent's key nor its config.

That harness uses containers as site hosts. It proves the installer, the
packages, the role and the evidence gates. It is **not** a throughput, latency
or hardware performance proof; the reference-hardware gate is separate in
[Scale gate](../scale-gate.md).
