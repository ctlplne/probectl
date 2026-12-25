# Install across many sites

> - **Kind:** How-to
> - **What it is:** The way to install probectl across many sites: download one signed bundle, describe your sites in a file, and let `probectl install` deploy the [control plane](../glossary.md#control-plane) and the [sensors](../glossary.md#sensor) in waves that a person approves.
> - **Why it exists:** A network monitoring install touches many machines. One command that checks every file, refuses what it cannot do, waits for a named person before each wave, and calls a site installed only when that site has sent a real measurement makes the install repeatable and safe to hand over.
> - **Use it when:** You bring sensors to many computers, use [Kubernetes](../glossary.md#kubernetes), or install without internet; and later to add sites, retry failed hosts, or upgrade sensors. For the control plane on one server, [one command](../server-install.md) is enough.
> - **Read before:** [Glossary](../glossary.md), for any term below you do not know, and [Architecture](../architecture.md), for what the control plane and sensors are.
> - **Read after:** [Getting started](../getting-started.md), to set up your first tests once sensors are reporting, and [Advanced operations](../advanced-operations.md), for the manual procedures this page does not cover.

## What the installer does

`probectl install` is a command that deploys probectl from one signed
archive, called the **deployment bundle**. You give it three things:

1. the bundle, downloaded and checked once;
2. an **intent file**: a JSON (JavaScript Object Notation) text file that
   names your [tenant](../glossary.md#tenant),
   your control plane and your sites;
3. a person's approval for each **wave**, one batch of sites.

It does the rest. It chooses the program for each kind of telemetry, chooses
how to deploy it ([Helm](../glossary.md#helm) on
[Kubernetes](../glossary.md#kubernetes), [Ansible](../glossary.md#ansible) on
Linux hosts, a [Terraform](../glossary.md#terraform) kit for a cloud, or a job
kit for an [RMM](../glossary.md#rmm) (remote monitoring and management) tool), checks the prerequisites, deploys,
and then waits for proof. A site counts as installed only when the control
plane shows that the site's sensor connected and sent a real measurement.

You never fetch a chart, a role or a package on its own. Everything is inside
the bundle, and the installer checks each file against the bundle's signed
list before it uses it.

## How it works

The installer works in six steps. Each step is a subcommand, and each one
stops and names the problem when something is wrong.

| Step | Command | What happens inside | What you should see |
| --- | --- | --- | --- |
| 1. Verify | `install bundle verify` | Checks the signature on the bundle's file list (`bundle.json`) offline, then the [SHA-256](../glossary.md#sha-256) digest of every file. | `bundle verified: probectl <version> (deploy), <n> files match the signed ledger, <n> pinned images` |
| 2. Plan | `install plan` | Verifies the bundle again, refuses any site it cannot install, splits the sites into waves, and writes a **plan directory** that holds no secret. | The waves, each sensor in them, and the next command to run. |
| 3. Preflight | `install preflight` | Changes nothing. Checks the tools on this machine, the bundle, the control plane, your [API](../glossary.md#api) (application programming interface) token and, over [SSH](../glossary.md#ssh) (Secure Shell), each host. | One `ok` or `note` line per check, or a `FAIL` line with a `fix:` line under it. |
| 4. Approve | `install approve` | Records who allowed a wave, when, and the optional `--reason`. | `wave 1 approved by <name>`; `install status` shows the reason. |
| 5. Run | `install run` | For each approved wave: issues one-time [enrollment tokens](../glossary.md#enrollment-token), deploys, then waits for proof from every sensor. | Progress per wave, then `complete`, or the failed hosts and why. |
| 6. Status | `install status` | Reads the plan directory. | Every wave, every sensor, and its last error. |

The code is in [`internal/cli/install*.go`](../../internal/cli/install.go).
`install run` is the command you repeat: it resumes where it stopped, skips
sensors already verified, retries only the failed ones, and stops at the
first wave nobody has approved.

The plan directory is safe to review and keep in version control. Your API
token and tenant ID stay in the environment of the machine you run the
installer on. The installer removes every `PROBECTL_*` variable before it
starts `ansible-playbook`, `helm` or `kubectl`, so those tools never see them
([`install.go`](../../internal/cli/install.go)). It never starts Terraform:
for cloud sites it prepares the files, and you run them.

## What you need

**A deployment controller.** This is the machine you run the installer on:
one Linux machine that can reach your sites. It can be amd64 or arm64, and a
virtual machine or a container is fine. It needs:

- `cosign`, always;
- `ansible-playbook` and `ssh`, if any site is a Linux host;
- `helm` and `kubectl`, if any site is Kubernetes or the installer deploys the
  control plane;
- `terraform` or `tofu`, if you will run the cloud kits from this machine.

`install preflight` reports each missing tool
([`install_preflight.go`](../../internal/cli/install_preflight.go)). The
bundle's `./probectl` launcher refuses to start on any system other than
Linux on amd64 or arm64 ([`deploy/packaging/bundle/probectl`](../../deploy/packaging/bundle/probectl)).

**Linux site hosts.** Debian, Ubuntu or a Red Hat Enterprise Linux (RHEL) family system, amd64 or arm64,
with [systemd](../glossary.md#systemd), reachable over SSH with privilege
escalation (`sudo`), and able to open [TCP](../glossary.md#tcp-and-udp) (Transmission Control Protocol)
connections to the control plane. Hosts download nothing: the controller
copies each package to the host, and the host checks the package's SHA-256
against the signed list before the package tool sees it
([`tasks/main.yml`](../../deploy/ansible/roles/probectl_agents/tasks/main.yml)).

**A tenant API token.** The token needs these permissions:

| Permission | Why |
| --- | --- |
| `agent.read` | to read the tenant's sensor registry |
| `agent.write` | to issue enrollment tokens and register collectors |
| `test.read` | to see a synthetic sensor's results |
| `flow.read` | to see a flow collector's records |
| `topology.read` | to see device and [eBPF](../glossary.md#ebpf) (extended Berkeley Packet Filter) evidence |

You need the last three only for the telemetry you deploy. The routes and
permissions are in [`internal/control/v1.go`](../../internal/control/v1.go).
Put the token and the tenant ID in the controller's environment:

```sh
export PROBECTL_TENANT=11111111-1111-4111-8111-111111111111
printf 'Paste the tenant operator API token, then press Enter: ' >&2
read -rs PROBECTL_API_TOKEN; printf '\n'; export PROBECTL_API_TOKEN
```

`PROBECTL_TENANT` must equal the `tenant_id` in the plan.

**For flow, device and eBPF sensors: a [message bus](../glossary.md#message-bus).**
These sensors publish to your bus instead of connecting to the
control plane. Put the broker addresses in the intent, and stage the bus
credentials on each host yourself: in `/etc/probectl/<type>.env` for a flow or device
sensor, and in a systemd drop-in file
(`/etc/systemd/system/probectl-<type>.service.d/*.conf`) for an eBPF sensor.
[Deploying agents](../deploying-agents.md) shows both. Preflight checks
that one of them exists; the installer never handles a bus credential.

## Worked example: two branch sites

This example installs a synthetic sensor at two branch offices, verifies one,
handles a failure, and defers the other. Every output block below is real.

The download commands use the published v0.7.12 release. The installer output
was recorded at commit `5e720ed` with the installer's own test lab in
[`install_test.go`](../../internal/cli/install_test.go): a sealed test bundle
at version 9.9.9, a stand-in control plane, and a stand-in for
`ansible-playbook`. Only two things in the output were changed: the lab's
temporary directory is removed from paths, and its control-plane address is
shown as `https://control.example:8443` (its sensor listener as
`control.example:9443`). A real bundle prints the same lines
with its own version and file count.

### Step 1: download and verify the bundle

Two archives exist for each release. Both are on the
[release page](https://github.com/ctlplne/probectl/releases), each with a
`.sig` (signature) and `.pem` (signing certificate) file beside it:

| You are | Download | Contents | Size of v0.7.12 |
| --- | --- | --- | --- |
| Connected to the internet | `probectl-deploy-<version>.tar.gz` | The installer, both Helm charts, every sensor package (deb and rpm, amd64 and arm64), the Ansible role and playbooks, the Terraform modules, the RMM site script, the offline [Sigstore](../glossary.md#sigstore) proofs and trust root, and the signed file list. | 189,573,761 bytes |
| Installing inside an [air gap](../glossary.md#air-gap) | `probectl-airgap-<version>.tar.gz` | Everything above, plus every release binary for both architectures (the offline license verifier among them) and the container images as archives (amd64). | 1,699,649,701 bytes |
| Installing inside an air gap on arm64 nodes | `probectl-airgap-<version>-arm64.tar.gz` | The same, with arm64 image archives. | 1,661,945,245 bytes |

The contents come from [`scripts/airgap-bundle.sh`](../../scripts/airgap-bundle.sh);
the sizes come from the v0.7.12 release assets. Verify the archive once, on a
connected machine, with `cosign`:

```sh
VERSION=0.7.12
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

**What each command does.** `cosign verify-blob` proves the archive was signed
by probectl's release workflow at that tag: this is your trust anchor.
`install bundle verify` then proves the unpacked files are the ones the
archive carried. It checks the signature on `bundle.json` against the trust
root shipped in the bundle, without the network, and then the SHA-256 of every
file ([`install_bundle.go`](../../internal/cli/install_bundle.go)). A changed
file, a missing file, an extra file and a link are each refused by name. Every
later step checks the bundle again before it uses a file from it, so a bundle
edited after planning is refused too.

**What you should see:**

```text
bundle verified: probectl 9.9.9 (deploy), 62 files match the signed ledger, 2 pinned images
```

`./probectl` is a small launcher. It runs the installer built for this
machine's architecture and tells it where the bundle is. Outside the bundle,
pass `--bundle DIR` instead; without either, the installer stops:

```text
$ probectl install bundle verify
install bundle verify: run ./probectl from the extracted bundle, or pass --bundle DIR
```

### Step 2: see what can be installed

`install platforms` prints what this installer can deploy, and what it
refuses. This is the output of the installer at this commit:

```text
$ probectl install platforms
Installable through probectl install:
  ENVIRONMENT           TELEMETRY      PROGRAM                PATH                                  RUNS WITH
  aws                   synthetic      probectl-agent         terraform (prepared kit; you run it)  own account, no capabilities
  azure                 synthetic      probectl-agent         terraform (prepared kit; you run it)  own account, no capabilities
  gcp                   synthetic      probectl-agent         terraform (prepared kit; you run it)  own account, no capabilities
  kubernetes            ebpf           probectl-ebpf-agent    helm                                  own account, CAP_BPF and CAP_PERFMON only
  linux                 synthetic      probectl-agent         ansible                               own account, no capabilities
  linux                 flow           probectl-flow-agent    ansible                               own account, no capabilities, UDP listeners
  linux                 device         probectl-device-agent  ansible                               own account, no capabilities
  linux                 ebpf           probectl-ebpf-agent    ansible                               own account, CAP_BPF and CAP_PERFMON only
  linux                 endpoint       probectl-endpoint      ansible                               own account, CAP_NET_RAW only
  rmm                   synthetic      probectl-agent         rmm (prepared kit; you run it)        own account, no capabilities
  kubernetes (control)  control plane  probectl-control       helm                                  signed chart, digest-pinned image

Not yet installable through this door:
  ENVIRONMENT                                     TELEMETRY                                   WHY, AND WHAT TO DO INSTEAD
  windows, macos                                  endpoint                                    no signed Windows MSI or macOS pkg is published yet; build and sign per docs/endpoint-deploy.md
  windows, macos                                  synthetic, flow, device, ebpf               sensor packages are Linux only (deb and rpm, amd64 and arm64)
  kubernetes                                      synthetic, flow, device, endpoint           only the eBPF host agent ships a Helm chart; run the others on a Linux host
  aws, azure, gcp                                 flow, device, ebpf, endpoint                the cloud vantage modules deploy the synthetic agent only
  rmm                                             flow, device, ebpf, endpoint                the RMM site script enrolls the synthetic agent only (MSP tier, Linux)
  linux (not systemd, or not Debian/RHEL family)  all                                         packages need systemd and apt or dnf/yum
  docker compose host                             control plane                               use docs/install.md; the installer deploys the control plane to Kubernetes only
  any                                             BGP/BMP, cloud metrics, browser synthetics  run from the control plane or their own images; see docs/advanced-operations.md

Controller: Linux amd64 or arm64 with cosign; ansible-playbook for Linux hosts, helm and kubectl for Kubernetes, terraform or tofu for cloud.
```

The table comes from [`install_sensors.go`](../../internal/cli/install_sensors.go).
Read it like this:

- **Each telemetry type is its own program**, with its own package, its own
  systemd service, its own system account and its own privileges. Asking for
  `synthetic` and `flow` at one site installs two separate sensors. No sensor
  gets another sensor's privileges, and no sensor updates itself
  ([`internal/agent/rollout.go`](../../internal/agent/rollout.go)).
- **Each account is named after its package**: `probectl-agent`,
  `probectl-flow-agent`, `probectl-device-agent`, `probectl-ebpf-agent` and
  `probectl-endpoint` ([`preinstall.sh`](../../deploy/packaging/scripts/preinstall.sh)).
  So a flow collector that parses untrusted exports cannot read the synthetic
  sensor's [mTLS](../glossary.md#mtls) (mutual [TLS](../glossary.md#tls)) key.
- **Each config file** is owned by root, readable by its own sensor's group,
  and mode 0640 ([`nfpm.yaml`](../../deploy/packaging/nfpm.yaml)).
- **"No capabilities"** means the service's capability bounding set is empty:
  it can never gain any [Linux capability](../glossary.md#linux-capability).
  The eBPF sensor gets only `CAP_BPF` and `CAP_PERFMON`; the endpoint sensor
  gets only `CAP_NET_RAW` ([`deploy/packaging/systemd`](../../deploy/packaging/systemd)).

Earlier releases ran every sensor as one shared `probectl` account; the
[install record](install-proof.md) shows it for the v0.7.6 packages. When you
upgrade a package, its install script gives that package's config file to the
new account: owner root, group `probectl-<sensor>`, mode 0640
([`postinstall.sh`](../../deploy/packaging/scripts/postinstall.sh)). The
repository has no step that moves state or identity files from the old
account, so check those by hand. The old account is left unused for you to
remove.

### Step 3: describe what you want

The intent file holds no credentials. The installer refuses any field it does
not know, so a token pasted into the file by mistake stops the plan:

```text
$ probectl install plan --file intent.json --out deployment
install plan: json: unknown field "api_token"
```

This is the intent for the example. `version` must equal the bundle's
version:

```json
{
  "version": "0.7.12",
  "tenant_id": "11111111-1111-4111-8111-111111111111",
  "control_url": "https://control.example:8443",
  "agent_address": "control.example:9443",
  "control_ca_file": "./control-ca.pem",
  "mode": "online",
  "control": {"environment": "existing"},
  "sites_file": "sites.csv"
}
```

| Field | Meaning |
| --- | --- |
| `control_url` | The control plane's [HTTPS](../glossary.md#tls) ([HTTP](../glossary.md#http) over Transport Layer Security) API address. It must use `https` and carry no user name or query. |
| `agent_address` | The control plane's separate mTLS listener for sensors, as `host:port`, with no scheme. |
| `control_ca_file` | The public [CA](../glossary.md#ca) (certificate authority) certificate for the control plane. The installer trusts it for the API, and each host receives it as `/etc/probectl/control-ca.pem` to trust the sensor listener ([`install_plan.go`](../../internal/cli/install_plan.go)). |
| `mode` | `online`, or `airgap` for an [air-gap install](#air-gap-install). |
| `control.environment` | `existing` when the control plane already runs, or `kubernetes` to have the installer deploy it ([Deploy the control plane](#deploy-the-control-plane)). |
| `sites_file` or `sites` | The sites, as a CSV (comma-separated values) file or as a JSON list. You can use both; they are combined. |

For a fleet, list the sites in a CSV file:

```csv
name,host,environment,telemetry,target
branch-mumbai-01,branch-mumbai-01.example,linux,synthetic,https://checkout.example/health
branch-pune-02,branch-pune-02.example,linux,synthetic,https://checkout.example/health
```

Only `name` and `host` are required columns. `environment` defaults to
`linux`. `telemetry` is one or more of `synthetic`, `flow`, `device`, `ebpf`
and `endpoint`, joined with `+`, and defaults to `synthetic`. `target` is the
HTTPS address a synthetic or endpoint sensor measures from that site; a Linux
host needs one. The optional columns include `target_ca_file`,
`allow_private_target`, `ssh_user`, `ssh_port`, `agent_id` and `sensor_ids`
([`readInstallSitesCSV`](../../internal/cli/install_sensors.go)).

For a flow and device collector, use their per-site columns:

```csv
name,host,environment,telemetry,flow_allowed_sources,device_address,device_transport,device_credential
branch-pune-02,branch-pune-02.example,linux,flow+device,10.0.0.0/8+192.0.2.0/24,10.0.0.1,snmpv3,snmp-prod-ref
```

Also set `"bus":{"brokers":["broker.example:9092"],"credentials":"dropin"}`
at the top of the intent. The CIDRs in `flow_allowed_sources` are joined with
`+`; `device_credential` is a runtime secret *reference name*, not the secret.
Kubernetes, cloud and RMM sites have corresponding flat CSV columns listed in
[Per-site settings](install-reference.md#per-site-settings). For
`cloud_placement` and `sensor_ids`, put a JSON object in one CSV cell, quoting
internal double quotes according to CSV rules. The same plan validation applies
to CSV and JSON sites; incomplete settings are refused before deployment.

A target on a private address needs `allow_private_target` set to `true`, and
`target_ca_file` when it uses a private certificate authority. The first lifts
the block on private addresses for that test only
([`ssrf.go`](../../internal/canary/ssrf.go)); the second adds your CA to the
trusted roots. Neither turns off certificate checks: the test still verifies
the server's certificate chain and name
([`http.go`](../../internal/canary/http.go)).

The plan also refuses any environment it cannot install, before it opens the
bundle:

```text
install plan: site branch-01: environment "windows" cannot be installed through this door (see: probectl install platforms)
```

### Step 4: plan

```text
$ probectl install plan --file intent.json --out deployment
bundle verified: probectl 9.9.9, 62 files match the signed ledger
created secret-free plan in deployment

probectl 9.9.9  tenant 11111111-1111-4111-8111-111111111111  control https://control.example:8443  mode online

wave 1: 1 sensors, 0 verified, 0 failed, 0 deferred, 1 waiting (not approved)
  branch-mumbai-01  branch-mumbai-01.example  agent via ansible  pending  

wave 2: 1 sensors, 0 verified, 0 failed, 0 deferred, 1 waiting (not approved)
  branch-pune-02  branch-pune-02.example  agent via ansible  pending  

next: probectl install approve --dir deployment --wave 1
before approving: probectl install preflight --dir deployment
```

**What happened inside.** The installer verified the bundle, checked every
site, sorted the sites by name and split them into waves
([`installWaves`](../../internal/cli/install.go)):

- wave 1 is 5% of the sites, rounded up;
- wave 2 is 20% of the sites, rounded up;
- wave 3 is the rest.

For 100 sites that is 5, then 20, then 75. Small plans have fewer waves: the
two sites here make one site per wave. All the sensors of one site always go
in the same wave. Each sensor is a **unit**: a synthetic sensor's unit is
named after its site, and any other sensor's unit is `<site>-<telemetry>`,
for example `dc1-flow`.

The plan directory holds `plan.json` (mode 0600, in a directory of mode
0700), the public CA, a copy of the verified Ansible role and playbooks, and
the digest of the bundle it came from. In this example it contains
`control-ca.pem`, `install.yml`, `plan.json`, `preflight.yml`, `roles`,
`tasks` and `upgrade.yml`. Later steps add `state.json`, `logs/` and, for
cloud and RMM sites, their kits.

### Step 5: preflight

```text
$ probectl install preflight --dir deployment --hosts=false
controller:
  note  this controller is darwin; the released installer is built for Linux
  ok    cosign found
  ok    ansible-playbook found
  ok    ssh found
  ok    bundle 9.9.9 still matches its signed ledger
control plane:
  ok    control plane answers /readyz over HTTPS trusted by the plan's CA
  ok    agent mTLS listener control.example:9443 accepts connections
  ok    API token reads tenant 11111111-1111-4111-8111-111111111111's agent registry
  ok    API token can read the evidence for every telemetry type in the plan
preflight passed; nothing was changed
next: probectl install approve --dir deployment --wave 1
```

The `darwin` note appears because this capture ran on macOS; on a Linux
controller it is absent. A `note` does not fail preflight; a `FAILED` line
does. It prints `FAIL`, what failed, and a `fix:` line under it
([`install_preflight.go`](../../internal/cli/install_preflight.go)). If this controller cannot open a connection to the
sensor listener, preflight prints a note rather than a failure, because only
the sites need to reach it ([`install_preflight.go`](../../internal/cli/install_preflight.go)).

`--hosts=false` skipped the host checks, because the lab has no real hosts.
Without it, preflight runs [`preflight.yml`](../../deploy/ansible/playbooks/preflight.yml)
over SSH against every Linux host and checks, read-only
([`prerequisites.yml`](../../deploy/ansible/playbooks/tasks/prerequisites.yml)):

- the operating system family and the architecture;
- that systemd runs and Ansible can become root;
- at least 300 MB free under `/var`;
- a clock within 300 seconds of the controller's;
- a TCP route to the control plane;
- the bus credentials of flow, device and eBPF sensors;
- kernel [BTF](../glossary.md#btf) (BPF Type Format) type information for the eBPF sensor;
- `cosign` on the host when the intent sets `host_cosign`.

Preflight also refuses a site name that another sensor identity already uses
in the tenant. To keep that identity, set the site's `agent_id`; otherwise
delete the old agent.

### Step 6: approve and run

`install run` will not touch a wave nobody approved. It stops with exit code
3:

```text
$ probectl install run --dir deployment --token-dir "$HOME/.local/share/probectl/enroll-tokens"
wave 1 (1 sensors) is waiting for a human: probectl install approve --dir deployment --wave 1
install run: waiting for approval of wave 1
```

Approve it. `--by` names the person and defaults to your login name:

```text
$ probectl install approve --dir deployment --wave 1 --by pat
wave 1 approved by pat (1 sensors)
```

The approval records who and when, in `state.json`. A wave cannot be approved
until the wave before it is finished. Once the rollout has begun, every
command refuses to run if `plan.json` has changed: make a new plan directory
for a new plan ([`install_state.go`](../../internal/cli/install_state.go)).

Now run again:

```text
$ probectl install run --dir deployment --token-dir "$HOME/.local/share/probectl/enroll-tokens"
wave 1: 1 sensors, 1 to deploy, 0 already done
  install: running Ansible on 1 host(s); full log: deployment/logs/wave-1-install-20261205T143853.237868Z.log
  install: 1 ok, 0 failed
wave 1: waiting for a fresh tenant-scoped connection and measurement from each sensor
  verified 1 of 1, waiting on 0
wave 1: 1 verified, 0 failed, 0 deferred, 0 waiting on an external deployment
install wave 1: complete
wave 2 (1 sensors) is waiting for a human: probectl install approve --dir deployment --wave 2
install run: waiting for approval of wave 2
```

**What happened inside** ([`install_apply.go`](../../internal/cli/install_apply.go)):

1. **Tokens.** For each synthetic and endpoint sensor, the installer asked the
   control plane for a one-time enrollment token and wrote it to the token
   directory, one file per unit, mode 0600, never printed. The token
   directory must be outside the plan directory and readable only by you
   (mode 0700). Flow, device and eBPF sensors get no token: the installer
   registers them as collectors instead, because they publish to the bus.
2. **Deploy.** Ansible installed the package on each host in the wave. The
   installer printed progress and wrote Ansible's full output to
   `deployment/logs/`. Add `--verbose` to see it on screen too.
3. **Proof.** The installer asked the control plane, with your tenant's token,
   for evidence from each sensor. See [What "installed" means](#what-installed-means).

`install run` exits 0 when every wave is done, 1 on a failure, 2 on a wrong
command line, and 3 while it waits for a person or for a deployment you run.
[Exit codes](install-reference.md#exit-codes) has the full table.

### Step 7: check status

```text
$ probectl install status --dir deployment
probectl 9.9.9  tenant 11111111-1111-4111-8111-111111111111  control https://control.example:8443  mode online

wave 1: 1 sensors, 1 verified, 0 failed, 0 deferred, 0 waiting (approved by pat at 2026-12-05T14:38:53Z)
  branch-mumbai-01  branch-mumbai-01.example  agent via ansible  verified  verified 2026-12-05T14:38:53Z

wave 2: 1 sensors, 0 verified, 0 failed, 0 deferred, 1 waiting (not approved)
  branch-pune-02  branch-pune-02.example  agent via ansible  pending  

next: probectl install approve --dir deployment --wave 2
```

To finish, approve wave 2 and run again. Running `install run` when nothing
is left to do changes nothing.

## What "installed" means

A sensor is `verified` only when the control plane, asked with your tenant's
token, shows all three of these
([`install_verify.go`](../../internal/cli/install_verify.go)):

1. the sensor's own identity connected after the attempt to install it, so it
   is this tenant's sensor and not a process that merely started;
2. it reports the version the plan pins. A flow, device or eBPF collector
   that reports no version is not held to this check; a synthetic or endpoint
   sensor always is;
3. it delivered a real measurement after the attempt:

| Sensor | Measurement |
| --- | --- |
| synthetic | a successful result for the site's target |
| endpoint | an endpoint session |
| flow | a valid flow record |
| device | a successful device poll |
| eBPF | an eBPF service-map window |

The installer waits 5 minutes per wave for this proof, unless the intent sets
`rollout.verify_minutes` (0 to 120). A package that installed but never
connected is a failure, with the reason. A cloud or RMM sensor that has not
reported yet stays *waiting*, not failed, because you run that deployment.

## When a host fails

This run had a host that could not be reached over SSH. (The lab's stand-in
for Ansible reported the host as unreachable; the message is the
installer's.)

```text
$ probectl install run --dir deployment --token-dir "$HOME/.local/share/probectl/enroll-tokens"
wave 1: 1 sensors, 1 to deploy, 0 already done
  install: running Ansible on 1 host(s); full log: deployment/logs/wave-1-install-20261205T144716.497964Z.log
  branch-mumbai-01 (branch-mumbai-01.example): FAILED: unreachable over SSH from this controller; check the host is up, its address and the SSH key (details: deployment/logs/wave-1-install-20261205T144716.497964Z.log)
  install: 0 ok, 1 failed
wave 1: waiting for a fresh tenant-scoped connection and measurement from each sensor
wave 1: 0 verified, 1 failed, 0 deferred, 0 waiting on an external deployment
  branch-mumbai-01 (branch-mumbai-01.example): unreachable over SSH from this controller; check the host is up, its address and the SSH key (details: deployment/logs/wave-1-install-20261205T144716.497964Z.log)
install run: wave 1 has 1 failed sensor(s); fix each and run again (only they are retried), or defer one with: probectl install defer
```

`install run` keeps going past a failed host and reports each one with the
step that failed. `install status` shows the same error at any time. You then
have four choices:

- **Fix and retry.** Fix the host and run the same `install run` command.
  Verified sensors are skipped; only failed ones are retried. After the fix
  above, the retry verified the host and stopped at wave 2's approval.
- **Defer.** Take one sensor out of the rollout so the wave can finish. The
  reason is required, at most 512 characters, and a verified sensor cannot be
  deferred. Status keeps saying the sensor is not installed:

  ```text
  $ probectl install defer --dir deployment --unit branch-pune-02 --reason "circuit down until Friday"
  branch-pune-02 deferred by pat; it is NOT installed and install status keeps saying so
  ```

- **Replace a token.** For a rebuilt host, `install token --dir deployment
  --unit NAME --token-dir ...` writes one fresh enrollment token. It refuses
  flow, device and eBPF units, which have a registry identity instead.
  Tokens last one hour; a retry replaces any unused token older than 50
  minutes by itself.
- **Change the blast radius.** Ansible works through a wave in batches of a
  quarter of the wave, at least 10 hosts each. If more than 20% of a batch
  fails, the run stops before the rest of that wave, and those hosts are
  reported as *not attempted*. Set `"rollout": {"max_failed_percent": 10}` in
  the intent to change the limit (0 to 100). An explicit 0 stops after any
  failed host in a batch; omit the field to use the default 20.

## Not yet installable through this door

The second table of `install platforms`, in [step 2](#step-2-see-what-can-be-installed),
lists what the installer refuses and what to use instead:

| Instead of | Use |
| --- | --- |
| an endpoint sensor on Windows or macOS | [Endpoint deployment](../endpoint-deploy.md), to build and sign your own package |
| any other sensor on Windows, macOS, or Kubernetes (other than eBPF) | a Linux host at the site |
| flow, device, eBPF or endpoint through a cloud kit or RMM | a Linux host at the site |
| a Linux host without systemd, or outside the Debian and RHEL families | [Advanced operations](../advanced-operations.md) |
| the control plane on a Docker Compose host | [Install](../install.md) |
| [BGP](../glossary.md#bgp) (Border Gateway Protocol) or [BMP](../glossary.md#bmp) (BGP Monitoring Protocol) collection, cloud metrics, browser synthetics | [Advanced operations](../advanced-operations.md) |

`install plan` refuses an unsupported environment or telemetry type at once.
It does not check a Linux host's distribution or init system; preflight finds
those over SSH.

## Deploy the control plane

To have the installer deploy the control plane to Kubernetes, describe it in
the intent:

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

All six fields are required. Check that `kube_context` names the cluster you
mean: the installer gives exactly that context to Helm and `kubectl`
([`install_paths.go`](../../internal/cli/install_paths.go)).

The values file stays outside the plan. It refers to things that must
**already exist**; the installer creates none of them and never reads their
contents:

- the **namespace**, the Kubernetes folder the release lives in;
- a **TLS Secret** (a Secret is a Kubernetes object that holds sensitive
  values) for the control plane whose certificate covers the hosts in
  `control_url` and `agent_address`, issued by the CA in `control_ca_file`;
- **[Postgres](../glossary.md#postgres), with two logins**: a schema owner for
  migrations, and an ordinary runtime login with no superuser or
  policy-bypass rights. The control plane refuses to start on a superuser
  login ([`builders.go`](../../cmd/probectl-control/builders.go)); this is the
  most common reason a first install rolls back. The runtime login also needs
  two roles the migrations would create, granted before the first start. The
  [Helm guide](../../deploy/helm/README.md#install-single-tenant--sovereign)
  gives the SQL to run once as the schema owner;
- a **runtime Secret** with the envelope key, the session key and the runtime
  database URL, and a **migration Secret** with the schema owner's database
  URL ([`values.yaml`](../../deploy/helm/probectl/values.yaml));
- a route to both listeners from the sensors and from this controller: an
  ingress (an HTTP entry point into the cluster) or a load balancer for the
  API, and a Service of type NodePort or LoadBalancer (which open a port
  outside the cluster) for the sensor listener. The sensor listener is
  reachable only inside the cluster by default
  ([`values.yaml`](../../deploy/helm/probectl/values.yaml)).

[Install](../install.md) describes each of these and the chart values that
name them. `root_key_out` must be an absolute path outside the plan, and its
parent directory must exist and be owner-only (mode 0700 or stricter).

**What happens inside.** `install run` deploys the control plane first when
the plan asks for it; `install control --dir deployment` does that step on its
own. The installer:

1. takes the chart from the bundle and pins the control-plane image to the
   digest in the signed list;
2. applies the chart with the sensor listener off (`helm --atomic --wait
   --timeout 5m`, so a failure rolls back);
3. creates the sensor CA and writes its root key straight to `root_key_out`,
   mode 0600, never into the cluster or the plan;
4. turns the sensor listener on;
5. waits up to two minutes for `/readyz` over HTTPS with your CA, so
   `control_url` must be reachable from the controller.

Move the root key to offline custody. Running the step again, or upgrading,
leaves a live sensor listener on and does not ask for the root key.

### First run with a Kubernetes control plane

Preflight checks each site's route to the control plane and your API token,
and neither exists until the control plane runs. So the first run goes in
this order; the plan prints it too:

1. `./probectl install plan --file intent.json --out deployment`
2. `./probectl install control --dir deployment` deploys the control plane.
3. Create the first admin and an API token on it. The control image is
   distroless (it has no shell and no `env`), so run its binary directly and
   keep only the token line; the command also writes a JSON log line to the
   same output.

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

   `USER_ID` is the admin's user ID; [Install](../install.md) and
   [Getting started](../getting-started.md) show how to look it up. The token
   expires after 90 days unless you pass `-expires-days`
   ([`mcp.go`](../../cmd/probectl-control/mcp.go)).
4. `./probectl install preflight --dir deployment`, then `approve` and `run`.

If you approved wave 1 and ran `install run` before step 3, it deploys the
control plane and then stops with exit code 2 and `install run: PROBECTL_TENANT
must equal the plan tenant and PROBECTL_API_TOKEN is required`. That is
expected: create the token and run it again.

## Cloud and RMM sites

For `aws`, `azure` and `gcp` sites, the installer builds a Terraform root
from the bundle's verified modules and prints the three steps left to you:
store the one-time token in the cloud secret you named, run
`probectl vantage deploy`, and run `install run` again. For `rmm` sites it
prepares the job script and its variables for your RMM tool
([`install_paths.go`](../../internal/cli/install_paths.go)).

The installer does not hold your cloud or RMM credentials, so it does not run
these deployments. It does wait for the same proof: the site stays unverified
until the sensor connects and measures. [RMM deployment](rmm-deployment.md)
covers the RMM side.

## Upgrade

Download and verify the new bundle, then, from the new bundle:

```sh
./probectl install upgrade --from deployment --out deployment-next
./probectl install preflight --dir deployment-next
./probectl install approve --dir deployment-next --wave 1 --by pat
./probectl install run --dir deployment-next --token-dir "$HOME/.local/share/probectl/enroll-tokens"
```

`install upgrade` plans the same sites, in the same waves, at the new
bundle's version; it refuses a bundle with the same version as the old plan
([`install_preflight.go`](../../internal/cli/install_preflight.go)). Every
sensor keeps its identity, so no new enrollment tokens are issued. Each wave
again needs approval and fresh proof, now at the new version.

Upgrade the control plane first. The control plane accepts sensors within its
version skew window, `PROBECTL_AGENT_SKEW_WINDOW`
([Configuration](../configuration.md)); the installer does not check skew
itself. [Lifecycle](../lifecycle.md) explains the window.

## Air-gap install

On a connected machine, download `probectl-airgap-<version>.tar.gz` (or the
`-arm64` one) with its `.sig` and `.pem`, verify it with the same
`cosign verify-blob` command as in [step 1](#step-1-download-and-verify-the-bundle),
and carry it across. Inside the isolated network, unpack it on the controller
and set `"mode": "airgap"` in the intent. The rest is the same commands.

Nothing in an air-gap install reaches outside. The signed list is checked
offline against the trust root in the bundle. Hosts receive their packages
from the controller and check them against the signed list. With
`"host_cosign": true`, each host also checks the package's Sigstore signature
and transparency proof offline, with the bundle's trust root; this needs
`cosign` on the hosts. An air-gap Kubernetes control plane needs the
air-gap bundle, the control-plane image loaded into your registry, and its
digest in `control.image_digest`; see [Air-gapped install](air-gap.md).

## What this has been proven on

Published bundles have been exercised end to end: a cold install, a 100-site
rollout with failing hosts, an upgrade, and an install on a network with no
route out. Not every release gets every run. [The install record](install-proof.md)
says which release had which, with its result.
