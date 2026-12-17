# Install reference

> - **Kind:** Reference
> - **What it is:** Every `probectl install` command, flag, exit code, intent field, per-site setting and limit, in tables.
> - **Why it exists:** The [install guide](install-front-door.md) teaches the install as one worked example. This page holds the complete lists, so you can look one up without reading the example.
> - **Use it when:** You need the exact name, default or range of something the installer accepts.
> - **Read before:** [Install probectl: start here](install-front-door.md), which explains what each command does and in what order.
> - **Read after:** [Configuration](../configuration.md), for the settings of the [control plane](../glossary.md#control-plane) itself.

Every row on this page comes from the installer's code in
[`internal/cli/install*.go`](../../internal/cli/install.go). The help text is
`probectl install --help`.

## Commands

| Command | Does |
| --- | --- |
| `install platforms` | Print what can and cannot be installed. |
| `install bundle verify` | Check the bundle's signature and every file digest. |
| `install plan --file F --out D` | Write a plan directory from an intent. |
| `install preflight --dir D` | Check the controller, control plane and hosts; change nothing. |
| `install approve --dir D --wave N [--reason R]` | Record a person's go-ahead for a wave and optional reason. |
| `install run --dir D --token-dir T` | Deploy approved waves and wait for proof; resume where it stopped. |
| `install status --dir D` | Print waves, approvals, every [sensor](../glossary.md#sensor) and its last error. |
| `install defer --dir D --unit U --reason R` | Take one sensor out of the rollout. |
| `install token --dir D --unit U --token-dir T` | Replace one [enrollment token](../glossary.md#enrollment-token). |
| `install upgrade --from D --out D2` | Plan the same sites at the new bundle's version. |
| `install control`, `mint`, `apply`, `verify` | Single steps of `run`; each takes `--dir`, and `--wave` for sites. |

## Flags

From [`parseInstallFlags`](../../internal/cli/install.go):

| Flag | Default | Meaning |
| --- | --- | --- |
| `--bundle` | `$PROBECTL_INSTALL_BUNDLE`, set by `./probectl` | The unpacked bundle directory. |
| `--dir` | none | The plan directory. |
| `--file` | none | The intent file. |
| `--out` | none | The new plan directory. |
| `--from` | none | The finished plan directory to upgrade from. |
| `--wave` | none | The wave number, starting at 1. |
| `--token-dir` | none | The owner-only directory for enrollment tokens. |
| `--by` | `$USER` | The person approving or deferring. |
| `--reason` | none | Why a wave is approved (optional) or a sensor is deferred (required); stored in `state.json` and shown by `install status`. |
| `--unit` | none | One sensor, as `install status` names it. |
| `--signer-identity` | the official release workflow | The signing identity of a private build pipeline. |
| `--hosts` | `true` | Whether preflight also checks every [Ansible](../glossary.md#ansible) host over [SSH](../glossary.md#ssh) (Secure Shell). |
| `--verbose` | `false` | Show the deployment tool's full output. |

## Limits

| Limit | Value |
| --- | --- |
| Sites per plan | 1 to 1000 |
| Intent, plan or CSV sites file size | 4 MiB (4,194,304 bytes) each; a larger sites file is rejected rather than truncated |
| `rollout.verify_minutes` | 0 to 120; 0 or unset means 5 |
| `rollout.max_failed_percent` | 0 to 100; unset means 20, explicit 0 stops after any failed host in a batch |
| Site or unit name | letters, digits, `_` and `-`, starting with a letter or digit, at most 63 characters |
| Approval or deferral reason | one line, at most 512 bytes; optional for approval, required for deferral |
| Enrollment token lifetime | one hour |

## Exit codes

From [`cmdInstall`](../../internal/cli/install.go):

| Code | Meaning |
| --- | --- |
| 0 | Every wave is done. |
| 1 | Something failed; the output names it. |
| 2 | The command line was wrong: a missing or unknown flag, or no bundle. |
| 3 | Waiting: for a person to approve a wave, or for a cloud or [RMM](../glossary.md#rmm) (remote monitoring and management) deployment you run yourself. |

## Intent fields

The intent is a JSON (JavaScript Object Notation) file. An unknown field is
refused ([`installPlan`](../../internal/cli/install.go)).

| Field | Required | Meaning |
| --- | --- | --- |
| `version` | yes | The release, as `X.Y.Z`. It must equal the bundle's version. |
| `tenant_id` | yes | The [tenant](../glossary.md#tenant) ID, a UUID (universally unique identifier). |
| `control_url` | yes | The control plane's [API](../glossary.md#api) (application programming interface) address. It must use `https` and carry no user name, query or fragment. |
| `agent_address` | yes | The sensor listener, as `host:port`, with no scheme. |
| `control_ca_file` | yes | The control plane's public [CA](../glossary.md#ca) (certificate authority) certificate. |
| `mode` | yes | `online` or `airgap`. |
| `control.environment` | yes | `existing` or `kubernetes`. |
| `control.values`, `namespace`, `release`, `kube_context`, `root_key_out` | when `kubernetes` | See [Deploy the control plane](install-front-door.md#deploy-the-control-plane). |
| `control.image_digest` | in `airgap` mode with `kubernetes` | The control-plane image digest in your registry, as `sha256:` and 64 hexadecimal characters. |
| `sites` | `sites`, `sites_file` or both | The sites as a JSON list. |
| `sites_file` | `sites`, `sites_file` or both | The sites as a CSV (comma-separated values) file. Columns: `name`, `host` (required), `environment` (default `linux`), `telemetry` (`+`-joined, default `synthetic`), `target`, `target_ca_file`, `allow_private_target`, `ssh_user`, `ssh_port`, `agent_id`, `sensor_ids`, plus the flat per-site columns below. |
| `bus.brokers` | for flow, device or [eBPF](../glossary.md#ebpf) (extended Berkeley Packet Filter) sensors | The [message bus](../glossary.md#message-bus) brokers, as `host:port` entries. |
| `bus.credentials` | no | `dropin` (default) or `none`. |
| `rollout.max_failed_percent` | no | 0 to 100. Unset means 20; explicit 0 stops after any failed host in a batch. |
| `rollout.verify_minutes` | no | 0 to 120. 0 or unset means 5. |
| `host_cosign` | no | `true` makes each host verify each package's [Sigstore](../glossary.md#sigstore) signature offline; the hosts need `cosign`. |

The planner adds `bundle_directory`, `bundle_digest`, `signer_identity` and
`control.chart` to the plan it writes.

## Per-site settings

From [`validateInstallTelemetry` and `validateInstallSiteRoute`](../../internal/cli/install_sensors.go).
Both JSON `sites` and CSV `sites_file` can carry these. CSV names use underscores
where the JSON path uses a dot:

| Site needs | Settings |
| --- | --- |
| `flow` | `flow.allowed_sources`: the exporter address ranges, in [CIDR](../glossary.md#prefix) form, this collector accepts. |
| `device` | `device.address`, `device.transport` (`snmpv2c`, `snmpv3` or `gnmi`) and `device.credential`, the *name* of a runtime secret reference, never the secret. |
| `flow`, `device` or `ebpf` | `bus.brokers` at the top of the intent, as `host:port` entries. `bus.credentials` is `dropin` (the default) or `none` for a lab bus with no login. |
| environment `kubernetes` | `kubernetes.kube_context`, `namespace`, `release` and `values`. |
| environment `aws`, `azure` or `gcp` | `cloud.region`, `cloud.enrollment_secret` (the name of the cloud secret, never the token itself) and a `cloud.placement` object. Optional `cloud.agent_package` (`url`, an [HTTPS](../glossary.md#tls) `.deb` or `.rpm`, and its `sha256`) lets the VM use a stock image: it installs the verified package at first boot ([Tenant-owned cloud vantages](../../deploy/terraform/README.md#tenant-owned-cloud-vantages)). |
| environment `rmm` | `rmm.vendor` (`ninjaone`, `connectwise-rmm` or `datto-rmm`) and `rmm.site_id`. |
| any | Optional `agent_id` to keep an existing identity, `ssh_port`, and `sensor_ids`. |

| JSON site setting | CSV column |
| --- | --- |
| `flow.allowed_sources` | `flow_allowed_sources` (`+`-joined CIDRs) |
| `device.address`, `device.transport`, `device.credential` | `device_address`, `device_transport`, `device_credential` |
| `kubernetes.kube_context`, `.namespace`, `.release`, `.values` | `kubernetes_kube_context`, `kubernetes_namespace`, `kubernetes_release`, `kubernetes_values` |
| `cloud.region`, `.enrollment_secret`, `.placement` | `cloud_region`, `cloud_enrollment_secret`, `cloud_placement` (JSON object in one CSV cell) |
| `cloud.agent_package.url`, `.sha256` | `cloud_agent_package_url`, `cloud_agent_package_sha256` |
| `rmm.vendor`, `.site_id` | `rmm_vendor`, `rmm_site_id` |
| `sensor_ids` | `sensor_ids` (JSON object in one CSV cell) |
