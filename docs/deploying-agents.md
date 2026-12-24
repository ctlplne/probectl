# Deploying agents and collectors

> - **Kind:** How-to
> - **What it is:** The manual procedure for choosing, placing and running each probectl [sensor](glossary.md#sensor): `probectl-agent`, `probectl-flow-agent`, `probectl-device-agent`, `probectl-ebpf-agent`, `probectl-endpoint`, `probectl-bmp-listener` and `probectl-cloud-metrics`. It covers the shipped packages, the [systemd](glossary.md#systemd) units, the container images, the [Helm](glossary.md#helm) [DaemonSet](glossary.md#daemonset) and the [Ansible](glossary.md#ansible) role.
> - **Why it exists:** The [installer](ops/install-front-door.md) covers Linux hosts and the [Kubernetes](glossary.md#kubernetes) [eBPF](glossary.md#ebpf) (extended Berkeley Packet Filter) sensor. You still need to know what each sensor needs, where it must sit and what it publishes, to repair a sensor, to install on a platform the installer refuses, or to understand what the installer did.
> - **Use it when:** You place one sensor by hand, repair a sensor the installer deployed, run a sensor in a container or on a host without systemd, or choose which sensors a site needs.
> - **Read before:** [Install probectl: start here](ops/install-front-door.md), the supported path that does most of this for you, and [Agent enrollment and rotation](agent/enrollment.md), which owns tokens and sensor identity.
> - **Read after:** The page for each plane you deploy: [Flow](flow.md), [Device telemetry](device-telemetry.md), [eBPF host agent](ebpf-agent.md), [Endpoint DEM](endpoint-dem.md) and [BGP](bgp.md). [Configuration](configuration.md) lists every key.

## How a sensor reaches the control plane

The [control plane](glossary.md#control-plane) never measures your network itself. It consumes what sensors send. A sensor runs where the measurement is possible: on a probe host, next to a router, on the management network, inside a server's kernel, or on a user's laptop. Every sensor is bound to one [tenant](glossary.md#tenant), so its data cannot appear in another tenant's view.

A sensor ships its data in one of two ways. The way decides what else must be running.

- **Streaming over [mTLS](glossary.md#mtls).** The sensor holds a connection to the control plane's agent listener (a [gRPC](glossary.md#grpc) service). Both ends present certificates. This needs nothing but the control plane. `probectl-agent` works this way, and so does `probectl-endpoint` when you select the `control` transport.
- **Publishing to the [message bus](glossary.md#message-bus).** The sensor writes records to a topic on [Kafka](glossary.md#kafka) or [NATS](glossary.md#nats), and a control-plane consumer reads them. The bus must be running and reachable from the sensor. The flow, device, eBPF, [BMP](glossary.md#bmp) (the [BGP](glossary.md#bgp), Border Gateway Protocol, monitoring protocol) and (by default) endpoint sensors work this way.

Memory bus mode runs inside one process. A standalone sensor in `memory` mode cannot deliver to the control plane, and the sensor logs a warning at start ([`bus.WarnIfInProcess`](../cmd/probectl-flow-agent/main.go)). Use `kafka` or `nats` for any real sensor: NATS with JetStream is the durable lightweight bus mode, and `memory` is volatile and for development only.

## Choose the sensors for a site

| Program | Plane | Place it | Ships by | Privilege in its packaged unit |
| --- | --- | --- | --- | --- |
| `probectl-agent` | Synthetic tests | Any host with a network path to your targets | mTLS stream to the agent listener | None: empty capability set |
| `probectl-flow-agent` | Flow | Next to the routers that export flow, on the management network | Bus, `probectl.flow.events` | None |
| `probectl-device-agent` | Device telemetry | A host that can reach the devices' management addresses | Bus, `probectl.device.metrics` | None |
| `probectl-ebpf-agent` | eBPF host | Every Linux host or node you want to see | Bus, `probectl.ebpf.flows` | `CAP_BPF` and `CAP_PERFMON` |
| `probectl-endpoint` | Endpoint [DEM](glossary.md#dem) (digital experience monitoring) | A user's device | Bus, `probectl.endpoint.results`, or mTLS stream | `CAP_NET_RAW` |
| `probectl-bmp-listener` | BGP | Next to the routers that export BMP | Bus, `probectl.bgp.events` | Not packaged as a service |
| `probectl-cloud-metrics` | Cloud metrics | Any host that holds the exported metric file | [HTTPS](glossary.md#tls) POST to `/v1/prometheus/write` | Not packaged as a service |

Sources: the unit files in [`deploy/packaging/systemd`](../deploy/packaging/systemd), the topic constants in [`internal/bus/bus.go`](../internal/bus/bus.go), and each binary's `main.go` under [`cmd/`](../cmd).

You need only the sensors for the planes you want. The [glossary](glossary.md#telemetry-plane) defines the five planes. To see any data flow first, follow [Getting started](getting-started.md).

Every sensor binary takes `-config <path>`. The flag is single-dash in `-h` output, and Go also accepts `--config`, which the units use.

```sh
probectl-flow-agent -h
```

```text
Usage of probectl-flow-agent:
  -config string
    	path to the flow collector YAML config
```

`probectl-ebpf-agent` also takes `-inventory-only` (a namespace-scoped Kubernetes inventory collector, described in [Configuration](configuration.md#kubernetes-inventory-collector)). `probectl-endpoint` also takes `-managed`, which reads the current user's `probectl/endpoint.yaml` from the OS configuration directory. `probectl-cloud-metrics` has its own flags, listed in [Cloud metrics](#cloud-metrics-importer-probectl-cloud-metrics).

## How a sensor gets its identity

The two shipping ways need two kinds of identity.

- **A synthetic agent redeems a one-time token and receives a short-lived certificate** whose [SPIFFE](glossary.md#spiffe) (Secure Production Identity Framework for Everyone) name carries its tenant and agent ID. The certificate is called an SVID (SPIFFE Verifiable Identity Document). [Agent enrollment and rotation](agent/enrollment.md) owns that procedure: creating the certificate authority, minting the [enrollment token](glossary.md#enrollment-token), `probectl-agent enroll`, enrolling on first boot, rotation and revocation. This page does not repeat it. The control plane must expose the agent listener first. The Helm switch is `control.agentListener.enabled=true` ([Helm README](../deploy/helm/README.md#the-agent-listener-producers-attach-here)); the Compose overlay is [`deploy/compose/agents.yml`](../deploy/compose/agents.yml).
- **A bus collector is registered**, not enrolled. It holds no certificate. Every record it publishes carries a `tenant_id` and an `agent_id`, and the control plane checks that pair against the tenant's registry before it accepts a batch.

### Register bus collectors

Registering a collector creates its registry entry and returns the values to put in its config.

In the web UI, open **Admin & Settings > Agents > Register collector**, pick the plane and optionally name the source. The UI mints a one-time token for the current tenant, redeems it through `/v1/collectors/register` and shows the keys to copy. The browser never sends a tenant ID: the server derives it from your session.

The command line does the same in two steps. `probectl agent enroll-token` mints the token. `probectl collector register` redeems it. For BGP, `probectl bgp setup` sends the same request.

```sh
probectl agent enroll-token --body '{"name":"edge-flow-1","ttl_seconds":300}'
probectl collector register --body-file /secure/collector-request.json
```

The owner-only `/secure/collector-request.json` contains the minted token, plane and hostname. Delete it after redemption. On the control host, pipe the token from a private source to `probectl-control register-collector -token-stdin -plane <plane> -hostname <label>`; the command refuses token arguments. Its planes are `bgp`, `bmp`, `ebpf`, `flow`, `device`, `endpoint` and `entity` ([`enroll.go`](../cmd/probectl-control/enroll.go)).

The response carries `tenant_id`, `agent_id`, `capabilities` and config hints. The hints include the tenant's **bus lane**: `PROBECTL_<PLANE>_BUS_NAMESPACE=t-<tenant-slug>`. Flow, device, endpoint and eBPF sensors read the identity as `agent_id` (`PROBECTL_<PLANE>_AGENT_ID`) and the lane as `bus.namespace` (`PROBECTL_<PLANE>_BUS_NAMESPACE`). The YAML hints use each sensor's real keys, so they paste into its config file. For BGP, the hints name `source_type: bmp`, `PROBECTL_BMP_COLLECTOR=<collector-id>` and the command `probectl-bmp-listener`.

A tenant can be pinned to a residency plane that has its own brokers (`PROBECTL_DATAPLANE_BUS_BROKERS`). For such a tenant, the hints also name those brokers, as `PROBECTL_<PLANE>_BUS_BROKERS` and `bus.brokers`. `probectl-control register-collector` prints them, and `probectl install` deploys the tenant's collectors to them instead of the plan's `bus.brokers`. Publishing anywhere else would hold the tenant's records outside its region ([Isolation](isolation.md#residency)).

Two rules apply to the lane:

- In the multi-tenant and regulated profiles, `PROBECTL_INGEST_STRICT_TENANT_LANES` makes the control plane refuse agent-published planes on the shared lane. The sensor must carry the lane name, or the control plane rejects every batch. [Configuration](configuration.md) documents the key.
- Registering a second collector under a name the tenant already uses returns `409 conflict` and names the collision. Reuse the existing `agent_id` or pick another name ([`TestCollectorRegistrationDuplicateNameIsA409`](../internal/control/collector_conflict_integration_test.go)).

For a direct NATS collector, give the operator-registered lane
`t-<tenant-slug>` its own broker login `tenant-t-<tenant-slug>` and password.
The production Compose broker gets that login from `NATS_TENANT_CREDENTIALS`
([Configuration](configuration.md)); the collector gets only its matching
`PROBECTL_<PLANE>_BUS_SASL_USER` and `_PASSWORD` from a secret, with
`_BUS_SASL_MECHANISM=plain`, `_BUS_TLS_ENABLED=true` and a trusted broker
[CA](glossary.md#ca).
The eBPF Helm chart reads the pair from `bus.sasl.existingSecret`. A direct
NATS collector refuses a missing lane or the control-plane broker login. The
broker allows a tenant login to publish only into its lane and to receive its
own JetStream acknowledgment. Keep the `probectl-control` login in the
control plane; it administers all streams.

## Bus topics

The control plane creates the topics it publishes and consumes. With `PROBECTL_BUS_CREATE_TOPICS=true` (see [Configuration](configuration.md) for the default), it creates the shared topics at startup and a siloed tenant's namespaced topics when that tenant appears. A tenant pinned to a plane with its own brokers gets its namespaced topics on those brokers. If your broker user may not create topics, set the key to `false` and create the topics yourself. Startup then checks them and fails closed, naming any that are missing.

| Topic | Producer to consumer |
| --- | --- |
| `probectl.network.results` | synthetic agents, through the agent listener, to the result pipeline |
| `probectl.endpoint.results` | `probectl-endpoint` to the result pipeline |
| `probectl.rum.events` | browser beacons to the result pipeline |
| `probectl.flow.events` | `probectl-flow-agent` to the flow consumer |
| `probectl.flow.ingest-quality` | `probectl-flow-agent` to the flow ingest-quality consumer ([`flowquality.go`](../internal/pipeline/flowquality.go)) |
| `probectl.device.metrics` | `probectl-device-agent` to the device consumer |
| `probectl.device.counters`, `probectl.device.neighbors`, `probectl.device.collection-outcomes`, `probectl.device.trap-events` | the other device-telemetry lanes |
| `probectl.ebpf.flows` | `probectl-ebpf-agent` to the topology, compliance and [NDR](glossary.md#ndr) (network detection and response) code in the control plane ([`topologyapi.go`](../internal/control/topologyapi.go), [`complianceapi.go`](../internal/control/complianceapi.go), [`ndr.go`](../internal/control/ndr.go)) |
| `probectl.bgp.events` | the BMP listener ([`bmp.go`](../internal/bgp/bmp.go)) and the BGP analyzer bridge ([`bridge.go`](../internal/bgp/bridge.go), with the Python producer in [`analyzer/`](../analyzer/probectl_analyzer/events.py)) to the topology and [incident](glossary.md#incident) code in the control plane | |
| `probectl.otlp.metrics`, `probectl.otlp.traces`, `probectl.otlp.logs` | [OpenTelemetry](glossary.md#opentelemetry) ([OTLP](glossary.md#otlp)) ingest to the matching consumer |
| `probectl.deadletter.results`, `.results.endpoint`, `.results.rum`, `.flow`, `.device`, `.otlp.metrics`, `.otlp.traces`, `.otlp.logs` | consumers to replay tooling; each lane parks failures on its own dead-letter topic |
| `probectl.<namespace>.<lane>` | the lanes above, once per active tenant namespace (`t-<slug>`), each with its own dead-letter topic where the lane has one |

The list comes from [`TenantLaneTopics` and `deadLetterBySource`](../internal/bus/bus.go) and [`bus_topics.go`](../cmd/probectl-control/bus_topics.go).

Created topics use `PROBECTL_BUS_TOPIC_PARTITIONS` and `PROBECTL_BUS_TOPIC_REPLICATION`. [Configuration](configuration.md) gives their defaults.

If startup cannot read the brokers' topic metadata, it refuses with "cannot read topic metadata from the brokers" and the cause, for example `x509: certificate signed by unknown authority`. That is a reachability, [TLS](glossary.md#tls) or SASL (Simple Authentication and Security Layer) fault, not a topic permission. Check `PROBECTL_BUS_BROKERS`, `PROBECTL_BUS_TLS_CA_FILE` and the `PROBECTL_BUS_SASL_*` settings. Only a create that the broker refuses means you must grant the bus user CREATE on `probectl.*`.

## Four ways to run a sensor

| Way | Covers | What it gives you |
| --- | --- | --- |
| [Packages and systemd](#packages-and-systemd) | The five sensors that have a package | A static binary, an unprivileged service account, a hardened unit and a config file |
| [A static binary you start yourself](#a-static-binary-you-start-yourself) | Every program, any OS with a build | Nothing but the binary |
| [Containers](#containers) | Every program except the packages' own units | A distroless image per program |
| [The Helm DaemonSet](#the-helm-daemonset) | The eBPF sensor on Kubernetes | The privilege contract, the image check and the bus settings in one chart |

The [Ansible role](#the-ansible-role) drives the package route across many hosts.

probectl deliberately has no agent self-update channel, because one would be a fleet-wide remote-code-execution path. You roll out new versions with your own tooling or with [staged fleet rollout](ops/fleet-rollout.md).

### Packages and systemd

Each release carries a signed `.deb` and `.rpm` for five sensors, for amd64 and arm64: `agent`, `ebpf-agent`, `flow-agent`, `device-agent` and `endpoint` ([`release.yml`](../.github/workflows/release.yml)). Package names are `probectl-<sensor>`. The BMP listener and cloud-metrics importer have no package. Verify a package before you install it: [Verifying release artifacts](ops/verify-artifacts.md).

[`deploy/packaging/nfpm.yaml`](../deploy/packaging/nfpm.yaml) defines what a package installs:

| Path | What it is |
| --- | --- |
| `/usr/bin/probectl-<sensor>` | the static binary |
| `/lib/systemd/system/probectl-<sensor>.service` | the unit |
| `/etc/probectl/<sensor>.yaml` | the config file, owned by `root`, group `probectl-<sensor>`, mode `0640`; an upgrade keeps your edits |
| `/var/lib/probectl-<sensor>` | the service's state directory, created by systemd |

The maintainer scripts ([`deploy/packaging/scripts`](../deploy/packaging/scripts)) behave as follows:

1. Before unpack, `preinstall.sh` creates the system group and account `probectl-<sensor>` if missing, with no home directory and the shell `/usr/sbin/nologin`. Every sensor has its own account, so one sensor cannot read another's identity, state or config.
2. After unpack, `postinstall.sh` reloads systemd. On a **fresh install it does not start the service**: the sensor has no identity yet, and a start would only produce connect errors. On an upgrade it runs `systemctl try-restart`, which restarts the unit only if it was already running.
3. Before removal, `preremove.sh` disables and stops only this package's own unit, and only on a real removal, not on the removal half of an upgrade.

After you install, enrol or register the sensor, edit its config, then `systemctl enable --now probectl-<sensor>`.

The units differ in what they allow:

| Unit | Account | Capabilities | Notes |
| --- | --- | --- | --- |
| `probectl-agent` | `probectl-agent` | none (empty bounding set) | state in `/var/lib/probectl-agent` |
| `probectl-flow-agent` | `probectl-flow-agent` | none | to bind a port below 1024, add `CAP_NET_BIND_SERVICE` in a drop-in, setting both `CapabilityBoundingSet=` and `AmbientCapabilities=` |
| `probectl-device-agent` | `probectl-device-agent` | none | |
| `probectl-ebpf-agent` | `probectl-ebpf-agent` | `CAP_BPF`, `CAP_PERFMON` (ambient) | `LimitMEMLOCK=infinity`; CPU, memory and task caps; a syscall filter; no `tracefs` |
| `probectl-endpoint` | `probectl-endpoint` | `CAP_NET_RAW` | the sensor still works without it where the host enables unprivileged [ICMP](glossary.md#icmp) |

All five units set `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, write only to their own state directory, and restart on failure after 5 seconds. A [Linux capability](glossary.md#linux-capability) is a slice of root's power: holding `CAP_BPF` and `CAP_PERFMON` is not root.

#### Give a bus collector its credentials

Flow, device, eBPF and endpoint collectors read their bus credentials from environment variables, never from the YAML file and never from the unit, so no secret appears in `systemctl show` or the journal. Stage them in a file that [systemd](glossary.md#systemd) reads: `/etc/probectl/<sensor>.env` for the flow and device collectors, and a drop-in for the others. The installer's preflight looks for that file or for `/etc/systemd/system/probectl-<sensor>.service.d/*.conf`, and its failure message names the one to make, root-owned, mode `0600` ([`prerequisites.yml`](../deploy/ansible/playbooks/tasks/prerequisites.yml)). The installer never handles a bus credential.

SASL is the login layer Kafka uses on top of TLS. The variable names are the sensor's prefix plus a suffix. For the flow collector the prefix is `PROBECTL_FLOW_BUS`:

| Variable | Meaning |
| --- | --- |
| `PROBECTL_FLOW_BUS_TLS_ENABLED` | turns TLS to the brokers on; kafka mode refuses to start without it |
| `PROBECTL_FLOW_BUS_TLS_CA_FILE` | the [CA](glossary.md#ca) (certificate authority) bundle that signed the brokers' certificates |
| `PROBECTL_FLOW_BUS_SASL_MECHANISM` | `plain`, `scram-sha-256` or `scram-sha-512` |
| `PROBECTL_FLOW_BUS_SASL_USER`, `PROBECTL_FLOW_BUS_SASL_PASSWORD` | the broker login |

The other prefixes are `PROBECTL_DEVICE_BUS`, `PROBECTL_EBPF_BUS`, `PROBECTL_ENDPOINT_BUS` and `PROBECTL_BMP_BUS`. [Configuration](configuration.md#agentbus-tlssasl-ebpf-endpoint-flow-and-device-agents) lists the full suffix set, including client certificates.

Put the secret values in a root-owned file with mode `0600`. The units of the flow and device collectors read `/etc/probectl/flow-agent.env` and `/etc/probectl/device-agent.env` when they exist, so there is nothing else to do for those two. For the others, point a drop-in at the file with an `EnvironmentFile=` line, such as `/etc/systemd/system/probectl-ebpf-agent.service.d/bus.conf`.

```sh
# /etc/probectl/flow-agent.env  (root:root, mode 0600)
PROBECTL_FLOW_BUS_TLS_ENABLED=true
PROBECTL_FLOW_BUS_TLS_CA_FILE=/etc/probectl/bus-ca.crt
PROBECTL_FLOW_BUS_SASL_MECHANISM=scram-sha-512
PROBECTL_FLOW_BUS_SASL_USER=edge-flow-1
PROBECTL_FLOW_BUS_SASL_PASSWORD=<from your secret store>
```

Run `systemctl daemon-reload` after you add a drop-in, and restart the collector after you change the file.

### A static binary you start yourself

Every program is a single static Go binary. The release publishes signed binaries named `probectl-<program>_v<version>_linux_<arch>` for `amd64` and `arm64` ([`release.yml`](../.github/workflows/release.yml)). Use this route on a host without systemd, on a distribution outside the Debian and RHEL families, or for the BMP listener and cloud-metrics importer.

```sh
probectl-agent -config /etc/probectl/agent.yaml
probectl-flow-agent -config /etc/probectl/flow-agent.yaml
```

Create a service account, a config file readable by it, and a state directory it can write, as the packages do. Run the process under your own supervisor.

Config files need `apiVersion`. A file without it fails at start, naming the value to use ([`configschema/yaml.go`](../internal/configschema/yaml.go)). `schema_version: 1` is accepted in its place. These are the real refusals for a file that lacks it:

```text
probectl-agent: parse config: agent config: apiVersion is required (want "probectl.io/agent/v1"; schema_version: 1 is accepted as a compatibility alias)
probectl-flow-agent: flow: parse config: flow config: apiVersion is required (want "probectl.io/flow-agent/v1"; schema_version: 1 is accepted as a compatibility alias)
probectl-device-agent: device: parse config: device config: apiVersion is required (want "probectl.io/device-agent/v1"; schema_version: 1 is accepted as a compatibility alias)
probectl-ebpf-agent: parse ebpf config: ebpf config: apiVersion is required (want "probectl.io/ebpf-agent/v1"; schema_version: 1 is accepted as a compatibility alias)
probectl-endpoint: parse endpoint config: endpoint config: apiVersion is required (want "probectl.io/endpoint/v1"; schema_version: 1 is accepted as a compatibility alias)
```

The config unmarshals strictly. An unknown key stops the synthetic agent at start, for example `field id not found in type agent.Meta`. Start with no `-config` and the refusals differ by sensor:

```text
probectl-agent: a config file is required (-config or PROBECTL_AGENT_CONFIG)
probectl-flow-agent: flow: tenant_id is required (PROBECTL_FLOW_TENANT_ID)
probectl-device-agent: device: tenant_id is required (PROBECTL_DEVICE_TENANT_ID)
probectl-ebpf-agent: ebpf: tenant_id is required (PROBECTL_EBPF_TENANT_ID or config)
probectl-endpoint: endpoint: tenant_id is required (PROBECTL_ENDPOINT_TENANT_ID or config)
```

A sensor with no tenant refuses to start. The synthetic agent is the exception: it takes its tenant from its certificate, so it has no `tenant_id` key. It generates its private key on the host, and that key never leaves the host.

The config templates for each sensor are in [`deploy/agent`](../deploy/agent) (`probectl-agent.example.yml`, `probectl-flow-agent.example.yml`, `probectl-device-agent.example.yml`, `probectl-ebpf-agent.example.yml`) and [`deploy/packaging/config`](../deploy/packaging/config) (the file each package installs). [Configuration](configuration.md) owns every key and default.

### Containers

The release publishes one image per program under `ghcr.io/ctlplne/<program>` for amd64 and arm64: `probectl-control`, `probectl-agent`, `probectl-endpoint`, `probectl-flow-agent`, `probectl-device-agent`, `probectl-cloud-metrics`, `probectl-bmp-listener`, `probectl-ebpf-agent`, plus `probectl-browser-agent`, `probectl-bgp-analyzer`, `terraform-provider-probectl` and `probectl` ([`release.yml`](../.github/workflows/release.yml)). The generic image is distroless, runs as the `nonroot` user and starts `/usr/local/bin/app`, which is the program ([`Dockerfile`](../deploy/docker/Dockerfile)). Pass the arguments after the image name, for example `--config /etc/probectl/flow-agent.yaml`.

The image pre-creates `/var/lib/probectl` and `/var/lib/probectl-agent`, owned by the `nonroot` user. Mount a fresh volume under one of them. Any other fresh volume is root-owned, and the non-root process cannot write it. For the synthetic agent, put the identity under `/var/lib/probectl-agent/identity`.

Two images differ:

- **`probectl-ebpf-agent`** is built with the live kernel loader ([`Dockerfile.ebpf`](../deploy/docker/Dockerfile.ebpf)). A binary built from the generic Dockerfile replays recorded fixtures only. Run the live image with `cap_drop: [ALL]`, `cap_add: [BPF, PERFMON]`, `no-new-privileges`, the seccomp profile [`deploy/agent/seccomp.json`](../deploy/agent/seccomp.json), an unlimited `memlock` ulimit, and `/sys/kernel/btf/vmlinux` mounted read-only. [`deploy/agent/README.md`](../deploy/agent/README.md) has the full Docker Compose (multi-container run tool) snippet (the flags above are from it) and the capability matrix by kernel.
- **`probectl-browser-agent`** is the synthetic agent plus a Playwright worker, for rendered browser tests. It runs as the non-root user `pwuser` ([`Dockerfile.browser-agent`](../deploy/docker/Dockerfile.browser-agent)). [Browser synthetics](browser-synthetic.md) covers it.

### The Helm DaemonSet

The chart [`deploy/helm/probectl-agent`](../deploy/helm/probectl-agent) runs the **eBPF host agent** on every node as a DaemonSet. The chart name is misleading: it does not deploy the synthetic `probectl-agent`. The synthetic, flow and device sensors have no chart. Run them as ordinary services or containers.

The chart declares the privilege contract in the manifest: it drops all capabilities and adds back `BPF` and `PERFMON`, uses a read-only root filesystem, mounts the node's [BTF](glossary.md#btf) (BPF Type Format) file, and, by default, applies a strict seccomp profile that an init container installs on each node. It refuses to render when:

- `tenantID` or `agentID` is empty (the control plane would reject every batch without the registered identity);
- `bus.brokers` is empty in `kafka` mode;
- Kafka has no TLS and `bus.allowPlaintext` is not set;
- the image is not pinned by digest, unless you set `image.allowTagOnly=true`;
- `bus.sasl.mechanism` is set without `bus.sasl.existingSecret`.

([`_helpers.tpl`](../deploy/helm/probectl-agent/templates/_helpers.tpl) and [`daemonset.yaml`](../deploy/helm/probectl-agent/templates/daemonset.yaml) hold the exact checks.)

The chart also renders an image-integrity policy for Kyverno (a Kubernetes admission controller that enforces policies) by default, so the cluster admits the privileged pod only if its image carries the digest and the release signature. For that reason the install has **two steps**: apply the policy alone and wait until Kyverno reports it ready, then install the release. The reasoning and the key-based alternative are in [Image-integrity admission](ops/image-admission.md#image-integrity-admission-kubernetes).

The namespace must enforce the `privileged` Pod Security level, because the DaemonSet mounts host paths and holds eBPF capabilities. The chart's notes give the labelling command.

```sh
cat > agent-values.yaml <<'EOF'
tenantID: 11111111-1111-4111-8111-111111111111
agentID: <collector-id>
bus:
  namespace: t-example
  brokers: ["kafka.example:9093"]
  tls: {existingSecret: probectl-bus-tls}
  sasl: {mechanism: scram-sha-512, existingSecret: probectl-bus-sasl}
image:
  tag: "0.7.11@sha256:<digest>"
EOF
```

Then install with this file in the two steps that [Install in two steps](ops/image-admission.md#install-in-two-steps) walks through: apply the policy alone, wait until Kyverno reports it ready, and run `helm install`.

`agentID` is the collector ID that **Register bus collectors** returned, and `bus.namespace` is the lane it printed. The bus login comes from Secrets: `bus.sasl.*` (keys `username` and `password` by default), or `bus.tls.clientAuth=true` to present `tls.crt` and `tls.key` from `bus.tls.existingSecret`. Never put key material in values.

Check the rollout with `kubectl rollout status ds/<release>-probectl-agent`. The probes run the agent's own `healthcheck` subcommand against state files. The chart refuses the removed `health.mode=http` setting, including the old `health.allowPlaintextHTTP=true` acknowledgment.

Layer-7 capture stays off. To enable it, `l7Capture.enabled` needs `l7Capture.consentTenant`, a non-empty `l7Capture.scope`, and `controlPlane.grpcAddr` with its identity Secret and `controlPlane.apiURL`; the chart refuses to render without them. [eBPF host agent](ebpf-agent.md) explains the three gates.

To let a rollout check which image these Pods run, turn on `rolloutEvidence.kubernetes`. It is off by default and adds one small Deployment; [Verify the image of agents in Kubernetes](ops/fleet-rollout.md#verify-the-image-of-agents-in-kubernetes) has the steps.

`helm uninstall` leaves the node identity directory (a private key and its last certificate) on each node, under `controlPlane.identity.stateHostPath`. The certificate stays usable until it expires, at most 24 hours. To decommission, revoke the collector with `POST /v1/agents/{id}/revoke`, then delete the directory on every node ([`NOTES.txt`](../deploy/helm/probectl-agent/templates/NOTES.txt)).

### The Ansible role

The role `probectl_agents` ([`deploy/ansible/roles/probectl_agents`](../deploy/ansible/roles/probectl_agents/defaults/main.yml)) installs a package, renders the sensor's config, enrols or checks its identity, starts the service and reads back the sensor's heartbeat from the control plane. `probectl install` calls it through [`deploy/ansible/playbooks/install.yml`](../deploy/ansible/playbooks/install.yml); [Install probectl: start here](ops/install-front-door.md) owns that path and the variables it sets for you. Run the role yourself only when you manage hosts with your own Ansible.

A second run is safe. The `airgap` method skips the package when the installed version equals `probectl_version`, and the role skips enrollment when the identity file `cert.pem` already exists.

| Variable | Meaning |
| --- | --- |
| `probectl_agent_type` | `agent`, `ebpf-agent`, `flow-agent`, `device-agent` or `endpoint` |
| `probectl_version` | required; the release to install |
| `probectl_control_grpc_addr` | required for `agent`; the agent listener as `host:port`, with no scheme |
| `probectl_control_api_url` | HTTPS origin for managed endpoint enrollment; also required when registry heartbeat verification is enabled |
| `probectl_install_method` | `airgap` (default), `package_url` or `repo` |
| `probectl_tenant_id`, `probectl_agent_id` | the registered identity; `probectl_agent_id` defaults to the inventory host name |
| `probectl_bus_mode`, `probectl_bus_brokers`, `probectl_bus_namespace` | bus settings for collectors |
| `probectl_enroll_token`, `probectl_enroll_ca_file` | for `agent`: a one-time token from your vault and the trusted CA file; never put the token in the playbook |
| `probectl_enroll_ca_source_file`, `probectl_endpoint_enroll_ca_file` | for a managed endpoint: optional controller-side public CA source and required CA destination on the device; the role checks the destination before network contact |
| `probectl_verify_registry_heartbeat` | default `true`; then `probectl_control_api_url`, `probectl_control_api_token` and `probectl_registry_agent_id` are required |
| `probectl_verify_cosign` | default `true`; [cosign](glossary.md#sigstore) (the signature tool from the [Sigstore](glossary.md#sigstore) project) verifies the package before install |

The defaults file lists every other variable, including the flow listener settings (`probectl_flow_*`), the device target (`probectl_device_*`), the endpoint transport (`probectl_endpoint_transport`, `bus` or `control`) and the eBPF buffers (`probectl_ebpf_*`).

How each install method verifies the package:

- **`airgap`** copies the package, its `.sig`, `.pem` and `.sigstore.json` files and the offline [Sigstore](glossary.md#sigstore) `trusted-root.json` to the host. The role checks the package's [SHA-256](glossary.md#sha-256) against `probectl_package_digests` when you supply it, runs `cosign verify-blob --offline`, and installs with `dpkg --install` or `rpm --upgrade`.
- **`package_url`** downloads a version-pinned HTTPS package and its signature, runs `cosign verify-blob` and installs only if that succeeds.
- **`repo`** installs from an apt or yum repository. probectl runs no public repository: the default URLs are `.probectl.example` placeholders, and the role fails if you leave them.

A missing `cosign`, a missing signature or a failed check aborts the play before the package manager sees the file. The role needs `probectl_agent_type` to be one of the five packaged sensors. For the BMP listener and cloud-metrics importer, use a static binary or a container.

## Run the flow collector: a worked example

This example places one flow collector, `edge-flow-1`, for the tenant `11111111-1111-4111-8111-111111111111`. It uses the package route, Kafka at `kafka.example:9093` and the tenant lane `t-example`. Router exports arrive from `192.0.2.0/24`.

1. **Register the collector.** Run the two commands under [Register bus collectors](#register-bus-collectors) with `"plane":"flow"`. Keep the `agent_id` and the lane name from the response.

2. **Install the package.** After you verify it, install it on the host. The file name follows the release asset pattern `probectl-<sensor>_<version>_<arch>.deb`.

   ```sh
   sudo dpkg --install probectl-flow-agent_0.7.11_amd64.deb
   ```

   The package creates the `probectl-flow-agent` account and the files in the table above, and leaves the service stopped.

3. **Edit `/etc/probectl/flow-agent.yaml`.** Keep `apiVersion`. Set the identity and the bus, and name your routers and switches in `allowed_sources`: the packaged file holds only the example address `192.0.2.10`. Disable a listener you do not run. A router you forgot shows as **Refused** under Planes > Flow, with the address to add.

   ```yaml
   apiVersion: probectl.io/flow-agent/v1
   tenant_id: 11111111-1111-4111-8111-111111111111
   agent_id: <agent_id from step 1>
   bus:
     mode: kafka
     brokers: ["kafka.example:9093"]
     namespace: t-example
   netflow:
     enabled: true
     listen: ":2055"
     allowed_sources: ["192.0.2.0/24"]
   ipfix:
     enabled: false
   sflow:
     enabled: false
   ```

   The file mirrors [`deploy/packaging/config/flow-agent.yaml`](../deploy/packaging/config/flow-agent.yaml). The `listen: ":2055"` value above comes from that file; [Configuration](configuration.md) owns the listener defaults and which export versions each listener takes. Flow export is plaintext [UDP](glossary.md#tcp-and-udp) (User Datagram Protocol) with no sender authentication, so deploy the collector next to its exporters and never let those datagrams cross an untrusted segment.

4. **Stage the bus credentials** with the drop-in from [Give a bus collector its credentials](#give-a-bus-collector-its-credentials).

5. **Start it.**

   ```sh
   sudo systemctl daemon-reload
   sudo systemctl enable --now probectl-flow-agent
   journalctl -u probectl-flow-agent -f
   ```

   Each listener you enabled logs a line `flow: listening` whose fields include `protocol`, `addr`, `workers` and `tenant` ([`collector.go`](../internal/flow/collector.go)). A `memory` bus mode logs a warning instead of delivering. A config problem exits at once with one of the refusals shown earlier.

6. **Prove it connected.** Point a router's [NetFlow](glossary.md#netflow) export at the host, then check the collector's registry entry. The Ansible role reads it at `GET /v1/agents/{id}` and waits for `status` to be `online` with a fresh `last_seen_at`; the web UI shows the same entry under **Admin & Settings > Agents**. [Flow analytics](flow.md) shows how to query the records.

## What each sensor needs

Per-plane settings live on each plane's page. This section gives only what placement depends on.

### Synthetic agent: `probectl-agent`

It sends probes you schedule and times the answers. Run it anywhere with a path to your targets. It needs no privilege: by default it sends [ICMP](glossary.md#icmp) with unprivileged datagram sockets, which on Linux depend on `net.ipv4.ping_group_range` ([Configuration](configuration.md#icmp-test) has the details). It streams over mTLS and needs only the control plane.

The quickest way to add one is [a single command from the console](agent/enrollment.md#the-short-way-one-command). To write the configuration yourself, set `control_plane.grpc_addr` to the agent listener as `host:port`. The key has no default; the example file [`probectl-agent.example.yml`](../deploy/agent/probectl-agent.example.yml) sets `control.probectl.local:9443`. Results queue on disk while the control plane is unreachable and drain on reconnect ([`probectl-agent.example.yml`](../deploy/agent/probectl-agent.example.yml)). A rendered browser test needs the separate `probectl-browser-agent` image, because Chromium is not in the portable binary. See [Browser synthetics](browser-synthetic.md) and [Voice](voice.md).

```sh
probectl-agent -config /etc/probectl/agent.yaml
```

### Flow collector: `probectl-flow-agent`

Place it on, or next to, the management network of the routers that export flow. It decodes [NetFlow](glossary.md#netflow) v5 and v9, IPFIX ([IP](glossary.md#ip) Flow Information Export) and sFlow v5 into one tenant-bound record. It binds up to three UDP listeners, set by the `netflow`, `ipfix` and `sflow` blocks of its config ([Configuration](configuration.md) lists the defaults). It publishes to `probectl.flow.events`. The control plane's flow consumer drains that topic into the flow store ([`FlowConsumer`](../internal/pipeline/flow.go)), so a fleet needs the bus and the flow store ([Flow analytics](flow.md)).

### Device collector: `probectl-device-agent`

Place it on a host that can reach the devices' management addresses. It polls [SNMP](glossary.md#snmp) (Simple Network Management Protocol, v2c or v3) and subscribes to [gNMI](glossary.md#gnmi) (gRPC Network Management Interface), and publishes both as one metric set to `probectl.device.metrics`. Device credentials are referenced by name in the config and resolved at run time. A credential that resolves to nothing is an error, `device: credential "<name>" not found` ([`secretscreds.go`](../internal/device/secretscreds.go)). [Device telemetry](device-telemetry.md) covers targets, credentials and the metric catalogue.

### eBPF host agent: `probectl-ebpf-agent`

Place it on every Linux host or node you want to see. It needs `CAP_BPF` and `CAP_PERFMON` and a kernel that exposes BTF at `/sys/kernel/btf/vmlinux` (mainstream from 5.8). Layer-4 flow capture needs neither root nor tracefs. Kernels older than 5.8 are unsupported by default; `CAP_SYS_ADMIN` is only an explicit legacy exception, described in [`deploy/agent/README.md`](../deploy/agent/README.md). On macOS and Windows, run it in a Linux VM.

It is observe-only: it loads no enforcing program and blocks no packet, a guarantee enforced by a build-failing test ([`observeonly_test.go`](../internal/ebpf/observeonly_test.go)). It is not an [IPS](glossary.md#ips) (intrusion prevention system): it is not an inline IPS. It publishes to `probectl.ebpf.flows`. The packaged config [`ebpf-agent.yaml`](../deploy/packaging/config/ebpf-agent.yaml) sets `bus.mode: kafka`, while the example [`probectl-ebpf-agent.example.yml`](../deploy/agent/probectl-ebpf-agent.example.yml) sets `memory`. Every networked bus mode, for every bus sensor, refuses to start without TLS unless you set the explicit dev-only plaintext flag ([`internal/bus/security.go`](../internal/bus/security.go): "a networked bus without TLS is refused"). Control-plane consumers read these flows live. [ClickHouse](glossary.md#clickhouse) retention of raw flows is not wired yet, so there is no queryable per-flow history; the canonical [limitations table](limitations.md#built-not-yet-served-edges) tracks that edge.

For a VM or bare-metal host, `deploy/agent/install.sh` installs a local binary:

```sh
sudo deploy/agent/install.sh --release-tag v0.7.11 ./probectl-ebpf-agent
```

The installer verifies the binary's cosign signature before it copies anything: put `<binary>.sig` and `<binary>.pem` next to the binary and supply the release tag chosen independently of that download. It fails if `cosign`, the signature or the exact tag is missing. It creates the `probectl-ebpf-agent` account, installs the binary to `/usr/local/bin`, writes a sample `/etc/probectl/ebpf-agent.yaml` if none exists, and installs and enables the hardened unit from [`deploy/agent`](../deploy/agent). It does not start the service; set `tenant_id` and the brokers, then run `sudo systemctl start probectl-ebpf-agent`. It is air-gap friendly: it downloads nothing and never updates itself, so you re-run it with a new binary to update. The unverified path is a documented [break-glass](glossary.md#break-glass) in [`deploy/agent/README.md`](../deploy/agent/README.md). The package route installs the binary to `/usr/bin` instead; use one route per host.

### Endpoint agent: `probectl-endpoint`

Place it on a user's device. It measures Wi-Fi, gateway and last-mile path from the device. By default it does not retain the access-point MAC address or public hop IPs (`PROBECTL_ENDPOINT_COLLECT_BSSID` and `PROBECTL_ENDPOINT_COLLECT_PUBLIC_HOPS`, documented in [Configuration](configuration.md)). [Endpoint DEM](endpoint-dem.md) states which operating systems are supported. The packaged unit grants `CAP_NET_RAW` for raw-socket path probes. Its transport is either the bus (`probectl.endpoint.results`, with a registered identity) or, in managed mode, an mTLS stream to the agent listener. `memory` bus mode cannot deliver from a standalone endpoint. For a few laptops, the console's **Endpoints → Add a laptop** gives one command for each. [Endpoint deployment](endpoint-deploy.md) covers that, enrolment, the macOS package, the Windows MSI and the direct-bus route.

### BMP listener: `probectl-bmp-listener`

Place it next to the routers that export BMP (the BGP Monitoring Protocol, see [BMP](glossary.md#bmp)). It serves mTLS only: each router presents a certificate issued through the collector registry, and the listener derives the tenant from that certificate. It needs a local [PostgreSQL](glossary.md#postgres) login to verify router identities and a second login for revocation snapshots. Startup validates both URLs and refuses any that lacks `sslmode=verify-full` ([`revocations.go`](../cmd/probectl-bmp-listener/revocations.go), called from `main.go`). It publishes to `probectl.bgp.events`. `-listen`, `-tls-cert`, `-tls-key`, `-tls-ca`, `-database-url` and `-revocation-database-url` are required, and each flag has a `PROBECTL_BMP_*` variable. Run `probectl-bmp-listener -h` for the full list. [Deploying BGP monitoring](bgp-deploy.md) has the command, and [Configuration](configuration.md) has the variables.

### Cloud metrics importer: `probectl-cloud-metrics`

This program is not a service. It reads a newline-delimited JSON export that your own pipeline produced and posts it to `/v1/prometheus/write` over HTTPS. It never calls a cloud [API](glossary.md#api). A redirect response stops the import; the bearer and metric body are never sent to its destination.

Its flags are `-provider` (`aws_cloudwatch_export`, `azure_monitor_export` or `gcp_cloud_monitoring_export`), `-file`, `-tenant`, `-token`, `-url`, `-batch-size` and `-dry-run` (parse and validate without posting); `probectl-cloud-metrics -h` prints them.

[Ecosystem integrations](ecosystem-integrations.md#cloud-metric-import) shows the full command, and [Configuration](configuration.md#cloud-metric-import) lists the environment variables.

## Choose a placement for a fleet

- **Kubernetes:** run the eBPF sensor with the Helm DaemonSet. Run the other sensors on Linux hosts.
- **Linux hosts with systemd, Debian or RHEL family:** use the packages and the Ansible role, or let [the installer](ops/install-front-door.md) drive them.
- **Other hosts:** use a static binary under your own supervisor, or a container.
- **Cloud and [RMM](glossary.md#rmm) (remote monitoring and management) sites:** see [the installer's cloud and RMM section](ops/install-front-door.md#cloud-and-rmm-sites) and [RMM deployment](ops/rmm-deployment.md).
- **Staged upgrades:** [Staged fleet rollout](ops/fleet-rollout.md).

## Failure modes

| You see | Cause | Fix |
| --- | --- | --- |
| `apiVersion is required` at start | the config has no `apiVersion` | add the value in the message |
| `tenant_id is required` at start | no tenant in the config or environment | set it, using the registered tenant |
| Control plane logs rejected batches | the `(tenant_id, agent_id)` pair is not registered, or the strict-lane profile needs `bus.namespace` | register the collector and set the lane it printed |
| Flow collector runs but no rows appear | `bus.mode: memory`, or exporters outside `allowed_sources` | use `kafka` or `nats`; widen `allowed_sources` |
| a synthetic agent cannot connect | the agent listener is off, or `control_plane.grpc_addr` is wrong | enable the listener and check the address; see [Agent enrollment and rotation](agent/enrollment.md) |
| Fresh volume is not writable in a container | the volume is root-owned | mount under `/var/lib/probectl-agent` or `/var/lib/probectl` |
| `helm install` refuses to render | one of the chart checks above failed | read the message; it names the value |
| Installer preflight reports missing bus credentials | no `/etc/probectl/<sensor>.env`, and no `*.conf` in `probectl-<sensor>.service.d` | stage the file as above |

## Image-integrity admission (Kubernetes)

Moved to [Image-integrity admission (Kubernetes)](ops/image-admission.md#image-integrity-admission-kubernetes).

## MSP deployment from RMM

Moved to [MSP deployment from RMM](ops/rmm-deployment.md#msp-deployment-from-rmm).
