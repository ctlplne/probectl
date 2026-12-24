# The probectl eBPF agent — security whitepaper

> - **Kind:** Concept
> - **What it is:** The security description of the probectl host agents for a security team: what the [eBPF](../glossary.md#ebpf) agent and the [canary](../glossary.md#canary) agent run as, what they can touch, what they collect, where they connect, how they prove who they are, and how a release is checked before it runs.
> - **Why it exists:** The eBPF agent loads programs into the kernel of a customer host, so a reviewer needs every claim next to the file, test or CI job that enforces it, and every limit stated plainly.
> - **Use it when:** You review the agents before they run on your hosts, you answer a security questionnaire about them, or you decide whether to enable consented [L7](../glossary.md#l4-and-l7) capture.
> - **Read before:** [Threat model](threat-model.md) — the system-wide view that this page narrows to the agents.
> - **Read after:** [Agent enrollment decision record](../adr/agent-enrollment.md) — how an agent receives its identity, and [Verify release artifacts](../ops/verify-artifacts.md) — how to check a download by hand.

## 1. What it is, in one paragraph

probectl ships two host agents. The **eBPF agent** (`probectl-ebpf-agent`) is a
static Go binary that loads [CO-RE](../glossary.md#co-re) (Compile Once, Run
Everywhere) [eBPF](../glossary.md#ebpf) programs into the Linux kernel. Those
programs observe network flows at the transport layer (L3/L4: who talked to
whom, on which ports, how many bytes) and, only after explicit consent,
application-layer (L7) metadata read at the [TLS](../glossary.md#tls) library boundary. The agent
aggregates them in user space and publishes [tenant](../glossary.md#tenant)-tagged
batches to the operator's own [message bus](../glossary.md#message-bus). The **canary agent**
(`probectl-agent`) runs synthetic probes and sends results to the
[control plane](../glossary.md#control-plane) over
[mTLS](../glossary.md#mtls) (mutual [TLS](../glossary.md#tls)) [gRPC](../glossary.md#grpc). The release
build compiles both with `CGO_ENABLED=0`
([`build-release-binaries.sh`](../../scripts/build-release-binaries.sh)), for
`linux/amd64` and `linux/arm64`.

eBPF lets small programs run inside the kernel after the kernel's verifier
accepts them. CO-RE means the compiled program adapts itself to the running
kernel using the kernel's type catalog, so no per-kernel build exists. This page
covers the eBPF agent in depth and the canary agent's identity, transport and
update behaviour.

The table lists the five properties a reviewer usually asks about, what the
code proves for each, and the section that gives the proof and the limits.

| Property | What holds | Limit | Section |
| --- | --- | --- | --- |
| The eBPF agent observes and does not enforce | CI refuses any program type or kernel helper that is not on the observe-only lists, in the C sources and in the compiled objects | The lists say what the programs may ask the kernel for. They do not prove the kernel itself has no fault | [3](#3-observe-only--what-the-gate-proves-and-what-it-does-not) |
| No payload leaves the host by default | L7 capture is off until three config statements and a control-plane channel are present | Consented capture reads application plaintext at the TLS library | [4](#4-data-categories--what-is-captured-and-what-never-is) |
| Neither agent fetches code | No self-update channel exists in either binary | The agent pulls a signed set of test definitions, which is data | [8](#8-updates-and-signing--deliberately-boring) |
| No plaintext transport | A networked bus without TLS is refused at start, and the control-plane channel is mTLS only | The bus TLS floor is 1.2, not 1.3, unless a broker client certificate is set | [7](#7-identity-transport-and-tenancy) |
| An agent cannot write into another tenant | The canary agent's tenant comes from its certificate. The eBPF agent's tenant comes from its config and the control plane re-checks it | A mis-set eBPF `tenant_id` is caught downstream, not at the agent | [7](#7-identity-transport-and-tenancy) |

Where the agents connect is part of the review. Every destination below is an
address the operator configures. The table lists the destinations found in
non-test code, and no row names a probectl-operated service.

| Agent | Connects to | Over | Configured by |
| --- | --- | --- | --- |
| eBPF | The message bus (`kafka` mode) | TLS, refused without it | `bus.*` in the agent config |
| eBPF | The control plane agent gRPC listener, only when `control_plane.grpc_addr` is set | mTLS | `control_plane.*` |
| eBPF | The control plane HTTPS [API](../glossary.md#api), to renew its certificate | TLS | `control_plane.rotate_url` |
| eBPF | The [Kubernetes](../glossary.md#kubernetes) API, only when `kubernetes_inventory` is set | HTTPS with a configured trust bundle file and token file | `kubernetes_inventory` |
| eBPF | The control plane agent gRPC listener again, to show its Pod's token, only when `rollout_evidence` is set | mTLS | `rollout_evidence` ([`kubernetes_rollout.go`](../../internal/ebpf/kubernetes_rollout.go)) |
| Canary | The control plane agent gRPC listener | mTLS | `control_plane.grpc_addr` |
| eBPF | The control plane evidence gRPC listener, only when `kubernetes_inventory.evidence_grpc_addr` is set | mTLS | `kubernetes_inventory` ([`main.go`](../../cmd/probectl-ebpf-agent/main.go), [`kubernetes_inventory.go`](../../internal/ebpf/kubernetes_inventory.go), [`entity_client.go`](../../internal/agent/entity_client.go)) |
| eBPF (`admission-check` CronJob) | The Kubernetes API, to read the Kyverno policy and webhook configuration | HTTPS with the service-account token and [CA](../glossary.md#ca) file | `admission.imageIntegrity.webhookCheck` in [`values.yaml`](../../deploy/helm/probectl-agent/values.yaml) ([`admissioncheck.go`](../../internal/ebpf/admissioncheck.go)) |
| Canary | The control plane HTTPS API, for first enrollment and renewal | TLS | `enroll.server` |
| Canary | An S3-compatible object store, only when `artifact_store.mode` is `s3` | The store's endpoint | `artifact_store.*` ([`main.go`](../../cmd/probectl-agent/main.go), [`config.go`](../../internal/agent/config.go)) |
| Canary, dev only | `http://localhost` enrollment | Plaintext, loopback addresses only | `enroll.allow_plaintext_loopback`. Production enrollment is HTTPS only ([`config.go`](../../internal/agent/config.go), [`identity.go`](../../internal/agent/identity.go)) |

The eBPF agent's non-test network code is in seven files under
[`internal/ebpf/`](../../internal/ebpf/): `admissioncheck.go`, `health.go`,
`kubernetes_pod_reader.go`, `kubernetes_pod_watch.go`, `kubernetes_rollout.go`,
`l7floor.go` and `rotate.go`. The evidence connection reuses the canary client in `internal/agent`.
The canary agent's control-plane dials are in [`client.go`](../../internal/agent/client.go),
[`entity_client.go`](../../internal/agent/entity_client.go) and
[`identity.go`](../../internal/agent/identity.go). Probe traffic to the targets
you configure is the canary agent's purpose and goes through
[`internal/canary`](../../internal/canary/). The agent configuration keys are
documented in [Configuration](../configuration.md). Telemetry stays inside the
operator's network, and the guardrail text is
[G7-2](../guardrails.md#g7-2--no-phone-home-ever). The only host subprocess in the
eBPF agent is `ldconfig -p`, which lists installed libraries for L7 discovery
([`libssl_ebpf.go`](../../internal/ebpf/libssl_ebpf.go)).

## 2. Privilege posture — exact, declared, enforced

A **capability** is one named slice of root's power. The agent asks for the two
it needs to load and attach observation programs. **Seccomp** is a kernel
filter on system calls: the shipped profile denies every call that is not on its
allowlist and returns the error `EPERM` instead of running it.

The two install paths differ in one important way. The VM unit runs the agent as
a non-root user and grants the two capabilities as ambient capabilities. A
Kubernetes container cannot do that, because Kubernetes grants added
capabilities to user ID 0 only. The chart therefore runs the container as
uid 0 with every capability dropped except the ones listed below.

| Surface | VM unit ([`probectl-ebpf-agent.service`](../../deploy/agent/probectl-ebpf-agent.service)) | Kubernetes chart ([`probectl-agent`](../../deploy/helm/probectl-agent/templates/daemonset.yaml)) |
| --- | --- | --- |
| User | `User=probectl-ebpf-agent`, `NoNewPrivileges=yes` | `runAsUser: 0`, `allowPrivilegeEscalation: false` |
| Capabilities, kernel 5.8 or later | `CAP_BPF` and `CAP_PERFMON`, both as ambient and as the bounding set | `drop: ["ALL"]`, then `BPF` and `PERFMON` |
| Capabilities with consented L7 capture | Not covered: the unit does not support L7 TLS capture ([eBPF agent](../ebpf-agent.md)) | `BPF`, `PERFMON` and `SYS_PTRACE` (`daemonset.yaml:219-241`). `hostPID: true` (`:65-80`, shares the node's process list with the pod) and a writable tracefs mount (the kernel's tracing filesystem, `:306-317`) come with `l7Capture.enabled`. The read-only node library and cgroup mounts also need `l7Capture.hostRoot` (`:318-335`). In legacy mode, L7 adds `hostPID`, tracefs and the mounts, but not `SYS_PTRACE` (`:209-213`) |
| Legacy exception | Not set | `SYS_ADMIN` instead of the pair, only with `capabilityMode=legacy` and `legacyKernelRingBufferAck` set. The render fails without the acknowledgment |
| Seccomp | Equivalent `SystemCallFilter` that denies the mount, module, reboot, swap, keyring and `ptrace` groups, with `SystemCallErrorNumber=EPERM` | `type: Localhost` with [`seccomp.json`](../../deploy/agent/seccomp.json), copied onto each node by an init container when `seccomp.installProfile` is true, which is the default (`values.yaml`, `seccomp`). The init container itself runs under `RuntimeDefault` (`daemonset.yaml:101-129`). `RuntimeDefault` for the agent is an opt-out |
| Filesystem | `ProtectSystem=strict`, `ReadWritePaths=/var/lib/probectl`, and `StateDirectory=probectl-ebpf-agent` with mode 0700, which holds the rotated identity (unit lines 60-64). [BTF](../glossary.md#btf) is read-only | `readOnlyRootFilesystem: true`, BTF mounted read-only. Writable mounts exist only for the rotated identity directory, the health state directory, and tracefs under L7 capture |
| Resource limits | `MemoryMax=512M`, `CPUQuota=100%`, `TasksMax=128` | Requests 50m CPU and 64Mi, limits 500m and 256Mi (`resources` in [`values.yaml`](../../deploy/helm/probectl-agent/values.yaml)) |

The seccomp profile's default action is `SCMP_ACT_ERRNO`. Its allowlist names no
`mount`, `umount2`, `ptrace`, `init_module`, `finit_module`, `delete_module`,
`reboot`, `kexec_load`, `setns`, `unshare`, `chroot` or `pivot_root`. It does
allow `bpf`, `perf_event_open`, `execve`, `kill` and `memfd_create`. The
profile's own `_comment` gives the reason: the allowlist covers the Go runtime
and the cilium/ebpf loader.

The kernel must accept the capability set. The probe in
[`capability_linux.go`](../../internal/ebpf/capability_linux.go) also reports a
kernel lockdown mode (a kernel setting that restricts what even root may do to the running kernel), and `confidentiality` lockdown makes live capture
unavailable even with `CAP_BPF`.

These limits apply to the posture above:

- **`SYS_PTRACE` appears on the chart's consented L7 path.** The [systemd](../glossary.md#systemd) unit
  does not support L7 capture, which is why its header says the agent never
  needs `CAP_SYS_PTRACE`. A TLS uprobe (a probe attached to a function in a user
  program's library) attaches to a file, and a container brings its own TLS
  library. Opening that file through
  `/proc/<pid>/root` is gated by the ptrace permission check, which the chart
  comment records as measured on a lab node. The default render never grants it,
  and the hardening script fails if it appears without L7 capture
  ([`check_helm_hardening.sh`](../../scripts/check_helm_hardening.sh)).
- **The seccomp installer runs as root.** The init
  container `install-seccomp-profile` runs as uid 0 with every capability
  dropped, and writes one file into the node's kubelet (the Kubernetes
  node agent) seccomp directory through a host path. It runs only when
  `seccomp.installProfile` is true, which is the default. It runs the agent image itself, so the image-integrity
  policy below covers it.
- **The chart audits capabilities and does not block them.** The
  `capability-posture` policy runs in `Audit` mode and reports a pod that holds
  legacy `SYS_ADMIN` or any capability outside the modern pair
  ([`values.yaml`](../../deploy/helm/probectl-agent/values.yaml),
  `admission.capabilityPosture`).
- **The chart renders an image-integrity policy by default.** A [Kyverno](../ops/image-admission.md) policy (a Kubernetes admission
  controller) admits the privileged pod only when its image reference carries a digest and
  that digest has a keyless [cosign](../glossary.md#sigstore) signature from the tagged `release.yml`
  workflow. The chart also refuses to render a tag-only image unless
  `image.allowTagOnly` is set. Kyverno must already be installed, and
  [Image admission](../ops/image-admission.md) gives the install order.

The `scripts/check_helm_hardening.sh` job asserts the capability pair, the
Localhost seccomp default, the read-only root filesystem, the absence of
`SYS_ADMIN` in the default render and the acknowledgment gate for the legacy
mode. [Hardening](../hardening.md) is the home for host and deployment hardening
and [Secrets](../secrets.md) is the home for how credentials are stored and
resolved.

## 3. Observe-only — what the gate proves and what it does not

The eBPF agent is observe-only: it reads events and has no code path that blocks,
drops or redirects traffic. Three mechanisms back that claim.

**A source gate.** `TestBPFProgramsAreObserveOnly` in
[`observeonly_test.go`](../../internal/ebpf/observeonly_test.go) parses every
`bpf/*.bpf.c` file. It fails the build when a program uses a section type that
is not on an allowlist (`tracepoint/`, `kprobe/`, `kretprobe/`, `uprobe/`,
`uretprobe/`, `raw_tracepoint/`, `fentry/`, `fexit/`, `iter/`), and when the
source calls a helper that is not on a short, closed list of helpers that only
read the kernel or write the program's own maps. A helper that a future kernel
adds is therefore refused until somebody reviews it. The shipped programs use five sections: three uprobes in
`sslsniff.bpf.c`, one raw tracepoint (a fixed kernel hook, `inet_sock_set_state`) and one task-file
iterator in `l4flow.bpf.c`.

**A gate on the compiled objects.** The build step that seals the objects,
[`gendigests`](../../internal/ebpf/gendigests/observeonly.go), reads every compiled
instruction. It writes no digest for an object that attaches anywhere but an
observation hook, calls a helper off the same kind of list, or calls a kernel
function directly. The agent loads no object without a digest, so such an object
cannot ship, whatever a macro or a header brought in.

**Load and attach on real kernels.** The `ebpf-kernel-matrix` job in
[`ci.yml`](../../.github/workflows/ci.yml) boots QEMU (an emulator that runs a
virtual machine) and runs, on kernels 5.15 and 6.6, `TestLive`, which loads the
programs, attaches them and runs one flush cycle. A third row, `6.6-lockdown`,
runs only `TestLiveHardenedLockdown` with `PROBECTL_TEST_SET_LOCKDOWN=integrity`.
The test is `TestLiveHardenedLockdownIntegrity`
([`live_smoke_ebpf_test.go`](../../internal/ebpf/live_smoke_ebpf_test.go)). It
raises lockdown to `integrity` and checks that load and attach still work. All
three rows run on x86_64.
arm64 is compile-verified, not live-verified ([CI pipeline](../ci-pipeline.md#4-ebpf) says why). The job needs KVM (kernel-based virtual machine) acceleration, and a missing
`/dev/kvm` is a hard error, never a skipped job.

Detection is a signal and never performs inline blocking: the agent is not an
[intrusion prevention system](../glossary.md#ips), and nothing it loads takes
action on a network. The guardrail text is
[G7-8](../guardrails.md#g7-8--remediation-is-observe-only-or-human-gated) and
[G7-9](../guardrails.md#g7-9--detection-is-a-signal-never-an-ips).

**Object integrity.** The build writes a [SHA-256](../glossary.md#sha-256) manifest of the compiled
objects into the binary. Before the kernel sees an object, the loader hashes the
embedded bytes with `internal/crypto` and compares them with the manifest. A
mismatch or an empty entry refuses the load
([`integrity.go`](../../internal/ebpf/integrity.go),
`verifyObjectDigest`). This proves the binary is consistent with its own build.
It does not stop an attacker who rebuilds the binary, because the rebuild
produces a matching manifest. The control that protects the shipped artifact is
the cosign signature over the binary, objects and manifest together (section 8).
`probectl-ebpf-agent bpf-manifest` prints the digests for an out-of-band check
([Verify release artifacts](../ops/verify-artifacts.md)).

## 4. Data categories — what is captured, and what never is

| Category | Captured? | Detail |
| --- | --- | --- |
| L3/L4 flow metadata | Yes | Source and destination address and port, protocol, byte and packet counts, direction, state, and process identity. Each record is stamped with the agent's tenant |
| Service edges | Yes | Aggregated process-to-service relationships, which form the service map |
| Packet payloads | No | The L4 program reads connection state changes and counters. No program copies packet bodies |
| TLS-plaintext L7 metadata | Preview. Off by default | Needs the conditions listed below |
| Host files, environment variables, user data | No | The agent has no collection path for them |

**Consent for L7 capture.** Live L7 capture needs all of these, and any missing
one leaves it off ([`l7policy.go`](../../internal/ebpf/l7policy.go),
`l7CaptureAuthorized`; [`config.go`](../../internal/ebpf/config.go),
`validate`):

1. `l7_capture_enabled` is true.
2. `l7_capture_consent_tenant` equals the agent's own `tenant_id`. A mismatch
   keeps capture off.
3. `l7_capture_scope` names at least one workload with `pid:`, `exe:` or
   `cgroup:`. Host-wide capture cannot be expressed.
4. The control-plane mTLS channel is configured and loads. Without it the agent
   refuses consented live capture
   ([`runtime.go`](../../internal/ebpf/runtime.go), `setupL7`).
5. The channel's certificate names this agent's tenant and agent ID, or the
   agent refuses capture.
6. The agent's redaction mode is not looser than the tenant's redaction floor.
   The control plane records the capture posture before capture starts.

When the channel is missing or refused, the L4 flow plane keeps running.

**What a consented capture emits.** The redaction mode sets it. The default is
`metadata`, which keeps the method, the templated route, status, latency and
byte counts and zeroes header values and bodies. [eBPF L7 capture](../ebpf-l7-capture.md)
is the home for all four modes and their limits, including the 128-byte window
for non-HTTP chunks and the reduced [HTTP](../glossary.md#http)/2 and gRPC extraction.

The regulated deployment profile refuses `headers` and `full`
([`l7captureapi.go`](../../internal/control/l7captureapi.go)). With no floor
received from the control plane, the agent applies `metadata`. The chart
default is `redaction: metadata`. [eBPF L7 capture](../ebpf-l7-capture.md) is
the home for the policy, the header rules and the operator workflow.

The L7 probe attaches to the system OpenSSL-compatible `libssl` and GnuTLS
libraries (the C TLS libraries that most Linux programs call) at the point where the process itself holds plaintext, so it needs no
key extraction. Go programs link their own TLS stack, so their L7 plaintext is
outside capture. L4 flow data still covers them. The reasoning is in the
[eBPF design record](../adr/ebpf-design.md).

## 5. Kernel compatibility

Live capture needs kernel 5.8 or later and BTF at `/sys/kernel/btf/vmlinux`
([`capability_linux.go`](../../internal/ebpf/capability_linux.go)). CI loads the
programs on 5.15 and 6.6 on x86_64 only, and arm64 is compile-verified, not live-verified
([CI pipeline](../ci-pipeline.md#4-ebpf)). [eBPF agent](../ebpf-agent.md#kernel-and-btf-requirements) is the home
for the kernel table and the capability matrix by kernel.

BTF (BPF Type Format) is the kernel's description of its own data structures. The
CO-RE programs use it to relocate themselves at load time.

BPF maps and the ring buffer (a fixed-size kernel queue that hands events to
user space) live in locked memory. The VM unit sets
`LimitMEMLOCK=infinity`, and the agent also calls `rlimit.RemoveMemlock` before
it loads
([`source_live_linux.go`](../../internal/ebpf/source_live_linux.go)). The chart
sets no memlock limit.

## 6. Resource bounds and measured overhead

The resource limits in section 2 bound CPU and memory. When the ring buffer fills, the
kernel drops events. The agent counts the loss by reason (decode failures, L4
ring full, L7 ring full, L7 read failures, L7 scope-sync failures, other) and
writes the totals to its periodic stats log line
([`runtime.go`](../../internal/ebpf/runtime.go),
[`dropstats.go`](../../internal/ebpf/dropstats.go)). The drops are counted and
logged. They are not a [Prometheus](../glossary.md#prometheus) metric.

[Agent overhead](../agent-overhead.md) is the home for the measured throughput,
CPU per event and memory figures and for the method that produced them. A
throughput floor of 20,000 events a second is enforced by `make test-performance`,
which `make test` runs last ([`Makefile`](../../Makefile) `test` and
`test-performance`). `TestAgentOverheadReport` applies the floor and
`TestAgentOverheadFloor` pins its boundary. The live, on-host ring-buffer overhead on reference hardware is
still a pending row in that page.

## 7. Identity, transport, and tenancy

**The canary agent** speaks gRPC over mTLS, where both sides present
certificates. Its identity is a [SPIFFE](../glossary.md#spiffe) ID in the
certificate, `spiffe://probectl/tenant/<tenant>/agent/<agent>`
([`spiffe.go`](../../internal/crypto/spiffe.go)).

- **Who sets the tenant.** The control plane reads tenant and agent ID from the
  verified certificate. It never takes them from the request
  ([`service.go`](../../internal/agenttransport/service.go), `Register` and
  `StreamResults`).
- **The trust-domain pin.** The agent listener installs
  `requireAgentChannelPlane` during the handshake
  ([`mtls.go`](../../internal/crypto/mtls.go)). It admits a client certificate
  with exactly one URI subject alternative name that is a canonical SPIFFE ID in
  the `probectl` trust domain, and the ID may be an agent, eBPF-collector or
  evidence-only identity
  ([`spiffe.go`](../../internal/crypto/spiffe.go),
  `AgentChannelSPIFFEIDFromCert`). Each RPC then authorizes its own plane
  ([`peer.go`](../../internal/agenttransport/peer.go)). The agent's own rotating
  identity checks that its certificate carries the default
  `spiffe://probectl/` prefix when its caller passes an empty prefix
  ([`identity.go`](../../internal/crypto/identity.go), `NewRotatingIdentity`).
  Both the canary agent and the eBPF policy channel pass an empty prefix.
  `requirePinnedTrustDomain` belongs to the test-only rotating server
  configuration.
- **TLS floor.** Both ends use TLS 1.3. Session tickets are off, so every
  connection runs a full handshake and the plane check, the revocation list and the
  registry checks always run.
- **Client rotation.** The agent and the eBPF L7 collector build their client
  configuration with `ClientMTLSConfigRotating`. It re-reads the certificate file
  at most every 10 seconds and presents a renewed certificate on the next
  handshake, with no restart. A renewal with the wrong SPIFFE prefix is not
  adopted.
- **Server rotation.** The agent transport listener uses
  `ServerMTLSConfigRevocable`, which loads its server certificate once at start.
  It does not hot-rotate the server certificate. The rotating server variant
  (`serverMTLSConfigRotating`) is used by tests only.
- **Expiry and revocation.** TLS checks a certificate at the handshake, and an
  agent stream can last longer. Every call therefore re-reads the certificate's
  expiry and the registry's revocation list, and refuses an expired or revoked
  identity mid-stream
  ([`peer.go`](../../internal/agenttransport/peer.go)).
- **Fail closed.** Missing or invalid credentials stop the connection. The agent
  configuration rejects `security.allow_insecure_skip_verify`, so outbound
  certificate verification cannot be disabled
  ([`config.go`](../../internal/agent/config.go)). The guardrail text is
  [G7-4](../guardrails.md#g7-4--mtls-between-agents-and-the-control-plane) and
  [G7-12](../guardrails.md#g7-12--tls-everywhere-fail-closed).

**How the canary agent gets its identity.** A single-use join token that names
the tenant buys a 24-hour certificate for a key generated on the host, and the
agent-CA intermediate key is sealed through `tenantcrypto` with the scope
`deployment` ([`enroll.go`](../../internal/enroll/enroll.go)). The
[agent enrollment decision record](../adr/agent-enrollment.md) is the home for
the flow, and [Secrets](../secrets.md) is the home for
[envelope encryption](../glossary.md#envelope-encryption) at rest. An agent with
no token and no identity cannot authenticate.

**The eBPF agent** publishes flows to the bus and does not hold a per-record
certificate. Its tenant comes from its configuration (`tenant_id`), and the
config comment states that it does not come from a client certificate
([`config.go`](../../internal/ebpf/config.go)). Three controls bound that:

1. The runtime drops any source record that asserts a different tenant, and
   stamps a record that asserts none
   ([`tenant_bound_test.go`](../../internal/ebpf/tenant_bound_test.go)).
2. The control plane's pipeline verifies each batch's `(tenant_id, agent_id)`
   pair against the tenant's collector registry and rejects a batch that fails
   ([`tenantverify.go`](../../internal/pipeline/tenantverify.go),
   [`flow.go`](../../internal/pipeline/flow.go)). An unregistered `agent_id`
   means every batch is rejected.
3. The chart refuses to render without `tenantID` and `agentID`, and an agent
   with no `tenant_id` refuses to start.

[Tenant isolation](tenant-isolation.md) and [Isolation models](../isolation.md)
are the homes for how the stores enforce the tenant boundary after ingest.

**Bus transport.** A networked bus without TLS is refused unless the explicit
dev-only `*_BUS_ALLOW_PLAINTEXT` flag is set
([`security.go`](../../internal/bus/security.go), `Validate`). The chart refuses
a plaintext [Kafka](../glossary.md#kafka) render without `bus.allowPlaintext`. Broker TLS uses the shared
hardened client policy with a TLS 1.2 floor. Presenting a client certificate to
the brokers switches to the mTLS client policy, which has a TLS 1.3 floor. The
eBPF agent accepts `memory` and `kafka` bus modes only, and `memory` publishes to
no one, so the agent logs a warning for it.

**When the control plane is unreachable,** the canary agent keeps probing and
queues results in a disk-backed, bounded, first-in-first-out buffer
([`buffer.go`](../../internal/agent/buffer.go)). Entries are length-prefixed
frames in a file with mode `0600`. At capacity, the buffer rejects the newest
result, counts the rejection, and never sends anything in the clear to make room.
An undecodable frame at the head of the queue moves to a quarantine file so the
frames behind it can drain.

## 8. Updates and signing — deliberately boring

**Neither the canary agent nor the eBPF agent has a self-update channel.**
Neither fetches code. The rollout design states that update authority stays
outside the data plane
([`rollout.go`](../../internal/agent/rollout.go)). The one other agent that
downloads anything is the endpoint agent: `probectl-endpoint` can stage a native
installer from its control plane, and the staged file appears only after the
whole stream and the approved digest verify. The operating system's own tooling
installs it ([`endpoint_update.go`](../../internal/agent/endpoint_update.go)).

The one thing the canary agent pulls is its tenant's central test set, which is
data: test IDs, compiled-in canary types, targets and intervals
([decision record](../adr/central-test-distribution.md)). The agent pulls it
over its existing mTLS session. It applies the set only after four checks
([`testsync.go`](../../internal/agent/testsync.go)):

1. The Ed25519 (an elliptic-curve signature scheme) signature verifies against the deployment key it received at
   enrollment.
2. The version is newer than the one it runs.
3. The bundle's tenant equals the tenant in the agent's certificate.
4. Its local policy admits each test: an allowed type, no private target unless
   permitted, an interval at or above the floor, and a bundle no larger than the
   cap. The keys are `test_sync.allowed_types`, `test_sync.allow_private_targets`,
   `test_sync.min_interval` and `test_sync.max_tests`
   ([Configuration](../configuration.md#central-tests-test_sync)).

A compromised control plane can therefore make an agent probe public targets
inside those bounds. It cannot change an agent setting, run code or reach a
private network the agent's operator did not open. One limit applies at start:
there is no running version to compare with, so the persisted bundle is checked
for signature and tenant only. A correctly signed older bundle placed in the
agent's state directory runs until the first successful pull replaces it, so
that directory is as sensitive as the agent's key. It is owner-only.

**Upgrades are operator actions** through an external tool such as [Helm](../glossary.md#helm),
`install.sh` or configuration management. The control plane plans waves, and
verifies each wave from the registry, including the exact deployed digest, and
halts on a failure ([Staged fleet rollout](../ops/fleet-rollout.md)). The planner
refuses an artifact whose recorded verification method is not `cosign verify` or
`cosign verify-blob` (`methodVerifies` in `rollout.go`).

**Release signing.** The release workflow
([`release.yml`](../../.github/workflows/release.yml)):

- refuses to run unless the CI workflow concluded successfully on the tagged
  commit (`require-green-ci`);
- builds the eBPF agent inside a pinned toolchain container with `-tags ebpf`
  and refuses to release a build without that tag;
- signs every released file with cosign keyless signing, producing a `.sig` and a
  `.pem` per file. The signature binds to the workflow's identity in a public
  transparency log, so no long-lived signing key exists;
- publishes an [SPDX](../glossary.md#spdx) software bill of materials for the shipped artifacts, and a
  build-provenance attestation for every file;
- signs each container image by digest and attaches an SPDX bill of materials to
  that digest as a cosign attestation.

[Verify release artifacts](../ops/verify-artifacts.md) gives the verify commands.

## 9. Install artifacts

- **Kubernetes.** The [`probectl-agent`](../../deploy/helm/probectl-agent/)
  [DaemonSet](../glossary.md#daemonset) chart runs one agent pod per node. The privilege contract is in the
  chart itself, and the render refuses an unsafe or incomplete setup: no
  `tenantID`, no `agentID`, no brokers, plaintext Kafka without the dev flag, a
  tag-only image, an image-integrity policy disabled without an accepted-risk
  note, or L7 capture enabled with no consent tenant or scope.
- **VM or bare metal.** [`deploy/agent/install.sh`](../../deploy/agent/install.sh)
  copies the binary to a private staging file, runs `cosign verify-blob` on that
  staged copy against the release workflow identity, and installs nothing until
  verification passes (lines 62-93, 121). It stops if cosign, the `.sig` or the
  `.pem` is missing. It then creates the non-root system user, installs the
  binary and the hardened unit, and enables the unit without starting it. It
  writes the sample config only when you pass no config argument and
  `/etc/probectl/ebpf-agent.yaml` does not exist (lines 126-148). That sample has
  an empty `tenant_id` and no brokers, which the agent refuses to start with.
  Two [break-glass](../glossary.md#break-glass) switches exist: `--no-verify` needs
  `PROBECTL_UNVERIFIED_INSTALL_ACK=allow-unsigned-cap-bpf-code`, and a
  non-default signer identity or issuer needs
  `PROBECTL_COSIGN_IDENTITY_OVERRIDE_ACK=allow-custom-cosign-identity`
  (lines 44-60, 95-102).

Both paths work in an air-gap: the installer takes a local binary and downloads
nothing, and the chart pulls only the image you point it at (a mirror works,
because the integrity policy derives its reference from `image.repository`).

## 10. Review pointers

The eBPF C sources are in [`internal/ebpf/bpf/`](../../internal/ebpf/bpf/): 673
lines in two `.bpf.c` files and 78 lines in two headers, excluding the vendored
`headers/` directory. The CI jobs named above
are in [`ci.yml`](../../.github/workflows/ci.yml) and
[`release.yml`](../../.github/workflows/release.yml). Report a vulnerability
through [SECURITY.md](../../SECURITY.md).
