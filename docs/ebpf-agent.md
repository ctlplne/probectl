# eBPF host agent

> - **Kind:** Concept
> - **What it is:** The `probectl-ebpf-agent` watches every [TCP](glossary.md#tcp-and-udp) (Transmission Control Protocol) connection a Linux host makes or accepts, from inside the host's kernel, and publishes the connections and a service map of who talks to whom.
> - **Why it exists:** It shows host-level traffic with the process and container behind it, without sidecars, application changes or an SDK, and it does so with a small, checked set of privileges.
> - **Use it when:** You plan to run the agent on a Linux host or [Kubernetes](glossary.md#kubernetes) node, review its privileges for a security team, or find out why it shows no flows.
> - **Read before:** [Deploying agents and collectors](deploying-agents.md), for the control-plane and bus bring-up every producer needs.
> - **Read after:** [eBPF L7 capture](ebpf-l7-capture.md), which owns the opt-in application-layer and [TLS](glossary.md#tls) (Transport Layer Security) capture; [Agent overhead](agent-overhead.md), which owns the measured cost.

## What it is

The **`probectl-ebpf-agent`** is a Go program that loads small programs into the
Linux kernel and reads what they report. An [eBPF](glossary.md#ebpf) (extended
Berkeley Packet Filter) program is a checked, sandboxed program that runs
inside the kernel when something happens, for example when a TCP socket changes
state. The kernel is the privileged core of the operating system: every packet,
socket and process on the host passes through it. Userspace is everything
outside it, where ordinary programs run. The kernel verifier checks each program
before it runs and refuses one that could crash or hang the kernel.

The agent gives you two things with no instrumentation:

- **Layer 4 ([L4](glossary.md#l4-and-l7)) flow capture.** Every TCP connection the host
  makes or accepts, with the process, cgroup, container and Kubernetes pod
  behind it.
- **A live service map.** The directed graph of "who talks to whom", built from
  those flows.

The agent is **observe-only**. It loads observation programs and no enforcement
program: it does not block, redirect or modify a packet. Think of a court
stenographer who may record every word and never speak. probectl's eBPF layer
is not a CNI (Container Network Interface, the Kubernetes layer that routes pod
traffic) and not an intrusion-prevention system ([IPS](glossary.md#ips)), which
drops traffic it dislikes. A build-failing test enforces this
(see [What it observes, and what it never does](#what-it-observes-and-what-it-never-does)).

## How it works: the path of a flow

```mermaid
%%{init: {'theme':'base','themeVariables':{'background':'#0d1117','primaryColor':'#161b22','primaryTextColor':'#e6edf3','primaryBorderColor':'#3b82f6','lineColor':'#8b949e','secondaryColor':'#21262d','tertiaryColor':'#0d1117','clusterBkg':'#161b22','clusterBorder':'#30363d','fontFamily':'ui-monospace, SFMono-Regular, Menlo, monospace'},'flowchart':{'curve':'basis','nodeSpacing':55,'rankSpacing':55,'padding':12}}}%%
flowchart LR
  subgraph kernel["kernel (only with -tags ebpf)"]
    TP["raw tracepoint inet_sock_set_state"] --> PROG["CO-RE eBPF prog"] --> RB["ring buffer"]
  end
  RB --> LIVE["liveSource (cilium/ebpf)"]
  FIX["FixtureSource (recorded JSON)"] --> AGG
  LIVE --> AGG["Aggregator"]
  AGG --> ENR["enrich: process / cgroup / container"]
  ENR --> MAP["ServiceMap (directed edges)"]
  MAP --> EMIT["BusEmitter -> probectl.ebpf.flows (FlowBatch, OTel-shaped, tenant-keyed)"]
  AGG -. drops .-> DROPS["dropped_total metric"]
```

1. **Kernel hook.** A CO-RE (Compile Once, Run Everywhere) program attaches to
   the `inet_sock_set_state` tracepoint (`internal/ebpf/bpf/l4flow.bpf.c:315`,
   `internal/ebpf/source_live_linux.go:52`). A tracepoint is a named hook point
   the kernel exposes with a documented argument layout. The agent attaches it
   as a **raw tracepoint**: by name, through the `bpf()` system call, without
   reading tracefs (`ING-23`). A raw tracepoint hands the program the socket and
   its old and new state, so the program reads the connection's addresses from
   the socket itself, and CO-RE re-aims those reads at each kernel's struct
   layout.
   The program emits a record when a TCP socket enters `ESTABLISHED` and again
   when it closes. Each record carries the 5-tuple (source address and port,
   destination address and port, protocol), the process id and command name, and
   the socket's byte and packet counters
   (`l4flow.bpf.c:364-399`). It writes the record into a **ring buffer**, a
   fixed-size queue shared between kernel and userspace. When userspace falls
   behind, the program cannot reserve space, drops the record and increments a
   per-CPU counter, so a drop is counted and never silent
   (`l4flow.bpf.c:293-296`).
2. **Which end is the client, and whose process is it (`ING-24`).** The kernel
   reports a socket's own address first, so a server's socket reads "server to
   client". Server-side transitions also run in softirq context (the kernel
   handling a packet on behalf of no particular process), where the current
   process is a bystander such as `swapper`. The program therefore learns the
   role and the owner where they are knowable and caches them per socket.
   `connect()` (`SYN_SENT`) marks a client and records its caller. `listen()`
   (`LISTEN`) records which process serves a port, and a socket born from it
   (`LISTEN` to `SYN_RECV`) is a server owned by that process
   (`l4flow.bpf.c:337-352`). A BPF **iterator** (a read-only walk over kernel
   objects) runs once at start and records the listeners that existed before the
   agent (`l4flow.bpf.c:428`). It records MPTCP (Multipath TCP) listeners as well
   as TCP ones: Go 1.24 and later listen with MPTCP by default where the kernel
   enables it, and such a server holds an MPTCP socket (`sk_protocol` 262) while
   the accepting TCP socket is an in-kernel subflow that no process holds
   (`l4flow.bpf.c:49`, `410-426`). Both bind the same port in the same network
   namespace, which is all the listener record is keyed on. A TCP-only filter
   once left pre-existing Go servers unattributed on kernels that enable MPTCP; the program now accepts both `IPPROTO_TCP` and
   `IPPROTO_MPTCP` listener sockets (`l4flow.bpf.c:416-422`).
3. **Userspace read.** The Go `liveSource` (built on `cilium/ebpf`) drains the
   ring buffer. It recovers from a panic on a corrupt record, counts a drop and
   keeps reading (`source_live_linux.go:222-235`).
4. **Orient and aggregate.** The `Aggregator` orients every flow client to
   server and folds raw connection events into directed **service edges**
   ("host A to host B:443, N connections"). An inbound connection becomes one
   edge keyed on the listening port, with the server's process on the
   destination (`network.io.direction` `ingress`), never one edge per ephemeral
   client port. An owner the agent could not learn is reported as unknown, not
   guessed. When both ends of a connection run on the same host, the agent sees
   both sockets and joins them into one client-process to server-process edge
   (`localjoin.go`); both raw flows are still published.
5. **Enrich.** Each flow is tagged with its process, cgroup, container and, when
   the cgroup path carries a pod UID, the local Kubernetes pod
   (`enrich.go:83-91`). The lookups are read-only `/proc` reads that turn a bare
   process id into a name of the form `k8s-pod:<first 12 hex digits of the pod UID>/<process>`
(`enrich.go:83-91`).
6. **Emit.** The `BusEmitter` marshals a batch to protobuf and publishes it to
   `probectl.ebpf.flows`, keyed by [tenant](glossary.md#tenant) (`emit.go:100-110`).

The agent logs how it seeded pre-existing listeners at start. `ebpf pre-existing
listeners seeded` carries `method="bpf task_file iterator"` and the per-stage
counts `files_visited`, `socket_files`, `tcp_listeners` and `owners_recorded`.
`ebpf pre-existing listeners NOT seeded` is a WARN with `method=none` and the
`reason` (`runtime.go:877-881`, `listener_seed.go:17,69-75`). The reason is a
kernel that refuses the iterator (it needs `bpf_sock_from_file`, kernel 5.11 or
later), an iterator that failed, or one that read to the end without ever being
handed a file. Only an iterator that walked open files counts as seeded. When
nothing was seeded, a server started before the agent is attributed only when
one of its connections closes, because `close()` runs in the owner's context.
Servers started after the agent are unaffected.

### Userspace core and a gated kernel loader

The agent is split in two so most of it runs and is tested anywhere:

- A pure-Go **userspace core** holds the flow and service-edge model, the
  aggregator, process and cgroup enrichment, the capability probe, the
  [OpenTelemetry](glossary.md#opentelemetry) mapping and the bus emitter. It
  drives a pluggable flow `Source`.
- The **live `Source`**, the CO-RE program loaded into a ring buffer, compiles
  in only under the `-tags ebpf` build tag. Every other build uses the
  `FixtureSource`, which replays recorded flows from JSON and is also the
  no-kernel CI path (`internal/ebpf/config.go:66-68`).

The build host needs `clang`, the compiler that produces BPF bytecode. The
target host needs a [BTF](glossary.md#btf) (BPF Type Format) capable kernel and the capabilities
in [Privileges](#privileges-the-capabilities-the-agent-needs). The default
`make build` and ordinary CI therefore need no eBPF toolchain, while the shipped
agent image is still the live build. See
[Building](ebpf-agent-build.md#building).

## What it observes, and what it never does

**It observes:** TCP connections on Internet Protocol version 4 (IPv4) and 6 (IPv6) (`l4flow.bpf.c:326-331`), their
process, cgroup, container and pod, and byte and packet counters. With explicit
opt-in it also reads application-layer calls, including over TLS; that capture
is off by default and
[eBPF L7 capture](ebpf-l7-capture.md) owns it.

**It never does:** block, redirect, rewrite or inject traffic, write into a
process's memory, send a signal, or change a socket's state. It is not an inline IPS.
The observe-only guarantee is enforced in code, not by convention: a test
checks it in the default build, with no kernel and no `clang`
(`internal/ebpf/observeonly_test.go:22-86`):

- It parses every `internal/ebpf/bpf/*.bpf.c` source and fails when a program
  uses a section other than `tracepoint/`, `kprobe/`, `kretprobe/`, `uprobe/`,
  `uretprobe/`, `raw_tracepoint/`, `fentry/`, `fexit/`, `iter/`, `license` or
  `.maps` (line 36).
- It fails when a source calls a forbidden helper: the redirect family
  (`bpf_redirect`, `bpf_clone_redirect`, `bpf_sk_redirect_map`, `bpf_msg_redirect`
  and similar), `bpf_override_return`, `bpf_send_signal`, `bpf_probe_write_user`,
  `bpf_setsockopt`, the packet-rewrite helpers (`bpf_skb_store_bytes`,
  `bpf_l3_csum_replace`, `bpf_skb_adjust_room` and similar) and the XDP
  head-adjust helpers (lines 42-58).

The shipped programs use only `raw_tracepoint/inet_sock_set_state`,
`iter/task_file`, and the three TLS uprobes `uprobe/SSL_write`,
`uprobe/SSL_read` and `uretprobe/SSL_read` (`l4flow.bpf.c:315,428`,
`sslsniff.bpf.c:179,191,203`). The capability probe deliberately does not check
`CAP_NET_ADMIN`: the agent attaches no traffic-control or XDP program, so it
never needs it (`capability.go:34-42`).

## Trust boundary: how the BPF objects are verified

probectl does not load operator-supplied BPF objects. A test fails the build if
any code in `internal/ebpf` loads BPF bytes from the filesystem or the
environment, or adds an object-path config key
(`internal/ebpf/trustboundary_test.go:40-69`). The chain is:

1. The reviewed C sources in `internal/ebpf/bpf/` compile at build time with
   `bpf2go` and a pinned `clang` (`gen_bpf.sh:30`).
2. The compiled objects are **embedded** in the agent binary. There is no
   filesystem load path.
3. `make ebpf-agent` writes a [SHA-256](glossary.md#sha-256) **manifest** of the objects at the same
   build (`internal/ebpf/gendigests/main.go`, `Makefile:144`). It globs every
   `*_bpfel.o`, so both TLS architectures and `l4flow` are covered.
4. **Before the kernel sees any bytes**, the loader compares the embedded object
   against its manifest digest (`source_live_linux.go:153`,
   `source_live_l7_linux.go:136`, `integrity.go:57-68`). A mismatch, or an empty
   manifest row, refuses the load and returns an error naming the object. A
   missing digest is a refusal, never a skip. A test fails if a loader calls the
   kernel before it verifies (`trustboundary_test.go:72-92`).
5. Each object handed to the kernel is logged with its digest, in the line `ebpf
   BPF object matched the build manifest and was handed to the kernel` (`object`
   and `sha256` attributes; `integrity.go:108-113`).
6. The agent binary and image are signed with [cosign](glossary.md#sigstore) at
   release. That signature covers the embedded objects and the manifest
   together (`trustboundary_test.go:16-35`).

Be precise about what step 4 proves. The manifest comes from the same build as
the objects, so the check proves the generator ran and the binary is
self-consistent. It does not protect against an attacker who rebuilds the agent
and gets a matching manifest. Tamper protection for the shipped artifact is the
release signature (`integrity.go:27-34`). The release lane's
`scripts/release_ebpf_integrity.sh` goes further: it checks the signature,
regenerates the objects from the tagged source with the pinned toolchain and
compares them byte for byte, and loads the signed binary holding only the unit's
two capabilities.

To print what a build linked, run the manifest subcommand
(`cmd/probectl-ebpf-agent/main.go:294-318`). It reads only what the build
embedded: no kernel load, no config, no network. On a build without the live
loader it refuses, which is the output from this checkout on macOS:

```sh
probectl-ebpf-agent bpf-manifest
```

```text
probectl-ebpf-agent bpf-manifest: this build links no BPF object (it is not the -tags ebpf Linux build)
```

On the live Linux build the same command prints one JSON row per object with its
`manifest_sha256` and `embedded_sha256`, and exits non-zero when they differ
or no object is linked. No sample of that output is shown: producing it needs the
live build, which needs Linux, `clang` and `bpftool`. See
[Verify release artifacts](ops/verify-artifacts.md) for the signature check.

## Privileges: the capabilities the agent needs

Loading and attaching the programs needs two [Linux
capabilities](glossary.md#linux-capability), on kernels 5.8 and later:

| Capability | Why | Where it is granted |
|---|---|---|
| `CAP_BPF` | Load programs and maps. | [systemd](glossary.md#systemd) unit `AmbientCapabilities=CAP_BPF CAP_PERFMON` (`deploy/agent/probectl-ebpf-agent.service:29`); [Helm](glossary.md#helm) `add: ["BPF", "PERFMON"]` (`templates/daemonset.yaml:238`) |
| `CAP_PERFMON` | Attach tracepoints and uprobes, which go through the kernel's performance-monitoring interface (`capability_linux.go:43-48`). | same lines |
| `CAP_SYS_PTRACE` | Only on the consented L7 path in Kubernetes, so the agent can open a scoped workload's own TLS library (`daemonset.yaml:215-236`). | Helm, only when `l7Capture.enabled` |
| `CAP_SYS_ADMIN` | A legacy exception only. See below. | Helm `capabilityMode: legacy` with the acknowledgment |

Not a capability, but part of the privilege picture: when `l7Capture.enabled`,
the chart sets `hostPID: true`, because a scope entry can only name a process
the agent can see. It does not set `hostNetwork` or `hostIPC`
(`daemonset.yaml:65-80`). With capture off, the pod is not in the host PID
namespace.

The agent never needs `CAP_NET_ADMIN` or root, and the unit says so
(`probectl-ebpf-agent.service:12-14`; the unit also names `CAP_SYS_PTRACE` as never needed). The capability probe and the enrichment
lookups are read-only and need no privileges (`capability_linux.go:29-30`).

**`CAP_SYS_ADMIN` is not a workaround for an old kernel.** Do not grant it for a
kernel the runtime probe marks unavailable. The exception exists only for hosts
where the probe can still confirm BTF and ring-buffer support but the platform
cannot grant the split pair. In Helm, `capabilityMode: legacy` renders
`CAP_SYS_ADMIN` only with `legacyKernelRingBufferAck` set to
`i-confirm-runtime-ring-buffer-support`, and otherwise refuses to template
(`daemonset.yaml:209-213`).

**The L4 flow plane runs non-root and needs no tracefs (`ING-23`).** The shipped
systemd unit runs the agent as the user `probectl-ebpf-agent` with
`NoNewPrivileges=yes`, and `CapabilityBoundingSet` equal to
`AmbientCapabilities` (`probectl-ebpf-agent.service:27-31`). A classic
tracepoint link reads the event id from tracefs (`/sys/kernel/tracing`), which
systemd distributions mount root-only, so that user could not attach. The L4
program therefore attaches as a raw tracepoint, which needs only `bpf()` and the
two capabilities, and the listener-seeding iterator needs nothing more. The
capability probe still reports `tracefs=` but no longer refuses a host where it
is invisible (`capability.go:43-50`). The kernel-matrix job proves this on every
row: it runs the L4 attach as uid 65534 with only those two capabilities and no
reachable tracefs, and observes a real TCP connection
(`internal/ebpf/live_nonroot_ebpf_test.go`, `TestLiveNonRootL4Attach`;
`nonroot_unit_contract_test.go` keeps the test's capability set equal to the
unit's).

**L7 under the non-root unit is a separate question (decision `D-63`).** Two
parts are settled:

- The non-root unit's L7 scope is `pid:` and `cgroup:` entries only. Resolving
  an `exe:` entry reads `/proc/<pid>/exe`, which is ptrace-gated, so an agent
  without `CAP_SYS_PTRACE` refuses L7 at start when the scope contains one and
  says to use `pid:` or `cgroup:`. The rest of the agent keeps running
  (`l7scope.go:81-96`). Root and the Helm consented path, which adds
  `SYS_PTRACE`, keep `exe:`. There is no `CAP_SYS_PTRACE` drop-in for the unit
  (`probectl-ebpf-agent.service:14`, `probectl-ebpf-agent.example.yml:50-52`).
- The shipped unit states that L7 TLS capture under it is not covered
  (`probectl-ebpf-agent.service:9`). The Helm chart mounts the node's tracefs
  (`tracefs.hostPath`), writable, only when `l7Capture.enabled`, for the TLS
  uprobe registration; an agent with capture off gets no tracefs mount
  (`values.yaml:187-192`).

### Kernel lockdown

Kernel lockdown is a hardening mode, commonly enabled with Secure Boot, that
restricts what even a privileged process may do to the running kernel. In
`confidentiality` mode the `bpf()` system call, the one door every BPF load goes
through, is blocked even with `CAP_BPF` (`lockdown.go:23-26`). The capability
probe reports it explicitly (`lockdown="confidentiality"`, mode `unavailable`),
and a load attempt returns a clear message instead of a bare `EPERM`
(`capability_linux.go:86-87`, `source_live_linux.go:243-251`). Boot without
`lockdown=confidentiality` to run the agent. Integrity mode is fine, and the
kernel matrix has a row that proves it
([Kernel-matrix CI](ebpf-agent-build.md#kernel-matrix-ci)).

## Kernel and BTF requirements

The hard floor is **Linux 5.8**, with **BTF** and the **BPF ring buffer**
(`capability_linux.go:39-40`; 5.8 is where `BPF_MAP_TYPE_RINGBUF` arrived).
CO-RE needs BTF because the loader re-aims the program's memory reads against
the running kernel's own type information at load time, so one shipped object
fits every supported kernel.

The agent reads `/sys/kernel/btf/vmlinux`, parses the release string from
`uname`, and reads its own effective capabilities from `/proc/self/status`
(`capability_linux.go:39-42,142-158`). `decide()` then picks the first reason
that applies (`capability_linux.go:74-91`):

| Order | Condition | Mode and reason |
|---|---|---|
| 1 | Built without `-tags ebpf` | unavailable: live source not compiled in |
| 2 | No `/sys/kernel/btf/vmlinux` | unavailable: kernel BTF not found, "try BTFHub" |
| 3 | Kernel below 5.8 | unavailable: lacks the BPF ring buffer |
| 4 | No `CAP_BPF` or `CAP_SYS_ADMIN` | unavailable: cannot load |
| 5 | No `CAP_PERFMON` or `CAP_SYS_ADMIN` | unavailable: programs would load and then fail at attach |
| 6 | Lockdown `confidentiality` | unavailable: `bpf()` is blocked |
| 7 | none of the above | live: ready |

BTFHub is a public archive of pre-generated BTF files for older kernels. The
reason string names it as a manual avenue only; no automatic external-BTF
fallback ships. The full distribution matrix and the reasons for the floor live
in [eBPF design: kernel, BTF and TLS-library scope](adr/ebpf-design.md). The
agent logs the probe and its decision on every start, so an unsupported host is
a decided, visible state and never a silent failure. The log line `ebpf
capability probe` is shown in the [example below](#try-it-without-a-kernel-the-fixture-replay).

eBPF is Linux-only (`capability_other.go:14`). On macOS, run the agent inside a
Linux VM.

arm64 is compile-verified, not live-verified (decision `D-13`); see
[Kernel-matrix CI](ebpf-agent-build.md#kernel-matrix-ci).

## Tenant binding and the path to the control plane

The agent publishes **straight to the bus**; it does not stream flows over the
agent [gRPC](glossary.md#grpc) channel that the synthetic [canary](glossary.md#canary) agent uses. Two consequences follow
(`internal/ebpf/config.go:33-41`):

- The [tenant](glossary.md#tenant) comes from the agent's deployment
  configuration (`tenant_id`, rendered by Helm from the tenant-bound
  registration), not from a [SPIFFE](glossary.md#spiffe) (Secure Production Identity Framework for Everyone) client certificate.
  The agent refuses to start without it (`config.go:445-447`).
- The [control plane](glossary.md#control-plane) therefore does not trust the payload. It re-verifies the
  tenant on every batch.

**On the agent.** Every flow is stamped with the agent's own tenant and its own
registered `agent_id`. A flow whose source asserts a *foreign* tenant is
refused, never forwarded and never silently rewritten, and the agent logs an
error and drops it (`runtime.go:591-598`). A source-supplied `agent_id` is
overwritten with the collector's own (`runtime.go:582-590`). The bus topic is
`probectl.ebpf.flows`, or the tenant's siloed lane when `bus.namespace` is set
(`emit.go:66-74`). The record key is the tenant key (`emit.go:100`).

**On the control plane.** Four consumers read `probectl.ebpf.flows` in their own
consumer groups: topology (`topologyapi.go:489`), segmentation validation
(`complianceapi.go:250`), network detection and response ([NDR](glossary.md#ndr)) detection (`ndr.go:214`) and
TLS posture (`ebpftls.go:117`). Each decodes the batch through one door
(`l7ingeststrip.go:470-482`) that unmarshals it, stamps the tenant of the lane
the message arrived on, and only then applies the L7 redaction floor. Each then
verifies the claimed identity. `VerifyBatchTenantStrict`
(`internal/pipeline/tenantverify.go:379-420`) rejects a batch with no tenant, a
batch that mixes identities, and a batch whose `(tenant_id, agent_id)` pair is
not in the tenant's collector registry (`TENANT-101`). On a tenant-namespaced
lane the lane names the tenant and a forged payload tenant is overwritten. In
strict-lane deployments (`PROBECTL_INGEST_STRICT_TENANT_LANES`) a batch on the
shared pooled lane is refused. A rejected batch is logged and nothing from it is stored. Topology also counts
it in its ledger (`topologyapi.go:472-478`); compliance and NDR log through the
rate-limited rejection logger (`complianceapi.go:284-290`, `ndr.go:177`); TLS
posture only logs (`ebpftls.go:152-157`).

This is why the chart requires `agentID`: an unregistered identity means the
control plane rejects every batch (`templates/_helpers.tpl:27-28`). Register one
collector for the release with `register-collector -plane ebpf`,
`POST /v1/collectors/register`, or **Admin & Settings > Agents > Register
collector**, and pass its id as `agentID`. Every record carries it as `agent_id`;
the node name stays each record's `host`. Set `bus.namespace` to the lane the
registration prints (`t-<tenant-slug>`) wherever the control plane refuses the
shared lane, which is the multi-tenant and regulated profiles. The
[Kafka](glossary.md#kafka) client authenticates from a Secret: either
`bus.sasl.mechanism` with `bus.sasl.existingSecret` (keys `username` and
`password`, or `bus.sasl.userKey` and `passwordKey`), or
`bus.tls.clientAuth=true` to present `tls.crt` and `tls.key` from
`bus.tls.existingSecret` (`daemonset.yaml:30-36`).

**There are two [mTLS](glossary.md#mtls) channels, both optional.** [mTLS](glossary.md#mtls) (mutual
[TLS](glossary.md#tls)) appears on the L7 policy channel and on the Kubernetes
inventory evidence channel. The inventory channel is enabled by the
`kubernetes_inventory` config block, with its own `evidence_grpc_addr`, certificate,
key and certificate authority ([CA](glossary.md#ca), `config.go:62-64`, `kubernetes_inventory.go:35-57`,
`cmd/probectl-ebpf-agent/main.go:193,224-251`); [Configuration](configuration.md#kubernetes-inventory-collector)
owns it. The rest of this paragraph is the policy channel. With
`control_plane.grpc_addr` set, the agent opens an mTLS channel to the control
plane's agent gRPC service. It carries policy only: the tenant's redaction floor
in, the agent's capture posture out. Flows still go to the bus
(`config.go:56-61`). The agent's client certificate is its registered identity:
its SPIFFE id names the tenant and the collector `agent_id`, and the control
plane reads the tenant from the certificate, never from a request
(`config.go:162-166`). The certificate is short-lived, so the agent renews it at
two thirds of its lifetime (`rotate.go:91-97`, `config.go:172-176`). The agent
rejects a half-configured channel at start: a missing `agent_id`, a missing or
non-`https://` `rotate_url`, a missing certificate, key or certificate authority
(CA) file, a certificate and key in different directories (or
with the same name), and a `policy_interval` between 0 and 30 s
(`config.go:413-427`). [eBPF L7 capture](ebpf-l7-capture.md#the-tenants-redaction-floor-d-43)
owns what the floor is and how consent works.

### The `probectl.ebpf.flows` record

Flow and service-edge batches are published as an `ebpfv1.FlowBatch` protobuf,
tenant-keyed. Field names follow the [OpenTelemetry](glossary.md#opentelemetry)
`source.*`, `destination.*`, `network.*`, `process.*` and `container.*`
conventions from the first emission, so the OpenTelemetry Protocol ([OTLP](glossary.md#otlp)) layer
exposes them rather than remapping. `internal/otel.FlowAttributes` is the
canonical mapping and is held to the same "no invented attribute names"
conformance bar as results ([OTel mapping](otel-mapping.md)).

**One flush, bounded records (`DPR-071`).** The service map is a cumulative
snapshot: every flush carries every live edge, so on a busy host one record
grows with the map. Kafka rejects a record above its 1,000,012-byte client batch
limit (the broker's `message.max.bytes` defaults to 1 MiB), and it does so
asynchronously, after `Publish` has already returned nil. Without a guard, the
agent logged `ebpf flows emitted` with `dropped_total=0` while nothing reached
the bus, and every downstream view went quietly blind. Two changes close that
(`emit.go:30-39`, `runtime.go:773-806`):

- A flush larger than `max_batch_bytes` is split into several `FlowBatch`
  records that together carry exactly the flush. Edges are packed first, and
  flows are dealt across those records so none is edges-only, because the
  topology view cannot tenant-verify an edges-only batch (`emit.go:127-130`).
- After every emit the agent flushes the producer and reads its failure counters
  before it says "emitted".

The key and its default (`PROBECTL_EBPF_MAX_BATCH_BYTES`, chart `maxBatchBytes`)
are in [Configuration](configuration.md#ebpf-host-agent).

## Resource and overhead limits

Every limit below is a bound the agent enforces. The configuration keys and
their defaults are in [Configuration](configuration.md#ebpf-host-agent). The
measured CPU, memory and throughput figures live in
[Agent overhead](agent-overhead.md).

| Resource | Bound | Evidence |
|---|---|---|
| L4 ring buffer | `ring_buffer_bytes`; rounding, cap and default are in [Configuration](configuration.md#ebpf-host-agent). The ring is unswappable kernel memory pinned per agent. | `lockdown.go:28-52`, `config.go:488-493` |
| L7 chunk ring | `l7_ring_buffer_bytes`; same rounding and cap (see [Configuration](configuration.md#ebpf-host-agent)), tuned independently of the L4 ring. | `config.go:109-115,494-496` |
| Service-map edges | `max_service_edges`; least-recently-seen edges are evicted past the cap. | `config.go:81-88` |
| L7 connection trackers | `max_l7_conns`, and `l7_conn_idle_ttl` abandons an idle connection. | `config.go:86-88` |
| One published record | `max_batch_bytes` (default in [Configuration](configuration.md#ebpf-host-agent)); larger flushes split. | `config.go:90-95`, `emit.go:39` |
| In-kernel maps | `conn_roles` holds 65,536 entries; `listeners` is an LRU hash of 16,384; the TLS scope and cgroup maps hold 4,096 each; `active_reads` holds 8,192. | `conn_role.h:30`, `l4flow.bpf.c:111`, `sslsniff.bpf.c:66,74,110` |
| Locked memory | The loader removes the memlock rlimit; the unit sets `LimitMEMLOCK=infinity`. | `source_live_linux.go:146`, `probectl-ebpf-agent.service:33` |
| systemd unit | `CPUQuota=100%`, `MemoryHigh=384M`, `MemoryMax=512M`, `TasksMax=128`. Deliberately looser, whole-unit ceilings for bare-metal hosts. | `probectl-ebpf-agent.service:40-45` |
| Kubernetes container | requests 50m CPU and 64Mi memory, limits 500m CPU and 256Mi memory, from `resources` in the chart values. | `deploy/helm/probectl-agent/values.yaml:291-297` |
| Syscalls | `SystemCallFilter=@system-service bpf perf_event_open`, with mount, module, reboot, swap, ptrace and others denied. | `probectl-ebpf-agent.service:49-51` |

The Kubernetes limits and the unit's caps serve the same principle: a host agent
must never starve the workloads it observes (`probectl-ebpf-agent.service:37-40`).
Raise `ring_buffer_bytes` on a high-flow host to reduce
`drop_l4_ring_buffer_full_total`. Raise `l7_ring_buffer_bytes` when
`drop_l7_ring_buffer_full_total` climbs, after you confirm the L7 scope and
redaction are intentional.

## Self-observation: drops are never silent

A dropped flow is a correctness gap in an observability tool, so the agent counts
it at the place it is lost. The L4 and TLS programs increment per-CPU
`drop_counters` when `bpf_ringbuf_reserve` fails, and TLS capture also counts
`active_reads` stash failures that would lose `SSL_read` correlation. The live
sources sum those counters on flush and fold them into `dropped_total`
(`l4flow.bpf.c:164`, `source_live_linux.go:253-260`).

The flush log carries the roll-up and the reason labels
(`runtime.go:806-830`): `dropped_total`, `drop_decode_failures_total`,
`drop_l4_ring_buffer_full_total`, `drop_l7_ring_buffer_full_total`,
`drop_l7_active_read_failures_total`, `drop_other_total`, plus `observed_total`,
`l7_total`, `l7_scope_sync_failures_total`, `l7_attach_failures`,
`l7_evicted_total`, `service_map_evicted_total`, `l7_manager_evicted_total` and
`filtered_non_ipv4_total`. When only counters changed and there is no batch, the
agent still logs `ebpf counters updated`, so an all-dropped window is visible
(`runtime.go:749-753`).

**Delivery is observed the same way (`DPR-071`).** Every `ebpf flows emitted`
line carries `publish_batches_total` (flushes the bus acknowledged),
`publish_failures_total` (records the bus reported undelivered, plus flushes it
never acknowledged within the bounded wait: half the flush interval, at most
5 s, `runtime.go:195-200`) and `publish_degraded` (the latest flush did not
deliver). A failure logs
at ERROR with the bus's own reason, for example `ebpf publish FAILED` with
`MESSAGE_TOO_LARGE`, or `ebpf publish NOT acknowledged` with `context deadline
exceeded`. The readiness probe reports not-ready until a later flush delivers,
so `kubectl get pods` shows `0/1 READY` on a host whose flows are not arriving
(`runtime.go:100-111`).

### The metrics endpoint

`metrics.enabled` serves a tenant-agnostic Prometheus endpoint over TLS (tenant ids never become labels, `internal/agent/metrics/metrics.go:7-10`) (the
chart requires `metrics.tls.existingSecret`, `daemonset.yaml:19`). These gauges
say whether the agent is delivering, not merely running
(`cmd/probectl-ebpf-agent/main.go:132-191`):

| Metric | Meaning |
|---|---|
| `probectl_ebpf_publish_failures_total` | Records the bus reported undelivered, plus flushes never acknowledged (`DPR-071`). |
| `probectl_ebpf_publish_degraded` | 1 while the latest flush did not deliver; readiness follows it. |
| `probectl_ebpf_l7_capture_requested` | 1 while TLS-plaintext capture is enabled and consented for this agent's tenant. |
| `probectl_ebpf_l7_capture_active` | 1 while the TLS uprobes are attached. |
| `probectl_ebpf_l7_attach_failures_total` | TLS-uprobe attach failures (`U-015`). |
| `probectl_ebpf_l7_capture_channel_refused` | 1 while consented capture is refused because the control-plane channel is missing, cannot record the posture, or presents another identity (`D-43`). |
| `probectl_ebpf_l7_capture_floor_refused` | 1 while consented capture is refused because `l7_capture_redaction` is looser than the tenant's floor (`D-43`). |
| `probectl_ebpf_control_plane_cert_not_after_unix_seconds` | Expiry of the policy channel's certificate; 0 means no channel. |
| `probectl_ebpf_control_plane_cert_rotation_failures_total` | Failed renewals of the channel certificate; the channel stops when it expires. |

**Alert on `probectl_ebpf_l7_capture_requested == 1 and
probectl_ebpf_l7_capture_active == 0`.** That is a consented, scoped capture
delivering nothing, the state every attach limit lands in. Until `DPR-128` it
was visible only as one WARN at startup, with the pod Ready and L4 flows
emitting normally. A fixture replay never sets `_active`: recorded L7 is not
encrypted-traffic visibility (`main.go:144-163`).

## Try it without a kernel: the fixture replay

The fixture path needs no kernel, no capabilities and no Linux. It replays the
recorded flows in `internal/ebpf/testdata/flows.json` through the same
aggregator, enrichment and bus emitter as the live agent. The example uses the
tenant and collector identity that fixture carries. The output below comes from `go build ./cmd/probectl-ebpf-agent` on macOS, run
for four seconds:

```sh
PROBECTL_EBPF_TENANT_ID=00000000-0000-0000-0000-000000000001 \
PROBECTL_EBPF_AGENT_ID=00000000-0000-0000-0000-000000000101 \
PROBECTL_EBPF_HOST=node-1 \
PROBECTL_EBPF_FIXTURE_PATH=internal/ebpf/testdata/flows.json \
PROBECTL_EBPF_FLUSH_INTERVAL=1s \
probectl-ebpf-agent
```

The agent warns that the default bus is the in-process memory bus (nothing
consumes it in a standalone process), logs the capability probe and its
decision, confirms L7 capture is off, and then emits (output trimmed to the
lines that matter, one JSON object per line in the real log):

```text
{"level":"WARN","msg":"bus mode is the VOLATILE in-process memory bus: telemetry is DROPPED unless a consumer runs in THIS process ...","bus_mode":"memory","finding":"ING-19"}
{"level":"INFO","msg":"ebpf capability probe","mode":"unavailable","btf":false,"ringbuf":false,"cap_bpf":false,"cap_perfmon":false,"tracefs":false,"compiled":false,"kernel":"","reason":"eBPF is Linux-only (run the agent inside a Linux VM on darwin)"}
{"level":"INFO","msg":"ebpf L7 TLS capture off","reason":"TLS-plaintext capture is OFF by default (set l7_capture_enabled + per-tenant consent + l7_capture_scope; U-003)"}
{"level":"INFO","msg":"ebpf agent starting","tenant":"00000000-0000-0000-0000-000000000001","agent_id":"00000000-0000-0000-0000-000000000101","host":"node-1","flush":"1s","topic":"probectl.ebpf.flows","l7":false}
{"level":"INFO","msg":"ebpf flows emitted","tenant_id":"00000000-0000-0000-0000-000000000001","flows":3,"edges":2,"l7_calls":0,"observed_total":3,"l7_total":0,"dropped_total":0, ... ,"publish_batches_total":1,"publish_failures_total":0,"publish_degraded":false}
```

`flows":3,"edges":2` is the fixture's three connections folded into two service
edges. `publish_batches_total":1` and `publish_degraded":false` say the bus
acknowledged the flush.

Now bind the same fixture to a different tenant, by running the same command
with `PROBECTL_EBPF_TENANT_ID=00000000-0000-0000-0000-0000000000a1`. The fixture
asserts tenant `...0001`, so the agent refuses each flow instead of adopting it:

```text
{"level":"ERROR","msg":"REJECTED flow: source asserted a foreign tenant (agent is tenant-bound, fail closed)","asserted_tenant":"00000000-0000-0000-0000-000000000001","bound_tenant":"00000000-0000-0000-0000-0000000000a1"}
```

No `ebpf flows emitted` line follows, because nothing survived to emit. That is
the agent's half of tenant binding; the control plane's half is
[described above](#tenant-binding-and-the-path-to-the-control-plane).

On a Linux host with the live build, the same agent runs without the fixture
variables:

```sh
# Live (Linux, built with -tags ebpf, as root or with CAP_BPF+CAP_PERFMON):
probectl-ebpf-agent -config /etc/probectl/ebpf-agent.yaml
```

The example config is
[`deploy/agent/probectl-ebpf-agent.example.yml`](../deploy/agent/probectl-ebpf-agent.example.yml).
Every `PROBECTL_EBPF_*` key is in
[Configuration](configuration.md#ebpf-host-agent).

## Capture limits

Two real blind spots exist today. They are documented, and counted or bounded,
not papered over:

- **Unsupported layer 3 (L3) families.** `l4flow` captures IPv4 and IPv6 TCP sockets. Other address families are filtered in the kernel and counted through the legacy `filtered_non_ipv4_total` flush field, so a host with unsupported families shows a rising counter instead of silent gaps (`l4flow.bpf.c:326-331`, `source_live_linux.go:265-281`).
- **Go's `crypto/tls`.** The L7 capture uprobes attach to the system TLS libraries (OpenSSL, BoringSSL, GnuTLS). Go programs don't use libssl: they ship their own TLS, so a Go process's L7 plaintext is not captured. This is post-GA / out of scope for GA, and the reasons are in [eBPF design](adr/ebpf-design.md). The established workaround disassembles the Go binary for `RET` offsets and tracks the goroutine ABI, a meaningfully more brittle path (`adr/ebpf-design.md:210-234`, `source_live_l7_linux.go:58-59`). L4 flow and the service map still see Go processes fine; only their L7 plaintext is out of scope. Do not count Go `crypto/tls` plaintext as delivered L7 coverage (`source_live_l7_linux.go:58`).

### TLS-library uprobe coverage

[eBPF L7 capture](ebpf-l7-capture.md) owns what L7 capture records, its consent
gates and its redaction. The table below stays here because other pages and the
agent's own error message link to this anchor
(`internal/ebpf/libssl.go:169`).

| TLS stack | Symbols | Coverage |
|---|---|---|
| OpenSSL | `SSL_write` and `SSL_read` (read captured at return) | Attaches where the library is a regular file (see [the execute bit](#the-execute-bit-and-the-tracefs-attach)). |
| BoringSSL | the same `SSL_*` [API](glossary.md#api) | Where the symbols resolve; no live capture when they are stripped or static. |
| GnuTLS | `gnutls_record_send` and `gnutls_record_recv` | Attaches the same way (`source_live_l7_linux.go:265`). |
| Go `crypto/tls` | none (pure Go; a return probe is unsafe on Go) | post-GA / out of scope for GA. |
| Stripped or static, no symbols | none | No live L7 capture; L3 and L4 only. |

Stripped or statically linked binaries without resolvable symbols have no live
L7 capture, and Go-encrypted traffic needs its own capture path.

### Where the agent looks for those libraries (`l7_capture_host_root`)

A uprobe attaches to an inode, so the agent has to open the library file its
target uses. Discovery walks the `ldconfig` cache and then per-architecture,
per-distribution candidate paths (`libssl.so.3`, `libssl.so.1.1`,
`libgnutls.so.30`, `libgnutls.so.28`), all inside the agent's own mount
namespace (`libssl.go:40-45,128-170`). That works for a host-installed agent and
fails for the [DaemonSet](glossary.md#daemonset), whose image is distroless: it carries no libssl and no
`ldconfig`, so discovery found nothing and consented capture came up with
`l7:false` on every node (`DPR-124`). `l7_capture_host_root` names an in-pod
mount point for the node's library tree, and every candidate path is resolved
under it (`libssl.go:20-31`):

| Deployment | `l7_capture_host_root` | Attaches to |
|---|---|---|
| DaemonSet (chart default) | `/host` | the node's `libssl` and `libgnutls`, mounted read-only |
| Host-installed binary | empty | the agent's own namespace, the host itself |

The chart mounts `l7Capture.hostLibraryPaths` read-only under that root, and only
when `l7Capture.enabled`, so an agent without capture consent gets no view of the
node filesystem (`values.yaml:220-232`; the default `hostLibraryPaths` are `/usr/lib` and `/lib`, `values.yaml:230-232`). Trim the list on a node that lacks one
of those directories: each is mounted `type: Directory`, so a missing path leaves
the pod unscheduled rather than attaching to nothing. `PROBECTL_EBPF_LIBSSL`
overrides discovery and is taken literally (`source_live_l7_linux.go:485`), so
under a host root, name the path as the pod sees it (`/host/...`). A failed
resolution is a WARN plus `l7_attach_failures`, never a silent gap
(`libssl.go:20-22`).

#### The execute bit and the tracefs attach

The cilium/ebpf loader `link.OpenExecutable` refuses a target with no execute
bit. Debian and Ubuntu package shared libraries `0644`, and Red Hat Enterprise
Linux (RHEL) family systems ship `0755`, so that loader alone could not attach to a Debian-packaged
`libssl.so.3` (`DPR-125`, `uprobe_tracefs_linux.go:35-37`). The agent now has a
second attach path through tracefs, which needs only a regular file
(`uprobe_tracefs_linux.go`, `source_live_l7_linux.go:175-232`):

1. Discovery accepts any regular file, not only an executable one
   (`libssl_probe_linux.go:41-44`).
2. The attach tries cilium/ebpf first. If it fails, it falls back to a tracefs
   uprobe, and if both fail it reports both errors.
3. The code comment says the perf PMU (performance monitoring unit) uprobe path
   refuses `CAP_BPF` plus `CAP_PERFMON` and demands `CAP_SYS_ADMIN`, and that the
   tracefs path attached to a `0644` Debian libssl under `CAP_PERFMON` alone
   (`source_live_l7_linux.go:187-200`, PMU refusal at lines 194-196). The comment
   names the evidence file `uprobe-privilege-matrix.log`; that file is not in this
   repository, so the measurement cannot be checked from here.

The repository no longer supports treating L7 as unavailable on Debian-family
nodes. Whether a given node attaches is shown by the
`probectl_ebpf_l7_capture_active` gauge. Do not `chmod` a package-managed library: the mode
belongs to the inode, so that edits the distribution's file for every process on
the node. L4 flow, the service map and TLS metadata are unaffected either way.

A container that carries its own libssl in its image is a different inode. The
agent also probes the TLS library mapped by each scoped process, keyed by
device and inode so one image shared by forty replicas is one probe
(`source_live_l7_linux.go:233-260`). Name such a workload with a `cgroup:` or
`pid:` scope entry; [eBPF L7 capture](ebpf-l7-capture.md) owns the scope syntax.

## L7 visibility: application calls, including over TLS

Moved to [L7 visibility: application calls, including over TLS](ebpf-l7-capture.md#l7-visibility--application-calls-including-over-tls).

## The tenant's redaction floor (D-43)

Moved to [The tenant's redaction floor (D-43)](ebpf-l7-capture.md#the-tenants-redaction-floor-d-43).

## Kernel-matrix CI

Moved to [Kernel-matrix CI](ebpf-agent-build.md#kernel-matrix-ci).

## Building

Moved to [Building](ebpf-agent-build.md#building).

## Installing

If this is your first probectl producer, start with
[Getting started](getting-started.md) for the control-plane and bus bring-up and
[Deploying agents and collectors](deploying-agents.md) for the per-producer
journeys. You are done when flow batches show up downstream, not when the unit
reports active.

### Kubernetes

The `deploy/helm/probectl-agent` chart deploys the agent as a
[DaemonSet](glossary.md#daemonset), one pod per node, because host-level capture
needs an agent on every host. The manifest declares the privilege contract: it
drops all capabilities and adds back only `BPF` and `PERFMON`
(`templates/daemonset.yaml:208,238`). In Kubernetes the container runs as uid 0
(`daemonset.yaml:199`) with everything dropped except that pair, because
Kubernetes grants added capabilities to root only and has no ambient-capability
support. The VM unit below runs fully non-root through ambient capabilities.

The chart also declares:

- a [seccomp](#seccomp-profile-and-its-installer) profile, a kernel syscall
  filter that lets the process call only the listed system calls;
- a read-only root filesystem (`daemonset.yaml:200`) and the BTF host mount;
- the tracefs mount (`tracefs.hostPath`), for consented L7 only (`DPR-345`);
- the read-only node library mounts that consented L7 capture needs to attach at
  all (`l7Capture.hostRoot`, `l7Capture.hostLibraryPaths`, `DPR-124`), present
  only when `l7Capture.enabled`;
- the resource limits in [Resource and overhead limits](#resource-and-overhead-limits).

**Rendering fails closed.** The chart refuses to template without `tenantID`
(`daemonset.yaml:1`), without `agentID` (`_helpers.tpl:27-28`), without
`bus.brokers` in kafka mode, with plaintext kafka and no explicit
`bus.allowPlaintext` (`daemonset.yaml:3-6`), with an image that is not
digest-pinned unless `image.allowTagOnly` is set (`daemonset.yaml:10`), and with
`metrics.enabled` and no TLS Secret (`daemonset.yaml:19`). The Helm chart
checks `l7Capture` inputs too: `l7Capture.enabled` needs `l7Capture.consentTenant`,
a non-empty `l7Capture.scope`, `controlPlane.grpcAddr` with its identity Secret
and `controlPlane.apiURL`; see
[Deploying agents and collectors](deploying-agents.md). CI helm-lints,
hardening-asserts and kubeconform-validates the chart (`.github/workflows/ci.yml:877`,
`scripts/check_helm_hardening.sh`).

```sh
helm install probectl-agent deploy/helm/probectl-agent \
  --set tenantID=acme \
  --set agentID=<collector-id> \
  --set bus.namespace=t-acme \
  --set 'bus.brokers={kafka.probectl.svc:9093}' \
  --set bus.tls.existingSecret=probectl-bus-tls \
  --set bus.sasl.mechanism=scram-sha-512 --set bus.sasl.existingSecret=probectl-bus-sasl \
  --set-string image.tag='<version>@sha256:<digest>'
```

The tag form `<version>@sha256:<digest>` is the one the chart's own refusal
message names (`daemonset.yaml:10`). Running the command needs a cluster.

**Health probes are listenerless by default.** The agent writes `live.json` and
`ready.json` under `health.stateDir`, and the DaemonSet uses exec probes that run
`/usr/local/bin/app healthcheck --live|--ready` inside the container
(`main.go:269-286`, `daemonset.yaml:178-188`). The compatibility [HTTP](glossary.md#http) mode
(`/healthz` and `/readyz` on `health.port`) needs `health.mode=http` plus
`health.allowPlaintextHTTP=true`; the default chart opens no port 9090
(`daemonset.yaml:13-16`, `health.go:60-66`).

**Image-integrity admission.** The chart renders a cluster-side Kyverno
(a Kubernetes policy engine) image-integrity policy by default, the second lock on this privileged pod. Helm
requires a digest-pinned image reference, and admission then requires that
digest plus the keyless [cosign](glossary.md#sigstore) signature from the
`release.yml` tag workflow. Kyverno must already be installed, and the policy
goes in before the agent, a two-step install the chart enforces. A mirrored
`image.repository` is verified too. See
[Image-integrity admission](ops/image-admission.md#image-integrity-admission-kubernetes).
Kyverno deletes its own webhooks when it is scaled to zero, so the chart also
ships a read-only CronJob that runs `/usr/local/bin/app admission-check` from
the same agent image and fails when the policy or its webhook is gone
(`admission.imageIntegrity.webhookCheck`, `main.go:339-367`). If a development
cluster uses a replacement admission controller, set
`admission.imageIntegrity.enabled=false` only with a non-empty
`admission.imageIntegrity.acceptedRisk` note.

**Capability posture.** The chart renders `probectl-agent-capability-posture`
(`EBPF-007`), a Kyverno background and audit policy for capability drift. In
plain terms: the DaemonSet may carry the `BPF` and `PERFMON` keys, and the policy
reports when a pod drops the `ALL` baseline, runs the explicit legacy
`SYS_ADMIN` [break-glass](glossary.md#break-glass) path, or gains any extra key such as `NET_ADMIN`. Those
policy reports are the operational [alert](glossary.md#alert) surface for capability posture. The
default is Audit, so the documented legacy exception stays human-gated instead
of silently blocked (`values.yaml:108-113`,
`templates/capability-posture-policy.yaml`).

#### Seccomp profile and its installer

The seccomp profile is declared on the agent container. The
`install-seccomp-profile` initContainer runs under `RuntimeDefault`, because a
pod-level `Localhost` profile would have governed the installer too, and a fresh
node that did not have the profile yet could never start the pod (`DPR-052`).
Use `seccomp.type: Localhost` for the installed default-deny profile, or
`RuntimeDefault` for the portable baseline (`values.yaml:265-275`). The
installer runs the agent image itself
(`/usr/local/bin/app install-seccomp-profile`, which writes the profile
atomically and refuses anything that is not a seccomp profile;
`main.go:320-337`), not a separate busybox. busybox publishes
no cosign signature, so the image-integrity policy could never verify it, and an
unverified image does not belong in a privileged DaemonSet (`RTO-12`). Every
container the chart renders is the one signed, digest-pinned agent image.
`seccomp.installerImage` is gone and fails the render if set
(`daemonset.yaml:23`).

### VM or bare metal

`deploy/agent/install.sh` installs a local binary, so it works in an air-gapped
site: it downloads nothing and never self-updates (`install.sh:16-18`). By
default it verifies the binary against its cosign keyless signature before
installing (`<binary>.sig` and `<binary>.pem`) and fails closed when `cosign`,
the signature or the certificate is missing (`install.sh:7-13`). The break-glass
needs both `--no-verify` and `PROBECTL_UNVERIFIED_INSTALL_ACK`. The installer
creates the `probectl-ebpf-agent` system user, installs the hardened systemd unit and
writes a sample config that refuses to start until `tenant_id` and the bus are
set (`install.sh:122-145`).

```sh
sudo deploy/agent/install.sh ./bin/probectl-ebpf-agent
$EDITOR /etc/probectl/ebpf-agent.yaml   # set tenant_id + brokers
sudo systemctl start probectl-ebpf-agent
```

### Hardened runtime profile

Run the agent with the minimal capability set and the shipped seccomp profile.
See [`deploy/agent/`](../deploy/agent/README.md): `CAP_BPF` and `CAP_PERFMON` on
kernels 5.8 and later (`CAP_SYS_ADMIN` only as an explicit legacy exception after
the runtime probe confirms BTF and ring-buffer support), `LimitMEMLOCK`, no root,
a default-deny seccomp profile (`deploy/agent/seccomp.json`), a hardened systemd
unit, and container and Kubernetes `securityContext` examples.

## Failure modes

| You see | Cause | What to do |
|---|---|---|
| `ebpf capability probe` with `mode":"unavailable"` and a `reason` | One row of the [probe table](#kernel-and-btf-requirements): no BTF, kernel below 5.8, a missing capability, lockdown, or a build without `-tags ebpf`. | Fix the named condition. Do not grant `CAP_SYS_ADMIN` for a kernel the probe marks unavailable. |
| `BPF object ... digest mismatch ... refusing kernel load` | The embedded object differs from its manifest row. | Reinstall a signed build; run `make ebpf-agent` if you built it yourself. |
| `no build-time digest for BPF object ... refusing to load` | The manifest lacks a row for an object the build embeds. | Regenerate with `make ebpf-agent`. |
| `REJECTED flow: source asserted a foreign tenant` | A fixture or source names a tenant other than the agent's. | Fix the fixture or the `tenant_id`. |
| A control-plane `REJECTED ... tenant verification failed` line (topology `topologyapi.go:472`, compliance `complianceapi.go:285`, NDR `ndr.go:177`, TLS posture `ebpftls.go:153`) | The `(tenant_id, agent_id)` pair is not in the registry, or the shared lane is refused in strict-lane mode. | Register the collector and set `agentID`; set `bus.namespace`. |
| `ebpf publish FAILED ... MESSAGE_TOO_LARGE` and pod `0/1 READY` | A record exceeded the bus limit. | Lower `max_batch_bytes`; see [Configuration](configuration.md#ebpf-host-agent). |
| `ebpf pre-existing listeners NOT seeded` | Kernel below 5.11 or the iterator failed. | Expect servers started before the agent to be attributed only on close. |
| `ebpf L7 capture REFUSED` | Consented capture lacks the control-plane channel or violates the tenant's floor. | See [eBPF L7 capture](ebpf-l7-capture.md). |
| `requested == 1` and `active == 0` | Consented capture delivering nothing. | Read the WARN and `l7_attach_failures`; see [the library section](#where-the-agent-looks-for-those-libraries-l7_capture_host_root). |
| Helm refuses to render | A missing required value. | Read the `fail` message; it names the value. |

## Scope and follow-ups

In scope today: the agent, IPv4 and IPv6 L3 and L4 capture with byte and packet
counters, the service map, preview L7 parsing (HTTP/1.1 and HTTP/2, gRPC, [DNS](glossary.md#dns),
Kafka) with consented TLS-uprobe capture and metadata redaction by default, OTel
emit, and the kernel and uprobe matrix. On the consuming side, the control plane
drains `probectl.ebpf.flows` in tenant-verified consumer groups for topology,
segmentation validation, NDR and TLS posture (see
[Tenant binding](#tenant-binding-and-the-path-to-the-control-plane)). Natural
follow-ups, out of scope here: the 5-tuple to SSL correlation, the Go-TLS
capture path, and raw-flow retention in [ClickHouse](glossary.md#clickhouse) with a flow-level query API
(see [eBPF raw history](adr/ebpf-raw-history.md)).
