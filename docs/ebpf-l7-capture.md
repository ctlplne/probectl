# eBPF L7 capture: TLS plaintext, consent and redaction

> - **Kind:** Concept
> - **What it is:** How the [eBPF](glossary.md#ebpf) (extended Berkeley Packet Filter) agent reads decrypted application calls ([HTTP](glossary.md#http), [gRPC](glossary.md#grpc), [DNS](glossary.md#dns), [Kafka](glossary.md#kafka), [PostgreSQL](glossary.md#postgres), MySQL) from inside [TLS](glossary.md#tls) (Transport Layer Security) library functions, the three consent statements that must all exist before it reads one byte, and the redaction that runs in the kernel, in the agent and again in the [control plane](glossary.md#control-plane).
> - **Why it exists:** Reading application plaintext on a customer's host is the most sensitive thing probectl does. A reader who must approve it, operate it or audit it needs one place that states what is gated, what is cut, where, and what the code refuses.
> - **Use it when:** You turn on [L7](glossary.md#l4-and-l7) capture, set a [tenant](glossary.md#tenant)'s redaction floor, review what probectl may store, or debug capture that shows `refused` or does not attach.
> - **Read before:** [eBPF host agent](ebpf-agent.md), for flow capture, the capabilities the agent needs, tenant binding, and how the policy channel is configured. This page builds on those and does not repeat them.
> - **Read after:** [TLS observability](tls-observability.md), for what the posture lane does with the handshake metadata a capture carries, and [Agent overhead](agent-overhead.md), for the measured cost.

## L7 visibility — application calls, including over TLS

Beyond raw connections, the agent can parse **application-protocol calls**: HTTP/1.1 and HTTP/2 (HyperText Transfer Protocol), gRPC (a remote-procedure-call protocol), DNS (the Domain Name System), Kafka, PostgreSQL and MySQL
([`l7.go:13-20`](../internal/ebpf/l7/l7.go)). It rolls the **method, resource, status and latency** of each call onto the service edge it
belongs to. **L7** is layer 7 of the network stack, the application layer: not "host A talked to host B" but *what they said*, such as the
HTTP request, the DNS query or the Kafka produce. Each call is emitted as an `L7Call`, and the `ServiceEdge` carries `l7_*` rollup fields
([`ebpf.proto:58-62,69`](../proto/probectl/ebpf/v1/ebpf.proto)). Parsing is pure Go and does not depend on the kernel
([`l7/doc.go:17-18`](../internal/ebpf/l7/doc.go)). Live capture feeds the parsers in production, and a recorded L7 fixture feeds them in CI and
demos (`PROBECTL_EBPF_L7_FIXTURE_PATH`, listed in [Configuration](configuration.md#ebpf-host-agent)).

**Scope: L7 is preview.** Live capture is limited to consented TLS-library uprobes (user-space probes, defined below), with `metadata` redaction by default. The only
live L7 source in the code is the uprobe source, built on Linux with `-tags ebpf`
([`source_live_l7_linux.go:60`](../internal/ebpf/source_live_l7_linux.go)); every other build links a stub
([`source_live_l7_stub.go:20`](../internal/ebpf/source_live_l7_stub.go)) and the only other L7 source is the fixture replay
([`l7source.go:126`](../internal/ebpf/l7source.go)). Live socket-level cleartext capture is not shipped. Protocol parser fixtures can exercise
cleartext messages; that does not prove a live capture path. Complete L7 5-tuple correlation and full HTTP/1 message coverage are outside that
scope and remain unverified: a live uprobe event carries the process id (PID) and no destination address
([`l7chunk.go:71-72`](../internal/ebpf/l7chunk.go)). Layer 3 and 4 (network and transport, [L4](glossary.md#l4-and-l7)) capture and its connection tuples are separate.
The HTTP/1 scanner drops a buffered stream on malformed, signed, duplicate or
over-limit `Content-Length` instead of trying to pair later messages with a
possibly wrong request; that call may be absent from the output.

**TLS traffic.** The **TLS plaintext** is the readable bytes that exist inside the application immediately before encryption and immediately after
decryption. The agent captures it with **uprobes** (user-space probes: breakpoint-like hooks placed on a named function in an ordinary
program or library) on the TLS library's read and write functions: `SSL_write` and `SSL_read` for OpenSSL-compatible libraries, and
`gnutls_record_send` and `gnutls_record_recv` for GnuTLS
([`libssl.go:204-232`](../internal/ebpf/libssl.go)). This reads the letter over the writer's shoulder before it is sealed, and over the
reader's shoulder after it is opened. It never opens the envelope in transit, so there is **no [CA](glossary.md#ca)** (no certificate authority to forge the
server's identity with) and **no man-in-the-middle** (no interception point in the network path)
([`sslsniff.bpf.c:4-7`](../internal/ebpf/bpf/sslsniff.bpf.c)). The agent captures a read at the *return* uprobe, because the destination
buffer is only filled when the call returns ([`sslsniff.bpf.c:8-10,203-213`](../internal/ebpf/bpf/sslsniff.bpf.c)). The kernel program only
reads buffers and reports them. It attaches no enforcement hook and changes no traffic ([`sslsniff.bpf.c:29-30`](../internal/ebpf/bpf/sslsniff.bpf.c)).

**What reaches [OpenTelemetry](glossary.md#opentelemetry).** [`l7CallAttributes`](../internal/otel/l7.go) maps each call to attributes by protocol. It always adds
the tenant, the agent and the network protocol ([`l7.go:49-53`](../internal/otel/l7.go)), and adds `probectl.l7.encrypted` only when the call is
encrypted ([`l7.go:59-61`](../internal/otel/l7.go)):

| Protocol | Attributes |
|---|---|
| `http1`, `http2` | `http.request.method`, `url.path`, `http.response.status_code` |
| `grpc` | `rpc.system`, `rpc.method`, `rpc.grpc.status_code` |
| `dns` | `dns.question.name`, `dns.response.code` |
| `kafka` | `messaging.system`, `messaging.operation.name`, `messaging.destination.name` |
| `postgresql`, `mysql` | `db.system.name`, `db.operation.name`, `db.response.status_code`; `db.query.text` only under explicit `full` capture |

The SQL (Structured Query Language) parser normalizes common string, identifier and numeric literals to `?`
([`l7/sql.go:235-282`](../internal/ebpf/l7/sql.go)). Dialect forms such as PostgreSQL dollar quotes can survive that normalization. The shared
redaction gate drops all SQL statement text under `metadata` and `headers`, so `db.query.text` is empty in both modes
([`l7redact.go:300-307`](../internal/l7redact/l7redact.go)). Only explicit `full` capture carries normalized text, which may contain secrets. The
agent attributes a call to the connection's **client→server** edge, whichever direction completed it
([`l7source.go:19-21`](../internal/ebpf/l7source.go), [`runtime.go:631-682`](../internal/ebpf/runtime.go)).

**TLS posture is a separate, minimized projection.** An `L7Call` can carry the TLS version, cipher, server name, peer-certificate DER (the binary certificate encoding),
verification state, capture source, handshake time, confidence and a visibility state
([`ebpf.proto:90-100`](../proto/probectl/ebpf/v1/ebpf.proto)). The posture consumer copies only those handshake and certificate fields, never
the method, resource, header or body. It validates the whole batch before it changes the inventory, so one malformed record leaves no partial
update ([`ebpftls.go:163-206,326-345`](../internal/control/ebpftls.go)). One case is skipped and counted instead of refused: a record with no
destination, which is the live-uprobe shape. It gives no inventory row ([`ebpftls.go:174-181`](../internal/control/ebpftls.go)). The visibility vocabulary is `observed`, `encrypted_unknown`,
`sidecar_unknown` and `unsupported`. The live uprobe emits only `encrypted_unknown`: it proves that encrypted plaintext was visible, and the
posture lane never guesses a certificate conclusion from it ([`l7chunk.go:69`](../internal/ebpf/l7chunk.go)). No non-test code emits
`sidecar_unknown`; the consumer only accepts the value. [TLS observability](tls-observability.md#coverage-by-source) has the full coverage
table, and the [derived-only raw-history decision](adr/ebpf-raw-history.md) records why probectl keeps no raw call history.

**[Kubernetes](glossary.md#kubernetes) identity needs no cluster credentials.** The default chart sets `automountServiceAccountToken: false`
([`daemonset.yaml:64`](../deploy/helm/probectl-agent/templates/daemonset.yaml)), and the Kubernetes inventory source stays off unless its
config block exists ([`config.go:62-64`](../internal/ebpf/config.go)). The agent still names a pod, from the process's cgroup (control group, the kernel's per-container resource group) path, with no [API](glossary.md#api)
call. The proc enricher reads `/proc/<pid>/cgroup` for the container id (the `docker-`, `containerd-`, `cri-containerd-`, `crio-` and `libpod-` shapes) and for the pod UID from `kubepods…pod<uid>` paths. It names the workload `k8s-pod:<first 12 hex of the pod UID>/<process>` ([`enrich.go:90-121,143`](../internal/ebpf/enrich.go)). [The path of a flow](ebpf-agent.md#how-it-works-the-path-of-a-flow) shows that form in context.

## How a byte travels, and where it is cut

Each stage below can only remove information. The table follows one chunk of TLS plaintext from the application to a store.

| # | Stage | What it does | Where |
|---|---|---|---|
| 1 | Consent gates | The agent exits at start when the enable switch is set without the tenant consent or the workload scope. A consent naming another tenant leaves capture off, and flows keep running. | [`l7policy.go:351-366`](../internal/ebpf/l7policy.go), [`config.go:465-476`](../internal/ebpf/config.go) |
| 2 | Floor and channel | Capture stays off, and flows keep running, when there is no control-plane channel or the local mode is looser than the tenant's floor. | [`runtime.go:396-417`](../internal/ebpf/runtime.go) |
| 3 | Posture recorded | Reports the posture it will run under, and starts capture only after the control plane recorded it. | [`runtime.go:432-438`](../internal/ebpf/runtime.go) |
| 4 | Kernel scope | The uprobe drops a process that is not on the allowlist before it copies a byte. | [`sslsniff.bpf.c:89-100,183`](../internal/ebpf/bpf/sslsniff.bpf.c) |
| 5 | Kernel window | Copies at most the configured number of bytes of each chunk into the ring buffer (the shared kernel-to-user-space queue the program writes events into). | [`sslsniff.bpf.c:136-171`](../internal/ebpf/bpf/sslsniff.bpf.c) |
| 6 | Capture boundary | Applies the mode's redaction in place on the only copy, as the chunk leaves the ring buffer (what each mode zeroes is under [Redaction is layered](#redaction-is-layered-and-defaults-closed)). | [`l7chunk.go:42-62`](../internal/ebpf/l7chunk.go), [`l7stream.go:78-100`](../internal/ebpf/l7stream.go) |
| 7 | Parse and minimize | Parses the calls in memory, then reduces each call to the mode's fields before it is rolled up or published. | [`runtime.go:668-676`](../internal/ebpf/runtime.go), [`l7redact.go:281-350`](../internal/l7redact/l7redact.go) |
| 8 | Ingest strip | The control plane strips every L7 record to the tenant's floor with the same function, whatever the agent sent. | [`l7ingeststrip.go:270-296`](../internal/control/l7ingeststrip.go) |

Stages 1 to 3 decide whether capture runs. Stages 4 to 6 decide what the agent can even see. Stages 7 and 8 decide what is kept.

### Reading TLS plaintext is off by default and triple-gated

Reading application plaintext on a customer's host is PII-class (personally identifiable information), so live TLS-plaintext capture (the "sslsniff"
path) is **off by default**. It needs **three** explicit, independent statements before a single byte is captured
([`l7policy.go:347-366`](../internal/ebpf/l7policy.go)):

1. **`l7_capture_enabled: true`** is the master switch.
2. **`l7_capture_consent_tenant`** must equal the agent's bound tenant *exactly*. This is an explicit, per-tenant consent. The agent is
   [tenant](glossary.md#tenant)-bound by its deployment config (`tenant_id`), so the consent is a deliberate statement in *this* tenant's config. A
   consent naming another tenant leaves capture off.
3. **`l7_capture_scope`** is a non-empty **workload allowlist** of entries `pid:<n>`, `exe:/abs/path` or `cgroup:/abs/cgroup-dir`. Container
   and pod scoping is the `cgroup:` form, because a container *is* a cgroup. **Host-wide capture is not expressible.**

The code enforces the three statements twice. `Load` refuses a config that sets `l7_capture_enabled` without a consent tenant or without a
scope, so the agent does not start ([`config.go:468-473`](../internal/ebpf/config.go)). A consent tenant that differs from `tenant_id` passes
`Load` and is refused at start-up: capture stays off, the flow plane keeps running, and the agent logs the reason
([`l7policy.go:358-361`](../internal/ebpf/l7policy.go), [`runtime.go:396-405`](../internal/ebpf/runtime.go)). A scope entry must parse, and a
`cgroup:` path that does not exist is an error, so a typo cannot silently capture nothing, or the wrong thing
([`l7scope.go:55-81,118-148`](../internal/ebpf/l7scope.go)). The [worked example](#worked-example-one-workload-on-a-kubernetes-node) shows each refusal.

**The allowlist is enforced in the kernel.** Uprobes on a shared TLS library fire for *every* process that maps it. The kernel program therefore
checks the in-kernel `scope_tgids` and `scope_cgroups` maps and **drops a process that is not on the allowlist before it copies a byte**: that
process's plaintext never enters the ring buffer. Empty maps match nothing, so an attached but unscoped probe captures nothing
([`sslsniff.bpf.c:12-19,89-100,183,193-196`](../internal/ebpf/bpf/sslsniff.bpf.c)). The agent programs the window and the scope before it
attaches any probe, so no probe ever fires against an unprogrammed policy
([`source_live_l7_linux.go:155-167`](../internal/ebpf/source_live_l7_linux.go)). The agent re-resolves `exe:` entries against `/proc` every 10
seconds, so restarts and new workers of an opted-in binary stay in scope and exited processes leave it
([`source_live_l7_linux.go:91-94,279-356,367-382`](../internal/ebpf/source_live_l7_linux.go)).

An `exe:` entry needs `CAP_SYS_PTRACE`, because the agent reads `/proc/<pid>/exe`, which the kernel gates behind ptrace. An agent without it refuses L7
at start when the scope holds an `exe:` entry and tells the operator to use `pid:` or `cgroup:`
([`l7scope.go:81-99`](../internal/ebpf/l7scope.go), [`source_live_l7_linux.go:119-121`](../internal/ebpf/source_live_l7_linux.go)). Which
capabilities the agent holds, and where, is in [Privileges](ebpf-agent.md#privileges-the-capabilities-the-agent-needs).

**A node that is a container itself takes `cgroup:` entries only.** `pid:` and `exe:` end as process numbers in the kernel's allowlist, and the
kernel uses the numbers of its own first PID namespace. On a `kind` or `k3d` node, and in a pod that does not share the node's PID namespace, the
agent sees other numbers for the same processes. Matched against the kernel's, they would mean programs that nobody named. The agent notices this
([`pidspace.go`](../internal/ebpf/pidspace.go)), refuses the scope, reports `attach_failed` and says to use `cgroup:`, which means the same
everywhere. In the [DaemonSet](glossary.md#daemonset) the path of a container's cgroup starts with `/host/sys/fs/cgroup/`.

### Redaction is layered, and defaults closed

Even for an allowlisted workload, payload bodies are redacted by default ([`l7policy.go:372-423`](../internal/ebpf/l7policy.go)). Redaction
happens at two boundaries inside the agent, and a third in the control plane (the [ingest strip](#the-tenants-redaction-floor)).

- **The kernel capture window** controls how much plaintext may cross the ring buffer. Live `metadata`, `headers`, and `length` modes
  force it to **zero**, regardless of `l7_capture_kernel_window`; only an explicitly consented `full` mode uses a nonzero window. A TLS
  library call can begin midway through an HTTP body, so its first bytes cannot safely be classified as headers. The window map starts
  at zero too: an unprogrammed kernel ships no plaintext ([`sslsniff.bpf.c:21-26,138-141`](../internal/ebpf/bpf/sslsniff.bpf.c),
  [`l7policy.go`](../internal/ebpf/l7policy.go)).
- **At the ring-buffer to userspace boundary**, on the only surviving copy, payload bodies are zeroed in place. Zeroing keeps the length, so
  framing stays parseable ([`l7policy.go:368-372`](../internal/ebpf/l7policy.go)).

For **live** capture, a requested `metadata` or `headers` mode runs at effective `length` mode until connection-start and message-framing
evidence can distinguish a header from a body continuation. The agent logs a warning, reports `effective_mode: length` to the tenant audit
posture, and sets `probectl_ebpf_l7_payload_suppressed` to 1 while active. It emits no parsed L7 calls. This preserves L4 flows but leaves a
live TLS L7 visibility gap. The `l7_capture_kernel_window` setting is accepted for compatibility and cannot reopen the plaintext window.
Fixture replay also reduces requested `metadata` or `headers` to effective `length`: a recorded event can begin mid-body too. Its posture
reports the effective mode. This limits fixture demos to traffic shape under those modes ([`l7minimize.go`](../internal/ebpf/l7minimize.go)).

As defense in depth if a plaintext chunk reaches the userspace boundary, the stream redactor remembers, for each direction of each HTTP/1
connection, whether headers have ended. Once they have, every later
chunk on that direction is zeroed **whole**, even if its first bytes look like a new HTTP request/response or contain a header terminator.
TLS-library read/write calls are not HTTP message frames, so a start-line lookalike cannot safely reopen headers. This means later
keepalive messages on that direction are not extracted under `headers` or `metadata` until a future framing-aware implementation can prove
the previous body ended. The agent keeps at most 8192 established HTTP/1 stream states. At capacity it preserves them and zeroes every
chunk from an unknown stream, including non-HTTP/1 protocols, until restart; it never evicts a body stream into permissive per-chunk
redaction. Below capacity, an untracked non-HTTP/1 stream uses the per-chunk rule in this defense layer; live capture's zero kernel window
prevents those ambiguous bytes from reaching it ([`l7stream.go`](../internal/ebpf/l7stream.go), [`l7policy.go`](../internal/ebpf/l7policy.go)).

The four redaction modes, from strictest to loosest ([`l7redact.go:16-27,53-67`](../internal/l7redact/l7redact.go)):

| Mode | What transits | What you can parse |
|---|---|---|
| `length` | **No payload bytes.** The kernel window is forced to 0; only the chunk's direction and its true size (`DataEvent.Size`) cross. The agent publishes no L7 call at all. | Traffic *shape* only; no parsed L7 calls. |
| `metadata` (default) | Live capture and fixture replay are reduced to `length`: no payload bytes transit or leave the fixture boundary. | Traffic shape only; no parsed calls. |
| `headers` (opt-in) | Live capture and fixture replay are reduced to `length`: no payload bytes transit or leave the fixture boundary. | Traffic shape only; no parsed calls. |
| `full` (opt-in) | Everything. For consented debugging only, and still behind the enable, consent and scope gates. The regulated deployment profile refuses it. | Full L7 calls including bodies. |

The live kernel window is `0` for `length`, `metadata`, and `headers`, and its maximum for `full`
([`l7policy.go:83-95`](../internal/ebpf/l7policy.go)). Parser byte counts reflect the *captured* window, while `DataEvent.Size` always carries
the *true* chunk size, so loss to redaction is visible rather than silent ([`l7chunk.go:77-78`](../internal/ebpf/l7chunk.go)).

> **Header secrecy in the defense layer.** Live capture and fixture replay admit zero plaintext under requested `metadata` or `headers`.
> The following per-chunk rules remain as defense in depth and for unit testing. Under the `headers` opt-in (and under `metadata`, which zeroes every
> non-framing header value), the **values** of credential-bearing headers (`Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`) and
> common non-standard secret families (`X-API-Key`, `Api-Key`, `X-Amz-Security-Token`, custom `*Token*`, `*Secret*` and `*Credential*`
> headers) are zeroed in place. Non-secret identity values are denied too: built-ins cover headers like `X-User-ID`, `X-Email`, `X-Subject`,
> `X-Employee-ID`, `X-Account-ID`, `X-Customer-ID`, `X-Session-User` and `X-Person`, and operators can add local fragments with
> `PROBECTL_EBPF_L7_IDENTITY_HEADER_FRAGMENTS` (or `l7_capture_identity_header_fragments`). Only the header *names* and line framing survive, so
> bearer tokens, API keys, session cookies, user ids, email addresses and account identifiers never reach the control plane in default mode.
> `PROBECTL_EBPF_L7_HASH_ALL_HEADER_VALUES=true` can hash every remaining non-denied header value for correlation (a `sha256:` digest of the
> value, written through [`internal/crypto`](../internal/crypto/)); denied secret and identity values are still zeroed, not hashed. If you need
> *all* header secrecy, `length` mode captures no payload bytes; that is already the effective mode for live and fixture `metadata`/`headers`. The tests
> `TestRedactPayloadZeroesSensitiveHeaderValues`, `TestRedactPayloadZeroesNonStandardSecretHeaders`,
> `TestRedactPayloadZeroesIdentityHeaderValues` and `TestRedactPayloadHashAllHeaderValues` enforce these defaults
> ([`l7policy.go:109-149,211-251,321-345`](../internal/ebpf/l7policy.go), [`l7policy_test.go`](../internal/ebpf/l7policy_test.go)).

## The tenant's redaction floor

Redaction is enforced at the source, with the control plane's ingest strip as the second layer. Agents publish to the bus before anything
reaches a store, and Kafka and [NATS](glossary.md#nats) JetStream retain messages. The agent itself must therefore never emit looser data than its tenant allows
([`l7floor.go:24-31`](../internal/ebpf/l7floor.go)).

- **The floor.** Each tenant has an L7 capture redaction floor: the loosest mode its agents may capture under. With no statement it is
  `metadata` ([`l7redact.go:42-44`](../internal/l7redact/l7redact.go)). A tenant admin (`governance.write`) can opt the tenant into `headers`
  or `full` through the core tenant setting `PUT /v1/ebpf/l7-capture-policy` (`{"redaction":"headers"}`; command-line interface (CLI) `probectl ebpf set-l7-policy`).
  `GET` needs `governance.read` ([`v1.go:135-136`](../internal/control/v1.go), [`surfaces.go:229-230`](../internal/cli/surfaces.go)). The change is
  audited, old and new value, on the tenant's chain as `ebpf.l7_capture_policy_set`, in the same transaction as the write
  ([`l7captureapi.go:28-29,123-141`](../internal/control/l7captureapi.go)). It is a core feature on every edition and needs no licence;
  the `ee/` governance policy and the [provider plane](glossary.md#provider-plane) never write it ([`l7captureapi.go:20-26`](../internal/control/l7captureapi.go)).
  `redaction` is required, so an update never resets an opt-in by omission ([`l7captureapi.go:115-118`](../internal/control/l7captureapi.go)).
  The regulated deployment profile refuses both opt-ins and never delivers a floor looser than `metadata`
  ([`l7captureapi.go:68-79`](../internal/control/l7captureapi.go), [`store.go:109-120`](../internal/govern/store.go)). `GET` shows the stored
  statement and the effective floor ([`l7captureapi.go:52-66`](../internal/control/l7captureapi.go)).
- **Delivery.** The agent fetches the floor with `FetchL7Policy` on the control plane's agent listener, over
  [mTLS](glossary.md#mtls) (mutual [TLS](glossary.md#tls)). The channel keys are `control_plane.grpc_addr`, `cert_file`, `key_file` and
  `ca_file`; [Configuration](configuration.md#ebpf-host-agent) lists them and [Tenant binding](ebpf-agent.md#tenant-binding-and-the-path-to-the-control-plane)
  describes the channel. The certificate is the collector's own eBPF-plane [SPIFFE](glossary.md#spiffe) (Secure Production Identity Framework For Everyone) identity
  (`spiffe://probectl/tenant/<t>/ebpf/<agent_id>`, issued by `POST /v1/collectors/register` with `plane=ebpf` and a `csr_pem`). The listener
  admits that identity to the two L7 policy calls only and never as a synthetic agent
  ([`peer.go:90-98`](../internal/agenttransport/peer.go), [`spiffe.go:148-150`](../internal/crypto/spiffe.go)). The tenant the control plane
  answers for is the one in the certificate, never anything the agent sends ([`l7policy.go:63-82`](../internal/agenttransport/l7policy.go)).
  The agent also refuses to use a channel whose certificate names another tenant or another agent than the `tenant_id` and `agent_id` it
  publishes as ([`l7floor.go:98-116`](../internal/ebpf/l7floor.go)). `agent_id` is therefore required whenever `control_plane.grpc_addr` is set
  ([`config.go:416-418`](../internal/ebpf/config.go)). It re-reads the floor every `control_plane.policy_interval`
  ([`runtime.go:574-583`](../internal/ebpf/runtime.go)).
- **Enforcement.** The agent refuses to start capture when its local `l7_capture_redaction` is looser than the floor. It logs at ERROR, reports
  the posture `refused_floor` and sets `probectl_ebpf_l7_capture_floor_refused` to 1. It never silently tightens a stated mode under a
  received floor, because an operator who asked for `headers` must see that the tenant does not allow it
  ([`l7floor.go:172-188`](../internal/ebpf/l7floor.go), [`runtime.go:412-417`](../internal/ebpf/runtime.go),
  [`main.go:173-180`](../cmd/probectl-ebpf-agent/main.go)).
- **The channel is required.** Consented *live* capture runs only with the control-plane channel configured, and starts only after
  the control plane has recorded the posture it is about to run under, so no capture runs that the tenant's audit chain does not show. Without a
  channel the agent refuses: ERROR log, `probectl_ebpf_l7_capture_requested` = 1 with `probectl_ebpf_l7_capture_active` = 0, and
  `probectl_ebpf_l7_capture_channel_refused` = 1 ([`runtime.go:406-410`](../internal/ebpf/runtime.go),
  [`main.go:154-172,187-194`](../cmd/probectl-ebpf-agent/main.go)). The chart refuses to render `l7Capture.enabled` without
  `controlPlane.grpcAddr` ([`configmap.yaml:73-75`](../deploy/helm/probectl-agent/templates/configmap.yaml)). A channel identity the agent
  cannot load (a key that does not match the certificate, an empty key, an unreadable CA) refuses consented capture the same way and is logged
  at ERROR. It never stops the agent, so the L4 flow plane keeps running (R3, [`runtime.go:266-300`](../internal/ebpf/runtime.go)). A control
  plane that cannot record the posture at start defers capture, and the next policy check retries
  ([`runtime.go:432-438,456-490`](../internal/ebpf/runtime.go)). When the channel is configured and recorded the posture but returned **no
  floor** (the floor call failed), the agent applies the stricter of its local mode and `metadata`
  ([`l7floor.go:176-181`](../internal/ebpf/l7floor.go), [`runtime.go:418-425`](../internal/ebpf/runtime.go)). The recorded fixture replay is not
  live capture and needs no channel ([`runtime.go:394-395`](../internal/ebpf/runtime.go)).
- **Floor changes.** A floor that tightens while the agent runs stops capture at once, and records already buffered are re-minimized to the new
  floor before they are published (nothing at all under `length`). A loosened floor never widens a running agent
  ([`l7floor.go:259-264,289-298,314-340`](../internal/ebpf/l7floor.go)).
- **A stale floor.** When the floor cannot be read for **3 consecutive policy checks**, a live `full` source detaches. Its kernel window
  cannot safely switch to metadata redaction after plaintext has entered the ring. Buffered calls are minimized to `metadata` before
  publication, and a fresh floor does not silently reattach the source
  ([`l7floor.go`](../internal/ebpf/l7floor.go)). The interval's default and its 30-second minimum are in
  [Configuration](configuration.md#ebpf-host-agent) ([`config.go:404-430`](../internal/ebpf/config.go)).
- **The channel certificate.** The certificate is the enrollment service's short-lived leaf. The agent renews it at two thirds of its lifetime
  through `control_plane.rotate_url` (`POST /enroll/agent/rotate`), and replaces `cert_file` and `key_file` as one unit. The renewal steps,
  the `rotate_url` and `identity_seed_dir` keys, and the one-directory rule are in
  [Configuration](configuration.md#ebpf-host-agent) ([`rotate.go:31-48,91-98,126-182`](../internal/ebpf/rotate.go)). The L7-specific
  consequences follow. A failed renewal is logged at ERROR, counted in `probectl_ebpf_control_plane_cert_rotation_failures_total`, and retried
  every minute ([`rotate.go:48,254-271`](../internal/ebpf/rotate.go)). The renewal itself proves possession of the current key over a [CSR](glossary.md#csr) (certificate signing request) for a new key generated on the host. The reply's CA bundle is kept as
  `ca.pem`. The new certificate and key land in a versioned, fsynced directory behind one atomic `current` link, and the previous version is kept.
  `ca_file` is never overwritten, a renewal that names a different identity is refused, `rotate_url` is required with `grpc_addr`, and a seed
  that is unloadable as a pair is repaired from `identity_seed_dir`
  ([`rotate.go:31-44,174-187`](../internal/ebpf/rotate.go), [`identitystore.go:32,217-219`](../internal/crypto/identitystore.go),
  [`config.go:419-426`](../internal/ebpf/config.go)). [Configuration](configuration.md#ebpf-host-agent) holds the `ROTATE_URL` and `IDENTITY_SEED_DIR` rows, and [Tenant binding](ebpf-agent.md#tenant-binding-and-the-path-to-the-control-plane) holds the swap; this page adds the previous-version retention and the
  `ca_file` rule. The certificate's expiry is exported as
  `probectl_ebpf_control_plane_cert_not_after_unix_seconds` (0 without a channel). The chart's opt-in [alert](glossary.md#alert) pack
  (`metrics.prometheusRule.enabled`) fires `ProbectlEBPFChannelCertExpiring` when less than 6 hours remain for 10 minutes
  ([`prometheusrule.yaml:23-32`](../deploy/helm/probectl-agent/templates/prometheusrule.yaml),
  [`values.yaml:376-377`](../deploy/helm/probectl-agent/values.yaml)). After expiry a new mTLS handshake may fail; an existing connection
  can continue until it reconnects. A start without a working channel cannot record its posture, so consented capture is refused.
  Running `headers` or `full` capture detaches after three failed floor checks; metadata or length capture may continue.
  A live full-mode source cannot safely fall back to metadata while its kernel plaintext window is active. **Limitation:** a node that joins after the registration
  Secret's certificate has expired has nothing valid to seed from. Re-register (`POST /v1/collectors/register`) and update the Secret
  ([`values.yaml:171-177`](../deploy/helm/probectl-agent/values.yaml)).
- **Uninstalling leaves the node identity behind.** `helm uninstall` (or removing the [systemd](glossary.md#systemd) unit) does not delete the node identity
  directory. For the chart that is `<stateHostPath>/<namespace>/<chart fullname>` on every node, where the chart fullname is
  `<release>-probectl-agent` ([`daemonset.yaml:453`](../deploy/helm/probectl-agent/templates/daemonset.yaml),
  [`_helpers.tpl:5-7`](../deploy/helm/probectl-agent/templates/_helpers.tpl)). For release `p` in namespace `probectl`, `helm template` renders
  `/var/lib/probectl-ebpf-agent/probectl/p-probectl-agent`. For the systemd unit in `deploy/agent` it is the unit's state directory,
  `/var/lib/probectl-ebpf-agent/identity` ([`probectl-ebpf-agent.service:61-63`](../deploy/agent/probectl-ebpf-agent.service),
  [`probectl-ebpf-agent.example.yml:62-64`](../deploy/agent/probectl-ebpf-agent.example.yml)). It holds the collector's private key and its last
  certificate, which stays usable until it expires (the leaf lifetime is 24 hours, per the chart's own comments,
  [`values.yaml:171-172`](../deploy/helm/probectl-agent/values.yaml)). To decommission, revoke the collector first
  (`POST /v1/agents/{id}/revoke`, [`v1.go:63`](../internal/control/v1.go)). The control plane refuses the revoked identity's next call within one
  refresh interval, and an operator push is immediate ([`peer.go:73-86`](../internal/agenttransport/peer.go)). Then delete the directory on each node. There is no cleanup hook: a
  [Helm](glossary.md#helm) hook runs one Job, not one per node *(unverified: no repository file states this Helm behaviour)*.
- **Posture.** At start and on every policy tick the agent reports its capture posture (`ReportL7Posture`): enabled, consent tenant, scope,
  local and effective mode, the floor it applied, whether capture is attached, and a state from the closed set `off`, `refused_consent`,
  `refused_floor`, `attach_failed`, `capturing`, `replaying` ([`l7floor.go:198-213`](../internal/ebpf/l7floor.go),
  [`l7policy.go:189-193`](../internal/agenttransport/l7policy.go)). The control plane validates every field as untrusted input, stores the
  posture on the agent's registry row, and the agent detail view shows it ([`AdminPage.tsx:194-196`](../web/src/routes/admin/AdminPage.tsx)). It appends
  `agent.l7_capture.posture` to the tenant's hash-chained audit stream when an agent first reports consented capture and whenever its consent,
  scope, mode, floor or state changes ([`l7policy.go:258-268`](../internal/agenttransport/l7policy.go)). A consent tenant naming another tenant
  is never stored, only the fact of the mismatch ([`l7policy.go:206-215`](../internal/agenttransport/l7policy.go)). The control plane
  rate-limits posture reports per agent ([`l7policy.go:117-126`](../internal/agenttransport/l7policy.go)).
  A start that is refused only because there is no channel (`refused_channel`) is agent-local and never stored
  ([`l7floor.go:41-45`](../internal/ebpf/l7floor.go)).
- **Ingest strip (second layer).** Whatever an agent sent, the control plane strips every L7 record at ingest, before any consumer projects or
  persists it, down to the tenant's floor with the same function the agent uses (`internal/l7redact`)
  ([`l7ingeststrip.go:26-37,270-296`](../internal/control/l7ingeststrip.go)). Query strings go always. Under `metadata` (and the regulated
  profile), identifier route segments, non-token methods and statuses, SQL statement text and unknown protocols' free text go too, and so does
  any field the schema does not know ([`l7redact.go:270-350`](../internal/l7redact/l7redact.go), [`l7ingeststrip.go:452-473`](../internal/control/l7ingeststrip.go)).
  Under a `length` floor the door drops the tenant's L7 calls whole: no method, route or status persists (counted as `call_dropped`,
  [`l7ingeststrip.go:273-281`](../internal/control/l7ingeststrip.go)). The strip also validates the other fields a consumer persists.
  Protocols, transports, directions and [TCP](glossary.md#tcp-and-udp) (Transmission Control Protocol) states are clamped to their vocabulary (`other` otherwise), and workload, process, container, host
  and address fields must have an identifier's shape (at most 253 bytes of letters, digits, space and `. _ : / @ + - ( ) [ ] # ~ ,`) or
  become `_invalid` ([`l7redact.go:140-186`](../internal/l7redact/l7redact.go), [`l7ingeststrip.go:393-425`](../internal/control/l7ingeststrip.go)).
  An edge's `l7_protocol` is clamped the same way, because it lands in the eBPF store and the topology graph
  ([`l7ingeststrip.go:396-398`](../internal/control/l7ingeststrip.go)).
  An identifier-shaped value cannot be content-checked: this bounds shape, not meaning. The clamp fails closed at a cost: distinct workloads
  whose names carry other bytes (`=`, `%`, `!`, non-ASCII) all become `_invalid` and so share one label. On the pooled bus lane, the strip reads
  a tenant's floor only after the record's (tenant, agent) pair verifies against the registry (a namespaced lane names its tenant). Anything
  unverified is stripped to `metadata` without a lookup ([`l7ingeststrip.go:196-220`](../internal/control/l7ingeststrip.go)). The floor cache
  is bounded to 4096 tenants with a 30-second lifetime, and a failed read is retried after 5 seconds and strips to `metadata` meanwhile
  ([`l7ingeststrip.go:54-58,111-112,165-193`](../internal/control/l7ingeststrip.go)). The counter
  `probectl_ebpf_l7_ingest_stripped_total{field}` counts each strip ([`l7ingeststrip.go:40`](../internal/control/l7ingeststrip.go)).

**What templating turns into `{id}`.** One shared function, `l7redact.TemplateRoute`, cuts the query string, fragment and `;matrix`
parameters, and replaces an identifier-bearing path segment with `{id}` ([`route.go:19-60`](../internal/l7redact/route.go)). It templates:

- numbers, and UUIDs (universally unique identifiers);
- any token that mixes letters and digits (`user123`, `acct42`, `ABCD123`, contract numbers such as `W56HZV-23-C-0123`), except a short list of
  protocol and product names (`oauth2`, `ec2`, `s3`, `k8s`, `http2`, `md5`, `sha256`, `x509`, `ipv6`, and more) and API versions (`v1`, `v2beta1`)
  ([`route.go:159-220`](../internal/l7redact/route.go));
- digit-free hex of 12 or more characters, base64-like case churn (`MzEyMw`), tokens of 32 or more characters, and long runs of consonants;
- anything percent-encoded or containing `@ = + ~`;
- segments starting like a credential (`sk-`, `ghp_`, `xoxb-`, `glpat-`, `AKIA`, `AIza`, `eyJ`, and more)
  ([`route.go:222-226`](../internal/l7redact/route.go)).

A route is also cut at 32 segments or 512 bytes ([`route.go:10-18`](../internal/l7redact/route.go)). Under `metadata` an HTTP status is three
digits and a gRPC status one or two; anything else becomes `_OTHER` ([`l7redact.go:397-423`](../internal/l7redact/l7redact.go)). The table-driven
tests are in [`l7redact_test.go`](../internal/l7redact/l7redact_test.go).

**DNS question names.** Under `metadata` the agent templates a DNS name left of its registered domain with the same rules
(`48213.patients.example.com` becomes `{id}.patients.example.com`). Under the regulated profile only the registered domain (the eTLD+1: one label plus the public suffix,
`example.com`) is kept ([`dns.go:22-115`](../internal/l7redact/dns.go)). The registered domain comes from the **ICANN section** (Internet Corporation for Assigned Names and Numbers) of the
public-suffix list compiled into `golang.org/x/net/publicsuffix`: offline, nothing fetched. The list's private section is deliberately not used,
because there a cloud customer's label counts as "registered". So `bucket-patient-48213.s3.amazonaws.com` becomes `{id}.s3.amazonaws.com`
(`amazonaws.com` under regulated) and `patient-48213.github.io` becomes `{id}.github.io`. In a top-level domain the ICANN list does not know
(`.internal`, `.corp`, `.local`, `.lan`) the second-level label is judged too: `w56hzv-23-c-0123.internal` becomes `{id}.internal` on both
profiles. An identifier-shaped label that is itself the ICANN registered label is kept on the default profile (`48213.com`,
`patient48213.net`) and templated under the regulated profile (`{id}.com`, `{id}.net`). Under the audited `headers` opt-in
(never available under regulated) DNS question names are kept raw, as they always were. Every example above is a row in
[`dns_test.go:19-45`](../internal/l7redact/dns_test.go). Both the agent and the ingest strip apply the rule. The
network detection and response ([NDR](glossary.md#ndr)) detectors quote only the stored form of a name ([`ndr.go:63,166`](../internal/threat/ndr.go)).

The DGA (domain generation algorithm) and tunnelling detectors keep their signal from features the agent computes from the raw name while it
is only in agent memory: the first label's entropy and length, the name's length, and two 8-byte keyed tokens. The key is random per agent
process and stays in the agent's memory, so the tokens say whether two names or two subdomains are the same and nothing else
([`l7dns.go:33-93`](../internal/ebpf/l7dns.go), [`ebpf.proto:105-122`](../proto/probectl/ebpf/v1/ebpf.proto)). A record from a producer that sends
no features is scored on the stored form. With no floor received, the agent keeps only the registered domain, the strictest rule
([`l7dns.go:95-101`](../internal/ebpf/l7dns.go)). The word-shaped gap applies here too: `alice.users.corp.internal` keeps `alice`.

**What `metadata` cannot see.** Live TLS capture and fixture replay are currently reduced to length-only, so neither can see a route.
The standalone route minimizer still has a word-shaped identifier gap for any other trusted source of parsed calls: `/users/alice` may
retain `alice` because templating works on shape. Applications should template such paths
([`route.go:28-31`](../internal/l7redact/route.go), [`l7redact_test.go`](../internal/l7redact/l7redact_test.go)).

**Upgrading.** The floor, the channel and DNS minimization act from the release that carries them. During a rolling upgrade the control plane
accepts agents inside the N/N-1 minor-version skew window (`PROBECTL_AGENT_SKEW_WINDOW`, in [Configuration](configuration.md#agent-transport)).
Its ingest strip applies the tenant's floor to every L7 record whatever the agent sent ([`l7ingeststrip.go:282-293`](../internal/control/l7ingeststrip.go)).

- **The chart fails closed on upgrade.** A `helm upgrade` of a release that has `l7Capture.enabled` but no `controlPlane` (address, identity
  Secret and `controlPlane.apiURL`) refuses to render. Because the render fails, the release changes nothing, so the whole agent
  [DaemonSet](glossary.md#daemonset), flow plane included, stays on its old version ([`configmap.yaml:25-33,73-75`](../deploy/helm/probectl-agent/templates/configmap.yaml)).
  Before upgrading, register the eBPF collector with a [CSR](glossary.md#csr) (certificate signing request; `POST /v1/collectors/register`, `plane=ebpf`), create the identity Secret, and
  set `controlPlane.grpcAddr`, `controlPlane.apiURL` and `controlPlane.identity.existingSecret`, or disable `l7Capture` for the upgrade.
- **DGA and tunnelling are blind for a producer that sends no features.** A producer that sends no `dns_features` publishes raw DNS names without
  the in-agent features. The ingest strip templates those names, so the detectors score them on the stored form, whose random first label is
  now `{id}`. Their DGA bursts and tunnelling go undetected until that producer sends features. The detectors quote only the stored name
  ([`l7ingeststrip.go:282-293`](../internal/control/l7ingeststrip.go), [`ndr.go:63-65,166`](../internal/threat/ndr.go)).

## Worked example: one workload on a Kubernetes node

This example turns on L7 capture for one NGINX web server, scoped by executable, on a Kubernetes node. It uses one tenant
throughout: `00000000-0000-0000-0000-000000000001`, the example tenant in
[`probectl-ebpf-agent.example.yml`](../deploy/agent/probectl-ebpf-agent.example.yml), with the collector id
`e1b3987a-3dbf-4458-8726-9db9224c7af6` from the same file and a control plane at `control.example.com`. The Helm chart is the shipped way to run
L7 capture: the packaging systemd unit does not cover L7 TLS capture
([`probectl-ebpf-agent.service:25-26`](../deploy/packaging/systemd/probectl-ebpf-agent.service)). The repository has two unit files, the packaging
unit in `deploy/packaging/systemd` and the one in `deploy/agent`; this page cites the packaging unit for the L7 statement and the `deploy/agent` unit for the
identity directory.

The output below was recorded at commit `a6277db` on macOS (arm64). Helm rendered the chart, and the agent binary ran with the recorded flow
fixture, because a live uprobe needs Linux and `-tags ebpf`. Each command is one you can repeat.

### Step 1: register the collector

Register an eBPF collector for the tenant with `POST /v1/collectors/register`, `plane=ebpf`, and a CSR you generate on the host. The reply
gives the certificate. Store `cert.pem`, `key.pem` and `server-ca.pem` in a Secret named `probectl-ebpf-identity`.
[Tenant binding](ebpf-agent.md#tenant-binding-and-the-path-to-the-control-plane) covers the registration and the `agentID` it prints. This
step needs a running control plane, so no output is shown here.

### Step 2: write the values and render the agent's config

```yaml
tenantID: "00000000-0000-0000-0000-000000000001"
agentID: "e1b3987a-3dbf-4458-8726-9db9224c7af6"
bus:
  mode: kafka
  brokers: ["kafka.probectl.svc:9093"]
  tls:
    existingSecret: bus-ca
controlPlane:
  grpcAddr: control.example.com:9443
  apiURL: https://control.example.com:8080
  identity:
    existingSecret: probectl-ebpf-identity
l7Capture:
  enabled: true
  consentTenant: "00000000-0000-0000-0000-000000000001"
  scope:
    - exe:/usr/sbin/nginx
  redaction: metadata
```

Render the config the pod will read:

```sh
helm template probectl-ebpf deploy/helm/probectl-agent -n probectl -f values.yaml \
  --set image.allowTagOnly=true \
  --set admission.imageIntegrity.enabled=false \
  --set admission.imageIntegrity.acceptedRisk=lab-render-only \
  --show-only templates/configmap.yaml
```

The three `--set` flags are for a lab render only. `image.allowTagOnly=true` lets the chart accept an image tag with no pinned digest.
`admission.imageIntegrity.enabled=false` skips the image-integrity admission policy, which a render with no cluster cannot satisfy.
`admission.imageIntegrity.acceptedRisk` is the written acknowledgment the chart requires when you take that exception
([`values.yaml:9-11,36-46`](../deploy/helm/probectl-agent/values.yaml)). Do not copy them into a production values file.

The part that matters (comments removed):

```yaml
tenant_id: "00000000-0000-0000-0000-000000000001"
agent_id: "e1b3987a-3dbf-4458-8726-9db9224c7af6"
control_plane:
  grpc_addr: "control.example.com:9443"
  cert_file: /var/lib/probectl-ebpf-agent/identity/cert.pem
  key_file: /var/lib/probectl-ebpf-agent/identity/key.pem
  ca_file: /etc/probectl/identity-seed/server-ca.pem
  identity_seed_dir: /etc/probectl/identity-seed
  rotate_url: "https://control.example.com:8080"
l7_capture_enabled: true
l7_capture_consent_tenant: "00000000-0000-0000-0000-000000000001"
l7_capture_scope:
  - exe:/usr/sbin/nginx
l7_capture_host_root: "/host"
l7_capture_redaction: "metadata"
l7_capture_kernel_window: 0
```

Each key is one of the gates above, and the chart supplies the channel keys. Two other renders refuse, which is the chart enforcing the gates
before any pod exists:

```text
Error: execution error at (probectl-agent/templates/daemonset.yaml:55:28): l7Capture.enabled requires controlPlane.grpcAddr and controlPlane.identity.existingSecret (D-43): ...
Error: execution error at (probectl-agent/templates/daemonset.yaml:55:28): l7Capture.scope is required when l7Capture.enabled=true; host-wide TLS plaintext capture is not expressible
```

The first came from removing `controlPlane.grpcAddr`, the second from setting `l7Capture.scope=[]`. With `l7Capture.enabled` true, the
DaemonSet renders `hostPID: true` and adds `SYS_PTRACE` beside `BPF` and `PERFMON`; with it false the pod has neither
([`daemonset.yaml:84,241-243`](../deploy/helm/probectl-agent/templates/daemonset.yaml)). It never sets `hostNetwork` or `hostIPC`.

### Step 3: see each gate refuse

Run the agent binary with the same keys. These runs use the plain binary and the flow fixture, so there is no channel. The first config is
a snippet that sets only the four `l7_capture_*` keys, as earlier docs showed it.

| Config | What the agent does |
|---|---|
| The four `l7_capture_*` keys alone | `probectl-ebpf-agent: parse ebpf config: ebpf config: apiVersion is required (want "probectl.io/ebpf-agent/v1"; schema_version: 1 is accepted as a compatibility alias)` |
| Enabled, no consent tenant | `probectl-ebpf-agent: ebpf: l7_capture_enabled requires l7_capture_consent_tenant (the EXPLICIT per-tenant consent)` |
| Enabled, consent, no scope | `probectl-ebpf-agent: ebpf: l7_capture_enabled requires l7_capture_scope — name the opted-in workloads (pid:<n>\|exe:/path\|cgroup:/path); host-wide capture is not expressible` |
| Consent names `…0002`, agent's tenant is `…0001` | `"level":"INFO","msg":"ebpf L7 TLS capture off","reason":"l7_capture_consent_tenant \"00000000-0000-0000-0000-000000000002\" does not match this agent's tenant \"00000000-0000-0000-0000-000000000001\" — capture stays off"`, then `ebpf agent starting … "l7":false` and flows keep emitting |
| All three, no `control_plane` | `"level":"ERROR","msg":"ebpf L7 capture REFUSED: consented live capture requires the control-plane channel — set control_plane.grpc_addr, cert_file, key_file and ca_file so the tenant's redaction floor applies and the capture posture reaches the tenant's audit chain"`, then `"l7":false` |

A config file must carry `apiVersion` and a `tenant_id`, which that snippet omitted. The first row is the real result of running it.

### Step 4: see the floor clamp a looser mode

The recorded L7 fixture ([`testdata/l7.json`](../internal/ebpf/testdata/l7.json)) is not live capture, so it needs no consent, but it still
crosses the redaction boundary. Set `l7_capture_redaction: headers` with no channel and the agent logs:

```text
"level":"WARN","msg":"ebpf L7 capture: no redaction floor received from the control plane — applying metadata","local_redaction":"headers","applied":"metadata","reason":"no L7 redaction floor received"
```

and then `ebpf L7 fixture replay reduced to length-only`, followed by `ebpf agent starting … "l7":true` and no parsed L7 calls. With
`l7_capture_redaction: metadata` the floor-clamp WARN is absent, but replay still reduces to `length`. The route minimizer's standalone
table-driven cases are at
[`l7redact_test.go:141-154`](../internal/l7redact/l7redact_test.go): under `metadata`, `POST /contracts/W56HZV-23-C-0123/drawings?sig=abc`
becomes route `/contracts/{id}/drawings`; under `headers` the literal segment `/patients/48213` survives, and the query string is gone in both.

### Step 5: raise the floor and watch the posture

A tenant admin raises or lowers the floor with the CLI. After raising it, wait half a minute and then restart the agents. The control plane keeps a tenant's floor in memory for 30 seconds, and a running agent never takes a looser one. This command prints the usage the binary reports:

```sh
probectl ebpf set-l7-policy -h
```

```text
usage: PUT /v1/ebpf/l7-capture-policy [--query k=v] [--body JSON | --body-file <0600-file|->]
set the tenant's L7 capture redaction floor: metadata (default), length, or the audited opt-ins headers/full (refused under regulated); body {"redaction":"headers"}
```

On a live Linux node you should then see, in the agent's `/metrics`, `probectl_ebpf_l7_capture_requested` 1 and
`probectl_ebpf_l7_capture_active` 1 once the uprobes attach. For requested `metadata` or `headers`, also expect
`probectl_ebpf_l7_payload_suppressed` 1 and `effective_mode: length` in the tenant's `agent.l7_capture.posture` audit entry *(from the
code, [`main.go:154-172`](../cmd/probectl-ebpf-agent/main.go) and [`l7policy.go:258-268`](../internal/agenttransport/l7policy.go); not run
here, because a live attach needs a Linux host and a control plane)*. `requested` 1 with `active` 0 is the alert condition: capture was asked
for and did not attach ([`main.go:149-153`](../cmd/probectl-ebpf-agent/main.go)).

## TLS library uprobe coverage

A uprobe attaches to a library's file, so the agent can only capture from a TLS library it can find, open and resolve a symbol in. This
section is what attaches, where the agent looks, and why a Debian library still works.

| TLS stack | Symbols | Coverage |
|---|---|---|
| OpenSSL | `SSL_write` and `SSL_read` (read captured at return) | Attaches where the library is a regular file, with no need for the execute bit (the file-mode flag that lets a program run; [details](#the-execute-bit-and-the-tracefs-attach)). Discovery looks for `libssl.so.3`, then `libssl.so.1.1`. |
| BoringSSL | the same `SSL_*` [API](glossary.md#api) (application programming interface) | Attaches where the library is found and exports those symbols; no live capture when the symbols are stripped or the library is linked in statically. |
| GnuTLS | `gnutls_record_send` and `gnutls_record_recv` | Attaches the same way. Discovery looks for `libgnutls.so.30`, then `libgnutls.so.28`. |
| Go `crypto/tls` | none (pure Go; a return probe is unsafe on Go) | post-GA / out of scope for GA. |
| Stripped or static, no symbols | none | No live L7 capture; network-layer (L3) and L4 capture only. |

Evidence: library names and symbols ([`libssl.go:39-45`](../internal/ebpf/libssl.go), [`libssl.go:204-232`](../internal/ebpf/libssl.go)); symbol
lookup in the dynamic and then the static table, with a refusal for an undefined or indirect symbol
([`uprobe_offset.go:78-94,45-58`](../internal/ebpf/uprobe_offset.go)); BoringSSL sharing the `SSL_*` API
([`sslsniff.bpf.c:5-7`](../internal/ebpf/bpf/sslsniff.bpf.c)); Go's `crypto/tls` not using libssl and needing a separate strategy
([`source_live_l7_linux.go:58-59`](../internal/ebpf/source_live_l7_linux.go), [eBPF design](adr/ebpf-design.md)). The
repository has no BoringSSL fixture, so the BoringSSL row rests on the shared API, not on a recorded attach *(unverified)*.

**Go's `crypto/tls`.** The L7 capture uprobes attach to the system TLS libraries (OpenSSL-compatible and GnuTLS), so a Go
process's L7 plaintext is not captured; [Capture limits](ebpf-agent.md#capture-limits) states why and its scope. L4 flow and the service map still see Go processes; only their L7 plaintext is out of scope. Do not count Go
`crypto/tls` plaintext as delivered L7 coverage. Stripped or statically linked binaries without resolvable symbols have no live L7 capture.

### Where the agent looks for those libraries (`l7_capture_host_root`)

A uprobe attaches to an inode (the filesystem's record of one file), so the agent has to open the library file its target uses. Discovery walks the `ldconfig` cache, then the
per-architecture and per-distribution candidate paths (`/usr/lib/<arch>-linux-gnu`, `/lib/<arch>-linux-gnu`, `/usr/lib64`, `/usr/lib`, `/lib64`,
`/lib`), all inside the agent's own mount namespace ([`libssl.go:14-30,64-81,128-170`](../internal/ebpf/libssl.go),
[`libssl_ebpf.go:16-18`](../internal/ebpf/libssl_ebpf.go)). That works for a host-installed agent and fails for the
[DaemonSet](glossary.md#daemonset), whose image is distroless: it carries no libssl and no `ldconfig`, so discovery found nothing and
consented capture came up with `l7:false` on every node. `l7_capture_host_root` names an in-pod mount point for the node's library
tree, and every candidate path is resolved under it ([`libssl.go:54-62`](../internal/ebpf/libssl.go)):

| Deployment | `l7_capture_host_root` | Attaches to |
|---|---|---|
| DaemonSet (chart default) | `/host` | the node's `libssl` and `libgnutls`, mounted read-only |
| Host-installed binary | empty | the agent's own namespace, the host itself |

The chart mounts `l7Capture.hostLibraryPaths` read-only under that root, and only when `l7Capture.enabled`, so an agent without capture
consent gets no view of the node filesystem ([`daemonset.yaml:328-343`](../deploy/helm/probectl-agent/templates/daemonset.yaml),
[`values.yaml:223-234`](../deploy/helm/probectl-agent/values.yaml)). The default list is `/usr/lib` and `/lib`. Trim it on a node that lacks one of
those directories: each is mounted `type: Directory`, so a missing path leaves the pod unscheduled rather than attaching to nothing
([`daemonset.yaml:406-427`](../deploy/helm/probectl-agent/templates/daemonset.yaml)). `PROBECTL_EBPF_LIBSSL` overrides OpenSSL discovery and is
taken literally, host-root prefix included, so under a host root name the path as the pod sees it (`/host/...`)
([`libssl.go:192-205`](../internal/ebpf/libssl.go)). It has no GnuTLS counterpart ([`libssl.go:194-199`](../internal/ebpf/libssl.go)). A failed
resolution is a WARN plus the `probectl_ebpf_l7_attach_failures_total` counter, never a silent gap
([`runtime.go:440-448`](../internal/ebpf/runtime.go), [`main.go:195-197`](../cmd/probectl-ebpf-agent/main.go)).

### The execute bit and the tracefs attach

The loader function `link.OpenExecutable` in `cilium/ebpf` refuses a target with no execute bit. The code's own comments state that Debian and
Ubuntu package shared libraries `0644` and that Red Hat Enterprise Linux (RHEL) family systems ship `0755`, so that loader alone could not
attach to a Debian-packaged `libssl.so.3` ([`uprobe_offset.go:20-30`](../internal/ebpf/uprobe_offset.go),
[`uprobe_tracefs_linux.go:35-40`](../internal/ebpf/uprobe_tracefs_linux.go)) *(the distribution file modes are the code comments' claim; no
repository fixture shows them)*. The agent therefore has a second attach path, through tracefs (the kernel's file interface for tracing, mounted under `/sys/kernel`), which needs only a regular file
([`source_live_l7_linux.go:190-243`](../internal/ebpf/source_live_l7_linux.go)):

1. Discovery accepts any regular file, not only an executable one ([`libssl_probe_linux.go:27-44`](../internal/ebpf/libssl_probe_linux.go)).
2. The attach tries `cilium/ebpf` first. If it fails, it falls back to a tracefs uprobe, and if both fail it reports both errors
   ([`source_live_l7_linux.go:204-232`](../internal/ebpf/source_live_l7_linux.go)).
3. The code comment says the performance-monitoring-unit (PMU) uprobe path of `cilium/ebpf` refuses `CAP_BPF` plus `CAP_PERFMON` and demands
   `CAP_SYS_ADMIN`, and that the tracefs path attached to a `0644` Debian libssl under `CAP_PERFMON` alone
   ([`source_live_l7_linux.go:190-203`](../internal/ebpf/source_live_l7_linux.go),
   [`uprobe_tracefs_linux.go:28-40`](../internal/ebpf/uprobe_tracefs_linux.go)). The record of that measurement is not in this repository.
   The cluster test below attaches this way with the chart's capabilities.

The tracefs attach registers the probe by writing the node's `uprobe_events` file, so the chart mounts the node's tracefs writable, only when
`l7Capture.enabled` ([`daemonset.yaml:316-327,405-413`](../deploy/helm/probectl-agent/templates/daemonset.yaml)). A probe registered this way
is a kernel-global event that outlives the process, so the agent removes it on close
([`source_live_l7_linux.go`](../internal/ebpf/source_live_l7_linux.go)). The tracefs fallback opens one perf event per CPU online at attachment time, including sparse CPU IDs. If any CPU refuses the attach, the agent closes the partial set and reports an attach failure instead of silently monitoring only part of the host ([`uprobe_tracefs_linux.go`](../internal/ebpf/uprobe_tracefs_linux.go)). CPU hotplug after attachment requires an agent restart to refresh that set; dynamic hotplug remains a visibility limitation.

**On a node with several CPUs** the agent sets its program once and then switches on every CPU. The kernel keeps one list of programs for the whole
probe, and refuses a program that is already in it ([`uprobe_tracefs_attach_linux.go`](../internal/ebpf/uprobe_tracefs_attach_linux.go)). The
releases v0.7.10 to v0.7.12 set it again for each CPU, so with the chart's privileges capture ended in `attach_failed` on every node with more than one
CPU, and nothing was read. Two tests hold this now. `TestLiveTracefsProbeRunsOnEveryCPU` attaches a harmless counter this way on Linux 5.15 and 6.6
and calls it from every CPU, and `TestLiveScopedCaptureWithTheChartsPrivileges` reads the TLS calls of a program in scope, and none of one outside,
with the three capabilities of the chart. The cluster test (`make e2e-kubernetes`) runs the shipped chart on a cluster: it sees the calls of the one
container that the [tenant](glossary.md#tenant) named, none of its busier neighbor, and none without consent.

The repository no longer supports treating L7 as unavailable on
Debian-family nodes. The `probectl_ebpf_l7_capture_active` gauge shows whether a given node attached. L4 flow and the service map are unaffected either way. An uprobe that does not attach loses the `encrypted_unknown` records
the uprobe would have produced ([`l7chunk.go:68-69`](../internal/ebpf/l7chunk.go)).

A container that carries its own libssl in its image is a different inode. The agent therefore also probes the TLS library mapped by each
scoped process, read from `/proc/<pid>/maps`, keyed by device and inode, so one image shared by forty replicas is one probe. A library that
cannot be attached is recorded and not retried every ten seconds
([`source_live_l7_linux.go:245-277`](../internal/ebpf/source_live_l7_linux.go), [`tlsmaps_linux.go:54-135`](../internal/ebpf/tlsmaps_linux.go)).
Name such a workload with a `cgroup:` or `pid:` scope entry; an `exe:` entry works only with `CAP_SYS_PTRACE`, as above. The chart mounts the
node's cgroup tree read-only at `<host_root>/sys/fs/cgroup` and the agent resolves a `cgroup:` entry by reading that directory's inode
([`daemonset.yaml:329-336`](../deploy/helm/probectl-agent/templates/daemonset.yaml), [`l7scope.go:178-191`](../internal/ebpf/l7scope.go)), so
in the DaemonSet a `cgroup:` entry names the path under that mount, such as `cgroup:/host/sys/fs/cgroup/kubepods.slice/…/cri-containerd-<id>.scope`.
The cluster test uses one.

## Failure modes

| You see | Cause | What to do |
|---|---|---|
| The agent exits at start naming `l7_capture_consent_tenant` or `l7_capture_scope` | `l7_capture_enabled` is true and one of the other two gates is missing ([`config.go:468-473`](../internal/ebpf/config.go)). | Add the missing statement. |
| `ebpf L7 TLS capture off` with a tenant mismatch; posture `refused_consent` | The consent tenant is not this agent's tenant ([`l7policy.go:358-361`](../internal/ebpf/l7policy.go)). | Set `l7_capture_consent_tenant` to the agent's `tenant_id`. |
| `ebpf L7 capture REFUSED: consented live capture requires the control-plane channel`; `probectl_ebpf_l7_capture_channel_refused` 1 | No `control_plane` block, an identity that does not load, a certificate naming another tenant or agent, or a control plane that could not record the posture ([`runtime.go:284-300,406-410,429-437`](../internal/ebpf/runtime.go)). | Fix the channel. A deferred start retries on the next policy check. |
| `ebpf L7 capture REFUSED by the tenant's redaction floor`; posture `refused_floor`; `probectl_ebpf_l7_capture_floor_refused` 1 | The local `l7_capture_redaction` is looser than the tenant's floor, or the floor tightened while the agent ran ([`l7floor.go:183-186,289-298`](../internal/ebpf/l7floor.go)). | Set the local mode to the floor or stricter, or have a tenant admin opt the tenant into the looser mode. |
| `ebpf L7 TLS capture NOT attached` with `set BPF on CPU 1: file exists`; posture `attach_failed` | An agent from v0.7.10 to v0.7.12 on a node with more than one CPU, under `CAP_BPF` and `CAP_PERFMON`. | Upgrade the agent ([what then changes](upgrade-notes.md#0713-consented-tls-capture-starts-on-nodes-with-several-cpus)). Until then capture stays off; flow capture and the service map go on. |
| `ebpf L7 TLS capture NOT attached`; posture `attach_failed`; `probectl_ebpf_l7_attach_failures_total` rises | No TLS library was found or attachable, or the symbols did not resolve ([`runtime.go:440-448`](../internal/ebpf/runtime.go)). | See [TLS library uprobe coverage](#tls-library-uprobe-coverage). |
| `requested` 1 and `active` 0 | Capture was asked for and is not running, for any reason above ([`main.go:149-153`](../cmd/probectl-ebpf-agent/main.go)). | Read the agent log and the posture state. |
| `ebpf L7 TLS capture NOT attached` with `process numbers mean something else here than in the kernel`; posture `attach_failed` | The scope holds a `pid:` or `exe:` entry, and the node is a container itself (`kind`, `k3d`) or the agent does not share the host's PID namespace ([`l7scope.go`](../internal/ebpf/l7scope.go)). | Name the container's cgroup with `cgroup:`. |
| The agent refuses L7 for an `exe:` scope entry | The agent lacks `CAP_SYS_PTRACE` ([`l7scope.go:88-99`](../internal/ebpf/l7scope.go)). | Use `pid:` or `cgroup:`, or run on the consented Helm path. |
| `probectl_ebpf_l7_payload_suppressed` 1; no live parsed L7 calls | Requested `metadata` or `headers` runs at effective `length` while connection-start and message framing cannot be proven. | Use L4 flow and TLS handshake signals. Explicit `full` remains available only where consent, scope and tenant floor permit it; it collects bodies. |
| A `helm upgrade` refuses to render | `l7Capture.enabled` without the channel values ([`configmap.yaml:73-75`](../deploy/helm/probectl-agent/templates/configmap.yaml)). | Add `controlPlane.*` or disable `l7Capture` for the upgrade. |
