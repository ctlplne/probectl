# eBPF L7 capture: TLS plaintext, consent and redaction

## L7 visibility — application calls, including over TLS

Beyond raw connections, the agent can parse **application-protocol calls** —
HTTP/1.1, HTTP/2, gRPC, DNS, Kafka, PostgreSQL, and MySQL — and roll **per-call
method / resource / status / latency** onto each service edge. (**L7** is layer 7 of the network
stack, the application layer: not "host A talked to host B" but *what they said*
— the HTTP request, the DNS query, the Kafka produce.) Each call is emitted as an `L7Call`
plus an `l7_*` rollup on the `ServiceEdge`. Parsing is pure Go and kernel-
independent (`internal/ebpf/l7`), driven by the live capture layer in production
and by an L7 fixture (`PROBECTL_EBPF_L7_FIXTURE_PATH`) in CI and demos.

**Beta scope: L7 is preview.** Live capture is limited to consented TLS-library
uprobes, with `metadata` redaction by default. Live socket-level cleartext
capture is not shipped. Protocol parser fixtures can exercise cleartext messages;
that does not prove a live capture path. Complete L7 5-tuple correlation and full
HTTP/1 message coverage are outside beta scope and remain unverified. L3/L4 capture and its
connection tuples are separate.

**TLS traffic:** the **TLS plaintext** — the readable bytes that exist inside
  the application just before encryption and just after decryption — is captured
  via **uprobes** (user-space probes: breakpoint-like hooks placed on a named
  function in an ordinary program or library) on supported TLS library read/write
  functions (`SSL_write` / `SSL_read` for OpenSSL-compatible stacks and
  `gnutls_record_send` / `gnutls_record_recv` for GnuTLS). This reads the letter
  over the writer's shoulder before it's sealed, and over the reader's after it's
  opened — it never steams open the envelope in transit, so there is **no CA** (no
  certificate authority to forge the server's identity with) and **no
  man-in-the-middle** (no interception point inserted into the network path). Read
  calls are captured at the *return* uprobe, because the destination buffer is
  only filled when the call returns.

The OTel mapping (`internal/otel.L7CallAttributes`) emits `http.*` / `rpc.*` /
`dns.*` / `messaging.*` / `db.*` attributes per protocol. SQL query text is
normalized before emission: string literals, quoted identifiers, and numeric
literals become `?`, so the default L7 path carries operation shape (`SELECT`,
`INSERT`, table/query skeleton, status, latency) rather than raw customer data.
Calls are attributed to the connection's **client→server** edge regardless of
which direction completed them.

TLS posture is a separate privacy-minimized projection. `L7Call` can carry
version, cipher, server name, peer-certificate DER, verification state, capture
source, timestamp, confidence, and an explicit visibility state. The posture
consumer copies only those handshake/certificate fields—never method, resource,
header, or body—and validates the complete tenant-bound batch before mutating
the inventory. Live uprobes that only prove encrypted plaintext visibility emit
`encrypted_unknown`; sidecars emit `sidecar_unknown`; neither is guessed into a
certificate conclusion. See [TLS observability](tls-observability.md) and the
[derived-only raw-history decision](adr/ebpf-raw-history.md).

### Kubernetes identity without API custody

The default Kubernetes chart deliberately sets
`automountServiceAccountToken: false`; the eBPF agent does **not** watch the
Kubernetes API by default and does not need cluster-reader credentials to build a
service map. Instead, the proc enricher reads `/proc/<pid>/cgroup` and extracts:

- the CRI container id (`docker-`, `cri-containerd-`, `crio-`, `libpod-` shapes);
- the Kubernetes pod UID from common `kubepods...pod<uid>...` cgroup paths; and
- the process name from `/proc/<pid>/comm`.

The emitted `workload` identity is therefore stable and local, for example
`k8s-pod:123456781234/checkout@cccccccccccc`. That is enough to correlate flows
to pod-level Kubernetes identity without adding a new control-plane data source.
Namespace, workload owner, and label enrichment require an explicit future
Kubernetes metadata source or operator-supplied mapping; they are not claimed by
the default chart today.

### Reading TLS plaintext is off by default and triple-gated

Reading application plaintext on a customer's host is PII-class, so live
TLS-plaintext capture (the "sslsniff" path) is **off by default** and requires
**three** explicit, independent statements before a single byte is captured (see
`internal/ebpf/l7policy.go`):

1. **`l7_capture_enabled: true`** — the master switch.
2. **`l7_capture_consent_tenant`** must equal the agent's bound tenant *exactly* —
   an explicit, per-tenant consent. (The agent is tenant-bound at registration, so
   this is a deliberate statement in *this* tenant's deployment config; absent or
   mismatched, capture stays off.)
3. **`l7_capture_scope`** — a non-empty **workload allowlist**: entries of the
   form `pid:<n>`, `exe:/abs/path`, or `cgroup:/abs/cgroup-dir`. Container/pod
   scoping is the `cgroup:` form (a container *is* a cgroup). An empty scope means
   capture refuses to start — **host-wide capture is not expressible.**

The allowlist is enforced **in the kernel**. Uprobes on shared TLS libraries fire
for *every* process that maps them, so the BPF program checks the in-kernel
`scope_tgids` / `scope_cgroups` maps and **drops a non-allowlisted process before
copying a byte** — that process's plaintext never enters the ring buffer at all.
`exe:` entries are re-resolved against `/proc` every 10 seconds, so restarts and
new workers of an opted-in binary stay in scope. They need `CAP_SYS_PTRACE` (root,
or the Helm consented path); an agent without it refuses L7 when the scope has an
`exe:` entry (D-63).

### Redaction is layered, and defaults closed

Even for an allowlisted workload, payload bodies are redacted by default
(`internal/ebpf/l7policy.go`). Redaction happens at two boundaries:

- **The kernel capture window** (`l7_capture_kernel_window`, default 1024 bytes)
  bounds how much plaintext per chunk may transit the ring buffer *at all* — a
  mail slot cut to a fixed height: only the first N bytes fit through, and what
  doesn't fit isn't shredded after delivery — body bytes past the window **never
  leave kernel space**. The BPF policy map's zero default is length-only, so an
  unprogrammed kernel ships **no** plaintext: it fails closed.
- **At the ring-buffer → userspace boundary**, on the only surviving copy, payload
  bodies are zeroed in place. Under `l7_capture_redaction: metadata` (the
  default, D-43) the request line and the two framing header values
  (`Content-Length`, `Transfer-Encoding`) survive for the in-memory parse; every
  other header value and the body are killed. Under `headers` the header values
  that are not credential- or identity-like survive too. The boundary remembers, per direction of each HTTP/1 connection,
  whether a message's headers have ended (DPR-340): a chunk that continues a
  message past its headers is body and is zeroed **whole**, even when it holds
  bytes that look like a header terminator. A chunk on a stream the agent is not
  tracking (a non-HTTP/1 protocol, or more than 8192 live HTTP/1 streams) is
  judged on its own: the metadata up to the header terminator, or the first 128
  bytes, survives. (A consequence: HTTP/2 / gRPC call extraction is degraded
  under `headers` redaction, by design — the HPACK frames, HTTP/2's compressed
  header encoding, live in the zeroed region.)

The four redaction modes:

| Mode | What transits | What you can parse |
|---|---|---|
| `metadata` (default) | the request/status line and the framing header values; every other header value and the body are zeroed. The emitted call carries only method, the templated route, status, latency, byte counts, protocol and the 5-tuple; a DNS call carries its question name templated left of the registered domain (`{id}.patients.example.com`; only `example.com` under the regulated profile) plus the raw name's detector features | L7 calls with templated routes (`/patients/{id}`); no SQL statement text; HTTP/2-gRPC degraded as under `headers` |
| `headers` (opt-in) | metadata up to the header terminator; the body is zeroed (credential and identity-like header **values** — Authorization/Cookie/Set-Cookie/Proxy-Authorization, common `api-key`/`token`/`secret`/`credential`/`x-amz-*` headers, and user/email/subject/employee/account/customer/session/person families — are also zeroed, names survive) | full L7 calls; HTTP/2-gRPC bodies degraded |
| `length` | **no payload bytes** — kernel window forced to 0; only chunk direction + true size (`DataEvent.Size`) | traffic *shape* only; no parsed L7 calls |
| `full` | everything (consented debugging only — still behind the enable+consent+scope gates) | full L7 calls including bodies |

Parser byte-counts reflect the *captured* window; `DataEvent.Size` always carries
the *true* chunk size, so loss-to-redaction is visible rather than silent.

> **Header secrecy vs. header metadata (EBPF-006).** Under the `headers`
> opt-in (and under the `metadata` default, which zeroes every
> non-framing header value), the **values** of credential-bearing headers (`Authorization`,
> `Cookie`, `Set-Cookie`, `Proxy-Authorization`) and common non-standard secret
> families (`X-API-Key`, `Api-Key`, `X-Amz-Security-Token`, custom `*Token*`,
> `*Secret*`, and `*Credential*` headers) are zeroed in place. Non-secret
> identity values are denied too: built-ins cover headers like `X-User-ID`,
> `X-Email`, `X-Subject`, `X-Employee-ID`, `X-Account-ID`, `X-Customer-ID`,
> `X-Session-User`, and `X-Person`, and operators can add local fragments with
> `PROBECTL_EBPF_L7_IDENTITY_HEADER_FRAGMENTS` (or
> `l7_capture_identity_header_fragments`). Only the header *names* and line
> framing survive, so bearer tokens, API keys, session cookies, user ids, email
> addresses, and account identifiers never reach the control plane in default
> mode. `PROBECTL_EBPF_L7_HASH_ALL_HEADER_VALUES=true` can hash every remaining
> non-denied header value for correlation; denied secret and identity values are
> still zeroed, not hashed. If you need *all* header secrecy, choose `length`
> mode, which captures no payload bytes at all. These defaults are enforced by
> `TestRedactPayloadZeroesSensitiveHeaderValues`,
> `TestRedactPayloadZeroesNonStandardSecretHeaders`,
> `TestRedactPayloadZeroesIdentityHeaderValues`, and
> `TestRedactPayloadHashAllHeaderValues`.

## The tenant's redaction floor (D-43)

Redaction is enforced at the source, with the control plane's ingest strip as
the second layer. Agents publish to the bus before anything reaches a store,
and Kafka and NATS JetStream retain messages, so the agent itself must never
emit looser data than its tenant allows.

- **The floor.** Each tenant has an L7 capture redaction floor — the loosest
  mode its agents may capture under. With no statement it is `metadata`. A
  tenant admin (`governance.write`) can opt the tenant into `headers` or
  `full` through the core tenant setting `PUT /v1/ebpf/l7-capture-policy`
  (`{"redaction":"headers"}`; CLI `probectl ebpf set-l7-policy`), audited
  OLD/NEW on the tenant's chain as `ebpf.l7_capture_policy_set`. It is a core
  feature on every edition and works with no licence (D-64); the ee/
  governance policy and the provider plane never write it. `redaction` is
  required, so an update never resets an opt-in by omission. The regulated
  deployment profile refuses both opt-ins and never delivers a floor looser
  than `metadata`; `GET` shows the stored statement and the effective floor.
- **Delivery.** The agent fetches the floor over the existing agent gRPC
  service (`FetchL7Policy`) on the control plane's agent listener, over mTLS:
  set `control_plane.grpc_addr`, `cert_file`, `key_file` and `ca_file` (the
  identity files — `cert.pem`, `key.pem`,
  `server-ca.pem`; the certificate is the collector's own eBPF-plane SVID,
  `spiffe://probectl/tenant/<t>/ebpf/<agent_id>`, issued by
  `POST /v1/collectors/register` with `plane=ebpf` and a `csr_pem` — the
  listener admits it to the two L7 policy calls only, never as a synthetic
  agent, D-43 S9). The tenant
  the control plane answers for is the one in the certificate, never anything
  the agent sends — and the agent refuses to use a channel whose certificate
  names another tenant or another agent than the `tenant_id` and `agent_id`
  it publishes as (D-43 S3; `agent_id` is required with the channel). The
  floor is re-read every `control_plane.policy_interval`
  (5 minutes).
- **Enforcement.** The agent refuses to start capture when its local
  `l7_capture_redaction` is looser than the floor (ERROR log, posture
  `refused_floor`, `probectl_ebpf_l7_capture_floor_refused` = 1). It never
  silently tightens a stated mode under a received floor — an operator who
  asked for `headers` must see that the tenant does not allow it.
- **The channel is required (D-43 S1).** Consented *live* capture runs only
  with the control-plane channel configured, and starts only after the
  control plane has recorded the posture it is about to run under — so no
  capture runs that the tenant's audit chain does not show. Without a channel
  the agent refuses (ERROR log, `probectl_ebpf_l7_capture_requested` = 1 with
  `_active` = 0, `probectl_ebpf_l7_capture_channel_refused` = 1), and the
  chart refuses to render `l7Capture.enabled` without `controlPlane.grpcAddr`.
  A channel identity the agent cannot load (a key that does not match the
  certificate, an empty key, an unreadable CA) refuses consented capture the
  same way and is logged at ERROR; it never stops the agent, so the L4 flow
  plane keeps running (R3).
  A control plane that cannot record the posture at start defers capture; the
  next policy check retries. When the channel is configured and recorded the
  posture but returned **no floor** (the floor call failed), the agent applies
  the stricter of its local mode and `metadata`. The recorded fixture replay
  is not live capture and needs no channel.
- **Floor changes.** A floor that tightens while the agent runs stops capture
  at once, and records already buffered are re-minimized to the new floor
  before they are published (nothing at all under `length`); a loosened floor
  never widens a running agent.
- **A stale floor (D-43 S2).** When the floor cannot be read for **3
  consecutive policy checks** (15 minutes at the default 5-minute interval,
  90 seconds at the 30-second minimum), a running mode looser than `metadata`
  falls back to `metadata` until a fresh floor arrives. The fresh floor
  restores the decided mode only after the control plane recorded that
  posture.
- **Certificate rotation (D-43 R2).** The channel certificate is the
  enrollment service's short-lived leaf (24 h). The agent renews it at two
  thirds of its lifetime through `control_plane.rotate_url` (the API's
  `POST /enroll/agent/rotate`, verified against `control_plane.ca_file`),
  proving possession of the current key over a CSR for a new key generated on
  the host, and replaces `cert_file`/`key_file` as **one unit** (R3): the new
  certificate, key and the reply's agent-CA bundle (`ca.pem`, as the probe
  agent keeps it) are written to a fresh version directory and fsynced, then
  one `current` symlink is swapped atomically — `cert_file` and `key_file`
  become fixed links into it, so `cert_file` and `key_file` must sit in one
  directory. A kill, power loss or full disk leaves the previous pair or the
  new one, never a certificate beside a mismatched or empty key; the previous
  version is kept until the next rotation. `ca_file`, the listener trust the
  operator provides, is never overwritten. The next handshake presents the
  new pair, and a certificate naming any other identity is refused. `rotate_url` is required with `grpc_addr`, and the identity files
  must be writable: the shipped systemd units keep them under the
  `probectl-ebpf-agent` state directory, and the chart seeds a node-local
  hostPath (`controlPlane.identity.stateHostPath`/<namespace>/<release>) from
  the read-only registration Secret (`control_plane.identity_seed_dir`), so a
  restarted pod presents the certificate it rotated, not the registration's.
  An identity whose certificate and key do not load as one pair is repaired
  from the seed.
  A failed renewal is logged at ERROR, counted in
  `probectl_ebpf_control_plane_cert_rotation_failures_total`, and retried every
  minute while the current certificate is valid. The certificate's expiry is
  exported as `probectl_ebpf_control_plane_cert_not_after_unix_seconds` (0
  without a channel), and the chart's opt-in alert pack
  (`metrics.prometheusRule.enabled`) fires `ProbectlEBPFChannelCertExpiring`
  when less than 6 h remain; once it expires the channel
  fails closed (consented capture is refused). **Limitation:** a node that
  joins after the registration Secret's certificate has expired has nothing
  valid to seed from — re-register (`POST /v1/collectors/register`) and update
  the Secret.
- **Uninstalling leaves the node identity behind.** `helm uninstall` (or
  removing the systemd unit) does not delete the node identity directory:
  `controlPlane.identity.stateHostPath`/<namespace>/<release> on every node
  for the chart, `/var/lib/probectl-ebpf-agent/identity` for systemd. It holds
  the collector's private key and its last certificate, which stays usable
  until it expires (at most 24 h after the last rotation); the key file stays
  until it is deleted. To decommission, revoke the collector first
  (`POST /v1/agents/{id}/revoke`, which feeds the listener's deny-list at
  once), then delete the directory on each node. There is no cleanup hook: a
  Helm hook runs one Job, not one per node.
- **Posture.** At start and on every policy tick the agent reports its capture
  posture (`ReportL7Posture`: enabled, consent tenant, scope, local and
  effective mode, the floor it applied, whether capture is attached, and a
  state: `off`, `refused_consent`, `refused_floor`, `attach_failed`,
  `capturing`, `replaying`). The control plane stores it on the agent's
  registry row — the agent detail view shows it — and appends
  `agent.l7_capture.posture` to the tenant's hash-chained audit stream when an
  agent first reports consented capture and whenever its mode, scope, floor or
  state changes. A consent tenant naming another tenant is never stored, only
  the mismatch.
- **Ingest strip (second layer).** Whatever an agent sent, the control plane
  strips every L7 record at ingest, before any consumer projects or persists
  it, down to the tenant's floor with the same function the agent uses
  (`internal/l7redact`): query strings always; under `metadata` (and the
  regulated profile) identifier route segments, non-token methods and
  statuses, SQL statement text and unknown protocols' free text too, plus any
  field the schema does not know. Under a `length` floor the door drops the
  tenant's L7 calls whole — no method, route or status persists (counted as
  `call_dropped`). The other fields a consumer persists are
  validated too (D-43 S4): protocols, transports, directions and TCP states
  are clamped to their vocabulary (`other` otherwise) — the service edge's
  `l7_protocol` lands in the eBPF store and the topology graph — and
  workload, process, container, host and address fields must have an
  identifier's shape (≤ 253 bytes of letters, digits, space and
  `. _ : / @ + - ( ) [ ] # ~ ,`) or become `_invalid`. An identifier-shaped
  value cannot be content-checked; this bounds shape, not meaning. The clamp
  fails closed at a cost: distinct workloads whose names carry other bytes
  (`=`, `%`, `!`, non-ASCII) all become `_invalid` and merge into one topology
  node within the tenant. On the
  pooled bus lane a tenant's floor is read only after the record's
  (tenant, agent) pair verifies against the registry (a namespaced lane names
  its tenant); anything unverified is stripped to `metadata` without a lookup,
  and the per-tenant floor cache is bounded (4096 tenants, 30-second TTL). Each strip is counted on
  `probectl_ebpf_l7_ingest_stripped_total{field}`.

**What templating turns into `{id}`** (one shared function,
`l7redact.TemplateRoute`): numbers; UUIDs; any token mixing letters and
digits (`user123`, `acct42`, `ABCD123`, contract numbers such as
`W56HZV-23-C-0123`) except a short list of protocol and product names
(`oauth2`, `ec2`, `s3`, `k8s`, `http2`, `md5`, `sha256`, `x509`, `ipv6`, …) and
API versions (`v1`, `v2beta1`); digit-free hex of 12+ characters; base64-like
case churn (`MzEyMw`); tokens of 32+ characters; anything percent-encoded or
containing `@ = + ~`; and segments starting like a credential (`sk-`, `ghp_`,
`xoxb-`, `glpat-`, `AKIA`, `AIza`, `eyJ`, …). Under `metadata` an HTTP status
is three digits and a gRPC status one or two; anything else becomes `_OTHER`.

**DNS question names (D-65).** Under `metadata` a DNS name is templated left of
its registered domain with the same rules (`48213.patients.example.com` →
`{id}.patients.example.com`); under the regulated profile only the registered
domain (eTLD+1, `example.com`) is kept. The registered domain comes from the
**ICANN section** of the public-suffix list compiled into
`golang.org/x/net/publicsuffix` — offline, nothing fetched. The list's private
section is deliberately not used: there a cloud customer's label counts as
"registered", so `bucket-patient-48213.s3.amazonaws.com` becomes
`{id}.s3.amazonaws.com` (`amazonaws.com` under regulated) and
`patient-48213.github.io` becomes `{id}.github.io`. In a TLD the ICANN list
does not know (`.internal`, `.corp`, `.local`, `.lan`) the second-level label is
judged too: `w56hzv-23-c-0123.internal` becomes `{id}.internal` on both
profiles. An identifier-shaped label that is itself the ICANN registered label
is kept on the default profile (`48213.com`, `patient48213.net`) and templated
under the regulated profile (`{id}.com`, `{id}.net`) with the same identifier
check — decision D-68. Under the audited `headers` opt-in (never available
under regulated) DNS question names are kept raw, as they always were —
decision D-69. Both the agent and the ingest strip apply it; the NDR
detection summaries, incidents and the SIEM export quote only that stored
form. The DGA and tunnelling detectors keep their signal from features the
agent computes from the raw name while it is only in agent memory — the first
label's entropy and length, the name's length, and 8-byte keyed tokens (the
key is random per agent process) that say whether two names or two subdomains
are the same and nothing else. A record from a producer that sends no features
is scored on the stored form. With no floor received the agent keeps only the
registered domain (the strictest rule). The word-shaped gap applies here too:
`alice.users.corp.internal` keeps `alice`.

**Upgrading.** The floor, the channel and DNS minimization act from the
release that carries them. During a rolling upgrade, agents of the previous
release (inside the N/N-1 skew window) keep publishing what they always did —
literal routes and DNS names under `headers` — to the retained bus until they
are upgraded; the control plane's ingest strip still keeps it out of every
store. Upgrade the eBPF agents first when that bus retention matters, or drain
the topic.

- **The chart fails closed on upgrade.** `helm upgrade` of a release that has
  `l7Capture.enabled` but no `controlPlane` (address, identity Secret and, from
  D-43 R2, `controlPlane.apiURL`) refuses to render — and that blocks the
  whole agent DaemonSet, flow plane included, not only capture. Before
  upgrading, register the eBPF collector with a CSR
  (`POST /v1/collectors/register`, `plane=ebpf`), create the identity Secret,
  and set `controlPlane.grpcAddr`, `controlPlane.apiURL` and
  `controlPlane.identity.existingSecret` (or disable `l7Capture` for the
  upgrade).
- **DGA and tunnelling are blind for older agents during the skew.** Agents
  of the previous release (and any producer that sends no `dns_features`)
  publish raw DNS names without the in-agent features; the ingest strip
  templates those names, so the detectors score them on the stored form, whose
  random first label is now `{id}`. Their DGA bursts and tunnelling go
  undetected until the agents are upgraded — another reason to upgrade the
  eBPF agents first.

What `metadata` cannot see: a route segment that is an identifier but is
shaped like a word (a username such as `/users/alice` or `/users/JDOE`).
Templating works on shape, so routes of that kind need the application to
template them, or the `length` mode.
