# TLS / certificate observability

> - **Kind:** Concept
> - **What it is:** The part of probectl that reads the [TLS](glossary.md#tls) (Transport Layer Security) facts a probe already captured, checks them for weak or expiring certificates, and keeps the latest result for each target in a per-[tenant](glossary.md#tenant) inventory.
> - **Why it exists:** Every HTTPS request already performs a TLS handshake that shows the server's certificate, protocol version and cipher. Reading those facts costs nothing extra, so you can find an expiring or weak certificate without a second scan.
> - **Use it when:** You want to know which certificates your probes have seen, which of them need renewal, or what the [eBPF](glossary.md#ebpf) lane contributes to that list today.
> - **Read before:** [Digital experience](features/digital-experience.md), for where TLS observation sits next to browser, real user monitoring ([RUM](glossary.md#rum)) and endpoint measurement.
> - **Read after:** [Threat intelligence](threat-intel.md), for matching the same certificates and fingerprints against indicator feeds, and [Limitations](limitations.md#built-not-yet-served-edges), for the eBPF gaps this page describes.

## What it does

A **TLS handshake** is the opening exchange of an HTTPS connection. The server presents a **certificate**, its signed identity document. Both sides then agree a protocol version and a **cipher**, the encryption suite.

probectl's [HTTP](glossary.md#http) synthetic test (a [canary](glossary.md#canary)) already performs that handshake every time it requests an HTTPS URL. The canary records what it saw as result attributes. The [control plane](glossary.md#control-plane) reads those attributes, analyzes them, and keeps the newest result per target. That is the whole feature: it reuses a handshake instead of making one.

Each stored result is called a **posture**. Each posture carries a `source` that says which lane produced it. The code defines three values, in [`threat.TLSObservation`](../internal/threat/model.go) (`model.go:51`):

| `source` | Produced by | Sets `source` at |
| --- | --- | --- |
| `http` | The HTTPS synthetic test | [`observation.go:26`](../internal/threat/observation.go) |
| `sip` | The [phone server test](voice.md#check-that-a-phone-server-answers), when it reaches the server over TLS | the same place |
| `ebpf` | The [eBPF](glossary.md#ebpf) lane that reads [L7](glossary.md#l4-and-l7) (application-layer) call records | [`ebpftls.go:332`](../internal/control/ebpftls.go) and [`ebpftls.go:344`](../internal/control/ebpftls.go) |

The lanes behave very differently today. The `http` and `sip` lanes fill the inventory and raise [incident](glossary.md#incident) signals. The `ebpf` lane, as shipped, adds no rows from a live host. [Coverage by source](#coverage-by-source) has the proof.

## How it works

```mermaid
flowchart LR
  C["HTTPS synthetic test<br/>records version, cipher, chain result, leaf DER"] --> R["result attributes<br/>(sent over the bus)"]
  R --> O["FromCanaryAttributes<br/>(rebuilds the observation)"]
  O --> A["Analyzer.Analyze"]
  E["eBPF L7 call record<br/>handshake and certificate fields only"] --> V["tenant check, then<br/>whole-batch validation"]
  V --> A
  A --> P["PostureStore<br/>(latest per tenant and target)"]
  A -->|http lane only| S["incident signals<br/>(timeline, alerting, SIEM)"]
  P --> API["GET /v1/tls/posture<br/>and /security"]
```

1. **Capture (HTTP lane).** The canary stores the negotiated version and cipher, whether the certificate chain verified, and the leaf certificate's raw **DER** bytes (the certificate's binary encoding, base64 in the attribute). The attribute names are `tls.protocol.version`, `tls.cipher.suite`, `probectl.tls.server.verified` and `probectl.tls.server.cert` ([`http.go:597-624`](../internal/canary/http.go)). The canary leaves chain verification to its own `VerifyConnection` callback, so an expired or untrusted chain is still captured and then fails the probe ([`http.go:361-381`](../internal/canary/http.go)).
2. **Rebuild, do not re-fetch.** `threat.FromCanaryAttributes` turns those attributes back into an observation and parses the leaf DER. It opens no connection. A result with no `tls.protocol.version`, such as a plain HTTP probe, returns "nothing to analyze" ([`observation.go:21-30`](../internal/threat/observation.go)). Only results whose canary type is `http` are read ([`tls.go:122`](../internal/control/tls.go)).
3. **Analyze.** `Analyzer.Analyze` runs the checks in [What it flags](#what-it-flags) and, when a certificate problem can be fixed by renewing or replacing the certificate, builds a [trustctl handoff](#trustctl-handoff) ([`analyze.go:71-142`](../internal/threat/analyze.go)).
4. **Store.** The posture goes into the tenant's partition of the `PostureStore` ([`tls.go:130-132`](../internal/control/tls.go)).
5. **Signal (HTTP lane only).** Each finding becomes a threat-plane incident signal that feeds the incident correlator, the detections list and, when configured, the security information and event management ([SIEM](glossary.md#siem)) forwarder ([`tls.go:111-123`](../internal/control/tls.go), [`signals.go:20-75`](../internal/threat/signals.go)). The eBPF consumer calls `Analyze` and `Record` and never `ToSignals` ([`ebpftls.go:196-206`](../internal/control/ebpftls.go)), so an eBPF-lane finding appears in the inventory but raises no incident signal.

### Why an invalid certificate is still captured

Go's TLS client normally aborts a handshake before you can read a bad certificate. The canary avoids that. It sets `InsecureSkipVerify` on its TLS configuration, which switches off Go's built-in check, and then runs the standard check itself in a `VerifyConnection` callback ([`http.go:361-381`](../internal/canary/http.go)). `verifyPeer` verifies the leaf against the host name, the system trust pool plus any `ca_file` anchor, and the intermediates the server sent ([`http.go:509-523`](../internal/canary/http.go), [`http.go:479-504`](../internal/canary/http.go)). The callback stores the connection state and the pass or fail result, then returns the error. So an expired or untrusted certificate still fails the probe, and its details are still attached to the result ([`http.go:221-246`](../internal/canary/http.go)). The same pass or fail result becomes `probectl.tls.server.verified`, which drives the `untrusted_chain` finding.

The check is never switched off by a test setting. A test that sets `insecure_skip_verify=true` is refused in two places. The [API](glossary.md#api) returns a validation error, which the error mapper turns into HTTP 422, on test create and update ([`v1.go:688-691`](../internal/control/v1.go), [`v1.go:596`](../internal/control/v1.go), [`v1.go:652`](../internal/control/v1.go), [`errors.go:46-47`](../internal/control/errors.go)). The canary itself also refuses the parameter ([`http.go:131-133`](../internal/canary/http.go)). For a private certificate authority, set `ca_file` instead. The path must sit inside the operator-allowed directory ([`http.go:479-486`](../internal/canary/http.go)).

**Leaf only, or the whole chain.** The canary attaches the leaf's DER and a text summary of the whole chain, `probectl.tls.server.chain` ([`http.go:620-623`](../internal/canary/http.go)). The posture code reads only the leaf. `FromCanaryAttributes` never reads the chain summary, and the stored `Certificate` is a summary of the leaf alone ([`observation.go:48-54`](../internal/threat/observation.go), [`model.go:32-44`](../internal/threat/model.go)). Chain problems reach the posture only as the single `verified` flag.

### One extra handshake: the legacy-TLS peek

The control plane never dials a target. The canary does, in one narrow case. The canary's request transport requires TLS 1.2 or newer ([`http.go:379`](../internal/canary/http.go)). A server that speaks only TLS 1.0 or 1.1, or only a weak cipher, is rejected before any certificate is captured. When an HTTPS probe fails, captured nothing, and did not time out, the canary runs `posturePeek`. That is a second, record-only handshake that accepts legacy versions and the broad cipher set. It never sends the HTTP request, does not trust the peer, and passes through the same private-address guard as the main request ([`http.go:227-246`](../internal/canary/http.go), [`http.go:390-436`](../internal/canary/http.go)). This peek is what lets the `deprecated_protocol` and `weak_cipher` findings appear for servers a TLS 1.2 client cannot reach. The probe itself is still reported as failed.

## What it flags

`Analyzer.Analyze` produces these findings from the captured handshake and the parsed leaf ([`analyze.go:71-142`](../internal/threat/analyze.go), [`model.go:78-90`](../internal/threat/model.go)).

| Finding `kind` | Severity | Fires when | Needs the leaf |
| --- | --- | --- | --- |
| `cert_expired` | critical | The current time is after `NotAfter`. | yes |
| `cert_expiring_soon` | warning | The certificate expires inside the warning window. | yes |
| `cert_not_yet_valid` | warning | The current time is before `NotBefore`. | yes |
| `cert_self_signed` | warning | The subject string equals the issuer string ([`analyze.go:177`](../internal/threat/analyze.go)). | yes |
| `weak_key` | warning | An RSA key is smaller than 2048 bits ([`analyze.go:42, 114`](../internal/threat/analyze.go)). | yes |
| `untrusted_chain` | critical | The capturing client's own chain verification returned false. | no |
| `deprecated_protocol` | warning | The negotiated version is `1.0` or `1.1` ([`analyze.go:181-188`](../internal/threat/analyze.go)). | no |
| `weak_cipher` | warning | The cipher name contains `RC4`, `3DES`, `_DES_`, `NULL`, `EXPORT`, `MD5` or `ANON` ([`analyze.go:190-198`](../internal/threat/analyze.go)). | no |
| `ct_not_logged` | info | Opt-in. [Certificate Transparency](glossary.md#ct) has no entry for the serial. See [CT correlation](#ct-correlation-opt-in). | yes |
| `malicious_cert`, `malicious_ja3` | critical | Opt-in. A threat-intel indicator matches. See [Out of scope](#out-of-scope). | no |

The expiry window is the setting `PROBECTL_TLS_EXPIRY_WARNING`. Its default lives with the other TLS keys in [Configuration](configuration.md#tls--certificate-observability).

An [IPS](glossary.md#ips) (intrusion prevention system) blocks traffic it judges bad. Each finding here is a **signal, not an IPS**. probectl never blocks traffic or sits in the traffic path. It tells you a certificate is weak, and acting on that is your decision ([`analyze.go:24`](../internal/threat/analyze.go), [Guardrails](guardrails.md)).

## trustctl handoff

[trustctl](glossary.md#trustctl) is probectl's sibling product for certificates. For a certificate finding this repository prepares a handoff payload and a link, and it can propose a trustctl renewal as a remediation suggestion for a person to review ([`remediation.go:45`](../internal/remediation/remediation.go), [`tools.go:220-221`](../internal/ai/mcp/tools.go)). It sends nothing to trustctl, and no code calls a trustctl endpoint.

When a posture has a parsed leaf and at least one of `cert_expired`, `cert_expiring_soon`, `cert_not_yet_valid`, `cert_self_signed`, `weak_key` or `untrusted_chain`, the analyzer builds a handoff with the target, subject, issuer, subject alternative names (SANs, the hostnames the certificate is valid for), serial, expiry and a `reason` ([`analyze.go:122-124`](../internal/threat/analyze.go), [`analyze.go:202-247`](../internal/threat/analyze.go)). The `reason` is the kind of the highest-severity certificate finding. When two findings have equal severity, the later one in the list wins ([`analyze.go:242`](../internal/threat/analyze.go), `>=`).

When `PROBECTL_TRUSTCTL_URL` is set, the handoff also carries a link, `<base>/renew?domain=…&serial=…&reason=…`. The `domain` is the first SAN, or the subject's common name when there is no SAN ([`analyze.go:212-253`](../internal/threat/analyze.go)). Configuration accepts only an HTTPS base, or plain HTTP on loopback ([`config.go:2064-2070`](../internal/config/config.go)).

Where the handoff goes:

- The `/security` detail view shows the payload as returned by the API and offers a **Copy handoff JSON** button and the payload's own link ([`SecurityPage.tsx:98-104`](../web/src/routes/SecurityPage.tsx), [`SecurityPage.tsx:178-194`](../web/src/routes/SecurityPage.tsx)).
- The incident signal carries the link as the attribute `trustctl.handoff_url` ([`signals.go:34-36`](../internal/threat/signals.go)). The SIEM event copies every signal attribute, so the link travels to the SIEM when one is configured ([`siem.go:158-182`](../internal/control/siem.go)).
- No code in `internal/` or `cmd/` calls a trustctl endpoint. The only use of the base URL is building that link (`analyze.go:222-231`). An operator follows the link in a browser.

## CT correlation (opt-in)

**Certificate Transparency** ([CT](glossary.md#ct)) is a set of public, append-only logs that record the certificates public authorities issue. When you set `PROBECTL_CT_ENABLED=true`, the analyzer asks a CT search service (crt.sh by default, `PROBECTL_CT_ENDPOINT` to change it) whether the leaf's serial number is logged. A serial it cannot find becomes an info-severity `ct_not_logged` finding. That is a prompt to look closer, not proof of a forged certificate ([`ct.go:143-195`](../internal/threat/ct.go)). Defaults live in [Configuration](configuration.md#tls--certificate-observability).

What the lookup sends: one HTTP GET to `<endpoint>/?serial=<hex serial>&output=json` per uncached leaf ([`ct.go:162-165`](../internal/threat/ct.go)). The serial number is the only certificate detail in the request.

CT is off by default because it is an outbound fetch to a third party, and probectl sends no default outbound telemetry or phone-home. When on, it behaves like the other external feeds ([`ct.go`](../internal/threat/ct.go), [`config.go:2051-2055`](../internal/config/config.go)):

- Configuration rejects a non-HTTPS endpoint unless it is loopback.
- A CT service that is down, throttled or returns bad JSON produces no finding and no error. Posture analysis carries on.
- Results, found or not found, are cached (up to 1024 entries). Failures are not cached.
- Requests to one CT host are spaced at least 200 ms apart. After a failure the host enters a backoff that starts at 1 s and doubles up to 1 minute ([`ct.go:55-60`](../internal/threat/ct.go), [`ct.go:251-330`](../internal/threat/ct.go)).
- These counters appear at `/metrics`: `probectl_ct_cache_hits_total`, `probectl_ct_cache_misses_total`, `probectl_ct_requests_total`, `probectl_ct_skipped_rate_limited_total`, `probectl_ct_skipped_backoff_total` and `probectl_ct_degraded_total` ([`ct.go:124-131`](../internal/threat/ct.go)).

## Coverage by source

The `http` lane sees the certificate that probectl's own client negotiated. It works for every HTTPS target a test points at.

The `ebpf` lane has three parts: what the consumer accepts, what the live agent sends, and what is missing.

**What the consumer accepts** ([`ebpftls.go:124-370`](../internal/control/ebpftls.go)). It reads batches from the eBPF topic and handles each L7 call by its `tls_visibility` value:

| `tls_visibility` | Result in the inventory |
| --- | --- |
| empty | Ignored. The call carries no TLS record ([`ebpftls.go:138`](../internal/control/ebpftls.go)). |
| `observed` | Analyzed like an HTTP observation. It needs a TLS version and a confidence from 1 to 100. An optional peer certificate is parsed, and `verified`, `unverified`, `unknown` or empty is accepted for the chain result ([`ebpftls.go:336-366`](../internal/control/ebpftls.go)). |
| `encrypted_unknown`, `sidecar_unknown` | Stored as state `unknown`, with no findings and no certificate ([`ebpftls.go:326-335`](../internal/control/ebpftls.go)). |
| `unsupported` | Stored as state `unsupported`, with no findings and no certificate. |
| anything else | The whole batch is refused ([`ebpftls.go:367-368`](../internal/control/ebpftls.go)). |

Every row is keyed on a target: the server name (or destination address) plus the destination port ([`ebpftls.go:309-313`](../internal/control/ebpftls.go)). A call with no destination or port cannot be keyed. The consumer skips it and counts it under `no_destination`. This skip does not void the rest of the batch ([`ebpftls.go:185-190`](../internal/control/ebpftls.go), [`ebpftls.go:305-307`](../internal/control/ebpftls.go)). Any other bad value, such as an unparseable certificate or a confidence of 0 or above 100, refuses the whole batch and records nothing from it ([`ebpftls.go:191-195`](../internal/control/ebpftls.go)).

**What the live agent sends.** The live uprobe (a kernel hook on a user-space TLS library function) sees a buffer passed to `SSL_write`, not the connection's peer. Its record is always `encrypted_unknown`, source `uprobe`, with an empty destination ([`l7chunk.go:66-71`](../internal/ebpf/l7chunk.go)). With no destination, every such record lands in `no_destination`. The consumer logs one summary per ten minutes and says that nothing is wrong with the agent ([`ebpftls.go:250-257`](../internal/control/ebpftls.go), [`ebpftls.go:261`](../internal/control/ebpftls.go)). So the eBPF lane adds no rows from a live host today. [Limitations](limitations.md#built-not-yet-served-edges) lists this edge.

**What is missing.**

- No non-test code in this repository emits `observed`, `sidecar_unknown` or `unsupported`. The `observed` value can enter only through the fixture reader, which reads `tls_visibility` and the other TLS fields from a recorded L7 file and labels the source `fixture` ([`l7source.go:57-62`](../internal/ebpf/l7source.go), [`l7source.go:112-118`](../internal/ebpf/l7source.go)). The committed `internal/ebpf/testdata/l7.json` has no TLS fields. The tests build `observed` calls directly ([`ebpftls_test.go:27`](../internal/control/ebpftls_test.go)).
- A Go server terminates TLS inside the Go runtime, not in a system library the uprobes attach to, so Go `crypto/tls` metadata capture stays a documented limitation ([Limitations](limitations.md#built-not-yet-served-edges), [eBPF design](adr/ebpf-design.md)).

## Out of scope

- **Threat-intel matching.** When a threat-intel scorer is wired, the analyzer matches the leaf's SHA-1 fingerprint and the client [JA3](glossary.md#ja3) hash against indicator feeds and raises critical `malicious_cert` or `malicious_ja3` findings ([`analyze.go:127-138`](../internal/threat/analyze.go), [`analyze.go:142-162`](../internal/threat/analyze.go)). The control plane wires it when the IOC store exists ([`serve_runtime.go:1123-1127`](../cmd/probectl-control/serve_runtime.go)). The feeds, their licences and their settings belong to [Threat intelligence](threat-intel.md).
- **JA3 values.** The observation carries `tls.ja3` and `tls.ja3s` when a source supplies them ([`observation.go:35-36`](../internal/threat/observation.go)). Nothing in this repository fills them: the canary, the eBPF proto and the eBPF consumer never set them. JA3 scoring therefore has no producer today, and JA3S is carried but never scored.
- **Full network detection and response.** Detections beyond certificate posture belong to network detection and response ([NDR](glossary.md#ndr)). See [the NDR page](ndr.md).

## The posture surface

### What is stored

The inventory is the `PostureStore`, in process memory. It holds the latest posture per tenant and target. A newer observation replaces an older one, and an older observation never overwrites a newer one. Each tenant is limited to 5000 targets, and a full tenant evicts its stalest target ([`store.go:14-37`](../internal/threat/store.go), [`store.go:43-71`](../internal/threat/store.go)). Clean postures are kept too, so the list shows the whole fleet.

Each stored posture holds these fields ([`model.go:117-131`](../internal/threat/model.go)):

| Field | Meaning |
| --- | --- |
| `target`, `source` | The key and the lane (`http` or `ebpf`). |
| `tls_version`, `cipher` | What the handshake negotiated. |
| `leaf` | A parsed summary: subject, issuer, SANs, serial, validity dates, key type and bits, signature algorithm, `self_signed`, `is_ca`. The raw DER is not stored ([`model.go:32-44`](../internal/threat/model.go)). |
| `findings`, `severity` | The findings above, and the highest severity among them. |
| `handoff` | The trustctl payload, when one applies. |
| `observed_at`, `state`, `visibility`, `capture`, `confidence` | When, whether the posture is `observed`, `unknown` or `unsupported`, why, by which mechanism, and how sure (0 to 100). |
| `freshness` | Set when the API answers: `current` for an observation at most 10 minutes old, otherwise `stale`, or `unknown` when there is no timestamp ([`model.go:138-153`](../internal/threat/model.go)). |

The eBPF lane copies only the handshake and certificate fields. It does not copy the call's method, resource, status or payload ([`ebpftls.go:41-43`](../internal/control/ebpftls.go), [`ebpftls.go:343-347`](../internal/control/ebpftls.go)). The reasoning is in [the raw-history decision](adr/ebpf-raw-history.md).

Because the store is memory only, a restarted control-plane replica starts empty and fills from the result and eBPF streams as they arrive. Each replica uses its own consumer group, so every replica builds the full view ([`viewgroup.go:21-35`](../internal/control/viewgroup.go), [`serve_runtime.go:1123-1135`](../cmd/probectl-control/serve_runtime.go)). How much history a restarted replica replays depends on the bus, and this page does not prove it *(unverified: the bus offset policy was not traced)*.

### How tenants are kept apart

- The store takes the tenant first on every call and touches only that tenant's partition. `Record` refuses a posture with an empty tenant or empty target ([`store.go:43-46`](../internal/threat/store.go)), and `List` reads only the named tenant's partition ([`store.go:77-80`](../internal/threat/store.go)).
- HTTP lane: the tenant is the result message's `tenant_id` ([`tls.go:131`](../internal/control/tls.go)).
- eBPF lane: the consumer checks the batch's tenant against the bus lane and the agent registry. A batch with a missing, unscoped or mixed tenant is skipped, and on a strict deployment the shared lane is refused outright ([`ebpftls.go:147-161`](../internal/control/ebpftls.go)). It validates the whole batch before it records any of it ([`ebpftls.go:163-206`](../internal/control/ebpftls.go)). Tests: `TestEBPFTLSPostureIsTenantScopedAndHonest`, `TestEBPFTLSPostureMalformedAndWrongTenantMutateNothing` and `TestEBPFTLSPostureRefusesForgedSharedLaneBatchInStrictMode`, which pass at this commit under the default build.
- API: the handler reads the tenant from the authenticated principal and lists only that tenant ([`tlsposture.go:49-67`](../internal/control/tlsposture.go), [`auth.go:619-624`](../internal/control/auth.go)).

### The API, the CLI and the console

| Surface | What it needs | Evidence |
| --- | --- | --- |
| `GET /v1/tls/posture` | The role-based access control ([RBAC](glossary.md#rbac-and-abac)) permission `threat.read`. | [`v1.go:154`](../internal/control/v1.go), [`openapi.json:15434-15437`](../internal/control/openapi.json) |
| `probectl tls posture` | The same route, so the same permission. | [`surfaces.go:672-674`](../internal/cli/surfaces.go) |
| `/security` page | The same route. | [`AppRoutes.tsx:171`](../web/src/routes/AppRoutes.tsx), [`tls.ts`](../web/src/api/tls.ts) |

The migration that created `threat.read` grants it to the `admin`, `editor` and `viewer` roles of the default tenant ([`0023_threat_permissions.sql`](../migrations/0023_threat_permissions.sql)). Migration `0094_system_roles_every_tenant.sql` backfills every existing tenant: `admin` gets every permission, and `viewer` and `editor` get every `%.read` key ([`0094`](../migrations/0094_system_roles_every_tenant.sql)). New tenants are seeded by `Roles.EnsureSystemRoles`, where `admin` gets everything except `ir.investigate`, and `viewer` and `editor` get every `*.read` key except `ir.investigate`, `diagnostics.read`, `fairness.read` and `flow.agreements.read` ([`rbac.go:451-503`](../internal/store/rbac.go)). `threat.read` is not excluded. This page makes no claim about custom roles. The route is also recorded as a sensitive read in the audit policy ([`audit_policy.go:484`](../internal/control/audit_policy.go)).

The response is `{"items": [...], "collector_running": true|false}`. Items are sorted by severity, then soonest leaf expiry, then target. `collector_running` is `false` when the store is not wired, so an empty list is never ambiguous ([`tlsposture.go:48-67`](../internal/control/tlsposture.go), [`store.go:75-98`](../internal/threat/store.go)).

Run it from a shell that is configured for your control plane. This shows the real usage text; the page has no recorded response to show, so it prints none:

```sh
probectl tls posture -h
```

```text
usage: GET /v1/tls/posture [--query k=v] [--body JSON | --body-file <0600-file|->]
```

The `/security` page shows the inventory with evidence source, capture, state, confidence and freshness. A text filter matches target, issuer, subject and SANs, and a flag filter offers flagged, expiring, expired, weak, self-signed, CT and intel. The expiring-soon worklist lists certificates with 30 days or fewer left, including expired ones, soonest first ([`SecurityPage.tsx:648-674`](../web/src/routes/SecurityPage.tsx), [`SecurityPage.tsx:755-779`](../web/src/routes/SecurityPage.tsx)).

The shipped-stack proof is `TestShippedHTTPSCanariesExposeOnlyOwnedCertificatePosture`, which enrolls two agents and checks that each tenant sees only its own certificate in the API, the CLI and the console ([`shipped_tls_posture_integration_test.go`](../internal/canary/shipped_tls_posture_integration_test.go)). It carries the `integration` build tag, so it is not part of the default test run and was not run for this page.

## Failure modes

| You see | Why | What to do |
| --- | --- | --- |
| `collector_running: false` | The posture store is not wired on this control plane ([`tlsposture.go:57-60`](../internal/control/tlsposture.go)). | Check the control plane's startup. |
| `collector_running: true` and no items | No HTTPS result has been seen for this tenant yet, or the replica restarted a moment ago. | Wait for the next test run, or check that an HTTPS test exists. |
| No eBPF rows from a live host | Every live uprobe record has no destination ([`l7chunk.go:66-71`](../internal/ebpf/l7chunk.go)). | Expected today. Use an HTTPS synthetic test for that target. |
| The log says "records carry no destination" | The consumer's summary of `no_destination` skips ([`ebpftls.go:252-256`](../internal/control/ebpftls.go)). | Nothing. The line says the agent is fine. |
| A Warn line "some records could not be projected" | Another skip reason fired. The consumer names it in `skipped_<reason>` ([`ebpftls.go:257`](../internal/control/ebpftls.go)). | Fix the producer that sends the value. |
| `stale` freshness | The last observation is over 10 minutes old. | Check that the test still runs. |
| A TLS 1.0 or 1.1 server shows a posture and a failed probe | The legacy-TLS peek recorded it. | Fix the server. |
