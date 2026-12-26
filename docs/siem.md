# SIEM export

> - **Kind:** Reference
> - **What it is:** The page for everything probectl forwards to your [SIEM](glossary.md#siem) (security information and event management system): which events, in which formats, over which transport, with which retry rules, and how to check that it works.
> - **Why it exists:** Your security team already searches one central system. probectl sends its audit log and its threat signals there, so the team does not have to open a second console. Knowing exactly what leaves, and what happens when your SIEM is down, is what lets a security reviewer trust the feed.
> - **Use it when:** You connect probectl to Splunk, Microsoft Sentinel, Elastic, OpenSearch or Google Chronicle, you wonder why an event is missing from the SIEM, or you review what probectl exports.
> - **Read before:** [Audit log](audit.md), for the record that the audit stream carries, and [Security and threat](features/security-and-threat.md), for the signals that the threat stream carries.
> - **Read after:** [Configuration](configuration.md#siem-export), for the full key table, and [Hardening](hardening.md), for the rest of the outbound-connection rules.

## What SIEM export is

A **SIEM** is the searchable central database where a security operations
center (SOC), the team that watches for attacks, collects security events from
every tool it runs. Your SOC runs its own: Splunk, Microsoft Sentinel, Elastic,
OpenSearch or Google Chronicle. You want probectl's security events to arrive
there.

probectl is a **forwarder, not a SIEM**. It does not store, search or
correlate the events it exports. It does not block traffic or act as an
intrusion prevention system. A threat finding is a confidence-scored signal,
and your SIEM decides what to do with it. See
[Security and threat](features/security-and-threat.md) for that rule.

SIEM export is **off by default**. Turning it on opens an outbound connection to
one endpoint that you name. There is no phone-home: probectl contacts no other
host for this feature
([`siem.go`](../internal/control/siem.go) lines 40 to 44).

One endpoint serves the whole deployment. Every [tenant](glossary.md#tenant)'s
events go to it, and each event carries its tenant (see
[Tenant scoping](#tenant-scoping)).

## How it works

Two streams leave probectl. They reach the same sender by different routes,
because they have different loss risks.

```mermaid
flowchart LR
  subgraph control[Control plane]
    A[Audit log<br/>one stream per tenant] -->|read a page| P[Audit poller]
    C[(siem_delivery<br/>one cursor per tenant)] <-->|advance after the SIEM accepts| P
    T[Threat consumers<br/>BGP, IOC, NDR, TLS, compliance] -->|Enqueue| B[(siem_queue<br/>one queue per tenant)]
    P -->|DeliverBatch| F[Forwarder<br/>format + retry]
    B --> F
  end
  F -->|HTTPS + auth header| S[Your SIEM]
```

| | Audit stream | Threat stream |
| --- | --- | --- |
| What it carries | Every audit event of every tenant | Signals from five consumers (see [What is forwarded](#what-is-forwarded)) |
| How it starts | A poller wakes on a timer and reads each tenant's audit log after that tenant's saved cursor | A consumer builds a signal and calls `Enqueue` |
| Where it waits | In the database: the cursor stays behind until the SIEM accepts | In the database: a row per event until the SIEM accepts |
| Retry | The whole page is re-sent until it succeeds or the 30-second budget ends; the next timer tick resumes | The same, for the tenant's waiting events |
| After a restart | Resumes from the saved cursor | Sends what still waits |
| Code | [`siem.go`](../internal/control/siem.go) `SIEMAuditPoller` | [`siem_queue.go`](../internal/control/siem_queue.go) `SIEMQueue` |

For a [BGP](glossary.md#bgp) routing anomaly, the tenant's
[incident](glossary.md#incident) is recorded before the
signal enters the queue, so export never delays an incident.

The [control plane](glossary.md#control-plane) builds the sender once, when it
starts. Three checks guard it:

- **Config load.** An unknown `PROBECTL_SIEM_PRESET`, an unknown
  `PROBECTL_SIEM_FORMAT`, or a remote endpoint that uses plain `http` makes
  config loading fail, and the control plane does not start
  ([`config.go`](../internal/config/config.go) lines 1612 to 1613, 2084 to 2086
  and 2207 to 2214, test `TestSIEMRejectsPlaintextRemote`).
- **Private [CA](glossary.md#ca).** Set `PROBECTL_SIEM_CA_FILE` to a mounted public PEM bundle
  when your SIEM uses a private issuer. Config load rejects an unreadable or
  certificate-less file; delivery verifies the certificate and hostname against
  that bundle. An `http` endpoint cannot use a CA bundle and is rejected when
  this key is set. A nonempty bundle replaces the system trust roots. On the
  [trial](getting-started.md), put the file into `deploy/compose/trial-files/` and name it
  `/trial/<file>`. Elsewhere, mount it into
  the control-plane container through [Helm](glossary.md#helm) `control.extraVolumes` and
  `control.extraVolumeMounts`, or a Compose volume override.
- **The builder.** With export disabled, it returns without logging. With export
  enabled, it logs a warning and leaves SIEM export off for an empty endpoint, a
  non-HTTPS endpoint or an unknown format
  ([`BuildSIEM`](../internal/control/siem.go) lines 45 to 84). The control plane
  keeps running. After config load, only the empty endpoint can reach this
  path from environment settings; the other two checks repeat the config check.

## What is forwarded

Every forwarded record becomes one canonical event with the same fields, whatever
the format: time, tenant, category, action, severity, actor, target, outcome,
message and a set of attributes
([`event.go`](../internal/siem/event.go) lines 72 to 84).

| Source | Action | Category | Severity | Wired in |
| --- | --- | --- | --- | --- |
| [Audit log](audit.md): config changes, logins, data access | the audit action name | `audit` | `info`, or `warning` when the outcome is `failure`, `failed`, `denied` or `error` | [`siem.go`](../internal/control/siem.go) lines 146 to 154 |
| [BGP](glossary.md#bgp) (Border Gateway Protocol) routing signals | `bgp.origin_change`, `bgp.possible_hijack`, `bgp.possible_leak`, `bgp.rpki_invalid` | `threat` | from the event's own severity | [`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go) line 929, [`incidents.go`](../internal/control/incidents.go) lines 584 to 588 and 633 to 638 |
| Threat-intelligence matches (IOC, indicator of compromise) | `ioc.<category>` | `threat` | from the signal | `serve_runtime.go` line 1010, [`threatintel.go`](../internal/control/threatintel.go) lines 111 to 113 |
| [NDR](glossary.md#ndr) (network detection and response)-lite detections | `ndr.<detector kind>` | `threat` | from the rule | `serve_runtime.go` line 1034, [`ndr.go`](../internal/control/ndr.go) lines 413 to 417 |
| [TLS](glossary.md#tls) (Transport Layer Security) posture findings | `tls.<finding kind>` | `threat` | from the finding | `serve_runtime.go` line 1137, [`tls.go`](../internal/control/tls.go) lines 113 to 121 |
| Compliance segmentation violations | `compliance.segmentation_violation` | `threat` | always `critical` | `serve_runtime.go` line 856, [`complianceapi.go`](../internal/control/complianceapi.go) lines 377 to 381 |

Signal severity maps `critical` to `critical`, `warning` to `warning` and
everything else to `info` ([`siem.go`](../internal/control/siem.go) lines 192 to
201).

Four rules narrow this table:

- **A plain route observation is dropped.** A [BGP](glossary.md#bgp)
  announcement whose origin matches the baseline is an observation, not a
  detection, so the BGP consumer returns before it builds a signal. It reaches
  neither the SIEM nor an [incident](glossary.md#incident) ([`incidents.go`](../internal/control/incidents.go)
  lines 625 to 632, test `TestBGPRouteObservationIsNotForwardedOrIncident`).
- **An unrecognised BGP event type is forwarded.** The consumer drops only the
  route observation. An event whose type the control plane does not know leaves
  as `bgp.unknown` ([`incidents.go`](../internal/control/incidents.go) lines 533 to 548).
- **Only these sinks are wired.** Other incident signals, such as [alert](glossary.md#alert)
  evaluations or path changes, join incidents and do not reach the SIEM.
- **The `configuration` category is defined and unused.** The mapper sends a
  signal whose plane is `change` to category `configuration`
  ([`siem.go`](../internal/control/siem.go) lines 184 to 189). No wired consumer
  emits that plane today.

The provider and [break-glass](glossary.md#break-glass) audit stream never goes to this SIEM. It has
[a destination of its own](#the-providers-own-stream), off until you name one.

Compliance violations pass a re-alert gate first. Across all replicas, a
violation is claimed once per policy and rule for each re-alert window, so a
replay or a second replica does not export it again. If the gate cannot be
reached, the consumer exports locally
([`complianceapi.go`](../internal/control/complianceapi.go) lines 351 to 361).
The window key is `PROBECTL_COMPLIANCE_REALERT`, in
[Configuration](configuration.md).

The detectors themselves, their rules and their confidence scores live on
other pages. See [NDR](ndr.md), [Threat intelligence](threat-intel.md),
[TLS observability](tls-observability.md), [BGP](bgp.md) and
[Compliance](compliance.md).

The audit stream is hash-chained and tamper-evident
([`audit.md`](audit.md)). Each forwarded audit event carries its sequence number
and chain hash as the attributes `audit.seq` and `audit.hash`
([`siem.go`](../internal/control/siem.go) lines 116 to 119), so your SIEM can
de-duplicate on them.

## Wire formats

A **wire format** is the exact byte layout your SIEM expects. Set it with
`PROBECTL_SIEM_FORMAT`. When you leave it empty, the preset picks the format.

| Format | Standard | Layout | Where the tenant goes |
| --- | --- | --- | --- |
| `syslog` | RFC (Request for Comments) 5424 | One line: priority, timestamp, message ID, then structured data `[probectl@32473 tenant="…" category="…" …]` | the `tenant` parameter |
| `cef` | ArcSight Common Event Format ([CEF](glossary.md#cef-and-ecs)) | `CEF:0\|probectl\|probectl\|1.0\|<action>\|<message>\|<severity 3, 6 or 9>\|<key=value extension>` | `cs1`, with `cs1Label=tenant` |
| `ecs` | Elastic Common Schema (ECS) 8.11.0, JSON | `event.*`, `user.name`, `labels.*`, `observer.*` | `organization.id` |
| `otlp` | [OTLP](glossary.md#otlp) ([OpenTelemetry](glossary.md#opentelemetry) Protocol) logs, JSON | `resourceLogs`, one resource per tenant | resource attribute `probectl.tenant_id` |

Code: [`format.go`](../internal/siem/format.go). The test
[`TestCEFFormat`](../internal/siem/siem_test.go) fixes the CEF header
(`CEF:0|probectl|probectl|1.0|ioc.botnet_c2|C2 beacon to known botnet|9|`) and the
`cs1=t1 cs1Label=tenant` pair.

The `syslog` and `cef` formatters remove control characters and escape line
breaks, so an attacker-controlled field cannot split one record into two
([`format.go`](../internal/siem/format.go) lines 94 to 122, test
`format_lineinjection_test.go`). The JSON formats rely on JSON string escaping. `syslog`, `cef` and `ecs` batches join records
with one newline each. An `otlp` batch groups records by tenant into one
`resourceLogs` entry per tenant ([`format.go`](../internal/siem/format.go) lines
391 to 411).

## Presets and authentication

A **preset** adapts the sender to one SIEM: the `Authorization` header and the
default format. You supply the endpoint, because it is your own ingest URL.

The presets are `generic`, `splunk`, `sentinel`, `elastic` and `chronicle`.
[Configuration](configuration.md#siem-export) lists each preset's header scheme
and default format.

Code: [`sender.go`](../internal/siem/sender.go) lines 38 to 107.

`PROBECTL_SIEM_AUTH_SCHEME` overrides the header when your target disagrees
with the preset. With
`basic`, the token is `user:password` and probectl base64-encodes it for you.
With `none`, probectl sends no `Authorization` header at all, whatever the
token is. This matters for **OpenSearch**, the Elastic-compatible engine many
teams self-host. It speaks ECS but uses [HTTP](glossary.md#http) (Hypertext Transfer Protocol) Basic, not an Elasticsearch [API](glossary.md#api)
(application programming interface) key, so use `PROBECTL_SIEM_PRESET=elastic` with `PROBECTL_SIEM_AUTH_SCHEME=basic`
(test `TestTheAuthSchemeCanBePinnedForTheTargetYouActuallyRun`).

The token travels only in a header. It never appears in a URL, a log line or an
API response (see [Security](#security)). Set it as a
[secret reference](secrets.md), not as plain text:
`PROBECTL_SIEM_TOKEN=env:SIEM_TOKEN_REF` makes the control plane read the real
value from the environment variable `SIEM_TOKEN_REF` at startup. The control
plane refuses to start if a reference cannot be resolved
([`resolve.go`](../internal/config/resolve.go) lines 23 to 65).

### Elastic and OpenSearch bulk delivery

With the `elastic` preset and `ecs` format, a page of several events sent to an
endpoint that ends in `/_doc` goes to the matching `/_bulk` URL as action and
document pairs. An endpoint that already ends in `/_bulk` is used as given, even
for a single event. A single event sent to a `/_doc` endpoint stays a plain
document request ([`sender.go`](../internal/siem/sender.go) lines 136 to 159).

The sender then reads the bulk receipt. It accepts the page only when the
reply says `errors: false`, lists exactly one item per sent event, and every
item has a 2xx status. A reply of HTTP 200 with a rejected item counts as a
failure, and the whole page is retried
([`sender.go`](../internal/siem/sender.go) lines 180 to 201, test
`TestElasticBulkRejectsIncompleteOrFailedReceipt`). Because a retry re-sends the
whole page, items the SIEM already accepted can arrive twice.

For OpenSearch, create a dedicated writer for the target index. The writer
needs bulk-write permission at both the cluster level and the index level
*(unverified here: this describes OpenSearch, which the repository does not
contain)* ([OpenSearch security permissions](https://docs.opensearch.org/latest/security/access-control/permissions/)).
The opt-in integration test
[`shipped_opensearch_integration_test.go`](../internal/siem/shipped_opensearch_integration_test.go)
checks the TLS connection, checks that each record arrives, and checks that the
writer cannot search the index.

### Splunk HEC

HEC is Splunk's HTTP Event Collector, its token-authenticated ingest endpoint.
With the `splunk` preset and `cef`, probectl posts plain text to the raw HEC
endpoint. probectl treats any 2xx HTTP reply as accepted and never asks Splunk for an
acknowledgment status, so it cannot see an acknowledgment that arrives later
([`sender.go`](../internal/siem/sender.go) lines 202 to 204). See Splunk's
[raw event format](https://help.splunk.com/en/data-management/collect-http-event-data/use-hec-in-splunk-enterprise/format-events-for-http-event-collector).

## How delivery works

The rule is that probectl does not silently drop a security event. A gap in a
security record looks the same as an attacker erasing their tracks. The two
streams meet that rule in different ways, and each has a limit you should know.

### Audit stream: a saved cursor

A **cursor** is a saved bookmark: "every event up to this number reached the
SIEM." probectl keeps one per tenant in the table `siem_delivery`, protected by
[RLS](glossary.md#rls) on [Postgres](glossary.md#postgres), so a tenant's scope sees only that tenant's row ([`0019_siem_delivery.sql`](../migrations/0019_siem_delivery.sql)).

On each timer tick the poller wakes, lists the tenants, and drains up to eight
of them in parallel, so one slow tenant cannot starve the rest
([`siem.go`](../internal/control/siem.go) lines 241 and 359 to 410). For one
tenant it does this, in order:

1. **Claim and read.** In a short database transaction it claims the tenant's
   row with its own owner ID and a lease, reads the cursor, and reads one page of
   audit events after it (100 events per page,
   [`export.go`](../internal/audit/export.go) line 35). It maps the page to SIEM
   events in memory and closes the transaction.
2. **Send.** With no transaction open, it posts the whole page as one HTTP
   request, and retries with growing waits until the request succeeds or a
   30-second budget ends ([`siem.go`](../internal/control/siem.go) lines 251 and
   481 to 488).
3. **Commit.** Only after a successful send, a second short transaction moves
   the cursor forward with a compare-and-set: it moves only if the cursor still
   holds the value read in step 1 and this poller still owns the claim.

If the send fails, the cursor does not move and the claim is released. The
next tick starts again from the same event. If a full page succeeded, the
poller reads the next page at once. A restart resumes from the cursor.

The claim is a safeguard against two replicas forwarding the same page. It is
a database row with an owner and a two-minute lease, so a replica that finds an
unexpired claim by another owner skips the tenant
([`siem.go`](../internal/control/siem.go) line 247, [`store/siem.go`](../internal/store/siem.go)
lines 82 to 110). The migration that added the claim columns is
[`0114_siem_delivery_claim.sql`](../migrations/0114_siem_delivery_claim.sql). The
poller itself runs only on the replica that holds the cluster's singleton lease
([`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go) lines 995 to 1148).

The safeguard can still duplicate. If a lease expires during a slow send, or the
cursor moves under a poller, two replicas can post the same page. The
compare-and-set then returns `committed=false`, and the poller logs
`siem cursor advanced concurrently; not rewinding`
([`siem.go`](../internal/control/siem.go) lines 500 to 506,
[`store/siem.go`](../internal/store/siem.go) lines 115 to 119). That fits
at-least-once delivery.

This is **at-least-once delivery**. probectl does not guarantee exactly-once
delivery. A crash after the SIEM accepted a page and before the cursor moved
re-sends that page after the restart. Your SIEM should de-duplicate on the pair
`(tenant, audit.seq)`.

### Threat stream: a queue per tenant

A consumer hands each security event to `Enqueue`, which stores it in the table
`siem_queue`, in the tenant's own rows, and returns. The consumer does not wait
for the SIEM, so a stalled SIEM holds up neither the detections behind it nor
another tenant's events ([`siem_queue.go`](../internal/control/siem_queue.go)).
A worker sends the tenant's events in one request as soon as they are stored, and
deletes them once the SIEM has accepted them. When a send fails for 30 seconds,
that tenant's events wait 30 seconds and go again; the audit poller also looks
for waiting events on each round, so another replica's events are not forgotten.
`TestSIEMQueueStallsOnlyTheTenantItConcerns` covers all of this with two tenants.

- **A restart loses nothing.** The events are in Postgres. An event sent right
  before a crash is sent again, so de-duplicate on its time, tenant, action and
  target.
- **One event is queued once.** A bus message that is delivered twice adds one row.
- **The queue is bounded.** `PROBECTL_SIEM_BUFFER` is how many events one tenant
  may have waiting. At the limit new ones wait for room, which slows that lane,
  because dropping them would be worse. The metrics below show it long before.
- **If Postgres refuses the event**, it is kept in memory and sent from there.

### The provider's own stream

What operators do, [break-glass](glossary.md#break-glass) included, is in a
separate audit stream that no tenant can read. Your tenants' SIEM never receives
it. To have it in a SIEM as well, name a destination that belongs to you and
nobody else:

```sh
PROBECTL_SIEM_PROVIDER_ENDPOINT=https://soc.provider.example/ingest
PROBECTL_SIEM_PROVIDER_TOKEN=env:PROVIDER_SIEM_TOKEN_REF
```

It works without `PROBECTL_SIEM_ENABLED`, has its own cursor, and marks each event
with `audit.stream` set to `provider`. The control plane refuses to start when the
two endpoints are the same ([`siem_provider.go`](../internal/control/siem_provider.go),
`TestProviderAuditStreamGoesOnlyToTheProvidersOwnSIEM`). The signed [write-once
export](audit.md) stays the record of proof: retention may prune an event from
the database before a SIEM that has been down for that long received it, and the
export starts after what was already pruned.

### There is no dead-letter queue

probectl has no dead-letter queue for SIEM delivery. A failed event is retried,
and an event that can never succeed (for example, a permanent HTTP 400 from the
SIEM) is retried for as long as the poller or worker runs. For the audit stream
that parks the cursor on that page and holds back every later page for the
tenant. Watch the backlog metrics below, and fix the cause at the SIEM. The
general [dead-letter replay](ops/dead-letter-replay.md) procedure covers other
queues, not this one.

## Redaction

Audit events are scrubbed before they leave the network. Two steps run in
order, both before any formatter sees the event
([`siem.go`](../internal/control/siem.go) lines 105 to 144):

1. **Key denylist.** A case-insensitive list of audit data keys has its values
   replaced with `[redacted]`. The key stays, so the SIEM sees the shape of the
   event without the value. The built-in list is `password`, `passwd`, `secret`,
   `token`, `api_key`, `apikey`, `authorization`, `cookie`, `private_key`,
   `client_secret` and `ssn`. `PROBECTL_SIEM_REDACT_KEYS` adds yours
   ([`siem.go`](../internal/control/siem.go) lines 35 to 38 and 87 to 75).
2. **Text scrub.** The remaining values, and the actor, action, target and
   outcome, pass through the governance scrubber, which blanks embedded secrets.
   See [Governance](governance.md) for what it matches.

`PROBECTL_SIEM_AUDIT_IDENTITY` decides how much of the actor stays readable.
The value `pseudonymize` also masks personal data. A masked copy cannot replace
the full local record, so probectl then keeps local audit rows until you
opt in with `PROBECTL_SIEM_AUDIT_PRUNE_MASKED`
([`siem.go`](../internal/control/siem.go) lines 105 to 132, and
[Configuration](configuration.md#siem-export)).

Threat signals pass through the always-mask secret scrubber before any SIEM
formatter sees them. It covers the action, title, target, prefix, summary,
attribute keys and values; the built-in sensitive-key list also replaces an
attribute's value with `[redacted]`. Source IPs and other identities remain
available to the SOC. `PROBECTL_SIEM_AUDIT_IDENTITY=pseudonymize` and the
operator-added `PROBECTL_SIEM_REDACT_KEYS` apply to audit events, not threat
signals ([`siem.go`](../internal/control/siem.go) lines 155 to 192).

## Security

- **TLS out.** The sender uses the hardened HTTP client in
  [`internal/crypto`](../internal/crypto/tls.go): TLS 1.2 or later, modern
  [AEAD](glossary.md#aead) cipher suites, and **certificate validation always on**. No SIEM key
  turns validation off, and no code path for this feature sets
  `InsecureSkipVerify` (guardrail
  G7-12 in [Guardrails](guardrails.md)).
  The client trusts the operating system's root certificates. There is no key
  for a private [CA](glossary.md#ca) (certificate authority) file, so a SIEM with a private certificate authority works
  only when that CA is in the control plane's system trust store.
- **HTTPS endpoint.** The configuration check and the builder accept an
  `https` URL, or an `http` URL whose host is `localhost` or a loopback [IP](glossary.md#ip) (Internet Protocol)
  address, for local testing ([`config.go`](../internal/config/config.go) lines
  2084 to 2088, [`siemapi.go`](../internal/control/siemapi.go) lines 189 to 207,
  test `TestBuildSIEMGating`). Any other `http` URL disables the export.
- **Proxies and redirects.** The client honours the standard `HTTPS_PROXY`,
  `HTTP_PROXY` and `NO_PROXY` variables. It refuses a redirect that downgrades
  HTTPS to HTTP or that sends credential headers to another origin
  ([`tls.go`](../internal/crypto/tls.go) lines 208 to 212 and 240 to 261).
- **No credentials in URLs or logs.** The token is sent only as a header.
  Delivery errors name the HTTP status or the failure type, never the URL,
  because a URL can carry a query-string credential (test
  `TestHTTPSenderErrorsDoNotExposeDestinationCredentials`).
- **Secrets.** Set `PROBECTL_SIEM_TOKEN` as a secret reference. The control
  plane also adds the token to the list of values its diagnostics and support
  bundles scrub ([`diagnostics.go`](../internal/control/diagnostics.go) line 532,
  [`support.go`](../cmd/probectl-control/support.go) line 99).

### Tenant scoping

Each forwarded event carries the tenant that owns it:

- **Audit events.** The poller reads each tenant inside that tenant's database
  scope, and the mapper stamps the event with the stream key of the drained
  scope ([`siem.go`](../internal/control/siem.go) lines 231 to 234 and 437 to
  461). One batch holds one tenant's events.
- **Threat signals.** Each signal carries the tenant its consumer bound. How
  strong that binding is depends on the bus lane the record arrived on. On a
  tenant-namespaced lane, the lane names the tenant and wins. On the shared
  pooled lane, the tenant is the message key that the producer sets, which the
  code itself calls forgeable
  ([`bgp_tenant.go`](../internal/control/bgp_tenant.go) lines 27 to 33).
  - BGP and compliance refuse the shared lane when
    `PROBECTL_INGEST_STRICT_TENANT_LANES` is on. The BGP consumer also rewrites
    the payload tenant to the authenticated value and rejects any disagreement
    ([`bgp_tenant.go`](../internal/control/bgp_tenant.go) lines 34 to 57).
  - NDR has tenant binding and the same strict switch
    ([`ndr.go`](../internal/control/ndr.go) lines 77 to 88, 147 and 160).
  - IOC and TLS have no strict switch. On the shared lane they require the
    payload tenant to equal the key
    ([`lane_tenants.go`](../internal/control/lane_tenants.go) lines 30 to 40).
  - The compliance consumer also rejects flows whose tenant disagrees with the
    lane and drops records with no tenant
    ([`complianceapi.go`](../internal/control/complianceapi.go) lines 280 to 318).

  So the route decides the tenant only on a namespaced lane or in strict mode.
  The strict switch, and the profiles that turn it on, are described in
  [Configuration](configuration.md#flow-collector-probectl-flow-agent).

See [Tenant isolation](isolation.md) for the model behind this.

## One example: forward to Splunk

This example follows one deployment, from configuration to a posture check. Its
endpoint, `splunk.example:8088`, is a reserved example host.

**1. Configure.** Put these in the control plane's environment. The token is a
[secret reference](secrets.md): it names the variable `SIEM_TOKEN_REF`, which your secret
manager sets. On the [trial](getting-started.md) both go into the file
`deploy/compose/trial.env`, so add the line `SIEM_TOKEN_REF=<your token>` there.

```sh
PROBECTL_SIEM_ENABLED=true
PROBECTL_SIEM_PRESET=splunk
PROBECTL_SIEM_ENDPOINT=https://splunk.example:8088/services/collector/raw
PROBECTL_SIEM_TOKEN=env:SIEM_TOKEN_REF
```

At startup the control plane resolves the reference, builds a `cef` formatter
(the `splunk` preset's default) and a sender that sets
`Authorization: Splunk <token>`. It logs `siem export enabled`
([`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go) line 1000).

**2. Find the command.** The CLI wraps the status route:

```sh
go run ./cmd/probectl siem -h
```

The command prints group help to stdout, exits 0 and makes no API request:

```text
siem — SIEM export status

Subcommands:
  status             GET /v1/siem/status

Flags: --query k=v (repeatable), --body JSON, global --json
```

```sh
go run ./cmd/probectl siem status -h
```

```text
usage: GET /v1/siem/status [--query k=v] [--body JSON | --body-file <0600-file|->]
show SIEM export posture
```

**3. Check the posture.** Run `probectl siem status` against your control
plane. The reply is the JSON object that the next section describes. For this
configuration it reports `reason: "configured"`, `preset: "splunk"`,
`format: "cef"` and `endpoint_host: "splunk.example:8088"`, and it does not
contain the path `/services/collector/raw` or the token. The test
`TestSIEMStatusAPIIsSanitized` asserts that the export is enabled, configured
and running, the preset, format and host, the endpoint, TLS and token flags, the
poll interval and buffer size, a redaction count above the built-in list, and
that the token, the path and the query string are absent. It does not assert
`reason`. Recorded `go test -count=1 -v` lines (filtered to result lines):

```text
--- PASS: TestBGPRouteObservationIsNotForwardedOrIncident (0.10s)
--- PASS: TestBGPRoutingSignalIsForwardedToTheSIEM (0.00s)
--- PASS: TestSIEMStatusAPIIsSanitized (0.00s)
--- PASS: TestSIEMStatusAPIDisabled (0.00s)
--- PASS: TestSIEMStatusRequiresHTTPSEndpoint (0.00s)
ok  	github.com/ctlplne/probectl/internal/control	0.991s
--- PASS: TestCEFFormat (0.00s)
--- PASS: TestForwarderBackpressureNoDrop (0.26s)
ok  	github.com/ctlplne/probectl/internal/siem	0.611s
```

Re-run them with
`go test ./internal/control -run 'TestSIEMStatus|TestBGP.*SIEM|TestBGPRouteObservation' -v` and
`go test ./internal/siem -run 'TestCEFFormat|TestForwarderBackpressureNoDrop' -v`.

**4. Know what arrives.** probectl posts one HTTP request per page of up to
100 audit events, with the CEF lines joined by newlines
([`siem.go`](../internal/control/siem.go) lines 480 to 488,
[`forwarder.go`](../internal/siem/forwarder.go) lines 110 to 114). Each line's
header starts `CEF:0|probectl|probectl|1.0|` and whose extension holds
`cs1Label=tenant` and `cs1=<tenant ID>`. For a BGP hijack signal, the line
carries the action `bgp.possible_hijack` and `cat=threat` (test
`TestBGPRoutingSignalIsForwardedToTheSIEM`).

## Check delivery posture

`GET /v1/siem/status` answers "is this being forwarded, to what, and does it arrive". It needs
the `diagnostics.read` permission, which migration
[`0034_diagnostics.sql`](../migrations/0034_diagnostics.sql) grants to the
default tenant's `admin` role ([`v1.go`](../internal/control/v1.go) line 159). The same
data appears in the CLI (`probectl siem status`) and in the Admin screen titled
**SIEM export posture**
([`SIEMPostureCard.tsx`](../web/src/routes/admin/SIEMPostureCard.tsx)).

The reply is **posture, never values**. It reports whether an endpoint and a
token are configured, and shows the endpoint as `host:port` without scheme,
path or query. The handler is [`siemapi.go`](../internal/control/siemapi.go).

| Field | Meaning |
| --- | --- |
| `id`, `name`, `summary` | the fixed identifiers `siem` and `SIEM export`, and a one-line text for the current `reason` |
| `enabled` | `PROBECTL_SIEM_ENABLED` is set |
| `configured`, `siem_running` | `configured` means enabled with an allowed endpoint and format. `siem_running` reads the local async threat worker's live state; it is false before the worker starts or after it stops. The audit poller is a separate cluster singleton. Whether events arrive is in the next two rows |
| `waiting_events`, `waiting_since` | how many of this tenant's audit records and security events the SIEM has still to accept, and since when the oldest waits. A few are normal: they go out with the next round. Audit records count up to 10,000. Both are absent when they could not be read |
| `trouble`, `trouble_http_status`, `trouble_since` | why the last delivery failed: `certificate` (not one that this server trusts), `name_not_found`, `refused` (nothing listens there), `timeout`, `network`, `http_status` with the status, or `not_acknowledged`. Absent when it succeeded or nothing waits. With several control planes, only the one that sends knows it |
| `reason` | `disabled`, `missing_endpoint`, `insecure_endpoint`, `invalid_format` or `configured` |
| `preset`, `format` | the resolved preset and wire format |
| `endpoint_configured`, `endpoint_tls_configured`, `endpoint_host` | whether an endpoint is set, whether it actually uses HTTPS, and its `host:port`; loopback HTTP is allowed but reports TLS as false |
| `token_configured` | whether a token is set |
| `audit_poll_interval`, `buffer_size` | the drain cadence, and how many security events one tenant may have waiting |
| `redact_key_count` | the number of redaction keys in effect, built-in plus yours |
| `streams` | always `["audit","threat"]` |
| `tls_required`, `no_drop_delivery` | TLS is required for remote endpoints, with a loopback HTTP exception. `no_drop_delivery` says that both streams wait in Postgres and are never dropped |

The Admin screen puts this into words in its first row, **Arrival**: "Everything has
arrived", or "Not arriving: 41 events wait" with the cause and the setting to check.
To alert on it, use the backlog gauges on `/metrics`, which the poller
registers, as totals and never per tenant
([`siem.go`](../internal/control/siem.go) lines 321 to 334):

| Metric | Meaning |
| --- | --- |
| `probectl_siem_export_backlog_events` | audit events waiting for delivery, summed over tenants |
| `probectl_siem_export_backlog_max_events` | the largest single-tenant backlog |
| `probectl_siem_export_backlog_tenants` | how many tenants are behind |
| `probectl_siem_queue_events` | security events waiting, summed over tenants |
| `probectl_siem_queue_oldest_seconds` | how long the oldest of them has waited |
| `probectl_siem_provider_backlog_events` | provider audit events the provider's own SIEM has not accepted yet |

## Configuration keys

The key table, with each default, lives in
[Configuration](configuration.md#siem-export). This page uses these keys:

| Key | What it controls |
| --- | --- |
| `PROBECTL_SIEM_ENABLED` | the master switch |
| `PROBECTL_SIEM_PRESET` | the header scheme and default format |
| `PROBECTL_SIEM_FORMAT` | the wire format |
| `PROBECTL_SIEM_ENDPOINT` | your ingest URL |
| `PROBECTL_SIEM_TOKEN` | the ingest credential, as a secret reference |
| `PROBECTL_SIEM_AUTH_SCHEME` | an override for the header scheme |
| `PROBECTL_SIEM_POLL_INTERVAL` | how often the audit poller wakes |
| `PROBECTL_SIEM_BUFFER` | how many security events one tenant may have waiting |
| `PROBECTL_SIEM_PROVIDER_ENDPOINT`, `PROBECTL_SIEM_PROVIDER_TOKEN`, `PROBECTL_SIEM_PROVIDER_PRESET`, `PROBECTL_SIEM_PROVIDER_CA_FILE` | the provider's own destination for its audit stream |
| `PROBECTL_SIEM_REDACT_KEYS` | extra audit keys to scrub |
| `PROBECTL_SIEM_AUDIT_IDENTITY` | clear or masked actor identity |
| `PROBECTL_SIEM_AUDIT_PRUNE_MASKED` | prune local rows after a masked export |

The loader is [`config.go`](../internal/config/config.go) lines 1611 to 1626. The
`multi-tenant` and `regulated` deployment profiles refuse to start without
`PROBECTL_SIEM_ENABLED` and an endpoint, because local audit rows are pruned
only up to the SIEM cursor
([`config.go`](../internal/config/config.go) line 1910).

## Failure modes

| You see | Cause | What to do |
| --- | --- | --- |
| Status `reason` is `disabled` | `PROBECTL_SIEM_ENABLED` is off | Enable it. |
| `missing_endpoint` | Enabled, endpoint empty. The log says `export disabled` | Set `PROBECTL_SIEM_ENDPOINT`. |
| The control plane does not start and names `PROBECTL_SIEM_ENDPOINT`, `_FORMAT` or `_PRESET` | Config load rejected a remote `http` endpoint or an unknown format or preset | Use an `https` URL and a listed value. |
| `insecure_endpoint`, `invalid_format` | A second check in the builder and status handler. Config load rejects these values first, so environment settings do not normally reach it | Fix the setting. |
| Log `siem batch paused; resumes next tick`, backlog gauges rise | The SIEM is down, slow or answering with an error status | Fix the SIEM. The audit stream resumes from the cursor. |
| Log `siem: the queue pauses for this tenant`, `probectl_siem_queue_events` rises | The SIEM refuses or does not answer that tenant's security events | Fix the SIEM. The events wait in Postgres and go out on their own. |
| Log `siem: the tenant's queue is full, waiting for room` | The SIEM has been away for a long time and the tenant has reached `PROBECTL_SIEM_BUFFER` | Fix the SIEM. Raise the limit if the outage must last. |
| Delivery fails with a certificate error | The SIEM's certificate is not signed by a trusted CA or its hostname does not match | Set `PROBECTL_SIEM_CA_FILE` to a mounted public PEM bundle for its issuer, or add that CA to the system trust store; keep hostname verification on. |
| Events appear twice in the SIEM | A page was re-sent after a failure or crash | De-duplicate on `(tenant, audit.seq)`. |
| No `bgp.*` event for a route you saw | It was a plain observation | Expected. See [What is forwarded](#what-is-forwarded). |
| Elastic reports success but items are absent | A bulk receipt listed a rejected item | probectl retries the page. Check the index permissions. |

## Inbound syslog is a different feature

probectl can also **receive** syslog from network devices. That is an input for
incident correlation. It is not SIEM export and does not make probectl a
log-search system. The receiver is a separate listener, set up in
[Configuration](configuration.md#syslog-receiver).

It is TLS-only, and a missing TLS configuration fails closed
([`ingest.go`](../internal/siem/ingest.go)). Each sender is a registered source
bound to one tenant, and the tenant comes from that registration, never from
the message. An [HMAC](glossary.md#hmac) sender must frame each line as
`v2=<unix-seconds>:<32-lowercase-hex-nonce>:<64-lowercase-hex-mac> <exact-syslog-line>`.
The MAC is HMAC-SHA256 through `internal/crypto` over the exact bytes
`probectl-syslog-v2\n<seconds>\n<nonce>\n<tenant-uuid>\n<source-name>\n<exact-syslog-line>`.
Generate a fresh 16-byte random nonce for every line. The receiver allows at
most five minutes of clock skew and stores the nonce with the event in one
tenant-scoped PostgreSQL transaction. A replay remains denied across receiver
restarts and replicas. The old `sha256=<hmac>` body-only frame is rejected; update
senders before enabling this receiver version. HMAC sources require the durable
PostgreSQL device store and refuse startup with a memory store. Expired nonce
claims are pruned per tenant outside the ingest path after 15 minutes.

A source can instead authenticate with its configured TLS client certificate
subject. If a sender presents a signature token, an invalid HMAC never falls
back to certificate authentication. The receiver rejects malformed, oversized,
unsigned, forged, replayed and rate-limited frames before storing an event
([`ingest.go`](../internal/siem/ingest.go)).

Each stored event records its provenance (source name, address, authentication method, wire format and client certificate subject): see [syslog and config archive](device-telemetry.md#syslog-and-config-archive).
