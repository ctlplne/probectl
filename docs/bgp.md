# BGP & routing monitoring — know the moment the internet starts sending your traffic the wrong way

> - **Kind:** Concept
> - **What it is:** The overview of probectl's routing plane: how it watches [BGP](glossary.md#bgp) (Border Gateway Protocol) announcements from two sources, public route collectors and your own routers, and turns anomalies for your address blocks into [incident](glossary.md#incident) signals.
> - **Why it exists:** A hijack or a [route leak](glossary.md#route-leak) happens in how the rest of the internet routes toward you, so your own dashboards stay green while traffic goes the wrong way. This page explains what probectl listens to, what it compares it with, what it refuses to trust, and what it never does.
> - **Use it when:** You want to understand the BGP plane before you deploy it, you need to know what each source authenticates and where the [tenant](glossary.md#tenant) comes from, or you are deciding what a BGP event can and cannot tell you.
> - **Read before:** [Architecture](architecture.md), for the [control plane](glossary.md#control-plane), the [message bus](glossary.md#message-bus) and the stores this plane feeds.
> - **Read after:** [Deploying BGP monitoring](bgp-deploy.md), for the steps that run the analyzer and the [BMP](glossary.md#bmp) listener, and [Configuration](configuration.md#bgp-routing-intelligence), for every key and default.

## What BGP monitoring is

**BGP** is how the tens of thousands of independent networks that make up the
internet tell each other where your addresses live: "to reach `203.0.113.0/24`,
send the traffic to me." Each network is an **autonomous system**, identified
by an [ASN](glossary.md#asn) (autonomous system number, for example `AS64496`).
BGP monitoring is probectl listening to that global conversation for the parts
that mention *your* address blocks, and telling you when something looks wrong.

Think of BGP as the world's gossip-based postal routing: there is no central
map, every post office tells its neighbors which mail it can deliver, and they
pass it on. It works well until someone, by mistake or malice, announces "send
me all the mail for that street," and the neighbors believe them. Monitoring is
the smoke detector for that moment.

The plane has detail pages that own their topics. This page stays at the
overview and mechanism level.

| Topic | Page |
| --- | --- |
| Connecting your own router, and what you hear when somebody else announces your addresses | [Your own BGP routers](bgp-own-routers.md) |
| AS paths over time for a monitored prefix, [RPKI](glossary.md#rpki) posture, comparison with IRR (Internet Routing Registry) records | [AS-path history](bgp-as-path-history.md) |
| Which public collector peers saw your prefix, and which origins, over time | [Prefix visibility](bgp-prefix-visibility.md) |
| Router session loss and flap findings from BMP | [BMP session history](bgp-session-history.md) |
| Router-local selected-RIB (routing information base) bindings and routing source staging | [Routing bindings](bgp-routing-bindings.md) |
| Flow records joined to routing and peering context | [Flow routing and peering](flow-routing-and-peering.md) |
| Running the analyzer and the BMP listener | [Deploying BGP monitoring](bgp-deploy.md) |

## Why it exists

Two things go wrong in BGP, both routinely, and both invisible from inside your
own network:

- A **hijack**: another network announces your address block, or a
  *more-specific* slice of it (a smaller block, which always wins), and traffic
  meant for you flows to them instead. This is how interception and sudden
  outages happen.
- A **[route leak](glossary.md#route-leak)**: a network re-announces routes it
  shouldn't, and traffic that should take a short, trusted path detours through
  a congested or hostile one.

The cruel part: your own dashboards stay green the whole time, because the
fault is *upstream*, in how the rest of the world routes toward you. You want
this if you run your own address space, peer with anyone, or have ever watched
traffic disappear while every internal light stayed on.

## How it works

The model: listen to what the world is saying about your prefixes, and compare
it to what *should* be true.

1. **Listen.** probectl reads announcements from two kinds of source. The first
   is public **route collectors**: independent vantage points run by
   [RouteViews and RIPE RIS](glossary.md#ris-and-routeviews) (Routing
   Information Service) that record what they hear other networks announce.
   probectl reads their live RIS Live stream, or archive files you supply in
   [MRT](glossary.md#mrt) format (a standard binary record format, RFC 6396,
   including BGP4MP extended timestamps with microsecond precision). The second
   is your own routers. The short way is an agent on the router's own computer: it
   passes on what the router says over [BMP](glossary.md#bmp) (BGP Monitoring
   Protocol), and the control plane compares it with the prefixes you watch the
   moment it arrives ([Your own BGP routers](bgp-own-routers.md)). For routers that
   encrypt BMP themselves there is `probectl-bmp-listener`, which accepts their direct
   route-monitoring stream over [mTLS](glossary.md#mtls) (mutual [TLS](glossary.md#tls)) and publishes it into the
   same tenant-scoped event path.
2. **Filter to you.** The analyzer keeps only the announcements that touch the
   prefixes you declared as yours, and a more-specific slice of one counts as
   touching it ([`monitor.py`](../analyzer/probectl_analyzer/monitor.py) `_match`).
3. **Check against ground truth.** For each one it asks: did the
   [origin AS](glossary.md#origin-as) change? Is the origin outside the list you
   allow? Does a network you marked no-transit appear mid-path? And, using
   [RPKI](glossary.md#rpki) (Resource Public Key Infrastructure, a signed
   registry of which AS is *allowed* to originate which prefix), is the
   announcement [ROA](glossary.md#roa)-valid, ROA-invalid, or unknown? A
   ROA-invalid origin change for your prefix is a high-confidence alarm.
4. **Correlate.** A confirmed anomaly becomes one entry on your incident
   timeline, tied to the other planes (for example the synthetic tests that
   began failing the same second), not a lonely BGP [alert](glossary.md#alert) you interpret by
   yourself. The control plane's incident consumer does this
   ([`incidents.go`](../internal/control/incidents.go) `handleLane`).

The two sources differ in what they can prove, as the table shows.

| | Public collectors (the analyzer) | Your routers (the BMP listener) |
| --- | --- | --- |
| Program | Python `analyzer/`, started and supervised by `probectl-control bgp-analyzer` ([`runner.go`](../internal/bgp/runner.go)) | `probectl-bmp-listener` ([`main.go`](../cmd/probectl-bmp-listener/main.go)) |
| What it takes in | RIS Live websocket, MRT files you supply, an RPKI VRP (validated ROA payload) export ([`pipeline.py`](../analyzer/probectl_analyzer/pipeline.py), [`rislive.py`](../analyzer/probectl_analyzer/rislive.py)) | BMP route-monitoring frames from routers that hold a registered mTLS certificate ([`bmp.go`](../internal/bgp/bmp.go)) |
| Where the tenant comes from | `tenant_id` in the analyzer's config file, which the Go supervisor re-reads and enforces on every event | the [SPIFFE](glossary.md#spiffe) (Secure Production Identity Framework For Everyone) identity in the router's client certificate |
| Event types it emits | `origin_change`, `possible_hijack`, `possible_leak`, `rpki_invalid` | `route_observation`, and `origin_change` when a peer's origin for a prefix flips |
| Bus topic | `probectl.bgp.events`, on the tenant's own lane when one is set | `probectl.bgp.events`, on the tenant's own lane when one is set |

## BGP / routing intelligence

This section is the mechanism. [What BGP monitoring is](#what-bgp-monitoring-is)
defines BGP, autonomous systems and ASNs. The BGP plane's analyzer is the one
probectl component written in **Python** (`analyzer/`), because Python has the
richest BGP and MRT tooling; `internal/bgp` bridges it into the Go control
plane. The analyzer ingests **public** collector data (RouteViews and RIPE RIS
MRT dumps and the **RIS Live** websocket) and never peers with a customer's
routers. It does per-prefix AS-path monitoring with origin-change,
possible-hijack and possible-leak detection and RPKI (RFC 6811) validation, and
it emits `probectl.bgp.events`. Direct router sessions are the job of the
separate BMP listener, described below.

```mermaid
%%{init: {'theme':'base','themeVariables':{'background':'#0d1117','primaryColor':'#161b22','primaryTextColor':'#e6edf3','primaryBorderColor':'#3b82f6','lineColor':'#8b949e','secondaryColor':'#21262d','tertiaryColor':'#0d1117','clusterBkg':'#161b22','clusterBorder':'#30363d','fontFamily':'ui-monospace, SFMono-Regular, Menlo, monospace'},'flowchart':{'curve':'basis','nodeSpacing':55,'rankSpacing':55,'padding':12}}}%%
flowchart LR
    RV["RouteViews / RIS<br/>MRT file you supply"] --> MRT["mrt.py<br/>streaming parser"]
    RL["RIS Live<br/>websocket (JSON)"] --> RIS["rislive.py<br/>reconnecting client"]
    VRP["RPKI validator<br/>VRP set (rpki-client/Routinator)"] --> RPKI["rpki.py<br/>RFC 6811"]

    MRT --> MON["monitor.py<br/>per-prefix baseline +<br/>origin/hijack/leak"]
    RIS --> MON
    RPKI --> MON
    MON --> SINK["emit.py<br/>JSONL probectl.bgp.events"]

    SINK -->|JSON Lines| BRIDGE["internal/bgp<br/>validate tenant → protobuf"]
    ROUTERS["Your routers<br/>BMP over mTLS"] --> BMPL["probectl-bmp-listener<br/>tenant from SPIFFE cert"]
    BMPL --> BUS
    BRIDGE -->|"probectl.bgp.v1.BGPEvent<br/>(tenant-keyed)"| BUS["bus<br/>probectl.bgp.events"]
    BUS --> CP["control plane<br/>re-binds tenant → incidents, topology"]
```

### What the analyzer fetches, and how it treats it

The analyzer takes in four things. Each one is untrusted input, because a
public collector, a validator export and a file you downloaded can all be wrong
or hostile ([guardrail 10](guardrails.md), [guardrail 12](guardrails.md)).

| Input | How it arrives | How it is bounded | If it fails |
| --- | --- | --- | --- |
| RPKI VRP export | A local file (`rpki_vrp_file`), or an HTTPS URL (`rpki_vrp_url`) the analyzer fetches itself ([`pipeline.py`](../analyzer/probectl_analyzer/pipeline.py)) | The default TLS context validates the certificate; redirects are refused before a second URL is contacted; a 30-second timeout; streamed and capped at 1 GiB ([`rpki.py:36`](../analyzer/probectl_analyzer/rpki.py)) | The run degrades to RPKI `unknown` and analysis continues on fetch or redirect failure |
| MRT archive | A file you download and decompress yourself, passed with `--mrt`; the analyzer fetches no archives ([`__main__.py:46-48`](../analyzer/probectl_analyzer/__main__.py)) | Streamed one route at a time; a record longer than 16 MiB is skipped or refused ([`mrt.py:67`](../analyzer/probectl_analyzer/mrt.py), `mrt.py:226-300`) | A malformed record is logged and skipped, not fatal |
| RIS Live stream | A websocket to `wss://ris-live.ripe.net/v1/ws/` ([`rislive.py:31`](../analyzer/probectl_analyzer/rislive.py)) | Each message is charged against a memory budget before it is parsed (`rislive.py:216-250`); a collector name over 253 characters is refused (`rislive.py:170-171`) | A malformed message is logged and skipped (`rislive.py:149-150`); a dropped socket reconnects with a doubling backoff (`rislive.py:289-302`) |
| Recorded RIS Live capture | A JSON (JavaScript Object Notation) Lines file passed with `--replay` | The same parsing and budget as the live stream | The same per-message skip |

How each guarantee is met:

- **TLS is validated.** The VRP fetch builds its context with
  `ssl.create_default_context()`, which verifies the server certificate and
  host name. It refuses a non-`https` URL before it opens a connection, unless
  the config sets `rpki_vrp_allow_insecure` for local development
  (`pipeline.py:53-64`, [`config.py:46`](../analyzer/probectl_analyzer/config.py);
  tested by `test_load_vrp_refuses_http_url_without_fetching` and
  `test_load_vrp_refuses_file_url_without_fetching` in
  [`test_cli_and_pipeline.py`](../analyzer/tests/test_cli_and_pipeline.py)). The
  RIS Live URL is `wss://`, and the `websockets` client verifies certificates
  for a `wss://` URL by default *(library behaviour; the analyzer passes no
  override at `rislive.py:292`)*.
- **Nothing is cached to disk.** The VRP set is read once when the analyzer
  starts (`__main__.py:39`) and lives in memory only. A restart reads it again.
- **The VRP export is reduced as it streams.** `overlapping()`
  ([`rpki.py:263-281`](../analyzer/probectl_analyzer/rpki.py)) keeps only the
  ROAs that overlap a monitored prefix, which gives the same RFC 6811 verdicts
  for every announcement the monitor validates. A real validator export (about 100 MB and 600 thousand ROAs) used to be
  loaded whole ([`pipeline.py:35-37`](../analyzer/probectl_analyzer/pipeline.py)).
  The loader now parses it one entry at a time, and
  `test_memory_stays_bounded_for_a_large_export` in
  [`test_rpki_stream.py`](../analyzer/tests/test_rpki_stream.py) streams a
  200,001-entry export and asserts that the scan count is 200,001 and one ROA
  is kept. The page states no memory figure.
- **A subscription carries no tenant data.** The RIS Live subscribe message
  holds only `type: UPDATE` and, if you set `collector`, a host name
  (`rislive.py:272-275`). Prefix matching happens locally, so the analyzer
  receives more inbound data than an upstream prefix filter would send.
  Choose a collector to bound the feed.
- **Each live event names its collector.** The `host` field of the RIS message
  becomes the event's `collector` field, for example `rrc00.ripe.net`
  (`rislive.py:169`, [`monitor.py:266-268`](../analyzer/probectl_analyzer/monitor.py)).

### The seam between Python and Go

**Streaming, never buffered.** `mrt.py` is a bounds-checked RFC 6396 reader
that yields one route at a time (TABLE_DUMP_V2 records, which are a collector's saved routing table, and BGP4MP records, which are individual UPDATE messages the collector heard), so a
multi-gigabyte dump is never loaded into memory as a whole RIB. RIS Live's
parsing core is transport-agnostic (so it can be replayed in tests), and the
live client owns the reconnect and backoff loop.

**The seam is a stable JSON schema.** The analyzer writes events as JSON Lines
to standard output or `--out` ([`emit.py:26-35`](../analyzer/probectl_analyzer/emit.py)),
a dependency-light, language-neutral contract. `internal/bgp` is the bridge
([`bridge.go:162-206`](../internal/bgp/bridge.go)). For each line it:

1. parses the JSON, and skips a malformed line;
2. refuses an event with no `tenant_id`, no prefix or an unknown `event_type`
   ([`event.go:42-53`](../internal/bgp/event.go)): the bridge **fails closed**
   on any event missing a tenant;
3. refuses an event whose `tenant_id` differs from the tenant the supervisor
   was started with (`bridge.go:183-190`), so the payload cannot switch
   tenants;
4. translates it to the canonical `probectl.bgp.v1.BGPEvent` protobuf and
   publishes it on the bus, keyed by tenant, on that tenant's own lane
   (`probectl.t-<slug>.bgp.events`) when `PROBECTL_BGP_ANALYZER_BUS_NAMESPACE`
   is set (`bridge.go:108-131`).

The supervisor refuses to start without a tenant
([`runner.go:62-64`](../internal/bgp/runner.go)) and takes that tenant from the
analyzer's config file, not from the payload. A live source restarts after any
exit with a bounded, doubling backoff (`runner.go:87-127`; restart keys and defaults in [Configuration](configuration.md#bgp-routing-intelligence)).

BGP collector ingestion is per tenant by decision of record
([`adr/bgp-ingest-model.md`](adr/bgp-ingest-model.md)): each monitored tenant
runs its own analyzer subprocess on its own copy of the feeds, so there is no
cross-tenant state to scope. This is unlike the open-data and threat feeds,
which are ingested once and then scoped per tenant. RouteViews and RIS are open
data; their acceptable-use terms and per-source provenance are tracked for
[MSP](glossary.md#msp) (managed service provider) and commercial resale, and are irrelevant to single-tenant self-hosted use.

### What the BMP listener accepts, and who it trusts

`probectl-bmp-listener` accepts BMP sessions that your routers open to it.
Nothing here is fetched. The tenant is never read from the BMP payload.

1. **TLS 1.3 with a client certificate.** The listener is a
   `tls.Listen` socket ([`main.go:205`](../cmd/probectl-bmp-listener/main.go))
   with the probectl server policy: TLS 1.3 floor, a client certificate
   required and verified against `--tls-ca`, and session resumption off so the
   checks below run on every handshake
   ([`tls.go:59-70`](../internal/crypto/tls.go),
   [`mtls.go:115-130`](../internal/crypto/mtls.go)). A connection that is not
   TLS is refused (`errPlaintextBMP`, [`bmp.go:109`](../internal/bgp/bmp.go),
   `bmp.go:1012-1015`; test `TestBMPPeerIdentityRefusesPlaintext`).
2. **A BMP-shaped SPIFFE identity.** The certificate must carry a
   [SPIFFE](glossary.md#spiffe) URI of the dedicated BMP shape. An agent
   certificate fails at the handshake
   ([`mtls.go:29-34`](../internal/crypto/mtls.go),
   [`spiffe.go:81-83`](../internal/crypto/spiffe.go)).
3. **A registered certificate.** During the handshake the listener looks up the
   exact tenant, identity, SPIFFE ID and serial in the enrollment registry. A
   certificate signed by your [CA](glossary.md#ca) (certificate authority) but never issued is refused
   (`mtls.go:57-83`, `bmp.go:756-768`; test
   `TestBMPListenerRefusesUnregisteredSelfIssuedRouter`).
4. **Not revoked.** The listener loads a revocation snapshot before it listens
   and refuses to start without one ([`main.go:190-192`](../cmd/probectl-bmp-listener/main.go)).
   It checks the snapshot at the handshake, on every frame, and on a liveness
   sweep, so a router revoked mid-session loses its session
   (`bmp.go:747`, `bmp.go:852`, `bmp.go:590-638`).
5. **The tenant comes from the certificate.** `bmpPeerIdentity` reads the
   tenant and router ID from the verified SPIFFE ID (`bmp.go:1012-1039`), and
   every event is stamped with that tenant (`bmp.go:901`, `bmp.go:923`).
6. **A lane-bound listener serves one tenant.** With `--bus-namespace` and
   `--tenant-id` set, a router that belongs to another tenant is refused after
   authentication (`bmp.go:769-773`, [`main.go:337-343`](../cmd/probectl-bmp-listener/main.go);
   test `TestBMPLaneBoundListenerServesOnlyItsTenant`). Every event is then
   published on `probectl.<ns>.bgp.events` (`bmp.go:426-431`). A listener with
   no namespace routes through the isolation router and serves every tenant's
   routers, which suits only a single-tenant deployment.

The listener turns a route announcement into a `route_observation` event with
confidence 0. It becomes `origin_change` (confidence 0.7, severity warning)
only when the same router peer previously announced that prefix from a
different origin (`bmp.go:938-947`). The listener does not run the hijack,
leak or RPKI rules. The incident consumer drops `route_observation` events, so
a router re-sending its whole table cannot open incidents
([`incidents.go:625-632`](../internal/control/incidents.go)).
The route decoder consumes the entire BGP path-attribute block before it emits
any announcement. A truncated attribute after a valid AS_PATH invalidates the
whole UPDATE; a partial route is never published ([`bmp.go`](../internal/bgp/bmp.go)).

A complete physical Peer Up frame also gives the listener the neighbour's address and [ASN](glossary.md#asn) as evidence. That evidence does not depend on the route-UPDATE decoder, so it works even when that decoder cannot read the UPDATE encoding ([`bmp_peer_up_evidence.go:16-18`](../internal/bgp/bmp_peer_up_evidence.go)). The parser validates both OPEN messages and every information tail before it returns any metadata ([`peer_up.go:46`](../internal/bgp/peer_up.go)). One evidence worker decodes the frame, using the router identity from the verified SVID (SPIFFE Verifiable Identity Document, the [SPIFFE](glossary.md#spiffe) certificate identity) and not from the BMP frame ([`bmp_entity_evidence.go:23,31-35`](../internal/bgp/bmp_entity_evidence.go)). A non-global view, such as Loc-RIB, is skipped and never becomes a physical-neighbour claim ([`bmp_peer_up_evidence.go:36-39`](../internal/bgp/bmp_peer_up_evidence.go)). The result is an observed relationship: the code comment says it says nothing about forwarding, selected routes or continuing session health (`bmp_peer_up_evidence.go:16-18`).

### How the control plane re-checks the tenant

Both sources publish to the bus, and the control plane does not trust either
one's claim. The incident consumer and the topology consumer both call
`bindBGPEventAuthenticatedTenant`
([`bgp_tenant.go:34-58`](../internal/control/bgp_tenant.go);
[`incidents.go:620`](../internal/control/incidents.go);
[`topologyapi.go:629`](../internal/control/topologyapi.go)). It works as
follows.

1. In a strict-lane deployment (the multi-tenant and regulated profiles), an
   event on the shared lane is refused outright.
2. The envelope tenant is the lane's tenant, or the message key's tenant when
   the event has no lane. If both are non-empty and differ, the event is
   rejected; the check runs only when both are present.
3. With no envelope tenant at all, the event is rejected.
4. If the payload carries a tenant, it must equal the envelope tenant, or the
   event is rejected. An empty payload tenant is accepted and stamped with the
   envelope tenant.
5. A rejected event is logged with the key, lane and payload tenants and
   dropped without opening an incident
   ([`bgp_tenant.go:41-57`](../internal/control/bgp_tenant.go)). The topology
   consumer also counts it in its ledger, as unscoped for a missing envelope
   and as rejected otherwise ([`topologyapi.go:629-637`](../internal/control/topologyapi.go)).

Tests: `TestBindBGPEventAuthenticatedTenantAcceptsBucketedKeys` and
`TestBindBGPEventAuthenticatedTenantRejectsBucketedCrossTenantPayload`.

## One running example

A tenant `tenant-example` owns `203.0.113.0/24` and expects only `AS64496` to
originate it. The analyzer config lists that prefix and a local VRP file with
one ROA for `AS64496`:

```json
{
  "tenant_id": "tenant-example",
  "collector": "rrc00",
  "monitored_prefixes": [
    {"prefix": "203.0.113.0/24", "expected_origins": [64496], "no_transit": []}
  ],
  "rpki_vrp_file": "vrp.json"
}
```

`vrp.json` holds `{"roas": [{"prefix": "203.0.113.0/24", "maxLength": 24, "asn": "AS64496"}]}`.
`replay.jsonl` holds two RIS Live updates, both with `"host":"rrc00.ripe.net"`:
the first announces the prefix with path `64500 64496`, the second with path
`64500 64511`. The host becomes each event's `collector`
([`rislive.py:169`](../analyzer/probectl_analyzer/rislive.py),
[`monitor.py:266-268`](../analyzer/probectl_analyzer/monitor.py)).

Put the three files in one directory and make that your working directory.
The config names `vrp.json` by a relative path, so the analyzer reads it from
the directory you run in. The analyzer package is found through `PYTHONPATH`
(it is the `analyzer/` directory of this repository), and the Python you use
needs `structlog` installed
([`log.py:13`](../analyzer/probectl_analyzer/log.py)); the pinned versions are in
[`requirements.lock`](../analyzer/requirements.lock). Then run:

```sh
PYTHONPATH=/path/to/probectl/analyzer python3 -m probectl_analyzer \
  --config analyzer.json --replay replay.jsonl --out events.jsonl
```

The first update sets the baseline and emits nothing. The second raises three
events, one line each in `events.jsonl`. This is the last, from a real run on
this commit:

```json
{"collector":"rrc00.ripe.net","confidence":0.8,"detected_at_unix_nano":1700000060000000000,"event_type":"rpki_invalid","expected_origins":[64496],"message":"203.0.113.0/24 from AS64511 is RPKI-invalid","new_as_path":[64500,64511],"new_origin_asn":64511,"old_as_path":[],"old_origin_asn":0,"peer_address":"192.0.2.1","peer_asn":64500,"prefix":"203.0.113.0/24","rpki_status":"invalid","severity":"warning","tenant_id":"tenant-example"}
```

The other two are `origin_change` (confidence 0.7, severity warning) and
`possible_hijack` (confidence 0.85, severity critical), both with
`rpki_status` `invalid`. The analyzer's standard error ends with the line
`{"file": "replay.jsonl", "events": 3, "suppressed": 0, "event": "processed RIS Live replay", ...}`.

**When the RPKI source fails.** Copy only `analyzer.json` and `replay.jsonl`
to a new directory (no `vrp.json`) and run the same command there. The analyzer
logs JSON lines to standard error ([`log.py:15-30`](../analyzer/probectl_analyzer/log.py));
standard output stays empty and the exit code is 0. This is the captured
standard error, unedited:

```text
{"source": "vrp.json", "monitored_prefixes": 1, "event": "loading RPKI VRP export", "level": "info", "timestamp": "2026-12-05T17:49:11.534198Z"}
{"source": "vrp.json", "error": "[Errno 2] No such file or directory: 'vrp.json'", "event": "RPKI VRP load failed; degrading to unknown", "level": "warning", "timestamp": "2026-12-05T17:49:11.535180Z"}
{"event_type": "origin_change", "prefix": "203.0.113.0/24", "severity": "warning", "rpki": "unknown", "event": "bgp event", "level": "info", "timestamp": "2026-12-05T17:49:11.535808Z"}
{"event_type": "possible_hijack", "prefix": "203.0.113.0/24", "severity": "critical", "rpki": "unknown", "event": "bgp event", "level": "info", "timestamp": "2026-12-05T17:49:11.535880Z"}
{"file": "replay.jsonl", "events": 2, "suppressed": 0, "event": "processed RIS Live replay", "level": "info", "timestamp": "2026-12-05T17:49:11.535922Z"}
```

The run then emits only `origin_change` and `possible_hijack`, both with
`rpki_status` `unknown`: with no verdict, there is no `rpki_invalid` event.

## Detections

Detection is a signal, not an action. Each event carries a confidence and a
severity, and probectl never acts on routing. The analyzer applies these rules
in [`monitor.py:115-225`](../analyzer/probectl_analyzer/monitor.py):

| Event type | Rule | Severity | Confidence |
| --- | --- | --- | --- |
| `origin_change` | The origin differs from the last sighting of that prefix; carries old and new origin and AS path | warning | 0.7 |
| `possible_hijack` | An allow-list is set and the origin is outside it. A more-specific prefix is the higher-confidence sub-prefix case | critical | 0.9 for a sub-prefix, 0.85 for the exact prefix (`monitor.py:177`) |
| `possible_leak` | A network listed in `no_transit` appears mid-path | warning | 0.6 |
| `rpki_invalid` | The announcement is invalid under RFC 6811 | warning | 0.8 |
| `route_observation` | BMP listener only: a plain announcement, not a detection | info | 0 |

An announcement with no provable single origin (an empty path; a path that is only an AS_SET, an unordered group of ASNs; a path that is only a confederation segment, an internal grouping of a large network; or an unreconstructed AS_TRANS, the placeholder 23456 that stands in for a four-byte ASN in older messages) emits nothing and does
not change the baseline (`monitor.py:120-124`).

The analyzer also refuses an observation older than that prefix's latest dated
observation. Once a dated baseline exists, an undated record cannot replace it;
a record more than five minutes ahead of the local clock is refused. This stops
out-of-order replay from rolling the baseline backward and an implausible future
timestamp from freezing it. Discards are counted in bounded structured warnings.
Equal timestamps are still processed in arrival order, so differing peer views
at the same instant can produce separate signals.

Events are suppressible. The analyzer emits one event per prefix, kind and
origin per `event_suppression_seconds` window, because a real anomaly is
otherwise re-announced by every collector peer on every update
(`monitor.py:72-95`; [`config.py:48-51`](../analyzer/probectl_analyzer/config.py)).
The analyzer key `event_suppression_seconds` and its default are documented
in [Deploying BGP monitoring](bgp-deploy.md). The BMP listener suppresses an
unchanged route from the same peer; its key `PROBECTL_BMP_EVENT_SUPPRESSION`
and default are in [Configuration](configuration.md#bgp-routing-intelligence). The control plane
forwards confirmed events to your [SIEM](glossary.md#siem) (security information and event management)
(`incidents.go:633-638`).

## What probectl promises

- **It only watches; it never touches routing.** probectl does not announce,
  withdraw or filter a single route. Detections are *signals*:
  confidence-scored, tunable (through the allowed-origin and no-transit lists
  and the suppression window), suppressible and exported to your SIEM. It is not
  an inline blocker (an [IPS](glossary.md#ips), an intrusion prevention system) and will never "fix" BGP for
  you.
- **The feeds are read-only and degrade gracefully.** The only feed the
  analyzer fetches itself is RPKI VRP data, fetched read-only over validated
  TLS, refreshed per run, never cached to disk, and streamed and reduced to the
  ROAs that overlap your monitored prefixes as it arrives. A failed fetch
  degrades that run to RPKI *unknown* instead of stopping analysis. Collector
  archives (RouteViews and RIS MRT dumps) are bring-your-own artifacts you
  download and decompress yourself. RIS Live streaming reads RIPE's public
  websocket. A flaky upstream never takes your monitoring down.
- **Your data stays yours.** The feeds are public, but which prefixes you care
  about and what probectl finds are scoped to your tenant and stay in your
  network. RIS Live subscriptions never include tenant IDs or monitored
  prefixes.
- **Direct router feeds are tenant-authenticated.** A BMP peer's tenant comes
  from its verified SPIFFE client certificate, not from the BMP payload.
  Unknown or plaintext peers are refused before route data is read.
- **Collector ingestion is per tenant (decision of record).** Each tenant's
  analyzer subprocess consumes its own feed, one RIS Live websocket and its own
  supplied MRT artifacts per tenant, so N monitored tenants means N feed
  consumers. This is deliberate at current scale: binding the tenant at the
  process boundary keeps cross-tenant state out of the analyzer entirely. The
  trigger condition and design for a shared ingest-once fan-out (one collector
  consumer, per-tenant scoping at publish) are recorded in
  [`docs/adr/bgp-ingest-model.md`](adr/bgp-ingest-model.md).

## Performance and freshness

Live BMP and router events are treated like an alarm bell, not a nightly
report. Once a tenant-authenticated route event lands on `probectl.bgp.events`,
the latency targets from route event consumed to tenant-scoped incident
evidence are the `hp-bgp-route-event-to-incident` row in
[perf-hotpaths.md](perf-hotpaths.md). The runnable receipt is an integration
test that needs the real test stack, so the command is shown here but was not
run for this page:

```sh
go test -tags integration ./internal/control \
  -run '^TestBGPCollectorRegistrationReturnsBMPConfigAndPublishBinding$' \
  -count=1 -v
```

Archived MRT and public RouteViews or RIS replay are different: they are a
batch freshness path, not the live alerting path. Release evidence for batch
routing feeds records the source event timestamp, replay command, ingest
timestamp, and maximum staleness. The GA target is a maximum staleness of 5
minutes for packaged or cached replay fixtures, with no live public collector
access required in default CI *(a stated target; no test in the repository
enforces it, and [perf-hotpaths.md](perf-hotpaths.md) points to this page for
it)*.

## Pitfalls and limits

- **It's a signal, not a shield.** probectl tells you about a hijack; stopping
  it (calling your upstream, pushing the RPKI fix) is still your move. By
  design: see [limitations.md](limitations.md).
- **You only see what the collectors and your routers see.** Public vantage
  points are broad but not omniscient; a hijack visible only deep inside one
  region may never reach a collector. Direct BMP improves your own
  routing-fabric view, but it still cannot see the whole internet by itself.
- **RPKI "unknown" is not "safe."** Many legitimate prefixes still have no ROA;
  an unknown verdict raises no `rpki_invalid` event, so you tune what you
  monitor (the allowed origins and no-transit lists) to your own address space. With no VRP source configured,
  every verdict is `unknown` (`monitor.py:142`); a prefix with no covering ROA
  is `not_found` ([`rpki.py:377-378`](../analyzer/probectl_analyzer/rpki.py)).
- **Anomaly events are not a public RIB.** The analyzer emits events only for
  monitored prefixes (`monitor.py:115-118`), so the events alone are not a
  complete picture of what a public collector sees. The
  [prefix visibility preview](bgp-prefix-visibility.md) measures each public
  collector's eligible peer coverage and origins over time from shared
  archives.
- **Public routing fallback for flow is a preview.** It is under
  construction, and the outward BGP join remains preview and incomplete; read
  [Flow routing and peering](flow-routing-and-peering.md) for what it retains.
  What the code proves today:
  a snapshot header records the complete peer manifest, including a snapshot
  with zero peers ([`bgp_public_snapshot_plan.go:21-24`](../internal/store/bgp_public_snapshot_plan.go),
  `:119-124`, test at `:31-62`); collector assignments and peer generations
  keep their own identities and exact source clocks (`:26-32`, `:62`,
  `:82-88`); a fresh snapshot lease admits freshness only and grants no access:
  a current collector credential or assignment must authorize access on its own
  ([`bgp_public_source_clock.go:11-13`](../internal/store/bgp_public_source_clock.go));
  a view needs an exact snapshot, source and credential binding before it is
  current (`bgp_public_snapshot_plan.go:62-66`, `:82`); and current publication
  needs a known source time, bounded by source age, capture lease and the
  credential or assignment authority (`bgp_public_source_clock.go:14-35`).
  Foreign keys for these tables exist in physically separate (silo) tenant
  schemas ([`bgp_routing_plan.go:19-27`](../ee/silo/bgp_routing_plan.go)).
  The original RIB production time stays apart from the collector's receipt
  time (`SourceObservedUnixNanos`, `bgp_public_snapshot_plan.go:28`), so a
  newly received old file does not renew its data age; the age limit is
  `PROBECTL_PUBLIC_ROUTING_MAX_AGE` in [Configuration](configuration.md).
- **BMP listener bus modes.** `-bus-mode` accepts `memory`, `kafka` or
  `nats` ([`bus.go:337-348`](../internal/bus/bus.go)). A [NATS](glossary.md#nats)
  bus uses `PROBECTL_BMP_BUS_MODE=nats`. The default is `memory`, which
  delivers nothing to the control plane; the listener logs a warning.
- **Finite [Helm](glossary.md#helm) jobs stop after one pass.** The chart's
  `bgpAnalyzer.restart: auto` resolves to `false` for `mrt` and `replay` Jobs
  and `true` for the `ris-live` Deployment. An explicit `true` on a finite Job,
  or an override of a chart-owned analyzer setting through `extraEnv`, fails
  rendering. An upgrade from a chart that stored `restart: true` for a finite
  source must set `bgpAnalyzer.restart: auto` or `false` before applying it.
  The Job name includes the effective restart setting, so that correction
  creates one new Job for the artifact; review prior events before the upgrade.

## Reference

- Inputs: public route collectors (RouteViews, RIPE RIS); direct router BMP
  route-monitoring sessions; RPKI origin validation; MRT (RFC 6396) for
  archived records.
- Event types: `origin_change`, `possible_hijack`, `possible_leak`,
  `rpki_invalid`, and `route_observation` (BMP listener only, never opens an
  incident).
- Config: the prefixes you monitor with their allowed origins and no-transit
  networks, the collector label, the RPKI source, and the suppression window
  (analyzer-only keys: [bgp-deploy.md](bgp-deploy.md); the rest and the BMP
  keys: [configuration.md](configuration.md#bgp-routing-intelligence)).
- Standards: BGP (RFC 4271), RPKI prefix-origin validation (RFC 6811).

## See also

[Internet-outage view](outage.md) · [Live topology graph](topology.md) ·
[glossary](glossary.md) (BGP, ASN, prefix, origin AS, RPKI, ROA, route leak, MRT)

**Covers:** F6

## Use it

Moved to [Use it](bgp-deploy.md#use-it).

## Routing source staging (preview)

Moved to [Routing source staging (preview)](bgp-routing-bindings.md#routing-source-staging-preview).
