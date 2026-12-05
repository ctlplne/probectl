# BGP & routing monitoring — know the moment the internet starts sending your traffic the wrong way

## What it is

The BGP plane also provides [AS-path history for monitored prefixes](bgp-as-path-history.md)
and [public collector visibility history](bgp-prefix-visibility.md).

**BGP** (Border Gateway Protocol) is how the tens of thousands of independent networks
that make up the internet tell each other where your addresses live: "to reach
`203.0.113.0/24`, send the traffic to me." Each network is an **autonomous system**,
identified by an **ASN** (autonomous system number, e.g. `AS64500`). BGP monitoring is
probectl listening to that global conversation for the parts that mention *your*
address blocks — and telling you when something looks wrong.

Think of BGP as the world's gossip-based postal routing: there's no central map, every
post office just tells its neighbors which mail it can deliver, and they pass it on. It
works astonishingly well — until someone, by mistake or malice, announces "send me all
the mail for that street," and the neighbors believe them. Monitoring is the smoke
detector for that moment.

## Why it exists

Two things go wrong in BGP, both routinely, and both invisible from inside your own
network:

- A **hijack** — another network announces your address block, or a *more-specific*
  slice of it (a smaller block, which always wins), and traffic meant for you flows to
  them instead. This is how interception and sudden outages happen.
- A **route leak** — a network re-announces routes it shouldn't, and traffic that
  should take a short, trusted path detours through a congested or hostile one.

The cruel part: your own dashboards stay green the whole time, because the fault is
*upstream*, in how the rest of the world routes toward you. You want this if you run
your own address space, peer with anyone, or have ever watched traffic disappear while
every internal light stayed on.

## How it works

The model: listen to what the world is saying about your prefixes, and compare it to
what *should* be true.

1. **Listen.** probectl reads a live feed of BGP announcements from public **route
   collectors** — independent vantage points run by RouteViews and RIPE **RIS**
   (Routing Information Service) that record what they hear other networks announce.
   The archived form of that feed is **MRT** (a standard binary record format,
   **RFC 6396**, including BGP4MP extended timestamps with microsecond precision). If you operate routers that export BMP (BGP Monitoring
   Protocol), `probectl-bmp-listener` can also accept their direct route-monitoring
   stream over mTLS and publish it into the same tenant-scoped event path.
2. **Filter to you.** It keeps only the announcements that touch the prefixes you've
   declared as yours.
3. **Check against ground truth.** For each one it asks: did the **origin AS** change?
   Is there a new more-specific prefix (a hijack's signature)? And, using **RPKI**
   (Resource Public Key Infrastructure — a signed registry of which AS is *allowed* to
   originate which prefix), is the announcement **ROA**-valid, ROA-invalid, or unknown?
   A ROA-invalid origin change for your prefix is a high-confidence alarm.
4. **Correlate.** A confirmed anomaly becomes one entry on your incident timeline, tied
   to the other planes (e.g. the synthetic tests that began failing the same second) —
   not a lonely BGP alert you have to interpret by yourself.

The [prefix visibility preview](bgp-prefix-visibility.md) measures each public
collector's eligible peer coverage and origins over time from shared archives.

What probectl guarantees you:

- **It only watches — it never touches routing.** probectl does not announce, withdraw,
  or filter a single route. Detections are *signals*: confidence-scored, tunable,
  suppressible (one event per prefix, kind and origin per `event_suppression_seconds`
  window, 5 minutes by default — a real anomaly is otherwise re-announced by every
  collector peer on every update; DPR-056), and exported to your SIEM. It is not an inline blocker (an **IPS**) and
  will never "fix" BGP for you.
- **The feeds are read-only and degrade gracefully.** The only feed the analyzer
  fetches itself is RPKI VRP data — read-only over validated TLS, refreshed per run,
  never cached to disk, **streamed** and reduced to the ROAs that overlap your
  monitored prefixes as it arrives (a full validator export, ~100 MB and 600k
  ROAs, costs the sidecar a few MB of memory and is bounded at 1 GiB; DPR-055) —
  and a failed fetch degrades that run to RPKI *unknown*
  instead of stopping analysis. Collector archives (RouteViews / RIS MRT dumps) are
  bring-your-own artifacts you download and decompress yourself; RIS Live streaming
  reads RIPE's public websocket, and each live event names the RIS collector that
  recorded the update (`collector`, e.g. `rrc12.ripe.net`; DPR-294). A flaky upstream
  never takes your monitoring down.
- **Your data stays yours.** The feeds are public, but which prefixes you care about and
  what probectl finds are scoped to your tenant and never leave your network.
  RIS Live subscriptions request UPDATE messages, optionally limited to a public
  collector; they never include tenant IDs or monitored prefixes. Prefix matching
  happens locally. This consumes more inbound data than upstream prefix filtering;
  select a collector to bound the feed.
- **Direct router feeds are tenant-authenticated.** A BMP peer's tenant comes from
  its verified SPIFFE client certificate, not from the BMP payload. Unknown or
  plaintext peers are refused before route data is read.
- **Collector ingestion is per tenant (decision of record).** Each tenant's
  analyzer subprocess consumes its own feed — one RIS Live websocket and its own
  supplied MRT artifacts per tenant — so N monitored tenants means N feed
  consumers. This is deliberate at current scale: binding the tenant at the
  process boundary keeps cross-tenant state out of the analyzer entirely. The
  trigger condition and design for a shared ingest-once fan-out (one collector
  consumer, per-tenant scoping at publish) are recorded in
  [`docs/adr/bgp-ingest-model.md`](adr/bgp-ingest-model.md).

## Use it

Moved to [Use it](bgp-deploy.md#use-it).

## Performance and freshness

Live BMP/router events are treated like an alarm bell, not like a nightly
report. Once a tenant-authenticated route event lands on `probectl.bgp.events`,
the hot-path target is: p50 <= 250 ms, p95 <= 2 s, and p99 <= 5 s from route
event consume to tenant-scoped incident evidence. The SLO row is
`hp-bgp-route-event-to-incident` in [perf-hotpaths.md](perf-hotpaths.md), and
the runnable receipt is:

```sh
go test -tags integration ./internal/control \
  -run '^TestBGPCollectorRegistrationReturnsBMPConfigAndPublishBinding$' \
  -count=1 -v
```

Archived MRT and public RouteViews/RIS replay are different: they are a batch
freshness path, not the live alerting path. Release evidence for batch routing
feeds records the source event timestamp, replay command, ingest timestamp, and
maximum staleness. The GA target is max staleness <= 5 minutes for packaged or
cached replay fixtures, with no live public collector access required in
default CI.

## Pitfalls & limits

Public routing fallback is under construction. Public collector assignments and
private peer/family generations retain their own identities, exact source
clocks and tenant-bound collector credentials. A source snapshot header records
the complete peer manifest, including a zero-peer snapshot; it does not grant
read access or establish completeness by itself. Public views require an exact
snapshot/source/credential binding before they can be marked current. Snapshot
state participates in tenant resource accounting, physical silo upgrades and
source/context/tenant deletion. Whole-source completion, current-authority
readers and authenticated collector transport remain required before this state
can serve flow fallback. Existing anomaly events are not a complete public RIB.
Snapshot freshness retains the original RIB production timestamp separately
from the collector receipt clock. A newly received old file cannot renew its
data age. Missing source time can be retained in private staging; current
publication requires known source time and is bounded by source age, capture
lease and current credential/assignment authority. Per-route origination time
remains distinct from the timestamp of the complete RIB snapshot.

- **It's a signal, not a shield.** probectl tells you about a hijack; stopping it
  (calling your upstream, pushing the RPKI fix) is still your move. By design — see
  [limitations.md](limitations.md).
- **You only see what the collectors and your routers see.** Public vantage points
  are broad but not omniscient; a hijack visible only deep inside one region may
  never reach a collector. Direct BMP improves your own routing-fabric view, but
  it still cannot see the whole internet by itself.
- **RPKI "unknown" is not "safe."** Many legitimate prefixes still have no ROA; an
  unknown verdict lowers confidence rather than raising an alarm, so you'll tune
  thresholds to your own address space.

## Reference

- Inputs: public route collectors (RouteViews, RIPE RIS); direct router BMP
  route-monitoring sessions; RPKI origin validation; MRT (RFC 6396) for archived
  records.
- Event types: `origin_change`, `possible_hijack`, `possible_leak`,
  `rpki_invalid`.
- Config: the prefix allow-list you monitor, collector endpoints, and per-type
  confidence thresholds (see [configuration.md](configuration.md)).
- Standards: BGP (RFC 4271), RPKI prefix-origin validation (RFC 6811).

## See also

[Internet-outage view](outage.md) · [Live topology graph](topology.md) ·
[glossary](glossary.md) (BGP, ASN, prefix, origin AS, RPKI, ROA, route leak, MRT)

**Covers:** F6


## Routing source staging (preview)

The existing `AgentService.SubmitEntityEvidence` mTLS RPC accepts an exclusive
`routing_peer_up` observation containing the complete original BMP Peer Up
message, a retry UUID, the operator-configured source reference, router SVID
serial and collector observation time. It accepts no tenant, context or
canonical router identifier from the payload. The current evidence SVID and
operator assignment select these under tenant storage isolation; ordinary
agent and BMP credentials cannot call this RPC.

A `staged` or `replayed` receipt contains private per-family generation handles.
It does **not** publish routes, complete a dump, renew a replayed lease or make
flow attribution available. Malformed metadata and replacement-admission failure
invalidate the current owned source before reporting refusal. An old UUID
cannot revive a retired generation or reset a newer one. Both supported unicast
families stage atomically. This preview stages only the global Loc-RIB
(distinguisher zero). A non-global VRF requires an explicit operator source
selector; its payload distinguisher or name cannot choose a canonical context.
That binding and full multi-VRF support remain unfinished. Raw OPENs and ordered information fields remain
intact, with an original-frame digest binding exact retries.

Staging uses positive operation admission (128 MiB memory/work accounting,
1 GiB retained state per tenant and a one-minute initial lease), the existing
tenant evidence byte/rate buckets and a bounded server deadline. These are
resource profiles, not route-count limits or measured allocations. Production
routing UPDATE intake, source configuration, completion/heartbeat transport and
flow joins remain unfinished; no source is promoted from staging alone.
Malformed OPEN capabilities remain unavailable, including the empty ADD-PATH
advertisement observed in current FRR sources. Bytes are not repaired or
substituted to manufacture a valid source view.

For the explicit FRR Loc-RIB serializer profile, use a source containing the
[upstream BMP AS-path reporting fix](https://github.com/FRRouting/frr/commit/231e91a7b04384187dc4d355207ae8e4b03b7324),
included in FRR 10.7.1. Older FRR sources can prepend the local AS while encoding
BMP updates, so their reported path differs from the router's stored selected
path. Do not select a source profile as proof of that equivalence until the
source's BMP output has been checked against its own routing table. probectl
preserves reported segments; it does not remove an ASN or guess whether a
prepend was legitimate. The real-source fixture uses digest-pinned FRR 10.7.1
and independently checks the configured router table and the original expected
paths. This fixture update alone does not qualify the unfinished flow join.

Read [BMP session history](bgp-session-history.md) for authenticated peer transitions, reported RIB gauges and observe-only loss and flap findings.

## BGP / routing intelligence

**BGP** — the Border Gateway Protocol — is the routing system by which the
internet's networks announce which IP prefixes they can reach; each
independently-operated network is an **AS** (autonomous system), numbered by an
ASN. The BGP plane is the one probectl component written in **Python** (`analyzer/`),
because Python has the richest BGP/MRT tooling; it is bridged into the Go control
plane by `internal/bgp`. It ingests **public** collector data — RouteViews/RIPE-RIS
**MRT** dumps (MRT is the standard archive format for routing data) and the
**RIS Live** websocket — and never peers with a customer's
routers. It does per-prefix AS-path monitoring with **origin-change /
possible-hijack / possible-leak** detection and **RPKI** (RFC 6811) validation
(**RPKI** — signed statements of which AS may legitimately originate a prefix),
and emits `probectl.bgp.events`.

```mermaid
%%{init: {'theme':'base','themeVariables':{'background':'#0d1117','primaryColor':'#161b22','primaryTextColor':'#e6edf3','primaryBorderColor':'#3b82f6','lineColor':'#8b949e','secondaryColor':'#21262d','tertiaryColor':'#0d1117','clusterBkg':'#161b22','clusterBorder':'#30363d','fontFamily':'ui-monospace, SFMono-Regular, Menlo, monospace'},'flowchart':{'curve':'basis','nodeSpacing':55,'rankSpacing':55,'padding':12}}}%%
flowchart LR
    RV["RouteViews / RIS<br/>bulk MRT (HTTP)"] --> MRT["mrt.py<br/>streaming parser"]
    RL["RIS Live<br/>websocket (JSON)"] --> RIS["rislive.py<br/>reconnecting client"]
    VRP["RPKI validator<br/>VRP set (rpki-client/Routinator)"] --> RPKI["rpki.py<br/>RFC 6811"]

    MRT --> MON["monitor.py<br/>per-prefix baseline +<br/>origin/hijack/leak"]
    RIS --> MON
    RPKI --> MON
    MON --> SINK["emit.py<br/>JSONL probectl.bgp.events"]

    SINK -->|JSON Lines| BRIDGE["internal/bgp<br/>validate tenant → protobuf"]
    BRIDGE -->|"probectl.bgp.v1.BGPEvent<br/>(tenant-keyed)"| BUS["bus<br/>probectl.bgp.events"]
```

**Streaming, never buffered.** `mrt.py` is a bounds-checked RFC 6396 reader that
yields one route at a time (TABLE_DUMP_V2 RIB + BGP4MP UPDATE), so a
multi-gigabyte dump is never loaded into memory as a whole RIB. A malformed record
is logged and skipped, not fatal. RIS Live's parsing core is transport-agnostic
(so it can be replayed in tests), and the live client owns the reconnect/backoff
loop.

**Detection is a signal, not an action.** Each event carries a confidence and
severity and is tunable and suppressible; probectl never acts on routing. The
rules: an origin differing from the last sighting → `origin_change` (with old/new
origin + AS path); an origin outside the configured allow-list →
`possible_hijack` (a more-specific prefix being a higher-confidence sub-prefix
hijack); a configured no-transit AS appearing mid-path → `possible_leak`; an RFC
6811-invalid announcement → `rpki_invalid`. If the RPKI source is down or absent,
validation degrades to `unknown` rather than breaking the whole analysis.

**The seam between Python and Go is a stable JSON schema.** The analyzer emits
events as JSON Lines — a dependency-light, language-neutral contract — and
`internal/bgp` is the bridge that parses each line, **fails closed on any event
missing a `tenant_id`** (tenant is the outermost scope), translates it to the
canonical `probectl.bgp.v1.BGPEvent` protobuf, and publishes it on the bus keyed
by tenant, on that tenant's own lane (`probectl.t-<slug>.bgp.events`). BGP
collector ingestion is per tenant by decision of record
([`adr/bgp-ingest-model.md`](adr/bgp-ingest-model.md)): each monitored tenant
runs its own analyzer subprocess on its own copy of the feeds, so there is no
cross-tenant state to scope — unlike the open-data and threat feeds below, which
are ingested once and then scoped per tenant. RouteViews/RIS are open data; their
acceptable-use terms and per-source provenance are tracked for MSP/commercial
resale, and are irrelevant to single-tenant self-hosted use.
