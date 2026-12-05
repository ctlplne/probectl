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

Declare your prefixes, then ask the assistant in plain language — the natural-language
query surface is `POST /v1/ai/ask`:

```sh
curl --cacert ./ca.crt -H "Authorization: Bearer $TOKEN" \
  -d '{"question":"any routing anomalies for my prefixes in the last 6 hours?"}' \
  https://probectl.example.com/v1/ai/ask
```

A clean result reads like:

> No origin changes or ROA-invalid announcements for `203.0.113.0/24` or
> `198.51.100.0/24` in the last 6h. Last collector update 41s ago (RouteViews, RIS).

When something is wrong, probectl emits a routing event you'll also see on the incident
timeline. `GET /v1/bgp/events` (filters `prefix`, `asn`, `limit`) lists them in the
shape the API really returns — the event is an incident signal, so it carries its
incident id and the correlation verdict next to the detection context (DPR-057):

```json
{
  "id": "4031a404-aca0-4e8a-b2c9-12a215dba519",
  "incident_id": "4031a404-aca0-4e8a-b2c9-12a215dba519",
  "kind": "bgp.possible_hijack",
  "severity": "critical",
  "title": "203.0.113.0/24 announced by unexpected AS65021 (expected [64500])",
  "prefix": "203.0.113.0/24",
  "attributes": {
    "collector": "rrc00",
    "confidence": "0.85",
    "expected_origins": "64500",
    "new_origin_asn": "65021",
    "new_as_path": "64511,65021",
    "peer_asn": "64511",
    "rpki_status": "RPKI_STATUS_INVALID",
    "correlation.state": "grouped"
  },
  "occurred_at": "2026-06-22T14:03:11Z"
}
```

You see the prefix, the AS that *should* originate it versus the one that *did*, and
the RPKI verdict — enough to act in seconds.

The console shows the same list: **Planes > BGP > Routing anomalies** gives each
event's detection, prefix, announcing AS (and the origin it replaced), expected
origin, AS path, the collector that saw it and the RPKI verdict, newest first,
above the routing graph (DPR-293). `probectl bgp events` prints it for scripts.

Run the public-collector analyzer through its shipped tenant-bound bridge (the
sidecar is opt-in and needs the same TLS Kafka or NATS settings as the control plane):

```sh
PROBECTL_BGP_ANALYZER_CONFIG=/etc/probectl/bgp/analyzer.json \
PROBECTL_BGP_ANALYZER_SOURCE=mrt \
PROBECTL_BGP_ANALYZER_SOURCE_FILE=/var/lib/probectl/routes.mrt \
PROBECTL_BGP_ANALYZER_BUS_NAMESPACE=t-<tenant-slug> \
PROBECTL_BUS_MODE=kafka \
PROBECTL_BUS_BROKERS=kafka-1:9093 \
PROBECTL_BUS_TLS_ENABLED=true \
  probectl-control bgp-analyzer
```

For a durable lightweight deployment, set `PROBECTL_BUS_MODE=nats` and
`PROBECTL_BUS_BROKERS=tls://nats:4222`, with the deployment's bus CA and
authentication settings. The bridge uses the existing JetStream transport;
`memory` is refused because separate processes cannot share an in-process bus.
The tenant lane is required in strict-lane deployments with either transport.

The Go supervisor treats the JSON config's `tenant_id` as the trusted binding,
rejects a Python payload that claims any other tenant, and only then publishes
the canonical protobuf — on that tenant's own lane, `probectl.t-<slug>.bgp.events`,
when `PROBECTL_BGP_ANALYZER_BUS_NAMESPACE` names it. The multi-tenant and
regulated profiles turn strict tenant lanes on and refuse BGP events on the
shared lane, so there the lane is required (DPR-049, WIRE-001). A Python crash backs off and restarts without affecting
the API or other telemetry planes. For a deterministic local proof, run the
Compose `bgp-analyzer` profile documented in `deploy/compose/eval.yml`.
The source must be selected explicitly. The stock sidecar image supports all
three: MRT, recorded RIS replay, and live RIS streaming — the image installs
the hash-locked runtime (`analyzer/requirements.lock`), which pins the
`websockets` package live mode needs (RTP-26/ING-38). Only a source install of
the analyzer outside the image needs it added: `pip install -e '.[rislive]'`
from `analyzer/`.

To ingest direct router BMP streams, run the listener with a server certificate and
the CA that signs router/client certificates:

From the product surface, go to **Admin & Settings > Agents > Register
collector**, choose **BGP**, and enter a source label such as `rrc00`. The
control plane mints and consumes a one-time tenant token without the browser
sending `tenant_id`, then returns the BMP env/YAML hints, `source_type: bmp`,
and the startup command. Automation can call the same surface with:

```sh
probectl bgp setup --body '{"token":"pjt_...","plane":"bgp","hostname":"rrc00"}'
```

```sh
PROBECTL_BMP_LISTEN_ADDR=:1179 \
PROBECTL_BMP_AGENT_ID=<collector id from register-collector> \
PROBECTL_BMP_TENANT_ID=<tenant id> \
PROBECTL_BMP_BUS_NAMESPACE=t-<tenant-slug> \
PROBECTL_BMP_TLS_CERT_FILE=/etc/probectl/bmp/tls.crt \
PROBECTL_BMP_TLS_KEY_FILE=/etc/probectl/bmp/tls.key \
PROBECTL_BMP_TLS_CA_FILE=/etc/probectl/agent-ca.crt \
PROBECTL_BMP_DATABASE_URL='postgres://bmp_registry@postgres:5432/probectl?sslmode=verify-full' \
PROBECTL_BMP_REVOCATION_DATABASE_URL='postgres://bmp_revocation@postgres:5432/probectl?sslmode=verify-full' \
PROBECTL_BMP_BUS_MODE=kafka \
PROBECTL_BMP_BUS_BROKERS=kafka-1:9093 \
PROBECTL_BMP_BUS_TLS_ENABLED=true \
  probectl-bmp-listener
```

`PROBECTL_BMP_BUS_NAMESPACE` (printed by the registration above) binds the
listener to its tenant's lane: it publishes on `probectl.t-<slug>.bgp.events`
and refuses a router registered to any other tenant. The multi-tenant and
regulated profiles refuse BGP events on the shared lane, so there you run one
listener per tenant; a single-profile deployment may leave it empty and serve
every tenant's routers from one listener on the shared lane.

FX-2 canonical peer evidence is optional and requires the tenant-lane form:
register the listener itself, enroll a separate `entity`-plane mTLS certificate
for that exact tenant/listener ID, and set `PROBECTL_BMP_EVIDENCE_CONTROL_ADDR`,
`_CERT_FILE`, `_KEY_FILE` and `_CA_FILE` (plus optional `_SERVER_NAME`). The
listener sends bounded peer address/ASN observations only after a route event
publishes. Its source reference is the router ID from the verified router
certificate and each claim pins that certificate's serial, never a BMP header
claim. Revoking or replacing that serial makes its prior evidence historical;
the peer address/ASN remain untrusted
observations. An operator assignment binds that authenticated router source
to the listener's context. It may name an explicit canonical device; otherwise
only one current independent SNMP observation of the peer address in that same
tenant/context can support an inferred device. The exact SNMP evidence row is
stored and rechecked for expiry, rebind and conflict on every current read.
A slow or unavailable evidence
RPC cannot delay raw BGP publishing; a bounded queue drops only optional joins.
An unchanged accepted peer refreshes its current evidence after 12 hours;
partially unresolved claims retry hourly; wholly unresolved claims and
transport failures retry after one minute. This bounds durable evidence growth when a router sends frequent
route updates. Delayed observations older than 11 hours never refresh current
identity.
Multi-tenant shared-lane listeners cannot enable canonical evidence.

The two PostgreSQL logins the listener needs — `bmp_registry`, a member of
`probectl_app` so the tenant-scoped identity lookup can assume that role, and
`bmp_revocation`, granted only the execute-only revocation role — are created
by the operator as shown in
[`configuration.md`](configuration.md#bgp-routing-intelligence) (DPR-058).

Register each router through the existing collector enrollment surface with a
router-owned CSR:

```sh
probectl collector register --body '{"token":"pjt_...","plane":"bmp","hostname":"edge-router-1","csr_pem":"-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----"}'
```

The private key stays on the router. The response returns a registry-issued
`spiffe://probectl/tenant/<tenant>/bmp/<router-id>` SVID, its serial and expiry,
and the operator-owned CA bundle. The listener accepts only that BMP plane and
checks the exact tenant/router/SPIFFE/serial tuple in the existing identity
registry before reading a BMP frame. A CA-valid self-issued SVID and an
agent-plane SVID both fail closed. Rotation uses the existing
`/enroll/agent/rotate` proof path; `probectl agent revoke <router-id>` or
`POST /v1/agents/{id}/revoke` uses the existing identity/serial revocation
lifecycle. There is no separate BMP identity system.

**Routers without native BMP-over-TLS.** Most BMP exporters — FRR among them —
speak BMP over plain TCP, and the listener refuses plaintext by design. Run a
TLS client sidecar next to the router that presents the router's registry-issued
SVID and forwards to the listener; the router's BMP target is the sidecar's
loopback port. Verified with FRR 8.4 and [ghostunnel](https://github.com/ghostunnel/ghostunnel)
(DPR-058):

```text
! frr.conf (the router that exports BMP; bgpd started with -M bmp)
router bgp 65010
 bmp targets probectl
  bmp connect 127.0.0.1 port 11790 min-retry 1000 max-retry 5000
  bmp monitor ipv4 unicast pre-policy
  bmp monitor ipv4 unicast post-policy
 exit-bmp
```

```sh
# sidecar: plaintext on loopback only, mTLS to the listener with the router SVID
ghostunnel client --listen 127.0.0.1:11790 \
  --target bmp.probectl.example:1179 \
  --cert /etc/probectl/bmp/router.crt --key /etc/probectl/bmp/router.key \
  --cacert /etc/probectl/bmp/listener-ca.crt
```

`router.crt` is the `cert_pem` returned by the registration above (its private
key never left the router), and `listener-ca.crt` is whatever CA issued the
listener's server certificate. The listener still derives the tenant from the
router SVID, so the sidecar adds no trust: a sidecar without a registered SVID,
or with another tenant's, is refused exactly like a direct plaintext peer.

The standalone listener loads the existing registry's authoritative revocation
snapshot before it binds and refreshes it every 30 seconds. The revocation DSN
must use PostgreSQL `sslmode=verify-full` and a login granted only the
`probectl_bmp_revocation_reader` NOLOGIN role. If the initial read fails,
startup fails closed; if a later bounded refresh fails, the last valid list is
retained. This is a local intra-deployment connection and never phones home.

The listener bounds peer-controlled resources by default: an mTLS handshake has
10 seconds, a BMP frame in progress (header and payload, once its first byte
arrived) has 2 minutes, and at most 256 sessions are admitted concurrently. An
authenticated session may stay quiet indefinitely — BGP tables are quiet most
of the time, and TCP keepalive (30 s) detects a dead router — unless
`PROBECTL_BMP_IDLE_TIMEOUT` bounds it; an unchanged route from the same peer
is published at most once per `PROBECTL_BMP_EVENT_SUPPRESSION` (5 minutes), so
a reconnecting router that re-dumps its table does not re-emit every route
(DPR-060). Override these limits with `PROBECTL_BMP_HANDSHAKE_TIMEOUT`,
`PROBECTL_BMP_READ_TIMEOUT`, `PROBECTL_BMP_IDLE_TIMEOUT`,
`PROBECTL_BMP_EVENT_SUPPRESSION` and `PROBECTL_BMP_MAX_SESSIONS` (or the
matching command-line flags). Timeouts must be positive; the idle timeout and
the suppression window may be `0`. Every admitted session is logged with its
tenant, router id and SPIFFE id, and every session end with the routes it
published and suppressed. A full listener refuses excess sockets immediately and exports
`probectl_agent_active_sessions`,
`probectl_agent_session_timeouts_total`, and
`probectl_agent_session_rejections_total` without tenant or peer labels.

Each embedded BGP UPDATE also has fixed, non-configurable parser safety limits:
at most 512 AS-path entries, 4,096 announced prefixes, and 262,144 aggregate
AS-path-entry × announcement work units. The listener checks these limits before
constructing route announcements and shares one immutable decoded AS path across
the update instead of copying it for every prefix. An UPDATE over any limit is
logged and skipped without publishing or adding it to peer inventory; the
authenticated session can continue with its next valid BMP frame.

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
