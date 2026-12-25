# Collective internet-outage view

> - **Kind:** Concept
> - **What it is:** The model behind `GET /v1/outages`: how probectl joins public internet-outage feeds with your own failing tests to say whether a fault is yours or the internet's, and what it admits it cannot see.
> - **Why it exists:** When a test fails, you need to know whether the fault is inside your network or in an ISP (internet service provider) or country you do not control. probectl owns no global probe fleet, so the only honest answer comes from your own vantage points plus public data, with the limits stated in every response.
> - **Use it when:** You are turning the outage feeds on, reading the Internet outages page, tuning what counts as an outage, or checking what leaves the deployment and what stays per [tenant](glossary.md#tenant).
> - **Read before:** [Open-data enrichment and the internet-outage view](features/open-data-and-outage.md), the overview that places this feature next to enrichment.
> - **Read after:** [Open-data sources](opendata-sources.md) for the enrichment sources, [Open-data provenance and acceptable use](opendata-aup.md) for per-source terms, and [Configuration](configuration.md#collective-internet-outage-view) for every key.

## The idea

Think of a power cut on your street. Before you blame your own wiring, you
look at the neighbours' windows and at the utility's outage map. The outage
view does the same for the internet. It joins two things:

1. **Public outage signals.** Two public services publish internet outages:
   IODA (Internet Outage Detection and Analysis, run by Georgia Tech) and
   Cloudflare Radar. Both are optional and off until you enable them.
2. **Your own vantage points.** A **vantage point** is a place you already
   observe the internet from. Here that means the results your synthetic tests
   produce. Each result names a target, and the target's [IP](glossary.md#ip) (Internet Protocol)
   address belongs to an [ASN](glossary.md#asn) (autonomous system number, the
   ID of one network such as an ISP) or a country. That ASN or country is the
   **scope** of the observation.

The two joins give two findings:

- A **vantage-detected outage**: several different targets in one scope fail
  together.
- A **correlation**: one of your failing tests sits inside the scope of an
  outage a public feed reports.

Both findings are [incident](glossary.md#incident) signals. They are
situational awareness, not a pager and not an action. probectl does not act
on them: the engine only returns signals ([`engine.go:139-170`](../internal/outage/engine.go)).
Detection here is a signal and never blocks traffic. It does not act as an
[IPS](glossary.md#ips) (intrusion prevention system).

The honesty rule behind the view: **coverage is your vantage points plus public
open data**. probectl does not operate a global probe fleet, and every response
says so ([`outageapi.go:183-192`](../internal/control/outageapi.go)).

## How it works

```mermaid
flowchart LR
  IODA[IODA events API] -->|opt-in, TLS, last-good kept| REF[Refresher]
  RADAR[Cloudflare Radar annotations] -->|opt-in, token| REF
  MIRROR[operator mirror] -.->|replaces both| REF
  REF --> ST[Store: shared external events]
  RES[synthetic results] --> OC[OutageConsumer]
  EN[open-data enricher: IP to ASN or country] --> OC
  OC --> ENG[Engine: per-tenant vantage and correlation]
  ST --> ENG
  ENG -->|tenant-scoped signals| INC[incident pipeline]
  ENG -->|Snapshot for the caller's tenant| API[GET /v1/outages]
  API --> UI[Internet outages page]
```

The steps, in the order data moves:

1. **Fetch public events (only if turned on).** They are off until an administrator
   turns **Internet outages** on in the console, on this page or under Admin, or the
   operator sets `PROBECTL_OUTAGE_FEEDS_ENABLED`
   ([Public data sources](configuration.md#public-data-sources)). While they are on,
   one refresher goroutine of the [control plane](glossary.md#control-plane)
   ([`serve_runtime.go:285-290`](../cmd/probectl-control/serve_runtime.go))
   fetches at once and again on every refresh tick. Turning them off forgets their events
   ([`refresher.go:109-118`](../internal/outage/refresher.go)). Nothing else
   triggers a fetch: a browser or [API](glossary.md#api) (application programming interface) request never does. See
   [What leaves your network](#what-leaves-your-network).
2. **Keep them in one shared store.** The refresher writes each feed's events
   into one `Store` for the whole process. It carries no tenant data
   ([`outage.go:75-79`](../internal/outage/outage.go)). The store drops
   malformed or mislabeled events and events older than the retention window
   ([`outage.go:100-115`](../internal/outage/outage.go)).
3. **Observe every synthetic result.** The `OutageConsumer` reads the network
   results topic on the [message bus](glossary.md#message-bus) and also takes
   results through a result sink ([`outageapi.go:225-227`](../internal/control/outageapi.go),
   [`serve_runtime.go:897-902`](../cmd/probectl-control/serve_runtime.go)). It drops a
   result with no tenant ([`outageapi.go:248-251`](../internal/control/outageapi.go)).
4. **Resolve the peer IP to a scope.** The IP is the result's
   `network.peer.address` attribute, or the host of its server address
   ([`outageapi.go:252-255`](../internal/control/outageapi.go)). The enricher
   returns the ASN if it knows one and the country otherwise
   ([`outageapi.go:90-99`](../internal/control/outageapi.go)). With no resolver,
   or an IP the resolver cannot place, the engine records nothing
   ([`engine.go:139-147`](../internal/outage/engine.go)).
5. **Score the scope.** The engine adds the result to that target's recent
   outcomes and re-scores the scope it landed in ([`engine.go:149-170`](../internal/outage/engine.go)).
   The rules are in [Detection and correlation](#detection-and-correlation).
6. **Raise signals.** A fired finding becomes an `outage`-plane signal at
   `warning` severity and goes to the incident correlator
   ([`engine.go:262-279`](../internal/outage/engine.go),
   [`outageapi.go:256-267`](../internal/control/outageapi.go)).
7. **Serve the view.** `GET /v1/outages` asks the engine for a `Snapshot` of the
   caller's tenant ([`outageapi.go:125-137`](../internal/control/outageapi.go)).

All state is in memory. A control-plane restart empties the store until the
first successful refresh, and empties every tenant's vantage state
([`outage.go:79-84`](../internal/outage/outage.go), [`engine.go:82-98`](../internal/outage/engine.go)).

## The outage event

Every source produces one normalized `Event`
([`outage.go:51-62`](../internal/outage/outage.go)). The API schema is
[`internal/control/openapi.json`](../internal/control/openapi.json) (path `/v1/outages`).

| Field | Meaning |
| --- | --- |
| `id` | Stable ID: source, upstream ID and scope |
| `source` | `ioda`, `cloudflare_radar` or `vantage` |
| `scope` | The join key: `kind` is `asn`, `country`, `region` or `unknown`; `code` is for example `AS64500` or `BR`; `name` is optional |
| `severity` | `info`, `warning` or `critical` |
| `confidence` | A number from 0 to 1. A heuristic documented in code, not a vendor-calibrated probability ([`feeds.go:216-218`](../internal/outage/feeds.go)) |
| `title`, `summary` | Human text |
| `start`, `end` | The event window. `end` is omitted while the event is ongoing. |
| `evidence_url` | A link to the source's own page for the event |

The scope's join key is `kind:code`, such as `asn:AS64500`
([`outage.go:46-47`](../internal/outage/outage.go)). An event and an
observation meet only when their keys are equal.

External events carry `source` `ioda` or `cloudflare_radar`. A vantage event
carries `source` `vantage`. The response wraps each event with `ongoing` and,
for the calling tenant only, `affected_tests`: the tenant's targets in that
scope that have failed in the last 15 minutes and whose last failure falls inside
the event window plus 10 minutes of slack for feed lag; `failures` is the count
over the 15-minute window, and only the last failure time is tested against the
event window ([`engine.go:41-46`](../internal/outage/engine.go),
[`engine.go:158-175`, `354-374`](../internal/outage/engine.go),
[`outage.go:68-73`, `154-156`](../internal/outage/outage.go)).

## Detection and correlation

The thresholds are conservative on purpose. All of them are constants in
[`engine.go:30-37`](../internal/outage/engine.go).

| Rule | Value | Where |
| --- | --- | --- |
| Aggregation window | 15 minutes | `vantageWindow`, line 30 |
| A target counts as failing | at least 2 samples in the window and at least 50% of them failed | [`engine.go:203`](../internal/outage/engine.go) |
| Fire a vantage outage | at least 2 distinct failing targets in the scope, and failing targets are at least 50% of the scope's observed targets | lines 31-32, 246 |
| Clear the episode | no failing target, or failing share below 25% | line 33, 237 |
| Per-tenant target index | 1,024 targets; further new targets are ignored | line 34, 153 |
| Samples kept per target | 64 | line 35, 180 |
| Ended episodes kept per tenant | 32 | line 36, 241 |
| Latched external [alerts](glossary.md#alert) per tenant | 4,096 | line 34, 268 |

**Latching.** A vantage outage fires once. The engine remembers the live
episode per scope and does not fire again until the episode clears
([`engine.go:237-248`](../internal/outage/engine.go)). The clear bar (25%) sits well
below the fire bar (50%), so a scope hovering near the threshold does not flap.
After a clear, the scope re-arms.

**No timer.** The engine re-scores a scope only when a new result lands in it.
An episode clears on the next observation after recovery, not on a clock
([`engine.go:164`](../internal/outage/engine.go)).

**One target is never an outage.** A single failing target cannot reach
`vantageMinTargets`, so ordinary alerting owns that case. Unit test
`TestVantageDetectionFiresLatchedAndClears` proves fire, latch, clear and
re-arm ([`engine_test.go:41-82`](../internal/outage/engine_test.go)).

**Vantage signal.** Kind `outage.vantage_detected`, plane `outage`, severity
`warning`, target equal to the scope code. Its confidence is the failing
ratio, capped at 0.9 ([`engine.go:254-279`](../internal/outage/engine.go)).

**Correlation.** A failing result whose scope has an active external event
raises `outage.external_correlated`. The engine latches one signal per
`(tenant, event)` and names the failing test in the signal's `target` and `summary`. The
`outage.evidence` attribute is the feed event's evidence URL
([`engine.go:288-326`](../internal/outage/engine.go)). When a tenant reaches
4,096 latched alerts the engine first drops alerts whose events left the store,
and stops alerting if it is still full ([`engine.go:297-301`](../internal/outage/engine.go)).
`TestExternalCorrelationLatchedPerEvent` covers this
([`engine_test.go:123-149`](../internal/outage/engine_test.go)).

## The public feeds

The control plane knows two built-in feeds
([`feeds.go:48-49`](../internal/outage/feeds.go)). The source URLs are
constants ([`feeds.go:39-41`](../internal/outage/feeds.go)).

| Feed | Needs | How it maps to events |
| --- | --- | --- |
| `ioda` | nothing | The newest 2,000 events of whole countries and the newest 2,000 of whole networks. IODA's score is the share of the normal signal that was missing, in percent, times the minutes it lasted, so the share is what the event reports: 50 percent or more is `critical`, 20 percent or more is `warning`, below is `info`, and the confidence is the share. Missing background traffic alone is a weak sign and is never `critical`. An event that reaches IODA's newest measurement is ongoing. Regions, and a network's part in one country, are left out, because no address can be placed in them ([`feeds.go`](../internal/outage/feeds.go)) |
| `cloudflare_radar` | an API token for direct Cloudflare access, or an operator mirror | Each annotation expands into one event per ASN and per country, at most 8 per annotation. Severity is `critical` for a `NATIONWIDE` outage and `warning` otherwise. Confidence is fixed at 0.9 ([`feeds.go:391-463`](../internal/outage/feeds.go)) |

Without a token or a mirror the Radar feed is omitted and the control plane logs that
([`feeds.go:71-77`](../internal/outage/feeds.go), [`outageapi.go:49-51`](../internal/control/outageapi.go)).
If no feed can be built, feeds stay off ([`outageapi.go:52-55`](../internal/control/outageapi.go)).

### What leaves your network

probectl never calls out by default. The outbound fetch exists only once someone
turned the feeds on, in the console or with `PROBECTL_OUTAGE_FEEDS_ENABLED`; the
default is in
[Configuration](configuration.md#collective-internet-outage-view)
([`config.go:1555`](../internal/config/config.go),
[`outageapi.go:37-45`](../internal/control/outageapi.go),
`TestBuildOutageGating` in [`outageapi_test.go:55-76`](../internal/control/outageapi_test.go)).
This is the registered no-phone-home claim; see [Guardrails](guardrails.md#g7-2--no-phone-home-ever).

What a fetch sends:

- **IODA:** two GETs to the IODA events endpoint, one for countries and one for
  networks, with `from` and `until` as Unix seconds, the order and a limit. No credential ([`feeds.go:127-134`](../internal/outage/feeds.go)).
- **Radar:** a GET to the Radar annotations endpoint with a date range and
  `limit=100`, and your token in an `Authorization: Bearer` header, never in
  the URL ([`feeds.go:355-363`](../internal/outage/feeds.go)). The support
  bundle redacts the token ([`support.go:99`](../cmd/probectl-control/support.go)).

The feed requests carry no tenant data, test target or result: the request
builders take only a time bound and the token
([`feeds.go:127`, `294`](../internal/outage/feeds.go)).

**Scope resolution is a separate egress.** The enricher that places a peer IP in
an ASN is configured on its own. `PROBECTL_FLOW_ENRICH_ASN` registers the Team
Cymru source, which sends a [DNS](glossary.md#dns) query for each failing peer IP through the system
resolver ([`enrichment.go:84-86`](../internal/control/enrichment.go),
[`cymru.go:51`, `91`, `133-134`](../internal/opendata/cymru.go)). It is off by
default ([`config.go:1353`](../internal/config/config.go)). To resolve scope with
no egress, use the file-based source `PROBECTL_FLOW_ENRICH_ASN_FILE`
([`enrichment.go:76`](../internal/control/enrichment.go)) or a geo database;
both read local files. The enrichment keys are in
[Configuration](configuration.md#open-data-enrichment).

**Offline mirror.** Set `PROBECTL_OUTAGE_MIRROR` to a local directory, a
`file://` URL or an operator-hosted [HTTPS](glossary.md#tls) ([HTTP](glossary.md#http) over [TLS](glossary.md#tls)) base URL. Each feed then loads from
`<base>/ioda` or `<base>/cloudflare_radar` instead of its public API
([`feeds.go:54-75`](../internal/outage/feeds.go),
[`mirror.go:52-58`](../internal/opendata/mirror.go)). A `file://` mirror reads the local
disk and makes no network call; a request outside the mirror directory is
refused ([`mirror.go:130-138`](../internal/opendata/mirror.go)). `TestFeedsLoadFromFileMirror`
asserts zero outbound requests ([`feeds_test.go:230-253`](../internal/outage/feeds_test.go)).
A mirror is how you load the feeds on a deployment that may not reach the internet.

**Where the Radar token goes with a mirror.** The Cloudflare bearer is sent only
to the direct Radar API. A configured mirror needs no Cloudflare token and
receives none ([`feeds.go`](../internal/outage/feeds.go)). The mirror must be an
absolute local directory, a local `file://` URL, or a certificate-validated
`https://` URL; startup rejects plain `http://` ([configuration](configuration.md#collective-internet-outage-view)).

### How fetched data is handled

The open-data rule is in [Guardrails G7-10](guardrails.md#g7-10--open-data-and-threat-intelligence).
The outage feeds meet it like this.

| Property | What the code does |
| --- | --- |
| Shared, then scoped | One store holds the public events for every tenant. Per-tenant impact is computed from the store at read time, in the engine ([`outage.go:75-79`](../internal/outage/outage.go), [`engine.go:342-374`](../internal/outage/engine.go)) |
| Read-only | Every request is a GET ([`feeds.go:131`, `298`](../internal/outage/feeds.go)) |
| Transport Layer Security (TLS) validated | The default client is `crypto.HardenedHTTPClient` with a 20-second timeout; certificate validation is on ([`feeds.go:46`](../internal/outage/feeds.go), [`tls.go:132-138`](../internal/crypto/tls.go)). With a mirror configured, an HTTPS mirror uses the hardened client from `defaultIntelClient`, which has a 15-second timeout ([`mirror.go:64-72`](../internal/opendata/mirror.go), [`intelsource.go:81`](../internal/opendata/intelsource.go)) |
| Untrusted content | Bodies are read through an 8 MiB limit. A malformed item is skipped without failing the batch. The store drops events with an empty ID, no start or a mismatched source ([`feeds.go:43`, `146-156`](../internal/outage/feeds.go), [`outage.go:104-106`](../internal/outage/outage.go)) |
| Cached, degrades gracefully | A failed or rate-limited refresh (a non-200 status such as 429, [`feeds.go:171-173`](../internal/outage/feeds.go)) leaves the store untouched, so the last good events stay ([`refresher.go:81-85`](../internal/outage/refresher.go)). Without an enricher the external events still render, with `scope_resolution` false ([`engine.go:349-368`](../internal/outage/engine.go), [`outageapi.go:139-147`](../internal/control/outageapi.go)). The feed's health turns `failed` and carries the error ([`refresher.go:70-92`](../internal/outage/refresher.go)). `TestRefresherKeepsLastGoodAndReportsHealth` covers it ([`feeds_test.go:275-310`](../internal/outage/feeds_test.go)) |
| Acceptable-use policy ([AUP](glossary.md#aup)) and provenance | Each feed's descriptor carries its license, attribution, link and a commercial-use label. The refresher serves them in the `feeds` array ([`refresher.go:16-28`, `56-64`](../internal/outage/refresher.go)) |

The commercial-use labels, which matter when an [MSP](glossary.md#msp) (managed service provider) resells
the view:

| Feed | License as recorded | Attribution | `commercial_use` |
| --- | --- | --- | --- |
| `ioda` | Georgia Tech Research Corporation data copyright notice, all rights reserved | IODA, Georgia Institute of Technology | `unknown` |
| `cloudflare_radar` | CC BY-NC 4.0 (non-commercial) | Cloudflare Radar | `restricted` |

Source: [`feeds.go:99-109`, `258-268`](../internal/outage/feeds.go). The recorded license and terms URLs are `https://raw.githubusercontent.com/InetIntel/ioda-api/main/src/Response/Envelope.php` for IODA ([`feeds.go:104`](../internal/outage/feeds.go)) and `https://radar.cloudflare.com/about` for Radar ([`feeds.go:324`](../internal/outage/feeds.go)). The labels are an
engineering control, not legal advice. The code
says the field records an engineering review of commercial-use terms and that
all source terms apply to every use ([`source.go:40-42`](../internal/opendata/source.go)).
For what `unknown` and `restricted` mean for a provider deployment, read
[Open-data provenance and acceptable use](opendata-aup.md#why-provenance-matters).

## What each tenant sees

Tenant isolation is the outermost boundary ([CONTRIBUTING.md](../CONTRIBUTING.md#non-negotiables)).
For this feature:

- The shared store holds public data only ([`outage.go:75-79`](../internal/outage/outage.go)).
- Everything derived from your results lives in a per-tenant state map keyed by
  tenant ID: targets, live episodes, history, latched alerts
  ([`engine.go:82-98`](../internal/outage/engine.go)).
- `Snapshot(tenant)` reads only that tenant's state
  ([`engine.go:342-374`](../internal/outage/engine.go)).
- The handler takes the tenant from the authenticated principal, not from the
  request ([`outageapi.go:125-128`](../internal/control/outageapi.go)).
- The route needs the `metrics.read` permission, and the handler is audited as
  a sensitive read ([`v1.go:171`](../internal/control/v1.go),
  [`audit_policy.go:500`](../internal/control/audit_policy.go)). probectl checks the tenant before
  permissions ([Glossary](glossary.md#tenant)), then applies
  [RBAC](glossary.md#rbac-and-abac) (role-based access control).

Two tests prove the isolation: `TestSnapshotAffectedTestsAndTenantIsolation`
([`engine_test.go:151-188`](../internal/outage/engine_test.go)) and the API-level
`TestOutagesEndpointCorrelatesAndIsolates`
([`outageapi_test.go:97-151`](../internal/control/outageapi_test.go)).

## The response

`GET /v1/outages` takes three optional parameters. They choose which reported
outages are listed, and nothing else:

| Parameter | Default | Meaning |
| --- | --- | --- |
| `q` | none | Only networks and countries whose name contains this, or whose code is this: `cloudflare`, `AS64500`, `BR` |
| `ongoing` | `false` | `true` lists only what is still going on |
| `limit` | 100 | 1 to 500. `events_total` says how many match |

It returns this object ([`outageapi.go:131-143`](../internal/control/outageapi.go)).

| Field | Meaning |
| --- | --- |
| `outage_running` | `false` when the engine is switched off. The body is then only this field ([`outageapi.go:129-132`](../internal/control/outageapi.go)) |
| `feeds_enabled` | `true` when the feed refresher is attached |
| `scope_resolution` | `false` when no enricher is attached, so vantage detection and correlation are off |
| `tested` | The networks and countries that the caller's tests reached in the last 15 minutes, trouble first: how many `targets`, how many of them are `failing`, and in `reported` the ID of an outage that a public source reports there right now |
| `events` | Shared external events, each with `ongoing`, `tested` when the caller has a test there, and the caller's `affected_tests`. What the caller tests comes first, then what is still going on, then the worst, then the newest |
| `events_total` | How many external events match, listed or not |
| `vantage_events` | The caller's own detections: live first, then history, newest first ([`engine.go:420-373`](../internal/outage/engine.go)) |
| `coverage_notes` | Plain-language limits, below |
| `feeds` | Present only when feeds are enabled: name, `status` (`ok`, `failed`, `pending`), `last_success`, `last_error`, `events`, license, attribution, `commercial_use`, `url` ([`refresher.go:20-30`](../internal/outage/refresher.go)) |

The command-line interface (CLI) equivalent is `probectl outage list`
([`surfaces.go:538-540`](../internal/cli/surfaces.go)). The page in the console is
**Internet outages** at `/outages` ([`messages.ts:1370`](../web/src/i18n/messages.ts),
[`surfaces.ts:809-814`](../web/src/surfaces.ts)).

### Degraded modes

The view states each degraded mode instead of showing an empty page that looks
healthy.

| State | `coverage_notes` adds | The console shows |
| --- | --- | --- |
| Feeds off | `Public outage reports are off ...` | The switch for **Internet outages**, with what it sends out |
| Networks have no names | `probectl does not know which network an address belongs to ...` | The switch for **Names of networks**, with what it sends out |
| Both off, and no events | both notes above | Both switches, and no quiet window that would claim that all is well |
| Engine off | none: the body is `{"outage_running": false}` | The unwired state |
| A feed failed | none; the feed's `status` is `failed` | A degraded state, and the feed health table |

Sources: [`outageapi.go:182-193`](../internal/control/outageapi.go),
[`OutagesPage.tsx:80-139`](../web/src/routes/OutagesPage.tsx), and the test
`offers what is off` ([`outages.test.tsx:165-196`](../web/src/test/outages.test.tsx)).
An enabled enrichment source that yields no ASN or country still leaves the
engine with nothing to join on ([`enrichment.go`](../internal/control/enrichment.go)).

## Configuration

These keys control the view. Their types and defaults are in
[Configuration](configuration.md#collective-internet-outage-view); this page does
not repeat them.

| Key | What it controls | Read at |
| --- | --- | --- |
| `PROBECTL_OUTAGE_ENABLED` | The local engine | [`config.go:1554`](../internal/config/config.go) |
| `PROBECTL_OUTAGE_FEEDS_ENABLED` | The opt-in public feeds | [`config.go:1555`](../internal/config/config.go) |
| `PROBECTL_OUTAGE_FEEDS` | Which feeds load | [`config.go:1556`](../internal/config/config.go), [`feeds.go:59-62`](../internal/outage/feeds.go) |
| `PROBECTL_OUTAGE_REFRESH` | Refresh interval | [`config.go:1557`](../internal/config/config.go) |
| `PROBECTL_OUTAGE_RETENTION` | Event retention | [`config.go:1558`](../internal/config/config.go) |
| `PROBECTL_OUTAGE_MIRROR` | Feed mirror | [`config.go:1560`](../internal/config/config.go) |
| `PROBECTL_OUTAGE_RADAR_TOKEN` | Radar token ([redacted in support bundles](../cmd/probectl-control/support.go)) | [`config.go:1559`](../internal/config/config.go) |
| `PROBECTL_FLOW_ENRICH_ASN` and the other `PROBECTL_FLOW_ENRICH_*` sources | Scope resolution; see [Open-data enrichment](configuration.md#open-data-enrichment) | [`enrichment.go:31-34`](../internal/control/enrichment.go) |

## Worked example: AS64500 goes dark

This example follows the repository's own tests. It uses the reserved
documentation ASN `AS64500` and two tenants. The numbers and targets are the
test fixtures, not output from a live system.

1. A public feed reports an ongoing outage in `AS64500` (the test builds it
   with `extEvent`, [`engine_test.go:151-156`](../internal/outage/engine_test.go)).
2. `tenant-a` has a test against `a.example:443`, and the resolver places the
   target in `AS64500`. It fails three times. `tenant-b` has its own target in
   the same ASN and fails three times too.
3. The first failing result of each tenant raises one `outage.external_correlated`
   signal, once per tenant and event ([`engine.go:293-303`](../internal/outage/engine.go);
   the single-tenant case is [`engine_test.go:123-149`](../internal/outage/engine_test.go)).
   Two targets from two tenants never count together, because the engine scores
   each tenant's targets separately.
4. `Snapshot("tenant-a")` returns the shared event with `affected_tests`
   holding only `a.example:443`, 3 failures. `Snapshot("tenant-b")` holds only
   `b.example:443` ([`engine_test.go:164-187`](../internal/outage/engine_test.go)).

To check it yourself, run these. They are focused unit tests and need no
network or database.

```sh
go test -count=1 -v ./internal/outage -run 'TestSnapshotAffectedTestsAndTenantIsolation|TestVantageDetectionFiresLatchedAndClears'
go test -count=1 -v ./internal/control -run 'TestOutagesEndpointCorrelatesAndIsolates'
```

The recorded result at this commit:

```text
=== RUN   TestVantageDetectionFiresLatchedAndClears
--- PASS: TestVantageDetectionFiresLatchedAndClears (0.00s)
=== RUN   TestSnapshotAffectedTestsAndTenantIsolation
--- PASS: TestSnapshotAffectedTestsAndTenantIsolation (0.00s)
=== RUN   TestOutagesEndpointCorrelatesAndIsolates
--- PASS: TestOutagesEndpointCorrelatesAndIsolates (0.00s)
```

For an end-to-end proof on the shipped stack, the integration test
[`shipped_fused_integration_test.go`](../internal/outage/shipped_fused_integration_test.go)
(build tag `integration`) starts a stack with an IODA-format fixture for
`AS64496` in a mirror directory, two enrolled agents and a tenant, then breaks
the mirror. It checks that each tenant sees its own affected targets, that the
shared event stays visible, and that the feed state reports the failure through
the CLI and both console themes. This page does not reproduce its output
because the test does not run in the unit lane.

## Failure modes

| Symptom | Cause | What to do |
| --- | --- | --- |
| `outage_running` is `false` | `PROBECTL_OUTAGE_ENABLED` is off | Enable it. The console shows the unwired state |
| `feeds_enabled` is `false` and `events` is empty | Feeds are off by default | Turn **Internet outages** on in the console, or set `PROBECTL_OUTAGE_FEEDS_ENABLED`, after reading the license table above |
| No Radar events | No direct token or mirror, so the feed is omitted. The log says `cloudflare_radar omitted` | Set `PROBECTL_OUTAGE_RADAR_TOKEN` for direct access, or configure a mirror |
| A feed shows `failed` | The fetch errored, the [HTTP](glossary.md#http) (Hypertext Transfer Protocol) status was not 200, or the body did not decode | Read `last_error`. The last good events stay in the view |
| `scope_resolution` is `false` | No enricher, so no result gets a scope | Turn **Names of networks** on in the console, or enable an ASN or country source in [Open-data enrichment](configuration.md#open-data-enrichment) |
| A vantage outage never fires | Fewer than two distinct failing targets in one scope, or fewer than two samples per target in 15 minutes | Expected. One failing target is a job for ordinary alerting |
| A vantage outage stays open after all tests go silent | Silence does not prove recovery; the episode remains open but `evidence_stale` becomes true after the 15-minute observation window, and the console labels it **evidence stale** | Restore the test stream; a new result reevaluates the episode |
| Events vanish after a restart | The store and engine are in memory | They refill after the first successful refresh and new results |
| A tenant with more than 1,024 targets sees new ones ignored | The per-tenant target index is bounded | Expected limit ([`engine.go:153-155`](../internal/outage/engine.go)) |

## Product notes

- **Ongoing events.** `end` is omitted until a recorded end is available;
  `ongoing` is the explicit live-state indicator ([`outage.go`](../internal/outage/outage.go)).

## Out of scope

probectl does not own a global probe or [BGP](glossary.md#bgp) fleet, and the
view never claims one. Detection here is a signal, not an inline IPS. For coverage of your own sites, see
[Owned outside-in monitoring](outside-in.md).
