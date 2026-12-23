# Open-data enrichment and the internet-outage view

> - **Kind:** Concept
> - **What it is:** The overview of two features that add public context to your own telemetry: open-data enrichment, which labels an [IP](../glossary.md#ip) (Internet Protocol) address with its network operator, country, exchange presence and registry allocation, and the internet-outage view, which tells you whether failing tests line up with a public outage.
> - **Why it exists:** An operator needs "AS64496 is now your top talker" and "is it us, our provider, or the internet?" answered without probectl running a global probe fleet or sending your telemetry to a vendor.
> - **Use it when:** You want to know what these two features do, which one to turn on, what each can and cannot see, and which page holds the detail.
> - **Read before:** [Glossary](../glossary.md), for any term below you do not know.
> - **Read after:** [Collective internet-outage view](../outage.md) for the outage engine, [Open-data sources](../opendata-sources.md) for the source formats, and [Open-data provenance and acceptable use](../opendata-aup.md) for the terms of each source.

## The two capabilities

| Capability | The question it answers | Status | Code | Detail |
| --- | --- | --- | --- | --- |
| Open-data enrichment (F7, the capability id in the [product contract](../contract/product-contract.json)) | "What is this address?" | delivered | [`internal/opendata/enricher.go`](../../internal/opendata/enricher.go) (`Enrich`, line 156), wired by [`internal/control/enrichment.go`](../../internal/control/enrichment.go) (`BuildEnrichment`, line 31) | [Open-data sources](../opendata-sources.md), [acceptable use](../opendata-aup.md) |
| Internet-outage view (F19, its contract id) | "Is it us, our internet service provider (ISP), or the wider internet?" | delivered | [`internal/outage/engine.go`](../../internal/outage/engine.go) (`Observe`, line 110; `Snapshot`, line 314), served by [`internal/control/outageapi.go`](../../internal/control/outageapi.go) (`handleOutages`, line 120) | [Collective internet-outage view](../outage.md), [Owned outside-in monitoring](../outside-in.md) |
| Published service sources inspector | "Which published cloud or SaaS range holds this address, and how old is the evidence?" | preview | [`web/src/routes/FlowServiceSources.tsx`](../../web/src/routes/FlowServiceSources.tsx) (line 106 labels it "preview") | [Open-data sources](../opendata-sources.md#published-service-range-input) |

"Delivered" is the status the [product contract](../contract/product-contract.json)
gives F7 and F19 (the `features` entries named "Open-data enrichment" and
"Internet-outage view"). The contract has no separate status for the inspector,
so its "preview" label comes from the UI source alone.

**Enrichment** means adding context to data you already have. probectl does not
collect new traffic to do it. For an address in a flow record or a test result,
it looks up the owning network's [ASN](../glossary.md#asn) (autonomous system
number) and name, the country and city, the internet exchange (IX, a shared facility where networks interconnect) where that
network is present, and the regional internet registry ([RIR](../glossary.md#rir), the body that
allocates address blocks) that allocated the
block ([`source.go`](../../internal/opendata/source.go), the `Enrichment` struct,
line 111).

**The outage view** joins two inputs: your own failing tests, and public
internet-outage feeds you opt into. It then says whether the failures sit inside
an outage someone else has reported. probectl runs no global probe fleet, so it
sees only your vantage points (the places your agents test from) plus the public
feeds ([`outageapi.go`](../../internal/control/outageapi.go), lines 12-13 and
150).

For [BGP](../glossary.md#bgp) (Border Gateway Protocol) routing facts behind an ASN, read [BGP and routing monitoring](../bgp.md).
For IX and peering facts, read
[Flow, routing and peering](../flow-routing-and-peering.md).

## Why enrichment exists

Flow records and test results carry addresses, not stories. "AS64496 became your
top talker" is something an operator can act on. "198.51.100.0/24 became your top
talker" is not. Enrichment attaches the operator, country and exchange presence
so the sentence becomes readable.

Public data is the same for everyone, so probectl loads it once for the whole
deployment and shares it. It does not keep one copy per [tenant](../glossary.md#tenant). The
lookup is tenant-agnostic: it returns plain data, and the caller stamps that data
onto a tenant-scoped record. The tenant boundary therefore holds where the data
lands, not inside the shared lookup ([`source.go`](../../internal/opendata/source.go),
lines 12-19). In the flow pipeline, that stamping is `enrichRecord`
([`internal/pipeline/flow.go`](../../internal/pipeline/flow.go), line 344). It
fills only blank fields: an AS number the exporting device already asserted is
never overwritten (lines 348-364).

## How enrichment works

The `Enricher` holds a list of sources. Each source is a plugin that adds only
its own fields to the result (`Source` interface,
[`source.go`](../../internal/opendata/source.go), line 86). For one address the
`Enricher` does this, in order ([`enricher.go`](../../internal/opendata/enricher.go), line 156):

1. It parses the address. A bad address is the only case that returns an error.
2. It checks its cache. A hit skips the sources, except that the published
   service ranges are looked up again so their freshness is current
   ([`enricher.go`](../../internal/opendata/enricher.go) lines 161-163 and
   [`service_ranges.go`](../../internal/opendata/service_ranges.go) lines 381-396).
3. It runs each enabled source in registration order, each under its own
   timeout (5 seconds by default, line 21).
4. It records each source's health, merges the contributions and caches the
   result for the cache time to live (one hour by default, line 22).

Registration order matters. [`BuildEnrichment`](../../internal/control/enrichment.go)
(lines 36-109) registers the [RPKI](../glossary.md#rpki) file, the IRR manifest, the published service
ranges, geography, RIR allocations, then the ASN file or Team Cymru, the IX
prefix file, the IX membership file, and PeeringDB last, because PeeringDB keys
on the ASN that the ASN source resolves.

Two sources are third-party services. **Team Cymru** runs a community [DNS](../glossary.md#dns) (Domain Name System)
service that maps an IP address to its AS number. **PeeringDB** is a public
database of networks and the exchanges they join. The rest read files you supply.

| Dataset | What it adds | Where it comes from | Code |
| --- | --- | --- | --- |
| ASN | AS number, name, prefix, registry | Team Cymru over DNS (outbound), or an operator-supplied local file that replaces it | [`cymru.go`](../../internal/opendata/cymru.go), [`asnfile.go`](../../internal/opendata/asnfile.go), [`enrichment.go`](../../internal/control/enrichment.go) lines 75-87 |
| Geography | country, city, latitude and longitude | an operator-supplied MaxMind GeoLite2 `.mmdb` file; probectl does not ship it | [`maxmind.go`](../../internal/opendata/maxmind.go), [`enrichment.go`](../../internal/control/enrichment.go) lines 49-57 |
| Registry allocation | RIR, allocation status and date | a local directory of RIR delegated-statistics files | [`rir.go`](../../internal/opendata/rir.go), [`enrichment.go`](../../internal/control/enrichment.go) lines 58-68 |
| Internet-exchange presence | exchange name and port details per ASN | the PeeringDB REST [API](../glossary.md#api) (application programming interface; outbound [HTTPS](../glossary.md#tls), [HTTP](../glossary.md#http) over Transport Layer Security), or operator-supplied local PeeringDB files | [`peeringdb.go`](../../internal/opendata/peeringdb.go), [`enrichment.go`](../../internal/control/enrichment.go) lines 88-109 |
| Published service ranges | provider, service and region labels for cloud and SaaS address ranges | operator-supplied cache files, loaded locally | [`service_ranges.go`](../../internal/opendata/service_ranges.go), [`enrichment_service_ranges.go`](../../internal/control/enrichment_service_ranges.go) line 18 |

Any one of these keys turns enrichment on ([`enrichment.go`](../../internal/control/enrichment.go) line 32):
`PROBECTL_FLOW_ENRICH_ASN`, `_ASN_FILE`, `_GEOIP_DB`, `_RIR_DIR`, `_IXP`,
`_IX_PREFIX_FILE`, `_IX_MEMBERSHIP_FILE`, `_RPKI_FILE`, `_IRR_MANIFEST` and
`_SERVICE_FILE`, all prefixed `PROBECTL_FLOW_ENRICH` (`_CACHE_MAX` only sizes the
cache). `PROBECTL_FLOW_ENRICH_IXP` also requires the Team Cymru ASN switch or a
local ASN file, and the [control plane](../glossary.md#control-plane) refuses to start without either
([`config.go`](../../internal/config/config.go) lines 1327-1329). Defaults are in
[Configuration: open-data enrichment](../configuration.md#open-data-enrichment).
A source whose local data is stale also reports `unavailable`, for RPKI, IX
prefix and service ranges ([`enricher.go`](../../internal/opendata/enricher.go) lines 134-148).

On a cache miss in the flow pipeline, the first record for an address is stored
unenriched while a background worker warms the cache, so ingest never waits on a
lookup ([`enrichasync.go`](../../internal/pipeline/enrichasync.go) lines 19-30).
After enrichment, `/v1/flows/top?by=src_asn` shows AS numbers, names and
countries ([`v1.go`](../../internal/control/v1.go) line 390;
[`query_fields.go`](../../internal/flow/query_fields.go) line 107).

### The open-data rules, and the code that enforces them

Guardrail G7-10 ([`docs/guardrails.md`](../guardrails.md#g7-10--open-data-and-threat-intelligence))
sets seven properties for open data. The table shows where each one lives in code.

| Rule | What the code does | Evidence |
| --- | --- | --- |
| Read-only | The HTTP fetchers issue only `GET` requests, and the DNS source issues only lookups. The repository has no test for read-only across every source, so this row covers the fetchers cited. | [`peeringdb.go`](../../internal/opendata/peeringdb.go) line 93; [`outage/feeds.go`](../../internal/outage/feeds.go) lines 132 and 299; [`service_range_fetch.go`](../../internal/opendata/service_range_fetch.go) line 191 |
| Open data is ingested once and scoped per tenant | The package states that open data is not tenant-owned, is shared, and that the caller attaches it to a tenant-scoped record. | [`source.go`](../../internal/opendata/source.go), lines 12-16 |
| Transport Layer Security (TLS) is validated and never disabled | Sources that make HTTPS calls default to `crypto.HardenedHTTPClient`, which sets a TLS 1.2 floor and a fixed cipher list. Not everything runs over TLS. Team Cymru uses DNS. A `file://` mirror is a local read ([`mirror.go`](../../internal/opendata/mirror.go) lines 84-97). `NewMirror` accepts a plain `http://` base with no check (lines 30-44), so use `https://`. `fetch-ranges --ca-file` replaces the trust anchors for the mirror but keeps certificate validation ([`service_ranges.go`](../../internal/cli/service_ranges.go) lines 52-58). A test fails the build if code in `internal/opendata` builds a bare `http.Client`. It covers that package only. The outage feed clients use the hardened client ([`feeds.go`](../../internal/outage/feeds.go) line 46) but have no such test. | [`crypto/tls.go`](../../internal/crypto/tls.go) lines 40-53 and 138; [`peeringdb.go`](../../internal/opendata/peeringdb.go) line 41; [`hardened_client_test.go`](../../internal/opendata/hardened_client_test.go) line 24; [`cymru.go`](../../internal/opendata/cymru.go) lines 50-51 |
| Fetched content is untrusted | Response bodies are read through a size limit (PeeringDB 1 MiB, outage feeds 8 MiB). An IODA item that fails to normalize is skipped and does not fail the batch. A Cloudflare Radar annotation without an id or a valid start time produces no event. A malformed RIR line is skipped. | [`peeringdb.go`](../../internal/opendata/peeringdb.go) line 108; [`outage/feeds.go`](../../internal/outage/feeds.go) lines 43, 146, 150-155 and 335-342; [`rir.go`](../../internal/opendata/rir.go) lines 104-118 |
| Degrade gracefully | A source that errors, times out or panics is logged and skipped, and its health becomes `degraded`. A configured source whose data cannot load is registered as `unavailable` and is never invoked. The control plane keeps serving. | [`enricher.go`](../../internal/opendata/enricher.go) lines 88-100, 190-214; [`enrichment.go`](../../internal/control/enrichment.go) lines 40-43, 50-53; test `TestEnricherDegradesOnFailure` |
| Cached | The enricher caches complete results by address for one hour and partial results after a source failure for one minute, with a hard entry cap (key `PROBECTL_FLOW_ENRICH_CACHE_MAX`, see [Configuration](../configuration.md#open-data-enrichment)). PeeringDB also caches per ASN for 24 hours, up to 65,536 ASNs. Team Cymru has no cache of its own. | [`cache.go`](../../internal/opendata/cache.go); [`peeringdb.go`](../../internal/opendata/peeringdb.go); tests `TestEnricherCachesByIP`, `TestDegradedEnrichmentRetriesBeforeHealthyCacheTTL` and `TestPeeringDBCacheExpiresAndDoesNotShareMutableResults` |
| Per-source terms and provenance | Each source declares a license, a URL, required attribution and a commercial-use rating (`allowed`, `allowed-with-attribution`, `restricted` or `unknown`). Every enriched result lists the sources that contributed. | [`source.go`](../../internal/opendata/source.go) lines 40-61 and 91-98 |

Enrichment is garnish, not load-bearing: losing a source makes records plainer,
never absent ([`enricher.go`](../../internal/opendata/enricher.go) lines 31-34),
and a down or rate-limited source never blocks flow ingest
([`flow.go`](../../internal/pipeline/flow.go) lines 340-342).

The commercial-use rating is a label that probectl records and shows. The code
does not block a `restricted` or `unknown` source by itself. The operator rule
that a provider or [MSP](../glossary.md#msp) (managed service provider) deployment must not enable such a source without written
coverage is in [Open-data provenance and acceptable use](../opendata-aup.md),
which also holds the per-source matrix.

### What leaves your network

Telemetry stays in your deployment. The only outbound traffic from enrichment is
a lookup you switch on, and the set of addresses that can leave is wider than the
flow records:

- **Team Cymru** (`PROBECTL_FLOW_ENRICH_ASN`) sends two DNS queries through the
  system resolver: one with the address being resolved in the query name
  (`<reversed-octets>.origin.asn.cymru.com`), and one `AS<number>.asn.cymru.com`
  for the AS name ([`cymru.go`](../../internal/opendata/cymru.go), lines 91, 98 and
  133-134; [`enrichment.go`](../../internal/control/enrichment.go) line 85). The
  same enricher resolves every public address handed to it, and never a private or
  other internal one: flow-record addresses, the
  peer and target addresses of your outage probes
  ([`outageapi.go`](../../internal/control/outageapi.go) lines 77-96 and 218-222),
  and any address passed to `GET /v1/opendata/enrichment?ip=`
  ([`enrichment.go`](../../internal/control/enrichment.go) line 138). Use the
  local ASN file key (`PROBECTL_FLOW_ENRICH_ASN_FILE`) instead if those addresses
  must not leave. It replaces the DNS source and issues no DNS
  ([`enrichment.go`](../../internal/control/enrichment.go) lines 69-87).
- **PeeringDB** (`PROBECTL_FLOW_ENRICH_IXP`) sends an AS number in the query string
  of an HTTPS request (`/netixlan?asn=N`,
  [`peeringdb.go`](../../internal/opendata/peeringdb.go) lines 27 and 92).
- **IODA** (Internet Outage Detection and Analysis, a Georgia Tech outage
  observatory) is sent a `from` and `until` time range
  ([`feeds.go`](../../internal/outage/feeds.go) lines 128-131). **Cloudflare Radar**
  (Cloudflare's public outage annotations) is sent `dateRange`, `limit` and your
  Bearer token at `api.cloudflare.com` (`feeds.go` lines 41 and 295-303). With
  `PROBECTL_OUTAGE_MIRROR` set, those requests, token included, go to your mirror
  instead.
- **`probectl opendata fetch-ranges`** sends a request to each selected publisher,
  or to your mirror, and for Microsoft 365 bulk downloads it sends the
  machine GUID you supply with `--m365-client-request-id`
  ([`service_ranges.go`](../../internal/cli/service_ranges.go) line 39;
  [`service_range_fetch.go`](../../internal/opendata/service_range_fetch.go) line 164).
- **Geography, registry, IX files and published service ranges** read local files
  and send nothing ([`enrichment.go`](../../internal/control/enrichment.go) lines
  49-68; [`enrichment_service_ranges.go`](../../internal/control/enrichment_service_ranges.go) line 22).

probectl has no default phone-home or beacon: with no key set, nothing is fetched.
`BuildEnrichment` returns no enricher at all when none of the enrichment keys is
set ([`enrichment.go`](../../internal/control/enrichment.go), line 32). The
geography database is not shipped with probectl: you supply the file under its own
license.

### Published service ranges

AWS, Google, Cloudflare, Salesforce, Azure, Zoom, Microsoft 365 and Slack Huddles
publish the address ranges of their services. probectl reads complete original
copies of those documents from a local cache file and labels an address with the
provider, service and region the publisher states. It keeps the publisher's
original labels, including overlaps, and states unknown attribution when a list is stale or unavailable
([`service_ranges.go`](../../internal/opendata/service_ranges.go) lines 390-392,
[`service_range_publishers.go`](../../internal/opendata/service_range_publishers.go)).

`probectl opendata fetch-ranges` is the explicit command that downloads selected
lists into that cache. It writes a temporary file and renames it over the cache,
so a reader never sees half a file. A failed refresh keeps the prior cache and
its clocks ([`service_range_fetch.go`](../../internal/opendata/service_range_fetch.go),
lines 99-112 and 240-258). `--mirror` reads the lists from a mirror you host, and `--ca-file`
anchors the mirror's private certificate authority
([`internal/cli/service_ranges.go`](../../internal/cli/service_ranges.go), lines 44-45
and 63). The Flow Explorer's inspector shows each candidate range with its
original fetch and expiry clocks, version and body digest
([`FlowServiceSources.tsx`](../../web/src/routes/FlowServiceSources.tsx) lines 166-171). A shared
dependency does not prove an exclusive application: Slack Huddles, for example,
publishes media network paths, not an exclusive Slack allocation
([`service_range_slack.go`](../../internal/opendata/service_range_slack.go) line 21). The import formats, vendor scope, freshness
rules and what a shared range cannot prove are in
[Open-data sources](../opendata-sources.md#published-service-range-input).

## How the outage view works

The outage view is two separate pieces of code that meet in one response.

**Public events.** When you set `PROBECTL_OUTAGE_FEEDS_ENABLED`, a refresher
fetches outage events from IODA (Internet Outage Detection and Analysis) and
Cloudflare Radar, and writes them to a store shared by all tenants
([`outageapi.go`](../../internal/control/outageapi.go) `BuildOutageFeeds`, line 38;
[`outage/feeds.go`](../../internal/outage/feeds.go), lines 40-49). Feeds are off by
default, because turning them on creates outbound fetches. The Radar feed needs a
token and is left out, with a log line, when none is set. The token key
accepts a secret reference, and a plain value also passes through
([`resolve.go`](../../internal/config/resolve.go) lines 16-17, 28 and 53)
([`outageapi.go`](../../internal/control/outageapi.go), lines 45-47). The feeds use
the same hardened HTTPS client as enrichment
([`feeds.go`](../../internal/outage/feeds.go), line 46). If a refresh fails, the
store keeps that feed's last good events and the feed's health reports `failed`
with the error ([`refresher.go`](../../internal/outage/refresher.go), lines 68-86).

**Your vantage points.** The local engine runs by default
(`PROBECTL_OUTAGE_ENABLED`). The engine itself makes no outbound calls
([`outageapi.go`](../../internal/control/outageapi.go), lines 58-63), but its
scope resolver is the enricher, so with Team Cymru on, a failing address the cache
has not seen triggers an outbound DNS lookup
([`outageapi.go`](../../internal/control/outageapi.go) lines 67-68;
[`engine.go`](../../internal/outage/engine.go) lines 111-114). It reads every
synthetic result from the [message bus](../glossary.md#message-bus) as one observation
([`outageapi.go`](../../internal/control/outageapi.go), `OutageConsumer`, lines
164-235). To place a failing target in an ISP or a country, it asks the
enricher for the target's ASN, and falls back to the country when there is no
ASN ([`outageapi.go`](../../internal/control/outageapi.go), lines 77-96). A geography
database alone is therefore enough to resolve a country scope. Only a missing
enricher turns scope resolution off, and then the engine returns no signals
([`engine.go`](../../internal/outage/engine.go), lines 111 and 320).

From those inputs the engine produces two kinds of finding
([`engine.go`](../../internal/outage/engine.go)):

- A **vantage-detected outage** fires when at least two distinct targets in one
  scope are failing together and at least half of the observed targets in that
  scope are failing, over a 15-minute window (constants at lines 27-30, firing
  logic at lines 181-250). One failing test is never an outage. The episode
  latches, and it clears only when the failing share drops below a lower bar of
  one quarter.
- A **correlation** fires when one of your failing tests sits in the scope of an
  active public event (`correlateExternalLocked`, line 259). It fires once per
  tenant and event.

Both findings enter the [incident](../glossary.md#incident) pipeline as `outage` plane signals at warning
severity ([`engine.go`](../../internal/outage/engine.go), lines 238-242 and
276-280). They are signals for people to read, never inline blocking, and no action runs
automatically. This is detection, not an [IPS](../glossary.md#ips) (intrusion
prevention system). The exact thresholds, scoring and signal fields are in
[Collective internet-outage view](../outage.md). Confidence and severity are
rules of thumb, not calibrated probabilities
([`engine.go`](../../internal/outage/engine.go), line 230;
[`feeds.go`](../../internal/outage/feeds.go), lines 190-203).

**Tenancy.** The shared store holds public data only. Everything derived from your
results is kept per tenant, and `Snapshot` reads only the calling tenant's state
([`engine.go`](../../internal/outage/engine.go), lines 311-342). A result with no
tenant is dropped ([`outageapi.go`](../../internal/control/outageapi.go), line 216).
The endpoint takes the tenant from the authenticated principal and never from the
URL ([`outageapi.go`](../../internal/control/outageapi.go), line 121).

**Honesty.** Every response carries `coverage_notes`. The first note always says
coverage is your vantage points plus public feeds. Extra notes appear when feeds
are off or when no enricher is configured, and they say which view is
reduced ([`outageapi.go`](../../internal/control/outageapi.go), lines 148-159).
With the engine switched off, the endpoint returns `{"outage_running": false}`
(line 126).

## Run it

On an install that hosts one organization, turn the sources on in the console: under
**Admin**, **Data & retention**, **Public data**, or on the page that needs one.
Each says first what leaves your network
([Public data sources](../configuration.md#public-data-sources)). The rest of this
section is for the operator of a server that hosts several, or that must not reach
outside.

One example follows both features. A control plane at `https://control.example:8443`
serves tenant `example`. Enrichment uses the local-file ASN key so addresses stay
inside your network. The outage feeds come from a mirror you host. The CLI reads
`PROBECTL_API_URL`, `PROBECTL_API_TOKEN`, `PROBECTL_TENANT` and `PROBECTL_CA_FILE`
([Configuration: CLI environment](../configuration.md#cli-environment)). The outage keys are in
[Configuration](../configuration.md#collective-internet-outage-view).

```sh
# Control plane host
export PROBECTL_FLOW_ENRICH_ASN_FILE=/etc/probectl/asn.csv
export PROBECTL_OUTAGE_FEEDS_ENABLED=true
export PROBECTL_OUTAGE_MIRROR=file:///var/lib/probectl/outage-mirror
./bin/probectl-control

# Operator shell
export PROBECTL_API_URL=https://control.example:8443
probectl opendata enrich --query ip=198.51.100.7
probectl outage list
```

The mirror directory must hold one file per feed, `<base>/ioda` and
`<base>/cloudflare_radar` ([Configuration](../configuration.md#collective-internet-outage-view)).
Cloudflare Radar is skipped, with a log line, when no
`PROBECTL_OUTAGE_RADAR_TOKEN` is set.

What the code does with those commands:

- `probectl opendata enrich` calls `GET /v1/opendata/enrichment?ip=<addr>`
  ([`surfaces.go`](../../internal/cli/surfaces.go), line 632). The handler requires
  the `flow.read` permission, answers 400 for an address that does not parse, and
  answers 503 when no source is configured
  ([`enrichment.go`](../../internal/control/enrichment.go), lines 125-144;
  [`v1.go`](../../internal/control/v1.go), line 164). You see the merged context plus
  a `sources` list that names each contributing source with its license.
- `probectl outage list` calls `GET /v1/outages`
  ([`surfaces.go`](../../internal/cli/surfaces.go), line 505), which needs the
  `metrics.read` permission ([`v1.go`](../../internal/control/v1.go), line 176). The
  JSON holds `outage_running`, `feeds_enabled`, a boolean `scope_resolution`,
  `tested` (the networks that your tests reach, and whether an outage is reported
  there), `events` (public events annotated with your affected tests), `vantage_events`
  (your own detected outages), `coverage_notes`, and `feeds` when feeds are on
  ([`outageapi.go`](../../internal/control/outageapi.go), lines 131-141).

This page shows no sample output. No recorded response for these two calls is in
the repository. The real-stack tests are the proof of the full path:
[`TestShippedOpenDataEnrichmentFromMirrorToRetainedTenantFlows`](../../internal/flow/opendata_enrichment_shipped_integration_test.go)
for enrichment and
[`TestShippedOutageFusesOwnedVantagesWithLastGoodMirror`](../../internal/outage/shipped_fused_integration_test.go)
for the outage view. Those tests need the integration stack and were not run for
this page.

## Failure modes and limits

| What you see | Why | What to do |
| --- | --- | --- |
| Flow records have no AS or country | No enrichment key is set, or the source is `degraded` or `unavailable` | Check `GET /v1/threat/intel/status` (permission `threat.read`, [`v1.go`](../../internal/control/v1.go) line 162), where a failed source shows its load error ([`enrichment.go`](../../internal/control/enrichment.go), line 28) |
| The first flow record for a new address has no AS or country | A cache miss: the record is stored unenriched while a background worker warms the cache | Later records for that address are enriched ([`enrichasync.go`](../../internal/pipeline/enrichasync.go) lines 19-30) |
| `GET /v1/opendata/enrichment` answers `"configured": false` | No enrichment source is configured | Set one of the keys in [Configuration](../configuration.md#open-data-enrichment) |
| `/v1/outages` lists only your own events | Feeds are off | Set `PROBECTL_OUTAGE_FEEDS_ENABLED`; the first extra coverage note says so |
| `scope_resolution` is `false` and nothing is detected | No enricher is configured, so the engine cannot place an address in an ASN or country | Configure an ASN or geography source; the coverage note names `PROBECTL_FLOW_ENRICH_ASN` |
| A feed's health is `failed` but events still show | The refresh failed and the store kept the last good events | Read `last_error` in the feed block; the view recovers on the next good refresh. Feed status values are `ok`, `failed` and `pending`; a feed is `pending` until its first refresh ([`refresher.go`](../../internal/outage/refresher.go) line 20) |
| A single failing test raises no outage | Vantage detection needs at least two distinct failing targets in one scope | Use ordinary [alerting](../alerting.md) for one target |
| A region you do not test from shows nothing | Coverage is your vantage points plus public feeds | See [Owned outside-in monitoring](../outside-in.md) for adding owned vantage points |

Two limits to keep in mind. The outage view's confidence and severity values are
heuristics, not vendor-calibrated measurements. And public-data terms always
apply: a source that is fine for your own internal use can still forbid sharing
with the customers of a provider. Read
[Open-data provenance and acceptable use](../opendata-aup.md) before you enable a
source in an MSP deployment.

## Reference

| Item | Value | Evidence |
| --- | --- | --- |
| Enrichment route | `GET /v1/opendata/enrichment?ip=<addr>`, permission `flow.read` | [`v1.go`](../../internal/control/v1.go), line 164; [`auth.go`](../../internal/control/auth.go), line 57 |
| Outage route | `GET /v1/outages`, permission `metrics.read` | [`v1.go`](../../internal/control/v1.go), line 176; [`permissions.go`](../../internal/ai/permissions.go), line 13 |
| CLI | `probectl opendata enrich`, `probectl opendata fetch-ranges`, `probectl outage list` | [`surfaces.go`](../../internal/cli/surfaces.go), lines 504 and 631; [`service_ranges.go`](../../internal/cli/service_ranges.go), line 24 |
| Enrichment keys | The ten keys that enable enrichment, listed under [How enrichment works](#how-enrichment-works), plus `PROBECTL_FLOW_ENRICH_CACHE_MAX` | [`enrichment.go`](../../internal/control/enrichment.go) line 32; [`config.go`](../../internal/config/config.go), line 1308; [Configuration](../configuration.md#open-data-enrichment) |
| Outage keys | `PROBECTL_OUTAGE_ENABLED`, `_FEEDS_ENABLED`, `_FEEDS`, `_REFRESH`, `_RETENTION`, `_RADAR_TOKEN`, `_MIRROR` | [`config.go`](../../internal/config/config.go), lines 1504-1510; [Configuration](../configuration.md#collective-internet-outage-view) |
| Event shape | `source`, `scope` (kind and code), `severity`, `confidence`, `start`, `end`, `evidence_url` | [`outage.go`](../../internal/outage/outage.go), lines 51-62 |
| Attribute names | The flow five-tuple reuses [OpenTelemetry](../glossary.md#opentelemetry) names; AS and geography use Elastic Common Schema ([ECS](../glossary.md#cef-and-ecs)) names such as `source.as.number`, because OpenTelemetry has none | [`otel/netflow.go`](../../internal/otel/netflow.go), line 28; [OpenTelemetry mapping](../otel-mapping.md) |
| Terms | [ASN](../glossary.md#asn), [tenant](../glossary.md#tenant), [IPS](../glossary.md#ips) | [Glossary](../glossary.md) |

**Covers:** F7, F19
