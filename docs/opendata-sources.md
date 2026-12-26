# Open-data sources

> - **Kind:** Reference
> - **What it is:** The per-source reference for every public dataset probectl reads to add context to an address, a route or a flow: what each source fetches, from where, by which protocol, when, what it sends out, how it caches and degrades, which key turns it on, and whether it is on by default.
> - **Why it exists:** Open data is the one place probectl reads from outside your deployment. An operator who must decide what may leave the network, and a new reader who wants to know what a source does, both need the facts for each source in one place.
> - **Use it when:** You are choosing which sources to turn on, checking what a source sends out, loading a published service-range cache, loading an [RPKI](glossary.md#rpki) validator export, or debugging a source that shows `unavailable`.
> - **Read before:** [Open-data enrichment and the internet-outage view](features/open-data-and-outage.md), for what enrichment is and why it exists.
> - **Read after:** [Open-data provenance and acceptable use](opendata-aup.md), for the license and commercial-use terms of each source, and [Configuration](configuration.md#open-data-enrichment), for every key and default.

## How an open-data source works

An **open-data source** is a plugin that adds one kind of public context to an [IP](glossary.md#ip) (Internet Protocol) address. The built-in kinds are `asn`, `geo`, `ixp`, `allocation`, `rpki` and `service` ([`source.go`](../internal/opendata/source.go), `Kind`). Two sources declare their own kind: IRR snapshots use `irr` ([`irr_manifest.go`](../internal/opendata/irr_manifest.go), line 108) and the outage feeds use `outage` ([`feeds.go`](../internal/outage/feeds.go), line 25). Six more steps cover the life of a source.

1. **Registration.** At control-plane start, `BuildEnrichment` reads the `PROBECTL_FLOW_ENRICH_*` keys and registers one source for each key that is set. With no key set, it builds no enricher at all ([`enrichment.go`](../internal/control/enrichment.go), lines 31-33). It registers sources in this order: RPKI, IRR, service ranges, geo, [RIR](glossary.md#rir), then the [ASN](glossary.md#asn) file or Team Cymru, the IX prefix file, the IX membership file and PeeringDB last, because PeeringDB needs the AS number the earlier sources resolve (lines 36-109).
2. **Loading.** Every local-file source is read once, at that start. A replacement file takes effect when the [control plane](glossary.md#control-plane) restarts. No source in `internal/opendata` watches a file for changes.
3. **Lookup.** For one address, `Enricher.Enrich` parses the address, checks its cache, then runs each enabled source in registration order. Each source runs under a 5-second timeout ([`enricher.go`](../internal/opendata/enricher.go), lines 21 and 222-248).
4. **Merge.** Each source fills only the fields still blank, so an earlier source wins. It also adds a `Provenance` entry (source name, license, attribution, fields) to the result ([`source.go`](../internal/opendata/source.go), `addProvenance`).
5. **Cache.** The enricher caches the merged result by address for one hour, up to a hard cap on entries. Configuration holds the cap's key ([`cache.go`](../internal/opendata/cache.go), line 21; [`enricher.go`](../internal/opendata/enricher.go), line 247).
6. **Health.** After each run the enricher records the source's status: `ok`, `degraded`, `disabled` or `unavailable` (the value `failed` belongs to the threat-intel feeds, [`intelrefresher.go`](../internal/opendata/intelrefresher.go), line 83). `GET /v1/threat/intel/status` returns each source's name, kind, `cadence_seconds`, license terms, status, last success and last error ([`opendata_status.go`](../internal/control/opendata_status.go), lines 74-115). A local source whose data has gone stale (RPKI, IX prefixes, service ranges) reports `unavailable` ([`enricher.go`](../internal/opendata/enricher.go), lines 200-214). The cadence is a descriptor value that status reports. No enrichment source schedules a fetch from it.

### The open-data rules, per source

Guardrail G7-10 ([guardrails](guardrails.md#g7-10--open-data-and-threat-intelligence)) sets the rules for open data. The table lists where each rule is enforced and names the sources that are an exception.

| Rule | Where the code enforces it | Exceptions, by source |
| --- | --- | --- |
| Read-only | A source implements `Enrich`, which only reads. The network sources send a [DNS](glossary.md#dns) (Domain Name System) TXT query (Team Cymru) or an [HTTP](glossary.md#http) (Hypertext Transfer Protocol) `GET` (PeeringDB, the range fetcher) and write nothing to the publisher ([`cymru.go`](../internal/opendata/cymru.go), line 56; [`peeringdb.go`](../internal/opendata/peeringdb.go), line 93; [`service_range_fetch.go`](../internal/opendata/service_range_fetch.go)). | None. The range fetcher writes only the operator's own cache file. |
| Shared once, scoped per [tenant](glossary.md#tenant) | The enricher is [tenant](glossary.md#tenant)-agnostic and returns plain data ([`source.go`](../internal/opendata/source.go), lines 12-16). The caller attaches the data to a tenant-scoped record, for flows in `projectAndInsertFlowRows` ([`flow_services.go`](../internal/pipeline/flow_services.go), lines 57-104). | The enrichment route needs an authenticated tenant principal and the `flow.read` permission ([`enrichment.go`](../internal/control/enrichment.go), lines 125-127; [`v1.go`](../internal/control/v1.go), line 83). |
| Cached | Flow ingest calls `AsyncEnricher`, which has its own address cache in front of the enricher: one hour, 65,536 entries, two background workers and a 1,024-deep warm queue. A miss starts a background lookup and the record proceeds unenriched. A full queue drops the warm ([`enrichasync.go`](../internal/pipeline/enrichasync.go), lines 63-114 and 136-150). The enricher's own address cache sits behind it and has a hard entry cap, `PROBECTL_FLOW_ENRICH_CACHE_MAX`; complete results live one hour, while partial results after a source failure retry after one minute. It exports `probectl_opendata_cache_hits_total`, `probectl_opendata_cache_misses_total` and `probectl_opendata_cache_evictions_total` ([`cache.go`](../internal/opendata/cache.go)). | Only PeeringDB keeps a source-level cache, per AS number, expiring after 24 hours and capped at 65,536 entries ([`peeringdb.go`](../internal/opendata/peeringdb.go)). The local-file sources are in-memory indexes, not caches. Team Cymru has no cache of its own. |
| Degrade, never break | `runSource` turns a timeout, an error or a panic into a `degraded` status and skips the source. `RegisterUnavailable` registers a configured source whose data cannot load, marks it `unavailable` and never invokes it ([`enricher.go`](../internal/opendata/enricher.go), lines 98-113 and 261-285; test `TestEnricherDegradesOnFailure`). | The control plane keeps serving in every case. |
| [TLS](glossary.md#tls) (Transport Layer Security) validated | Network sources that use HTTPS build their client with `crypto.HardenedHTTPClient`, which sets a TLS 1.2 floor, a fixed list of authenticated-encryption ([AEAD](glossary.md#aead), authenticated encryption with associated data) cipher suites and verified certificates ([`tls.go`](../internal/crypto/tls.go), lines 40-53 and 139-141). The test `TestOpenDataHTTPClientsHardened` fails if a non-test file in `internal/opendata` builds a bare `http.Client`, calls `new(http.Client)` or uses `DefaultClient` ([`hardened_client_test.go`](../internal/opendata/hardened_client_test.go), line 24). | **Team Cymru uses [DNS](glossary.md#dns), not HTTPS, so no TLS rule applies to it.** Local-file sources make no connection. Threat and outage mirrors must use a local file or certificate-validated `https://`; config load and the mirror client refuse plain `http://` ([`config.go`](../internal/config/config.go), [`mirror.go`](../internal/opendata/mirror.go)). `fetch-ranges --ca-file` replaces the system trust anchors for the published range mirror ([`service_ranges.go`](../internal/cli/service_ranges.go), lines 62-72). The ratchet test scans `internal/opendata` only, so the outage feeds in `internal/outage` are outside it. |
| Fetched content is untrusted | PeeringDB bodies are read through a 1 MiB limit ([`peeringdb.go`](../internal/opendata/peeringdb.go), line 108). The ASN file and RIR files skip malformed rows. Service-range, RPKI and IX files reject the whole input on one bad row. | See each source below. |
| Terms recorded | Each source carries a `Descriptor` with its license, attribution and commercial-use rating. The rating is a label the code records and shows. It does not block a source. | The matrix is in [Open-data provenance and acceptable use](opendata-aup.md). |

## Open-data enrichment

Each row below is one source. The key column names the setting that turns the source on. [Configuration](configuration.md#open-data-enrichment) holds each key's default and format, and this page does not repeat them. Every source is **off** until its key is set or, for the ones that [the console can switch](configuration.md#public-data-sources), until an administrator turns it on. While a source is off, nothing is asked of it, and what it had brought is forgotten when it is turned off.

| Source (status `name`) | Reads from | Protocol | When it runs | What it sends out | Key |
| --- | --- | --- | --- | --- | --- |
| Team Cymru (`team-cymru`) | Team Cymru's IP-to-ASN zone | [DNS](glossary.md#dns) TXT query through the system resolver | For each address that misses the caches. Flow ingest sends the source and destination address of each flow record whose AS number or country is blank. | The address, in the query name. A second query names the AS number. | `PROBECTL_FLOW_ENRICH_ASN` |
| Local ASN file (`asn-file`) | An operator-supplied CSV (comma-separated values) file | Local file | Loaded at start | Nothing | `PROBECTL_FLOW_ENRICH_ASN_FILE` |
| MaxMind GeoLite2 (`maxmind-geolite2`) | An operator-supplied `.mmdb` database | Local file | Opened at start | Nothing | `PROBECTL_FLOW_ENRICH_GEOIP_DB` |
| RIR delegated statistics (`rir-stats`) | A directory of operator-supplied files | Local files | Loaded at start | Nothing | `PROBECTL_FLOW_ENRICH_RIR_DIR` |
| PeeringDB [API](glossary.md#api) (application programming interface; `peeringdb`) | `www.peeringdb.com/api` | HTTPS `GET` | Once per distinct AS number | The AS number, in the query string | `PROBECTL_FLOW_ENRICH_IXP` |
| PeeringDB IX prefixes (`peeringdb-ix-prefix-file`) | An operator-supplied `ixpfx` snapshot | Local file | Loaded at start | Nothing | `PROBECTL_FLOW_ENRICH_IX_PREFIX_FILE` |
| PeeringDB IX memberships (`peeringdb-ix-membership-file`) | An operator-supplied `netixlan` snapshot | Local file | Loaded at start | Nothing | `PROBECTL_FLOW_ENRICH_IX_MEMBERSHIP_FILE` |
| RPKI validator export (`rpki-vrp-file`) | An operator-supplied validator JSON export | Local file | Loaded at start, and again within a minute after it changes | Nothing | `PROBECTL_FLOW_ENRICH_RPKI_FILE` |
| IRR snapshots (`irr-local`) | Operator-supplied registry exports named in a manifest | Local files | Loaded at start | Nothing | `PROBECTL_FLOW_ENRICH_IRR_MANIFEST` |
| Published service ranges (`published-service-range-file`) | An operator-supplied cache of publisher documents | Local file | Loaded at start | Nothing | `PROBECTL_FLOW_ENRICH_SERVICE_FILE` |

The names come from each source's `Descriptor` ([`cymru.go`](../internal/opendata/cymru.go) line 40, [`asnfile.go`](../internal/opendata/asnfile.go) line 169, [`maxmind.go`](../internal/opendata/maxmind.go) line 43, [`rir.go`](../internal/opendata/rir.go) line 163, [`peeringdb.go`](../internal/opendata/peeringdb.go) line 55, [`peeringdb_prefixes.go`](../internal/opendata/peeringdb_prefixes.go) line 228, [`peeringdb_memberships.go`](../internal/opendata/peeringdb_memberships.go) line 150, [`rpki_source.go`](../internal/opendata/rpki_source.go) line 11, [`irr_manifest.go`](../internal/opendata/irr_manifest.go) line 130, [`service_ranges.go`](../internal/opendata/service_ranges.go) line 316). The wiring is in [`enrichment.go`](../internal/control/enrichment.go), lines 31-109.

```mermaid
%%{init: {'theme':'base','themeVariables':{'background':'#0d1117','primaryColor':'#161b22','primaryTextColor':'#e6edf3','primaryBorderColor':'#3b82f6','lineColor':'#8b949e','secondaryColor':'#21262d','tertiaryColor':'#0d1117','clusterBkg':'#161b22','clusterBorder':'#30363d','fontFamily':'ui-monospace, SFMono-Regular, Menlo, monospace'},'flowchart':{'curve':'basis','nodeSpacing':55,'rankSpacing':55,'padding':12}}}%%
flowchart LR
    subgraph Net["Outbound, opt-in"]
        Cymru["Team Cymru<br/>DNS TXT"]
        PDB["PeeringDB API<br/>HTTPS GET"]
    end
    subgraph Local["Local files, read at start"]
        Files["ASN file · GeoLite2 · RIR stats<br/>IX files · RPKI · IRR · service ranges"]
    end
    Cymru --> EN["Enricher<br/>merge · cache by IP · degrade"]
    PDB --> EN
    Files --> EN
    EN -->|Enrichment + provenance| REC["flow / test record<br/>(tenant-scoped by the consumer)"]
```

### Team Cymru (`team-cymru`)

**What it does.** It maps an address to its origin [ASN](glossary.md#asn) (autonomous system number), [prefix](glossary.md#prefix), registry and AS name. It also fills the country code when the earlier sources left it blank.

**What happens inside.** The source builds a query name from the address and asks the resolver for its TXT record ([`cymru.go`](../internal/opendata/cymru.go), lines 56 and 96-111). An IPv4 address `a.b.c.d` becomes `d.c.b.a.origin.asn.cymru.com`. An IPv6 address becomes its reversed nibbles under `origin6.asn.cymru.com`. When the answer names an AS number and the AS name is still blank, a second query asks for `AS<number>.asn.cymru.com` (line 142). An address with no mapping is not an error (lines 61-64).

**What leaves your network.** The looked-up address, in the query name. The AS number, in the second query name. Private, shared, link-local and other addresses that are not the public internet's are never asked about ([`public_address.go`](../internal/opendata/public_address.go)). The queries go through Go's default resolver, which uses the host's resolver settings ([`enrichment.go`](../internal/control/enrichment.go), line 85). With this source on, the shared enricher resolves every public address it is given. **Flow ingest sends flow addresses:** when a flow record's AS number or country is blank, `enrichRecord` asks the enricher about its source and destination address ([`flow.go`](../internal/pipeline/flow.go), lines 430-456), through `AsyncEnricher` ([`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go), line 231). So with `PROBECTL_FLOW_ENRICH_ASN=true`, the public addresses in your flows leave the network as DNS queries. The outage engine adds one address per synthetic result: the peer address, or else the target host ([`outageapi.go`](../internal/control/outageapi.go), lines 77-96 and 218-222). A caller who passes `?ip=` adds that address ([`enrichment.go`](../internal/control/enrichment.go), line 138). The code requests no [DNSSEC](glossary.md#dnssec) validation and uses no encrypted transport. Anyone who sees the resolver's traffic sees the address.

**Default state.** Off. `PROBECTL_FLOW_ENRICH_ASN` defaults to `false` ([`config.go`](../internal/config/config.go), line 1359). The comment on the field says why: the lookup is an outbound dependency, so it is opt-in and off by default (lines 506-517). To keep addresses inside your network, set `PROBECTL_FLOW_ENRICH_ASN_FILE` instead. When that key is set, `BuildEnrichment` does not register Team Cymru at all, even if `PROBECTL_FLOW_ENRICH_ASN` is also `true` (lines 71-89).

**Cache and degrade.** `AsyncEnricher` and the enricher each cache the merged result for an hour. A failed lookup marks the source `degraded` and the result goes on without an AS number. Because the enricher caches the merged result even when a source failed, a failed lookup also stays in the cache until the entry expires ([`enricher.go`](../internal/opendata/enricher.go), lines 240-247). The terms are `unknown` for commercial use, and provider or [MSP](glossary.md#msp) resale needs written confirmation ([`cymru.go`](../internal/opendata/cymru.go), lines 38-48).

### Local ASN file (`asn-file`)

It resolves an address to an AS number, AS name and prefix from a CSV with the columns `network,autonomous_system_number,autonomous_system_organization`. The MaxMind GeoLite2-ASN CSV edition has that shape ([`asnfile.go`](../internal/opendata/asnfile.go), lines 24-33). probectl does not ship or fetch the file. It parses the file once into an in-memory prefix index, skips malformed rows and looks up the address. IPv6 returns the most specific covering prefix. IPv4 uses a binary search that assumes disjoint ranges, as the GeoLite2-ASN blocks are, so a file with nested IPv4 prefixes can miss the more specific one ([`asnfile.go`](../internal/opendata/asnfile.go), lines 208-228). It sends nothing. A path that cannot be read registers the source as `unavailable`, with the error, in `GET /v1/threat/intel/status` (lines 75-80 of [`enrichment.go`](../internal/control/enrichment.go)). Its commercial-use rating is `restricted`, because the usual dataset is GeoLite2.

### MaxMind GeoLite2 (`maxmind-geolite2`)

It adds a country code, city and latitude and longitude from an operator-supplied `.mmdb` database ([`maxmind.go`](../internal/opendata/maxmind.go), lines 56-84 and 92-101). The source opens the file at start and never ships, fetches or updates it. It sends nothing. A source with no readable database reports `unavailable` ([`enrichment.go`](../internal/control/enrichment.go), lines 49-57). Its commercial-use rating is `restricted`, and the license is the GeoLite EULA.

### RIR delegated statistics (`rir-stats`)

It adds the regional internet registry (RIR) that allocated an address block, the allocation status and date, and the country. It reads every regular file in the configured directory, so putting all five registries' delegated-extended files there gives a global view ([`rir.go`](../internal/opendata/rir.go), lines 61-97). It parses each file once into a sorted index, skips malformed lines, and treats a directory with no usable IPv4 or IPv6 record as an error that leaves the source `unavailable` (lines 82-87). It sends nothing. Commercial use is `unknown`, because each of the five registries sets its own terms.

### PeeringDB API (`peeringdb`)

**What it does.** For an AS number that an earlier source resolved, it adds the internet exchanges (IX) where that network has a port: name, exchange ID, addresses and speed ([`peeringdb.go`](../internal/opendata/peeringdb.go)).

**What happens inside.** It sends `GET https://www.peeringdb.com/api/netixlan?asn=<number>` and reads at most 1 MiB of the JSON answer (lines 38 and 92-108). It does nothing when no earlier source set an AS number (lines 66-69). The client is `crypto.HardenedHTTPClient` with a 10-second timeout (lines 42-45), so the 5-second source timeout is the shorter limit in practice. The client honors the standard `HTTPS_PROXY` family of environment variables ([`tls.go`](../internal/crypto/tls.go), line 212).

**What leaves your network.** The AS number, in the query string of an HTTPS request. No address and no tenant detail is sent.

**Default state.** Off. `PROBECTL_FLOW_ENRICH_IXP` defaults to `false`, and the control plane refuses to start with it set unless either `PROBECTL_FLOW_ENRICH_ASN` is `true` or `PROBECTL_FLOW_ENRICH_ASN_FILE` is set ([`config.go`](../internal/config/config.go)). When the ASN file is set, Team Cymru is not registered, and PeeringDB takes its AS numbers from the file.

**Cache and degrade.** The source keeps a per-AS-number cache for the life of the process. It stores only successful answers (lines 88-93 and 132-133), so an AS number is fetched once and a failure is retried on the next lookup. A failure marks the source `degraded`. The rating is `restricted`: PeeringDB's policy ties commercial use to written permission ([`peeringdb.go`](../internal/opendata/peeringdb.go), line 53).

### PeeringDB local IX files (`peeringdb-ix-prefix-file`, `peeringdb-ix-membership-file`)

Both read a complete, operator-supplied snapshot of one PeeringDB object type. The prefix file is the `ixpfx` object, which gives exchange LAN subnets. The membership file is the `netixlan` object, which gives which AS numbers sit on which exchange LAN. Neither downloads anything. The file format, the checks each file must pass and the memory admission rule live on the detail pages linked below. A file that fails any check leaves the source `unavailable` ([`enrichment.go`](../internal/control/enrichment.go), lines 88-105). The prefix source adds no exchange to an address: it gives LAN subnets only ([`peeringdb_prefixes.go`](../internal/opendata/peeringdb_prefixes.go), line 238). The detail pages are [Local IX prefix input](features/interface-roles.md#local-ix-prefix-input) and [Local IX membership input](flow-routing-and-peering.md#local-ix-membership-input).

### IRR snapshots (`irr-local`)

It reads operator-authorized bulk exports of Internet Routing Registry (IRR) data, named in a version-1 manifest of up to 16 sources. Each manifest entry binds a source name, a generation time, the file's [SHA-256](glossary.md#sha-256) digest, an `https://` terms URL and a file path inside the manifest's directory ([`irr_local.go`](../internal/opendata/irr_local.go), lines 27-54; [`irr_manifest.go`](../internal/opendata/irr_manifest.go), lines 60-75). A source whose file fails its digest check, or fails to parse, gets an empty snapshot while the manifest still loads, so the enricher reports that source as `ok` until a lookup finds no current snapshot and returns an error, which shows as `degraded`. A malformed manifest rejects every source, and the source is then registered `unavailable` ([`irr_manifest.go`](../internal/opendata/irr_manifest.go), lines 80-89). An address alone cannot identify a route object, so the source answers route assessments for an owned prefix and origin, not address lookups ([`irr_manifest.go`](../internal/opendata/irr_manifest.go)). It sends nothing.

## Related source sets

Two other sets use the same provenance model and have their own pages. The threat-intelligence feeds are in [Threat intelligence](threat-intel.md). The public collector archives that feed routing history are in [Prefix visibility from public collectors](bgp-prefix-visibility.md). The internet-outage feeds are summarized here and detailed in [Collective internet-outage view](outage.md).

### Outage feeds (`ioda`, `cloudflare_radar`)

Both are off by default. `PROBECTL_OUTAGE_FEEDS_ENABLED` is `false` ([`config.go`](../internal/config/config.go), line 1562), and the other `PROBECTL_OUTAGE_*` keys are in [Configuration](configuration.md#collective-internet-outage-view). A refresher fetches them at an interval (`PROBECTL_OUTAGE_REFRESH`) into a store shared by all tenants ([`outageapi.go`](../internal/control/outageapi.go), line 57). `PROBECTL_OUTAGE_MIRROR` points both at a mirror you host. [Configuration](configuration.md#collective-internet-outage-view) holds both defaults, and [Collective internet-outage view](outage.md) covers the mirror. The feeds use `crypto.HardenedHTTPClient` with a 20-second timeout and read at most 8 MiB ([`feeds.go`](../internal/outage/feeds.go), lines 39-46). A failed refresh keeps the last good events. Feed health is `ok`, `failed` or `pending` ([`refresher.go`](../internal/outage/refresher.go), line 22).

| Feed | Sends out | Terms recorded in code | Commercial use |
| --- | --- | --- | --- |
| IODA (`ioda`) | `GET` to `api.ioda.inetintel.cc.gatech.edu/v2/outages/events` with `from` and `until` times, one for countries and one for networks (`feeds.go`, lines 41 and 128-131) | Georgia Tech Research Corporation data copyright notice, all rights reserved; attribution "IODA, Georgia Institute of Technology" (lines 99-108) | `unknown` |
| Cloudflare Radar (`cloudflare_radar`) | `GET` to `api.cloudflare.com/client/v4/radar/annotations/outages` with `dateRange`, `limit` and a `Bearer` token (lines 42 and 356-364) | CC BY-NC 4.0 (non-commercial); attribution "Cloudflare Radar" (lines 319-328) | `restricted` |

The direct Radar feed is left out, with a log line, when no token or mirror is set. A configured mirror receives no Cloudflare bearer.

### Published service range input

**What it does.** It labels an address with the provider, service and region that a cloud or software-as-a-service (SaaS) publisher states for the range that holds it. The label is range evidence. It does not prove which application or customer produced the traffic.

**What happens inside.** The control plane never fetches these documents. It reads one local cache file, named by `PROBECTL_FLOW_ENRICH_SERVICE_FILE`, once at start ([`enrichment_service_ranges.go`](../internal/control/enrichment_service_ranges.go), lines 18-31). An operator fills the cache with the `probectl opendata fetch-ranges` command, from the publishers or from a mirror, or copies a cache made elsewhere. The loader does these steps, and one failure rejects the whole file ([`service_ranges.go`](../internal/opendata/service_ranges.go)):

1. It checks that the file is regular and small enough for the memory budget (`PROBECTL_FLOW_ENRICH_SERVICE_MEMORY_BYTES`).
2. It rejects invalid UTF-8, a duplicate JSON key at any depth, and trailing input.
3. It requires a version-1 or version-2 envelope. Each source needs `complete: true`, a unique publisher ID and a `fetched_at` time that is not in the future.
4. It parses each publisher's original document with that publisher's adapter and indexes every prefix with its service and region.

A lookup finds every prefix that covers the address, in every publisher's index, and returns all matches. Overlaps stay visible, and the index never picks a winner ([`service_ranges.go`](../internal/opendata/service_ranges.go), lines 354-379).

**Protocol and timing.** Network use happens only inside `fetch-ranges`, an explicit command you run. No fetch is scheduled and no key enables one. The command sends HTTPS `GET` requests through a hardened client that validates certificates ([`service_ranges.go`](../internal/cli/service_ranges.go), line 68; [`service_range_fetch.go`](../internal/opendata/service_range_fetch.go)).

**What leaves your network.** One `GET` per selected document, with an `Accept` header and nothing else the code adds: no address, tenant, token or telemetry. The one exception is Microsoft 365, which needs a client GUID (globally unique identifier) in the query string (see below). The Microsoft 365 GUID is not kept in the cache or the output ([`service_range_fetch.go`](../internal/opendata/service_range_fetch.go), lines 115-135). With `--mirror`, the requests go to your mirror and not to any publisher.

**Cache and degrade.** The command validates every selected document, then writes a temporary file, syncs it, renames it over the cache and syncs the directory, so the file is whole and durable. The temporary file is created owner-only (`os.CreateTemp` uses mode 0600) ([`service_range_fetch.go`](../internal/opendata/service_range_fetch.go), lines 230-269). A failed, malformed, over-budget or untrusted-TLS fetch leaves the previous cache and its clocks unchanged. At runtime, a source with no usable data registers as `unavailable`. A list past its freshness window returns no matches and keeps its original clocks. Telemetry continues in both cases.

**Default state.** Off. No dataset ships with probectl.

#### Publishers and formats

The fetcher knows each publisher's document address in code. `Terms URL` is the link the adapter stores in each match's status. Publisher terms apply to every use. The code records that public access is not a resale license ([`service_ranges.go`](../internal/opendata/service_ranges.go), line 331). This page asserts no redistribution or resale right for any dataset.

| Publisher ID | Document the fetcher reads | Service and region labels | Version and clocks | Terms URL |
| --- | --- | --- | --- | --- |
| `aws` | `ip-ranges.amazonaws.com/ip-ranges.json` | `service` and `region` for each IPv4 and IPv6 prefix | `syncToken`; `createDate` is the publication time | [AWS](https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-ranges.html) |
| `google` | `www.gstatic.com/ipranges/goog.json` | Service `Google`, region `global` | `syncToken`; `creationTime` | [Google](https://cloud.google.com/vpc/docs/configure-private-google-access) |
| `google_cloud` | `www.gstatic.com/ipranges/cloud.json` | `service` and `scope` | `syncToken`; `creationTime` | [Google](https://cloud.google.com/vpc/docs/configure-private-google-access) |
| `cloudflare` | `api.cloudflare.com/client/v4/ips` | `Cloudflare` for IPv4 and IPv6, `JD Cloud` for its optional list; region empty | `etag` when present, else a local `sha256:` content ID; no publication time | [Cloudflare](https://developers.cloudflare.com/fundamentals/concepts/cloudflare-ip-addresses/) |
| `salesforce` | `ip-ranges.salesforce.com/ip-ranges.json` | `Salesforce`, with the group's region | `syncToken`; `createDate` kept as text | [Salesforce](https://help.salesforce.com/s/articleView?id=xcloud.hf_ip_ranges_to_allow.htm&language=en_US&type=5) |
| `azure_public`, `azure_usgov`, `azure_china`, `azure_germany` | The cloud's download page on microsoft.com, then the one linked `ServiceTags_<cloud>_<date>.json` | `systemService` (or the tag name) and `region` | `changeNumber`; no publication time | [Azure](https://learn.microsoft.com/en-us/azure/virtual-network/service-tags-overview) |
| `m365_worldwide`, `m365_china`, `m365_usgovdod`, `m365_usgovgcchigh` | `endpoints.office.com/endpoints/<instance>` | `Microsoft 365 <serviceArea>`; region empty | Local `sha256:` content ID; no publication time | [Microsoft 365](https://learn.microsoft.com/en-us/microsoft-365/enterprise/microsoft-365-ip-web-service) |
| `slack_huddles` | Slack's Huddles network guide, an HTML page | `Slack Huddles network dependency`; region empty | Local `sha256:` content ID; no publication time | [Slack](https://slack.com/help/articles/36284146785427-Guide-to-network-and-system-configuration-for-Slack-huddles) |
| `zoom_*` (22 files, below) | `assets.zoom.us/docs/ipranges/<file>` | One Zoom service label per file; region empty | Local `sha256:` content ID; no publication time | [Zoom](https://support.zoom.com/hc/en/article?id=zm_kb&sysparm_article=KB0060548) |

The addresses come from [`serviceRangePublisherURL`](../internal/opendata/service_range_fetch.go) (from line 24); the adapters are in [`service_range_publishers.go`](../internal/opendata/service_range_publishers.go) and the `service_range_<publisher>.go` files next to it. The `--publishers` flag also takes four bundle names: `azure` (all four Azure IDs), `m365` (all four instance IDs), `zoom` (all Zoom IDs) and `slack` (`slack_huddles`) ([`service_range_zoom.go`](../internal/opendata/service_range_zoom.go), lines 53-80).

Publisher-specific rules the adapters enforce:

- **Azure.** Microsoft rotates the weekly file name. The fetcher reads the cloud's fixed download page and accepts exactly one `https://download.microsoft.com/download/...` link whose file name is `ServiceTags_<cloud>_<8-digit date>.json`, with no credentials, query or fragment. Zero or two different links fail the fetch ([`service_range_azure.go`](../internal/opendata/service_range_azure.go)). When the tag's `systemService` is empty, the service is the tag name minus a suffix that matches the explicit region ([`service_range_azure.go`](../internal/opendata/service_range_azure.go), lines 74-80). The recorded fetch time is the older of the page and the file response. `azure_germany` is a retired cloud. Its original is stored for inspection, and classification skips it (lines 30-35; [`service_classification.go`](../internal/opendata/service_classification.go), lines 87-90).
- **Microsoft 365.** An online fetch needs `--m365-client-request-id <GUID>`: a lower-case random GUID that you make once for the machine and reuse. It is a public client association and not a credential. The fetcher adds only that parameter, with no tenant name, service-area filter or IPv6 exclusion ([`service_range_fetch.go`](../internal/opendata/service_range_fetch.go), lines 161-166; [`service_range_m365.go`](../internal/opendata/service_range_m365.go), lines 37-54). URL-only entries stay in the stored original and are never resolved into addresses (lines 79-81). With `--mirror`, no GUID is needed or sent. Refresh is a command you run. No code retries or rotates the GUID.
- **Salesforce.** The label is `Salesforce` whatever AWS or GCP host the group runs on ([`service_range_salesforce.go`](../internal/opendata/service_range_salesforce.go), lines 55-57).
- **Slack.** The adapter reads the page's one "Huddles network paths" section and takes every [CIDR](glossary.md#prefix) in its lists. The page must be complete: one such section, closed `body` and `html` tags and balanced lists ([`service_range_slack.go`](../internal/opendata/service_range_slack.go), lines 23-100). The adapter imports both address families when the page publishes them and invents none ([`service_range_slack.go`](../internal/opendata/service_range_slack.go), lines 101-111). Matches are shared network dependencies, so classification never turns them into a Slack label (line 98 of the same file; [`service_classification.go`](../internal/opendata/service_classification.go), lines 75-77).
- **Zoom.** Each file is plain text, one CIDR or bare address per line. A bare IPv4 address becomes `/32` and a bare IPv6 address becomes `/128`. An empty file, a file of the wrong family, or one with an invalid entry rejects the refresh without replacing the prior bundle ([`service_range_zoom.go`](../internal/opendata/service_range_zoom.go); [`service_range_publishers.go`](../internal/opendata/service_range_publishers.go)).
- **Google.** `creationTime` can omit a time-zone offset. The adapter keeps that text as `published_time`, leaves `published_at` empty, and never guesses UTC ([`service_range_publishers.go`](../internal/opendata/service_range_publishers.go), lines 110-121). Freshness always counts from the original fetch time.

The 22 Zoom file IDs and their original files are:

| Publisher ID | File | Publisher ID | File |
| --- | --- | --- | --- |
| `zoom_common` | `Zoom.txt` | `zoom_contact_center_widget` | `ZCCFlowScriptCallWidget.txt` |
| `zoom_meetings_ipv4` | `ZoomMeetings.txt` | `zoom_virtual_agent_ipv4` | `ZoomZVA.txt` |
| `zoom_meetings_ipv6` | `ZoomMeetings-IPv6.txt` | `zoom_virtual_agent_ipv6` | `ZoomZVA-IPv6.txt` |
| `zoom_crc` | `ZoomCRC.txt` | `zoom_virtual_agent_widget` | `ZVAFlowScriptCallWidget.txt` |
| `zoom_phone_ipv4` | `ZoomPhone.txt` | `zoom_cdn_ipv4` | `ZoomCDN (content delivery network).txt` |
| `zoom_phone_ipv6` | `ZoomPhone-IPv6.txt` | `zoom_cdn_ipv6` | `ZoomCDN-IPv6.txt` |
| `zoom_phone_tcp443` | `ZoomPhone-TCP443.txt` | `zoom_apps` | `ZoomApps.txt` |
| `zoom_phone_tcp5091` | `ZoomPhone-TCP5091.txt` | `zoom_apps_ipv6` | `ZoomApps-IPv6.txt` |
| `zoom_phone_tcp390` | `ZoomPhone-TCP390.txt` | `zoom_pso_ipv4` | `ZoomPSO.txt` |
| `zoom_phone_udp3478` | `ZoomPhone-UDP3478.txt` | `zoom_contact_center_ipv4` | `ZoomCC.txt` |
| `zoom_phone_udp20000_64000` | `ZoomPhone-UDP20000-64000.txt` | `zoom_contact_center_ipv6` | `ZoomCC-IPv6.txt` |

The file names are the keys of `zoomRangePublishers` ([`service_range_zoom.go`](../internal/opendata/service_range_zoom.go), lines 28-51). Choosing a subset of IDs does not imply complete Zoom coverage.

#### The cache file format

The cache is a JSON envelope. Version 2 is what `fetch-ranges` writes. Version 1 stays readable for existing files. The loader requires the envelope's `version` and `sources` keys and every source's `publisher`, `fetched_at`, `complete` and `data` keys, and rejects any other key ([`service_ranges.go`](../internal/opendata/service_ranges.go), lines 227-259).

| Field | Version 1 | Version 2 |
| --- | --- | --- |
| `data` | The publisher's complete JSON document, embedded as a JSON value | A JSON string holding the complete original document, including its whitespace and line endings |
| Digest | SHA-256 of the embedded value | SHA-256 of the exact original bytes |
| Text publishers (Zoom, Slack) | Not available | Required |

A duplicate key inside a quoted version-2 document is refused too, because the loader validates the string's contents ([`service_ranges.go`](../internal/opendata/service_ranges.go), lines 154-158). Each source keeps its own digest, fetch age and expiry (line 262). The two forms are checked against each other: a version-1 envelope with a string `data`, or a version-2 envelope with an embedded value, is rejected ([`service_ranges.go`](../internal/opendata/service_ranges.go)). In both versions, `complete: true` says the operator imported the full response. It is not a publisher signature. `fetched_at` is the time of the original successful fetch, and the loader keeps it unchanged through copies and restarts. A version-1 file looks like this, where the placeholders stand for the whole original document and its fetch time:

```text
{
  "version": 1,
  "sources": [
    {
      "publisher": "aws",
      "fetched_at": "<RFC 3339 time of the original fetch>",
      "complete": true,
      "data": <complete original ip-ranges.json object>
    }
  ]
}
```

#### Freshness

Each source is valid from its `fetched_at` until `fetched_at` plus `PROBECTL_FLOW_ENRICH_SERVICE_MAX_AGE`. File modification time, a restart and repeated lookups never renew that clock ([`service_ranges.go`](../internal/opendata/service_ranges.go), line 262). The fetcher subtracts the HTTP `Age` header from the fetch time, so a caching proxy's old copy does not look new. It rejects a malformed or negative `Age` (lines 218-230 of [`service_range_fetch.go`](../internal/opendata/service_range_fetch.go)). The source reports `unavailable` in the status list when any one dataset in the file is stale, and each lookup reports the stale dataset as `stale` with no matches. Freshness is checked on every lookup, including a lookup answered from the address cache, because the service entries are rebuilt each time ([`service_ranges.go`](../internal/opendata/service_ranges.go), lines 334-343 and 381-397; [`enricher.go`](../internal/opendata/enricher.go), lines 235 and 248).

#### Refreshing the cache

The refresh command and the mirror steps are in [Procedure: refresh the service-range cache](#procedure-refresh-the-service-range-cache), at the end of this page.

#### What a lookup returns

`GET /v1/opendata/enrichment?ip=<address>` returns a `services` list with one entry per publisher in the cache. Each entry has the publisher ID, `version`, `digest`, `published_at` and `published_time` when known, `fetched_at`, `valid_until`, a `status`, the `terms_url` and every `matches` entry (prefix, service, region) ([`service_ranges.go`](../internal/opendata/service_ranges.go), lines 39-60). The `status` is `matched`, `unmatched`, `stale`, `disabled` or `unavailable`. A stale, disabled or unavailable list has no matches and keeps its clocks, so unknown attribution stays visible. The route needs the `flow.read` permission.

In the Flow Explorer, **Published service sources** (labelled "preview" in the UI source) runs the same lookup for one IPv4 or IPv6 address. It shows each candidate with its region, fetch and validity clocks, version and digest. It clears the last result when the tenant, user or permissions change, and it makes no publisher call ([`FlowServiceSources.tsx`](../web/src/routes/FlowServiceSources.tsx), lines 52-99 and 106-113). It shows current evidence. Labels already stored on flows are capture-time facts.

### Service attribution on stored flows

The control plane adds `src_service`, `src_service_region`, `src_service_provider` and `src_service_status`, and the matching `dst_*` fields, to each flow row after it admits the flow for the tenant. The consumer calls `LocalServiceRanges`, which reads the in-process index and never calls a DNS or HTTP source. Agents cannot set these fields, because they are storage-only ([`flow_services.go`](../internal/pipeline/flow_services.go), lines 22-52; [`service_classification.go`](../internal/opendata/service_classification.go), lines 29-60). The fields are registered flow query fields ([`query_fields.go`](../internal/flow/query_fields.go), lines 113-116).

Classification picks the most specific current range ([`service_classification.go`](../internal/opendata/service_classification.go), lines 62-160):

- AWS `AMAZON` yields to a more specific AWS service. S3 membership excludes the EC2 fallback. A Google Cloud range specializes the generic Google range. Azure `AzureCloud`, Zoom `Zoom` and Microsoft 365 `Microsoft 365 Common` yield to specific services of their own.
- A published SaaS range (Zoom, Salesforce, Microsoft 365) supersedes generic AWS, Google and Azure hosting ranges. Dependency-only lists (Slack Huddles and the Zoom widget, CDN and Apps lists) never assert an application.
- Two different services at equal specificity are `ambiguous`, with empty service, provider and region. Two different regions for one service leave the service set and the region empty.
- An unknown global region does not erase a uniquely published regional match ([`service_classification.go`](../internal/opendata/service_classification.go), lines 123-134).
- An expired source adds no label. The status is then `unknown`.

The service index is consulted apart from the asynchronous ASN and geo warming, and a flow's attribution goes through the normal store retry and dead-letter path without changing its deduplication identity ([`service_classification.go`](../internal/opendata/service_classification.go), lines 26-28; [`flow_services.go`](../internal/pipeline/flow_services.go), lines 57-104). Each flow is one row, whatever number of ranges match, so labels never multiply its bytes or packets. The row also stores the classification time and a JSON evidence record holding every candidate and source clock. Retained labels are history. A new catalogue never rewrites an older flow ([`flow_services.go`](../internal/pipeline/flow_services.go), lines 22-52). Service labels and evidence live on the same retention clock as the other capture-time columns, so when a flow expires, its hourly row keeps the original hourly subset and loses them ([`routing_capture.go`](../internal/store/flowstore/routing_capture.go), lines 53-59; [`explorer_rollup.go`](../internal/store/flowstore/explorer_rollup.go), lines 243-275). The keys are `PROBECTL_FLOW_RETENTION_DAYS` and a tenant's `flow_retention_days`.

An automated real-stack test covers this path: a refresh from an operator-hosted mirror, an import at restart, labels on flows from shipped collectors in the raw and hourly tables, a refresh on change, a failed refresh that leaves the cache unchanged, and expiry. It runs against documents the test serves, not the real publishers ([`opendata_enrichment_shipped_integration_test.go`](../internal/flow/opendata_enrichment_shipped_integration_test.go), line 408). It needs the integration stack and was not run for this page.

## Public RPKI list (`rpki-list`)

**What it does.** It lets the control plane judge routes without a validator of your own. It downloads the whole public list of signed route origins and compares routes with it here.

**What happens inside.** [`rpki_list.go`](../internal/opendata/rpki_list.go) downloads the list from `PROBECTL_RPKI_LIST_URL` over HTTPS, by default Cloudflare's public copy of what rpki-client validated, every `PROBECTL_RPKI_LIST_REFRESH`. The download is about 6 MB, holds about a million records and takes about 150 MB of memory. The reader is the one for a [local export](#local-rpki-validator-input), so the same rules hold: one bad row rejects the list. A list without a build time from the last 12 hours is refused, and the last good one stays until it is that old itself. Then every verdict is `unknown`.

**What leaves your network.** A request for the list. It names no address, prefix or network of yours.

**Default state.** Off. Turn on **Signed route origins** in the console, or set `PROBECTL_RPKI_LIST_ENABLED=true`. If `PROBECTL_FLOW_ENRICH_RPKI_FILE` names your own export, that stays the only source: two lists could contradict each other.

## Public route tables

[Prefix visibility](bgp-prefix-visibility.md) reads the full route tables that the University of Oregon's [RouteViews](glossary.md#ris-and-routeviews) Project publishes. With **Public routes** on, or `PROBECTL_BGP_VISIBILITY_FETCH=true`, the control plane downloads them: a table of about 90 MB every two hours and an update file of about 4 MB every 15 minutes, only while someone watches a prefix. The request names the collector and the clock and carries nothing else.

## PeeringDB directory

The list of [networks worth peering with](flow-routing-and-peering.md#networks-worth-peering-with) asks PeeringDB for the name, the peering policy and the exchanges of the networks on it, in two requests, once a day for each network ([`peering_directory.go`](../internal/opendata/peering_directory.go)). The requests carry AS numbers: those of the networks you exchange the most traffic with, and your own if you entered it. It is asked only while **Names of networks** is on in the console or `PROBECTL_FLOW_ENRICH_IXP` is `true`. After a refusal it is left alone for five minutes.

## Local RPKI validator input

**What it does.** It lets the control plane check a route (a prefix and its [origin AS](glossary.md#origin-as)) against the validated [ROA](glossary.md#roa) (Route Origin Authorization) payloads (VRPs) from a validator you already run. [RPKI](glossary.md#rpki) (Resource Public Key Infrastructure) is the signed registry of which network may originate a prefix, and a ROA is one signed record in it.

**What happens inside.** `PROBECTL_FLOW_ENRICH_RPKI_FILE` names a JSON export. The loader reads the file at start, looks once a minute whether it has changed, and then reads the new one ([`enrichment_rpki.go`](../internal/control/enrichment_rpki.go), `FollowRPKIFile`). So let your validator write a new export every few minutes: a list counts for two hours after it was made (`PROBECTL_FLOW_ENRICH_RPKI_MAX_AGE`). Write it under another name first and rename it, so that nobody reads half a file. A new file that cannot be read leaves the last list in use until that is too old. The loader makes no network request. It rejects the whole file for any malformed row, a duplicate JSON key or trailing input, and for a file that changed while it was read ([`rpki_vrps.go`](../internal/opendata/rpki_vrps.go), lines 51-106). It accepts the full IPv4 and IPv6 population, including AS0 denials and 32-bit AS numbers. The `PROBECTL_FLOW_ENRICH_RPKI_MEMORY_BYTES` and `PROBECTL_FLOW_ENRICH_RPKI_WORK_UNITS` budgets admit the complete file, and an input over budget is rejected, never clipped (lines 55-90).

The source clock comes from `metadata.generated` (Unix seconds), `metadata.generatedTime` (RFC 3339, as Routinator writes it) or `metadata.buildtime` (RFC 3339, as rpki-client writes it). When more than one is present, their whole seconds must agree ([`rpki_json.go`](../internal/opendata/rpki_json.go), lines 266-295). This matches the shape of [Routinator's JSON output](https://routinator.docs.nlnetlabs.nl/en/latest/output-formats.html) *(unverified here: the code does not cite Routinator, and this page does not check how Routinator behaves)*. A raw ROA array is readable but has no generation clock, so it cannot establish freshness. A generation time in the future rejects the file (`rpki_vrps.go`, lines 99-101). Copying the file, changing its modification time, restarting or reading it never renews the clock.

**The verdicts.** For a canonical prefix and a known origin, `Validate` collects every covering VRP and returns one verdict ([`rpki_vrps.go`](../internal/opendata/rpki_vrps.go), lines 113-158; [RFC 6811](https://www.rfc-editor.org/rfc/rfc6811)):

| Verdict | When |
| --- | --- |
| `valid` | A covering VRP has the route's origin AS, a non-zero AS number, and a maximum length that is at least the route's length |
| `invalid` | Covering VRPs exist and none authorizes the route. An AS0 record never authorizes one. |
| `not_found` | The source is current and complete and no VRP covers the prefix |
| `unknown` | The source is missing, disabled, expired or incomplete, or the origin is absent, AS0 or AS23456 |

Missing evidence is never reported as `not_found`. A verdict is evidence for people to read. It never blocks traffic. Authenticated flow capture keeps the source digest, generation clock, covering set and per-path verdicts with the tenant's routing facts, and history reads keep the original validation ([`bgp_rpki_capture.go`](../internal/store/bgp_rpki_capture.go), lines 45-73).

**What leaves your network.** Nothing. The IP-cache [TTL](glossary.md#ttl) does not apply to this source, so a disabled or expired validator cannot answer from a cached result ([`rpki_source.go`](../internal/opendata/rpki_source.go), lines 45-48).

**Default state.** Off. No validator data ships with probectl. Reading a local file is not permission to download or redistribute repository data: you must follow the terms of the validator's trust anchors and repositories. The commercial-use rating is `unknown` and is not inferred from the protocol specification ([`rpki_source.go`](../internal/opendata/rpki_source.go), line 20).

## Failure modes

| What you see | Why | What to do |
| --- | --- | --- |
| A source shows `unavailable` in `GET /v1/threat/intel/status` | A configured file could not be read, failed validation, was over its memory budget or has expired | Read `last_error` for that source, and fix or replace the file. A new RPKI validator export counts within a minute. For every other source, restart the control plane |
| `GET /v1/opendata/enrichment` answers `"configured": false` | No enrichment source is configured | Set a key from the catalogue above; `detail` names one |
| A `services` entry has `status: stale` and no matches | The cache's `fetched_at` plus the maximum age has passed | Run `fetch-ranges` again, or copy a newer cache, and restart. A restart alone does not renew it |
| `fetch-ranges` stops and the cache is unchanged | A fetch, validation, TLS or memory check failed | Read the one-line error. Raise `--memory-bytes` for a large workload |
| The control plane refuses to start with the [IXP](glossary.md#ixp) key set | `PROBECTL_FLOW_ENRICH_IXP` is `true` and `PROBECTL_FLOW_ENRICH_ASN` is not | Set the ASN key too, or leave the IXP key off |
| A flow has `unknown` service status | The cache was missing or stale when the flow arrived, or no range matched, or only dependency lists matched | Check the source status. Stored labels are never rewritten later |
| Enrichment lacks an AS number after a DNS failure | The enricher cached the partial result | Wait for the cache entry to expire (one hour) |

## Procedure: refresh the service-range cache

The command, with the flags the build prints:

```sh
probectl opendata fetch-ranges \
  --publishers aws,google,google_cloud \
  --output /operator/cache/service-ranges.json \
  --memory-bytes 268435456 --max-age 24h --timeout 1m
```

`--publishers` and `--output` are required. `--memory-bytes` caps the complete download, decode and index work and can be raised; nothing is truncated. `--max-age` is the freshness profile used to validate the finished cache. `--timeout` is the per-publisher request budget. Run `probectl opendata fetch-ranges -h` for the full flag list. On success the command prints `Complete published range cache refreshed. Restart the control plane to load it.` ([`internal/cli/service_ranges.go`](../internal/cli/service_ranges.go), lines 35-37 and 81). The control plane then loads the file when it restarts.

**Refreshing from an operator-hosted mirror.** A host with no route to the publishers can read from a mirror you run. Think of a company bookshelf: someone with internet access puts the latest copy of each publisher's list on an internal web server, and every other machine reads from that shelf.

```sh
probectl opendata fetch-ranges \
  --publishers aws,google,cloudflare \
  --mirror https://mirror.example.internal/ranges \
  --ca-file /etc/probectl/mirror-ca.pem \
  --output /operator/cache/service-ranges.json
```

- `--mirror` is an `https://` base URL. Each document is read from `<base>/<publisher-id>`, such as `<base>/aws` or `<base>/zoom_meetings_ipv4`. A bundle name expands to its individual IDs first. A base that is not `https://`, or that has credentials, a query or a fragment, is refused before any request ([`service_range_fetch.go`](../internal/opendata/service_range_fetch.go), lines 56-62).
- The mirror must serve each publisher's complete original document, unchanged. The same validation runs on it, and the cache records the digest of exactly those bytes.
- `--ca-file` is a PEM (Privacy-Enhanced Mail text format) bundle that anchors the mirror's certificate when a private [CA](glossary.md#ca) (certificate authority) signs it. It replaces the system roots for this run and is accepted only with `--mirror`. Certificate validation is never turned off, and an unreadable or empty bundle stops the command ([`internal/cli/service_ranges.go`](../internal/cli/service_ranges.go), lines 62-72; [`tls.go`](../internal/crypto/tls.go), lines 143-176).
- Nothing is sent to a publisher in this mode. Azure's download page is not read, and no Microsoft 365 GUID is needed.
- `fetched_at` is the time the command read the mirror, less any `Age` the mirror reports. The command cannot see how old the mirror's own copy is. Keep the mirror current, or have it send `Age`, so `PROBECTL_FLOW_ENRICH_SERVICE_MAX_AGE` still measures real staleness.

Every refusal below happens before a request leaves the host. These are real outputs of the command built at this commit:

```text
$ probectl opendata fetch-ranges --publishers aws --mirror http://mirror.example.internal/ranges --output service-ranges.json
fetch-ranges: a published range mirror must be an https:// base URL without credentials, query or fragment

$ probectl opendata fetch-ranges --publishers m365 --output service-ranges.json
fetch-ranges: Microsoft365 bulk fetch requires a valid operator-supplied machine client GUID

$ probectl opendata fetch-ranges --publishers aws,aws --output service-ranges.json
fetch-ranges: range publishers must be unique

$ probectl opendata fetch-ranges --publishers aws --ca-file /nonexistent.pem --output service-ranges.json
fetch-ranges: --ca-file anchors an operator-hosted --mirror only; publisher endpoints use the system roots
```

A mirror whose certificate does not verify, an unreachable mirror, an error status and a malformed document all end the command with a nonzero exit and leave the previous cache untouched. The tests `TestPublishedServiceRangeBulkFetchKeepsOriginalsTLSAndAtomicFailure` and `TestPublishedServiceRangeMirrorIsOneValidatedHTTPSBase` ([`service_range_fetch_test.go`](../internal/opendata/service_range_fetch_test.go), lines 43 and 205) cover that behavior.

## Reference

| Item | Value | Evidence |
| --- | --- | --- |
| Enrichment route | `GET /v1/opendata/enrichment?ip=<address>`, permission `flow.read` | [`v1.go`](../internal/control/v1.go), line 83 |
| Status route | `GET /v1/threat/intel/status` | [`v1.go`](../internal/control/v1.go), line 157 |
| Range refresh command | `probectl opendata fetch-ranges` | [`internal/cli/service_ranges.go`](../internal/cli/service_ranges.go), line 24 |
| Source terms and ratings | License, attribution and commercial-use rating for each source | [Open-data provenance and acceptable use](opendata-aup.md) |
| Keys and defaults | Every `PROBECTL_FLOW_ENRICH_*` key | [Configuration](configuration.md#open-data-enrichment) |
| Overview and the outage view | What enrichment is for | [Open-data enrichment and the internet-outage view](features/open-data-and-outage.md) |
