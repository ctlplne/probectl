# Open-data sources: provenance and acceptable use

> - **Kind:** Reference
> - **What it is:** The table of every open-data enrichment source probectl ships, with the license, attribution text and commercial-use rating each source carries in code, and the rules every source follows when it fetches, caches and fails.
> - **Why it exists:** Public datasets come with terms. A provider who shows enriched data to customers needs to see those terms per source before enabling it, and needs to know which sources reach the network at all.
> - **Use it when:** You are deciding which enrichment sources to enable, especially in an [MSP](glossary.md#msp) deployment, or you need to read the `aup` block that the status route returns.
> - **Read before:** [Glossary](glossary.md), for any term below you do not know, and [Guardrails](guardrails.md#g7-10--open-data-and-threat-intelligence), the rule this page implements.
> - **Read after:** [Open-data sources](opendata-sources.md), to import the local files and snapshots, and [Threat intelligence](threat-intel.md), for the indicator feeds and their own terms table.

## What this is

When probectl sees an [IP](glossary.md#ip) address, the address alone says little.
Which network owns it? Which country is it in? Is it on an internet exchange?
The **open-data enrichment layer** answers by looking the address up in public
datasets and attaching the answer to the record. *Enrichment* means adding
context to data you already have. It does not collect new data.

The layer lives in [`internal/opendata`](../internal/opendata/source.go). It
adds four kinds of context to an address:

- an [ASN](glossary.md#asn) (autonomous system number: the ID of the network
  that announces the address), with the network's prefix and name;
- a country, city and coordinates;
- internet exchange point ([IXP](glossary.md#ixp)) presence. An IXP is a facility where networks connect to each other directly;
- allocation: which regional internet registry ([RIR](glossary.md#rir)) handed the address space
  out, and when. An RIR is one of the five bodies that hand out address space and publish what they gave out.

Each source also declares **provenance** (where its data came from) and an
**acceptable-use policy** ([AUP](glossary.md#aup): what its publisher lets you do with it). Team Cymru is a security
research group that runs a free IP-to-ASN lookup service. PeeringDB is a
public database of networks and the exchanges they join. Think of
it as a label printed on the dataset. The label is the `AUP` struct in
[`source.go:55-61`](../internal/opendata/source.go), carried in each source's
`Descriptor()`. Every enriched record also lists the sources that contributed,
with each source's license and attribution text
([`source.go:93-98`](../internal/opendata/source.go)).

## Why provenance matters

Two reasons, and they pull in different directions.

1. **Tenancy.** Open data is the same for everybody, so one shared cache serves
   every [tenant](glossary.md#tenant)
   ([`cache.go:17-20`](../internal/opendata/cache.go)). The `opendata` package
   returns plain data and holds no tenant ID. The caller attaches the result to
   its own record, for example the flow pipeline at
   [`pipeline/flow.go:441`](../internal/pipeline/flow.go). The isolation
   mechanics live in [Tenant isolation](security/tenant-isolation.md).
2. **Licensing for resale.** The `commercial use` rating is an engineering
   review, not legal advice
   ([`source.go:39-43`](../internal/opendata/source.go)). `restricted` and
   `unknown` mean: do not enable the source in a commercial or provider
   deployment until you hold written, source-specific rights. Even a source
   that is safe for internal use can forbid showing its data to an MSP's
   customers. The terms of every source apply to every use, whatever the rating
   says.

The ratings are `allowed`, `allowed-with-attribution`, `restricted` and
`unknown` ([`source.go:43-50`](../internal/opendata/source.go)). Every
enrichment source in the table below is `restricted` or `unknown`.

## How a source behaves

Every source follows the same rules ([G7-10](guardrails.md#g7-10--open-data-and-threat-intelligence)).

| Rule | What the code does | Evidence |
| --- | --- | --- |
| Off until you configure it | The [control plane](glossary.md#control-plane) builds the enricher only when at least one enrichment key is set. With none set, it builds nothing. | [`enrichment.go:31-33`](../internal/control/enrichment.go) |
| Only two enrichment sources reach out | Team Cymru sends [DNS](glossary.md#dns) TXT queries, which are not encrypted and carry the looked-up address. PeeringDB sends [HTTPS](glossary.md#tls) requests. The MaxMind file, the local ASN file, the RIR files, the IX prefix and membership files and the [RPKI](glossary.md#rpki) file are read from local disk. Other network paths exist outside enrichment: the `probectl opendata fetch-ranges` command ([`service_range_fetch.go:191`](../internal/opendata/service_range_fetch.go), see [Open-data sources](opendata-sources.md#published-service-range-input)), the [threat-intel feeds](threat-intel.md) and the [outage feeds](outage.md#the-public-feeds). The rule for all of them is guardrail G7-2, in [Guardrails](guardrails.md). | [`cymru.go:56`](../internal/opendata/cymru.go), [`peeringdb.go:91-99`](../internal/opendata/peeringdb.go) |
| Both outbound sources are opt-in | Each has its own key, off by default. See the [open-data section of Configuration](configuration.md#open-data-enrichment) for the keys and defaults. A local ASN file replaces the Team Cymru source, so no DNS query is sent. | [`config.go:1347`](../internal/config/config.go), [`config.go:1365`](../internal/config/config.go), [`enrichment.go:69-87`](../internal/control/enrichment.go) |
| HTTPS is validated | PeeringDB uses the hardened client: TLS 1.2 minimum, certificate validation always on, and redirects checked, including a refusal to downgrade from HTTPS. | [`peeringdb.go:42-47`](../internal/opendata/peeringdb.go), [`tls.go:36-42`](../internal/crypto/tls.go), [`tls.go:216-236`](../internal/crypto/tls.go) |
| Fetched content is untrusted | The PeeringDB body is capped at 1 MiB before it is decoded. The RIR parser skips malformed rows and guards against address overflow. | [`peeringdb.go:108`](../internal/opendata/peeringdb.go), [`rir.go:113-115`, `rir.go:147`](../internal/opendata/rir.go) |
| A bad source degrades, it does not break | The enricher runs each source under a 5-second timeout and turns a panic into an error. A failing source is marked `degraded`, logged and skipped, and the rest still contribute. | [`enricher.go:21`](../internal/opendata/enricher.go), [`enricher.go:259-284`](../internal/opendata/enricher.go) |
| A broken configured source stays visible | A source whose file cannot be loaded is registered as `unavailable` with its error, so it does not vanish. | [`enricher.go:98-106`](../internal/opendata/enricher.go), [`enrichment.go:51-62`](../internal/control/enrichment.go) |
| Results are cached | The enricher keeps one shared cache per address, with a one-hour lifetime and a size cap. The enricher caches a degraded result for that address too, so the same address is not retried until the lifetime ends. PeeringDB also keeps a per-ASN cache of successful answers. | [`enricher.go:22`, `enricher.go:247`](../internal/opendata/enricher.go), [`peeringdb.go:84-90`, `peeringdb.go:130`](../internal/opendata/peeringdb.go) |

Two limits matter. A failed PeeringDB request is not cached per ASN, but the
enricher caches the degraded result for that address
([`enricher.go:247`](../internal/opendata/enricher.go)). The same address is not
retried for the cache lifetime, and a different address in the same ASN asks
PeeringDB again ([`peeringdb.go:91-130`](../internal/opendata/peeringdb.go)). The per-ASN
PeeringDB cache has no size cap or expiry
([`peeringdb.go:37`, `peeringdb.go:130`](../internal/opendata/peeringdb.go)). Team Cymru queries
travel as ordinary DNS through the host's resolver
([`enrichment.go:85`](../internal/control/enrichment.go)), so the TLS rule does
not apply to them. The answer is parsed as untrusted text
([`cymru.go:115-136`](../internal/opendata/cymru.go)).

Configuration keys, their defaults and the key-to-source map live in
[Configuration](configuration.md#open-data-enrichment). This page does not
restate them.

## The matrix

Each `name`, license, attribution and commercial-use cell is the string in the
source's `Descriptor().AUP` in the file named in the last column.

| Source | `name` | Kind | Provides | License string in the code | Commercial use | Attribution text | Code |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Team Cymru IP-to-ASN | `team-cymru` | `asn` | ASN, prefix, country, registry, AS name | Team Cymru community IP-to-ASN service; no redistribution grant stated | `unknown` | IP-to-ASN mapping by Team Cymru | [`cymru.go:37-50`](../internal/opendata/cymru.go) |
| Local ASN file | `asn-file` | `asn` | ASN, AS name, prefix from an operator-supplied file | Operator-supplied local IP→ASN file (e.g. the MaxMind GeoLite2-ASN CSV) | `restricted` | When the MaxMind GeoLite2-ASN dataset is used: this product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com | [`asnfile.go:167-180`](../internal/opendata/asnfile.go) |
| MaxMind GeoLite2 | `maxmind-geolite2` | `geo` | Country, city, latitude and longitude | GeoLite EULA (includes CC BY-SA 4.0 terms) | `restricted` | This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com | [`maxmind.go:42-53`](../internal/opendata/maxmind.go) |
| PeeringDB [API](glossary.md#api) | `peeringdb` | `ixp` | IXP and facility presence for an ASN | PeeringDB Acceptable Use Policy | `restricted` | Data from PeeringDB | [`peeringdb.go:51-63`](../internal/opendata/peeringdb.go) |
| PeeringDB directory | none: it serves one page | `ixp` | Name, peering policy and exchanges of the networks on the [peering list](flow-routing-and-peering.md#networks-worth-peering-with) | PeeringDB Acceptable Use Policy | `restricted` | Data from PeeringDB | [`peering_directory.go`](../internal/opendata/peering_directory.go) |
| [RouteViews](glossary.md#ris-and-routeviews) archives | `routeviews` | route tables | [Prefix visibility](bgp-prefix-visibility.md): who announces a prefix and who sees it | Creative Commons Attribution 4.0 (CC BY 4.0). RouteViews publishes separate commercial terms for selling products or services based on the data: read them before you resell it, for example as a provider | not rated in the code | University of Oregon RouteViews Project, shown with every answer | [`public_mrt_archive.go`](../internal/opendata/public_mrt_archive.go) |
| Public RPKI list | `rpki-list` | `rpki` | Signed route origins, as rpki-client validated them | Terms of the list's publisher; the underlying TAL and repository terms apply | `unknown` | RPKI data published by Cloudflare, for the default address | [`rpki_list.go`](../internal/opendata/rpki_list.go) |
| PeeringDB IX prefix file | `peeringdb-ix-prefix-file` | `ixp` | IX LAN subnets from an operator-supplied `ixpfx` snapshot; no IXP membership is inferred | PeeringDB Acceptable Use Policy | `restricted` | Data from PeeringDB | [`peeringdb_prefixes.go:226-230`](../internal/opendata/peeringdb_prefixes.go) |
| PeeringDB IX membership file | `peeringdb-ix-membership-file` | `ixp` | IX memberships from an operator-supplied `netixlan` manifest | PeeringDB Acceptable Use Policy | `restricted` | Data from PeeringDB | [`peeringdb_memberships.go:148-152`](../internal/opendata/peeringdb_memberships.go) |
| Local RPKI validator export | `rpki-vrp-file` | `rpki` | Validated [ROA](glossary.md#roa) (route origin authorization) payloads from an operator-supplied export | Operator-supplied validator export; underlying TAL/repository terms apply | `unknown` | none stated | [`rpki_source.go:20`](../internal/opendata/rpki_source.go) |
| RIR delegated statistics | `rir-stats` | `allocation` | Registry, country, allocation status and date | RIR delegated statistics; registry-specific terms | `unknown` | none stated | [`rir.go:161-173`](../internal/opendata/rir.go) |
| IRR snapshots | `irr-local` | `irr` | Route-object assessment from operator-authorized registry exports | Operator-supplied per-registry terms | `unknown` | none stated | [`irr_manifest.go:109-111`](../internal/opendata/irr_manifest.go) |
| Published service ranges | `published-service-range-file` | `service` | Service and region labels for public addresses, from operator-supplied publisher exports | Operator-supplied original publisher exports; publisher terms apply | `unknown` | none stated | [`service_ranges.go:331-333`](../internal/opendata/service_ranges.go) |

The three PeeringDB rows share one descriptor, and the two file rows change only
the name and cadence ([`peeringdb.go:51-63`](../internal/opendata/peeringdb.go)).
The IRR snapshot and service-range rows give only the descriptor's own terms.
The status route lists them with the same `aup` block. [Open-data sources](opendata-sources.md#related-source-sets)
covers how to import them. The [RPKI input](opendata-sources.md#local-rpki-validator-input)
section covers the validator file. The indicator feeds have their own
[acceptable-use matrix](threat-intel.md#feeds-and-acceptable-use-matrix).

### Redistribution notes in the code

The `Redistribution` field adds one sentence per source. Read it with the
license.

- **Team Cymru:** provider or MSP resale and redistribution require written
  confirmation or a commercial agreement
  ([`cymru.go:47`](../internal/opendata/cymru.go)). Free or public access
  describes access, not resale rights: the license string says no
  redistribution grant is stated ([`cymru.go:43`](../internal/opendata/cymru.go)).
- **MaxMind GeoLite2:** operator-supplied, internal use only by default.
  Sharing, resale or redistribution requires MaxMind-authorized terms
  ([`maxmind.go:51`](../internal/opendata/maxmind.go)). probectl does not ship
  the `.mmdb` file or fetch it
  ([Configuration](configuration.md#open-data-enrichment)).
- **Local ASN file:** the terms of the dataset you supply govern sharing
  ([`asnfile.go:177`](../internal/opendata/asnfile.go)).
- **PeeringDB:** the descriptor records that PeeringDB states its AUP prevents
  commercial use, and asks for written permission before provider or MSP use
  or redistribution ([`peeringdb.go:61`](../internal/opendata/peeringdb.go)).
  Public availability is not a commercial license.
- **RIR statistics:** the five registries publish separately, so validate each
  registry's current terms before provider use or redistribution
  ([`rir.go:170`](../internal/opendata/rir.go)). The rating is `unknown`
  because the code records registry-specific terms, not a grant.
- **RPKI file:** you remain responsible for the terms of the source your
  validator reads. This reader distributes no dataset
  ([`rpki_source.go:20`](../internal/opendata/rpki_source.go)).

Attribution text travels with each contributing record in its `sources` list.
Attribution never turns a `restricted` or `unknown` rating into permission.

## Read the terms from a running control plane

`GET /v1/threat/intel/status` returns, for each open-data source, the same
`aup` block as the matrix, including a `url` field that points to the
source's terms, plus `enabled`, `status`, `last_success` and
`last_error`
([`opendata_status.go:17-34`](../internal/control/opendata_status.go)). The
route needs the `threat.read` permission
([`v1.go:156`](../internal/control/v1.go)). A source's `status` is one of `ok`,
`degraded`, `failed`, `disabled` or `unavailable`
([`source.go:75-80`](../internal/opendata/source.go)). Only the threat-intel
feeds set `failed` ([`intelrefresher.go:83`](../internal/opendata/intelrefresher.go)).
The enrichment sources move between `ok`, `degraded`, `disabled` and `unavailable`
([`enricher.go:272-285`](../internal/opendata/enricher.go)). The response also lists
the threat-intel feeds, enabled or not. When no refresher is configured, it still
returns every built-in feed with `enabled` set to `false`
([`opendata_status.go:96-100`](../internal/control/opendata_status.go)).

`GET /v1/opendata/enrichment?ip=<address>` returns the merged context for one
address, with a `sources` list that names each contributor, its license and its
attribution text ([`enrichment.go:120-137`](../internal/control/enrichment.go)).
It needs the flow-read permission and answers `503` with a message when no
source is configured.

```sh
probectl threat intel-status
```

This page records no output for the command. The CLI maps to the same route
([`surfaces.go:666`](../internal/cli/surfaces.go)).

## Failure modes

| What you see | Cause | What to do |
| --- | --- | --- |
| A source shows `unavailable` with a load error | The configured file is missing, unreadable or invalid. For the RPKI, IX prefix and service-range sources, also an expired snapshot ([`enricher.go:200-214`](../internal/opendata/enricher.go)) | Fix the file or its path and restart. The control plane keeps serving. |
| A source shows `degraded` | Its last lookup failed or timed out | Read `last_error`. The other sources still contribute. |
| `GET /v1/opendata/enrichment` answers `"configured": false` | No enrichment key is set | Enable a source in [Configuration](configuration.md#open-data-enrichment). |
| The control plane refuses to start with the IXP key set | `PROBECTL_FLOW_ENRICH_IXP` needs the Team Cymru ASN switch or a local ASN file | Enable one ASN source, or use the local IX files instead ([`config.go`](../internal/config/config.go)). |
| An enriched record has no city or country | The matching source is off, unavailable or degraded | Check the status route. Missing enrichment makes records plainer, not absent. |
