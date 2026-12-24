# Flow routing context and peering estimates

> - **Kind:** Concept
> - **What it is:** The model behind four features that join stored [flow](glossary.md#netflow) records to [BGP](glossary.md#bgp) (Border Gateway Protocol) routing evidence: original routing capture references, what public-collector fallback retains, a local Internet exchange (IX) membership input, and two read-only what-if estimates (peering and routing transfer).
> - **Why it exists:** A flow record says who talked to whom. It does not say which route carried the traffic. These features record the route probectl saw when it first processed each flow, so later questions get the original answer, not today's routing table.
> - **Use it when:** You query routing fields in the flow Explorer, load a PeeringDB membership file, estimate the 95th-percentile traffic you would carry at an exchange, or compare two upstream links for one prefix.
> - **Read before:** [Flow analytics](flow.md), for how flow records reach the store, and [BGP and routing monitoring](bgp.md), for where routing evidence comes from.
> - **Read after:** [Recorded capacity agreements](flow-capacity-agreements.md), for the price terms the transfer estimate uses, and [Explorer](explorer.md), for the query language that filters on the fields below.

Three of the four features are **preview**: the capture fields, the peering
estimate and the routing transfer estimate. The OpenAPI document marks both
estimate routes `x-probectl-lifecycle: preview`
([`openapi.json:294-296`](../internal/control/openapi.json) for peering,
`:347-349` for routing transfer), the peering response carries
`"preview": true` ([`peering_api.go:61`](../internal/control/peering_api.go)),
and [BGP monitoring](bgp.md#pitfalls-and-limits) labels public routing fallback
for flow a preview. The IX membership input has no preview label in the code or
the contract. The contract describes it as an opt-in local cache that supplies
public [ASN](glossary.md#asn) (autonomous system number), IX and LAN metadata for the estimate input
([`product-contract.json:132`](contract/product-contract.json)); it does not
establish [tenant](glossary.md#tenant) ownership or a completed estimate.

**What preview means here.** The product contract says physical joined senders,
full public fallback, [RPKI](glossary.md#rpki) (Resource Public Key Infrastructure) and current-authority checks, and served, user interface (UI),
managed and lifecycle acceptance remain incomplete, and that physical flow
inputs, real measurements of the handoff (the router link where traffic leaves to an upstream provider) and rendered-UI qualification remain pending
(`product-contract.json:132`). Component availability is not completed
joined-flow qualification. Treat a number from these features as a
labelled estimate over observed inputs, and read the limits at the end of each
section before you rely on it.

## The idea in one picture

A [routing context](glossary.md#routing-context) is one site and one
[VRF](glossary.md#vrf) (virtual routing and forwarding instance) inside a [tenant](glossary.md#tenant). The [control plane](glossary.md#control-plane)
keeps, per tenant, a record of the routes a router (or a public collector)
reported. When a flow record arrives, the control plane
looks up the source and destination addresses in that record **once**, stores
what it found under a key, and never rewrites it. Everything else on this page
reads that stored answer.

| Part | Question it answers | Surface | Label |
| --- | --- | --- | --- |
| [Original routing capture references](#original-routing-capture-references--implementation-preview) | Which route did this flow use when probectl first saw it? | Explorer fields `src_bgp_*`, `dst_bgp_*` | preview |
| [Local IX membership input](#local-ix-membership-input) | Is this [ASN](glossary.md#asn) (autonomous system number) a member of that exchange local area network (LAN)? | `PROBECTL_FLOW_ENRICH_IX_MEMBERSHIP_FILE` | preview |
| [Peering estimate](#preview-peering-estimate) | What 95th-percentile rate would my traffic to a peer have at an exchange? | `POST /v1/flows/peering-estimate` | preview |
| [Routing transfer estimate](#routing-transfer-estimates-preview) | What would moving one prefix to another upstream cost, and would it fit? | `POST /v1/flows/routing-transfer-estimate` | preview |

## Original routing capture references — implementation preview

### What is stored, and where

When a flow record reaches the control plane, probectl stores three values
with it in the [ClickHouse](glossary.md#clickhouse) flow tables, and they never change afterwards.

| Column | Meaning | Source |
| --- | --- | --- |
| `raw_flow_digest` | [SHA-256](glossary.md#sha-256) (Secure Hash Algorithm, 256-bit) of the original record before enrichment | [`routing_capture.go:22-27, 67-92`](../internal/flow/routing_capture.go) |
| `routing_capture_key` | A tenant- and sender-bound key made from the digest and the record's exporter, addresses, protocol and observation domain | [`routing_capture.go:28-62`](../internal/flow/routing_capture.go), checked again on insert at [`flowstore/routing_capture.go:19-44`](../internal/store/flowstore/routing_capture.go) |
| `routing_captured_unix_nanos` | The exact clock of the first processing | [`flowstore/routing_capture.go:47-51`](../internal/store/flowstore/routing_capture.go) |

These three columns arrive with ClickHouse flow migration version 7
(`flow_original_routing_capture`). The migration registers after the earlier ones without changing their checksums
([`clickhouse.go:430`](../internal/store/flowstore/clickhouse.go),
[`routing_capture.go:57-59`](../internal/store/flowstore/routing_capture.go), checksum test
`routing_test.go:283`). Rows
written before it get empty references, never a guessed path
([`routing_capture.go:70-86`](../internal/store/flowstore/routing_capture.go)).

Because the key comes from the original record, a retried record reuses its
row identity even when open-data enrichment changed in between
([`clickhouse.go:77-83`](../internal/store/flowstore/clickhouse.go)). The key is only an
identifier. Holding it does not let you read the route behind it (see
[Who may read a capture](#who-may-read-a-capture)).

### How a capture is made

1. **The collector tags the raw record.** If the optional
   [exporter evidence channel](flow.md#optional-exporter-evidence-channel) is on
   and the record's exporter is listed there, the collector computes the digest
   and the address tuple and sends them as a *witness* (a small record that names the original flow without carrying it) over the evidence
   channel ([`routing_evidence.go:25-64`](../internal/flow/routing_evidence.go)).
   The channel uses [mTLS](glossary.md#mtls) (mutual Transport Layer Security) with a client certificate issued for the entity (device-identity) plane of the control plane, so
   the control plane learns tenant and sender from the certificate, not from
   the payload ([`flow_routing_capture.go:33-45`](../internal/agenttransport/flow_routing_capture.go)).
2. **The raw record is never held up.** Publication to the [message bus](glossary.md#message-bus) does not wait
   for the witness ([`routing_evidence.go:17-20`](../internal/flow/routing_evidence.go)).
   A failed witness increments `routing_witness_errors` and is logged
   ([`routing_evidence.go:86-88`](../internal/flow/routing_evidence.go)); a full
   evidence queue increments `evidence_queue_drops`
   ([`collector.go:437`](../internal/flow/collector.go),
   [`entity_evidence.go:324-346`](../internal/flow/entity_evidence.go)).
3. **The control plane stages a private candidate first.** The flow consumer
   records first-ingestion metadata before enrichment. A claimed sender in the
   raw batch is untrusted, so the candidate stays private and invisible to
   readers ([`flow_capture_store.go:19-26`](../internal/pipeline/flow_capture_store.go),
   [`bgp_routing_capture_raw.go:21-29`](../internal/store/bgp_routing_capture_raw.go)).
4. **The authenticated witness finalizes it.** Only the authenticated evidence
   writer can finalize a candidate; it does so under the original source
   snapshot, never a newer one
   ([`bgp_routing_capture_finalization.go:21-24`](../internal/store/bgp_routing_capture_finalization.go),
   [`flow_routing_capture.go:72-96`](../internal/agenttransport/flow_routing_capture.go)).
   If no witness arrives, or the evidence was erased or invalidated, the
   references stay unavailable.

### Storing a flow never waits for its route

The flows matter more than the routes they took, so three kinds of flow are
stored at once, without route evidence and without a receipt
([`bgp_routing_capture_usage.go`](../internal/store/bgp_routing_capture_usage.go)).
Their fields read `unavailable`, like every other flow without evidence:

- **Flows of a router that nobody assigned to a routing context.** They can
  never have evidence, and cost no extra work. This is every flow until you
  [assign an exporter](flow.md#optional-exporter-evidence-channel).
- **Flows that come too fast.** Looking up a route takes a few milliseconds. While
  the control plane keeps up, it spends up to five seconds on the routes of what
  arrived. When more than eight messages wait, all of them share one second, and the
  rest of their flows is stored without routes. A quiet router gets evidence for
  every flow, a very busy one for a part of them.
- **Flows that find the storage full.** Beyond `PROBECTL_BGP_CAPTURE_STATE_BYTES`
  a tenant's flows are stored without evidence, the control plane logs `the
  storage for route evidence is full`, and looks again five minutes later.

Evidence is deleted together with the flows it belongs to, after the tenant's
flow retention ([Data retention](data-retention.md)).

### Capture rules

- **The digest covers the whole record.** The deterministic protobuf encoding
  includes every known field and every retained unknown future field, and the
  budget is in bytes, never a truncation of fields or values
  ([`routing_capture.go:22-27`](../internal/flow/routing_capture.go)).
- **The sender must own the exporter.** A positive capture needs the sending
  collector to be the owner of the one unique current exporter address;
  otherwise the lookup is refused
  ([`bgp_routing_flow.go:76-84`](../internal/store/bgp_routing_flow.go)).
- **Nothing is back-filled.** A flow is stored with the time of its first
  capture, and evidence that a retry finds later carries another time, so routes
  that were absent, ambiguous or unattested the first time never become the
  evidence of that flow
  ([`bgp_routing_capture_service.go:96-100`](../internal/store/bgp_routing_capture_service.go)).
  Erased payloads read as unavailable
  ([`bgp_routing_capture_reader.go:23`](../internal/store/bgp_routing_capture_reader.go)).
- **The raw consumer resolves or seals.** The bus consumer uses the claimed
  sender only as a lookup selector for an independently authenticated witness.
  With none, the record is sealed unavailable, and the consumer never reads a
  router or resolves an exporter itself
  ([`bgp_routing_capture_service.go:139-143`](../internal/store/bgp_routing_capture_service.go),
  [`bgp_routing_capture_raw.go:26-29`](../internal/store/bgp_routing_capture_raw.go)).

Each captured side of a flow (source and destination) holds one of these
states, and the Explorer exposes it as `_bgp_provenance`
([`explorer_routing.go:273`](../internal/store/flowstore/explorer_routing.go)).

| Value | Meaning |
| --- | --- |
| `router_selected` | The tenant's own router reported the selected route |
| `public_ris`, `public_routeviews`, `public_mixed` | Only public collectors reported it; `public_mixed` means both feeds |
| `no_prefix` | The source had no covering prefix |
| `ambiguous` | Accepted as a filter value, but no capture path at this commit writes it ([`bgp_routing_capture_query.go:62-93`](../internal/store/bgp_routing_capture_query.go)) |
| `unavailable` | The capture recorded an unavailable source, or the row has no capture |

A flow with no capture shows `unavailable` for provenance and `unknown` for
[RPKI](glossary.md#rpki) (Resource Public Key Infrastructure) ([`explorer_routing.go:377-386`](../internal/store/flowstore/explorer_routing.go)).

### What public fallback retains

[BGP monitoring](bgp.md#pitfalls-and-limits) lists the snapshot facts the store
proves and points here for what a flow capture keeps. When a router has no
route for an address, a capture can fall back to public collector views from
[RIPE RIS and RouteViews](glossary.md#ris-and-routeviews). The captured side
then has state `public_fallback`, or `public_no_prefix` when the public data
has no covering prefix
([`bgp_public_capture.go:139`](../internal/store/bgp_public_capture.go)).

For each public source the capture keeps:

- the **snapshot** identifier (ID) with its as-of and valid-until clocks, and the source
  reference (`ris/…` or `routeviews/…`, with format `mrt_table_dump_v2`, or
  `ris_live` for RIS only)
  ([`bgp_public_capture.go:194-207`](../internal/store/bgp_public_capture.go));
- for every path, the peer's **view** ID and its own **generation**, plus the
  snapshot ID, so the two identities stay separate and are linked explicitly
  ([`bgp_public_capture.go:226-236`](../internal/store/bgp_public_capture.go),
  test `TestPublicCaptureKeepsDistinctSnapshotAndViewGenerationWithoutLegacyRewrite`
  at [`bgp_public_capture_test.go:130`](../internal/store/bgp_public_capture_test.go));
- the next-hop ASN only when every original next hop equals the observed peer
  address and the peer ASN is neither 0 nor 23456 (reason `public_peer_observation`); otherwise the next hop stays
  unknown (`unresolved_public_next_hop`). This is public collector visibility,
  never a claim about your router's neighbor
  ([`bgp_public_capture.go:120-135`](../internal/store/bgp_public_capture.go)).

These IDs are provenance, not permission. A snapshot lease proves the data is
fresh; a current collector credential or assignment must still authorize
access ([`bgp_public_source_clock.go:11-13`](../internal/store/bgp_public_source_clock.go)).
Verifying a retained manifest issues no new source lease; original expiry is checked instead
([`bgp_public_snapshots.go:41-42`](../internal/store/bgp_public_snapshots.go)).
The age limit is `PROBECTL_PUBLIC_ROUTING_MAX_AGE`; keys and defaults live in
[Configuration](configuration.md).

### Capture formats

A capture is stored in one of four formats. The format follows from its
content: 4 if any public path carries a snapshot ID, 3 if it holds RPKI
evidence, 2 if it uses public fallback, otherwise 1
([`bgp_public_capture.go:31-50`](../internal/store/bgp_public_capture.go)).
Readers accept formats 1 to 4 and refuse anything else, or a record whose
format does not match its content, instead of decoding it as partial routing
data ([`bgp_routing_capture.go:165`](../internal/store/bgp_routing_capture.go)).
Old format 2 and 3 captures keep their clocks and identities; the reader does
not rewrite them
([`bgp_public_capture.go:229-233`](../internal/store/bgp_public_capture.go)).
Use a reader that supports format 4 when you restore a backup or roll back a
release. The test `TestPublicCaptureRejectsClockCohortOmissionsAndVersionDowngrades`
([`bgp_public_capture_test.go:183`](../internal/store/bgp_public_capture_test.go))
covers the downgrade refusal.

### RPKI evidence in a capture

When a deployment sets `PROBECTL_FLOW_ENRICH_RPKI_FILE` (a complete local
RPKI validator export; key in [Configuration](configuration.md)),
authenticated capture stores the export's digest, original generation and
expiry, the full set of covering validated [ROA](glossary.md#roa) (route origin authorization) payloads (VRPs), and one verdict
per path
([`bgp_rpki_capture.go:25-79`](../internal/store/bgp_rpki_capture.go)).

| Rule | Evidence |
| --- | --- |
| `valid`, `invalid` and `not_found` need a current, complete source and one known origin ASN | [`rpki_vrps.go:111-118`](../internal/opendata/rpki_vrps.go) |
| An origin of 0 or 23456, or no origin, gives `unknown` | [`rpki_evidence.go:46`](../internal/opendata/rpki_evidence.go) |
| An `AS_SET` is never guessed into an origin | [`routing_path_fields.go:28`](../internal/bgp/routing_path_fields.go) |
| A VRP with ASN 0 never makes a route `valid` | [`rpki_vrps.go:143`](../internal/opendata/rpki_vrps.go) |
| Paths that disagree make the side `unknown` | [`bgp_rpki_capture.go:167-173`](../internal/store/bgp_rpki_capture.go) |
| No retained validator evidence leaves the verdict `unknown` | [`bgp_routing_capture_query.go:58-61`](../internal/store/bgp_routing_capture_query.go) |

The verdict is processing-time evidence. A new validator export or a later
expiry does not rewrite a past capture, and the hourly summaries do not rebuild
these fields (see [Retention](#retention)).

### Explorer fields

The Explorer, its Representational State Transfer (REST) [API](glossary.md#api) (application programming interface), the command-line interface (CLI), the web UI and the [MCP](glossary.md#mcp) (Model Context Protocol) schema share one field
registry ([`query_routing.go:11-34`](../internal/flow/query_routing.go)).
Every field exists in a `src_` and a `dst_` form, and needs the `entities.read`
permission.

| Suffix | Type | Value |
| --- | --- | --- |
| `bgp_provenance` | text | one of the values above |
| `bgp_prefix` | text | canonical prefix, for example `192.0.2.0/24`, or empty |
| `bgp_as_paths` | text | JavaScript Object Notation (JSON) list of complete paths, with segment boundaries kept |
| `bgp_next_hop_as`, `bgp_origin_as`, `bgp_first_transit_as` | unsigned 32-bit | an ASN, or empty when unknown |
| `bgp_rpki` | text | `valid`, `invalid`, `not_found` or `unknown` |

[`explorer_routing.go:266-300`](../internal/store/flowstore/explorer_routing.go)
validates every stored value against this table.

Filters treat *unknown* and *zero* as different things. A blank value in an
exact ASN filter selects unknown traffic, independent of ASN 0, and `in` or
`not_in` lists can mix blank with full-width values up to 4294967295. A nested
exclusion keeps unknown traffic unless the predicate really selects it. Tests
pin this behaviour in
[`query_routing_registry_test.go:44-63`](../internal/flow/query_routing_registry_test.go)
and
[`explorer_routing_filter_test.go:16`](../internal/store/flowstore/explorer_routing_filter_test.go).
Filter values, including complete path values, share the whole-plan byte budget
instead of a smaller text ceiling
([`query_predicates.go:30-32`](../internal/flow/query_predicates.go),
[`query_plan.go:32`](../internal/flow/query_plan.go), `openapi.json:39426`). How to
build a query lives in [Explorer](explorer.md).

### Who may read a capture

A key never grants access. To read captured routing metadata, the caller needs
`ai.query`, `flow.read`, `entities.read` and `events.read`, checked against the
current user, the actual credential and the routing context
([`explorer_flow_routing_authority.go:27`](../internal/control/explorer_flow_routing_authority.go),
[`explorer_flow_routing.go:66-71`](../internal/control/explorer_flow_routing.go)).
The code comment is blunt: flow access cannot grant BGP access
([`:16`](../internal/control/explorer_flow_routing_authority.go)). Queries, frozen
readers and reports each check again, and a stored receipt does not replace a
revoked grant
([`explorer_flow_routing.go:56-58, 96-115`](../internal/control/explorer_flow_routing.go)).
This applies even when every selected row has unavailable routing metadata.
The reader also checks every original source in the capture before it returns a
value ([`bgp_routing_capture_query.go:21-23`](../internal/store/bgp_routing_capture_query.go)).

The capture tables are tenant-scoped in [Postgres](glossary.md#postgres)
([`bgp_routing_capture_raw.go:52`](../internal/store/bgp_routing_capture_raw.go))
and carry a `tenant_isolation` policy on `tenant_id` that applies even to the table owner
([`0180_bgp_flow_captures.sql:59-62`](../migrations/0180_bgp_flow_captures.sql)).
The flow tables partition by tenant in ClickHouse
([`clickhouse.go:70`](../internal/store/flowstore/clickhouse.go)).

Tenant export and deletion keep that boundary:

- Export includes every public table that has a `tenant_id` column
  ([`tenantlife.go:399-420`](../internal/tenantlife/tenantlife.go);
  exclusions at [`export.go:146-150`](../internal/tenantlife/export.go) and
  `:382-394`; test
  [`bgp_capture_subject_integration_test.go:66-73`](../internal/tenantlife/bgp_capture_subject_integration_test.go)).
  The ClickHouse export is a `SELECT … WHERE tenant_id` query
  ([`clickhouse.go:1273-1291`](../internal/store/flowstore/clickhouse.go)).
- Deletion cascades from `tenants` through `ON DELETE CASCADE`
  ([`0180_bgp_flow_captures.sql:12`](../migrations/0180_bgp_flow_captures.sql),
  `:26`) and calls `ClickHouse.DeleteTenant`
  ([`clickhouse.go:1125-1150`](../internal/store/flowstore/clickhouse.go)).
- The IX membership input and the estimates have no tables of their own. The
  membership input is a file, and each estimate reads the stores above.

### Retention

The three capture columns follow the raw-input clock: when raw inputs expire,
the hourly aggregates stay and the references are cleared from them
([`explorer_rollup.go:243-245`](../internal/store/flowstore/explorer_rollup.go),
[`:278-296`](../internal/store/flowstore/explorer_rollup.go)). The retention
rules and the key are in [Flow analytics](flow.md#storage).

### Limits

- Support for stored references is not a physical flow join. It proves neither a
  current router path nor a forwarding decision.
- Records written before migration 7, and sources that are unattested or
  unsupported, have no capture.
- Hourly summaries written before migration 7 do not gain these fields
  ([`routing_capture.go:70-72`](../internal/store/flowstore/routing_capture.go)).

## Local IX membership input

An **Internet exchange** (IX) is a shared network where many operators connect
and swap traffic. PeeringDB publishes which ASN has a port on which exchange
LAN in its `netixlan` object. probectl can read a complete copy of that object
from a file. It downloads nothing
([`peeringdb_memberships.go:25-28`](../internal/opendata/peeringdb_memberships.go)).

The key is `PROBECTL_FLOW_ENRICH_IX_MEMBERSHIP_FILE`, with
`PROBECTL_FLOW_ENRICH_IX_MEMBERSHIP_MAX_AGE` for freshness; both are in
[Configuration](configuration.md). The input is separate from the IX prefix
file ([Interface roles](features/interface-roles.md#local-ix-prefix-input)): a
LAN subnet does not prove ASN membership. PeeringDB source terms still apply,
including provider and [MSP](glossary.md#msp) (managed service provider) use; see [source terms](opendata-aup.md).

### The file format

```json
{
  "version": 1,
  "object": "netixlan",
  "observed_at": "2026-11-07T12:00:00Z",
  "complete": true,
  "record_count": 2,
  "data": [
    {"id": 7, "ix_id": 71, "ixlan_id": 11, "asn": 64500, "status": "ok", "operational": true},
    {"id": 8, "ix_id": 71, "ixlan_id": 11, "asn": 64501, "status": "ok", "operational": false}
  ]
}
```

Include every record, with inactive statuses and operational flags. The
loader accepts `status` values `ok`, `pending` and `deleted`, and indexes only
rows that are `ok` and operational
([`peeringdb_memberships.go:133-143`](../internal/opendata/peeringdb_memberships.go)).

### What happens on load

The control plane reads the file once, at startup, with these steps
([`peeringdb_memberships.go:62-145`](../internal/opendata/peeringdb_memberships.go),
[`enrichment.go:97-105`](../internal/control/enrichment.go)):

1. It checks the path is a regular file, reads it whole under a byte budget
   derived from `PROBECTL_FLOW_QUERY_MAX_MEMORY_BYTES`, and refuses a file that
   changed during the read. Admission counts the whole file, the decoder, the indexes and the copied results,
   in bytes, and never truncates the population
   ([`peeringdb_memberships.go:59-61, 211-224`](../internal/opendata/peeringdb_memberships.go)).
2. It decodes with a strict decoder: duplicate, unknown, missing or `null`
   fields refuse the whole file.
3. It refuses the whole file when `complete` is not true, the record count
   does not match, `observed_at` is missing or in the future, an ID or ASN is
   invalid, or any ID repeats.
4. It indexes active, operational ports by exact ASN, IX ID and LAN ID, and
   stamps the snapshot with the SHA-256 of the file.
5. If anything fails, it logs `IX membership enrichment configured but
   unavailable` and registers the source as unavailable. The control plane
   keeps running.

A complete file with `"data": []` and `record_count: 0` is valid. It
withdraws every membership. To refresh, replace the whole file and restart
the control plane; keep the true `observed_at`, because freshness counts from
it, not from the restart or the file's modification time
([`configuration.md`](configuration.md)). Each read rechecks that the source is
enabled and unexpired, independent of any per-IP cache lifetime
([`peeringdb_memberships.go:154-190`](../internal/opendata/peeringdb_memberships.go)).

**What you should see.** Running the loader on the file above, byte for byte,
with the clock set one hour after `observed_at`, loads without error.
Looking up IX 71, LAN 11 returns one record for AS64500, named
`peeringdb/netixlan/7/snapshot/<SHA-256 of the file>`, and none for AS64501
(port not operational) or AS64502 (absent). A broken file stops the load with
one of these errors, and the control plane then registers the source as
unavailable:

```text
count mismatch: complete IX membership manifest and original observation time are required
partial:        complete IX membership manifest and original observation time are required
future:         complete IX membership manifest and original observation time are required
null field:     null IX membership object field
```

The membership loader reuses the prefix loader's strict decoder with a
membership-specific error label
([`peeringdb_prefixes.go`](../internal/opendata/peeringdb_prefixes.go)).
The tests `TestIXMembershipCacheKeepsCompletePortsExactSelectorsAndOriginalFreshness`
and `TestIXMembershipCacheRefusesPartialCorruptOrUnadmittedWholeManifests` in
[`peeringdb_memberships_test.go`](../internal/opendata/peeringdb_memberships_test.go)
pin the same behaviour.

### Limits of the IX input

Public membership grants no tenant access and proves neither an owned
interface, a current route nor an established session. A peering estimate must
combine it with your own interface-role and routing evidence
([`peeringdb_memberships.go:25-28`](../internal/opendata/peeringdb_memberships.go),
[`peering_target.go:30-35`](../internal/control/peering_target.go)). The
membership snapshot is a peering-estimate input. It is not a session claim.

## Networks worth peering with

**Planes**, then **BGP**, lists the networks that most of your traffic goes to and
comes from. Meeting one of them directly, at an exchange where you both are, can be
cheaper and faster than going through a provider. Enter your own AS number to leave
your network out and to see where you meet.

The list adds up your [flow](glossary.md#netflow) records by the AS number at the other
end, in both directions, and leaves out numbers that no network on the internet can
have ([`peering_candidates.go`](../internal/control/peering_candidates.go)). The
numbers come from your routers, if they export them, or from the names of networks.
Names, policies and exchanges come from [PeeringDB](opendata-sources.md#peeringdb-directory),
which is asked only once someone turned **Names of networks** on.

```sh
probectl flow peers --query own_asn=64500 --query window=168h
```

`GET /v1/flows/peering-candidates` takes `own_asn`, `window` (default `24h`) and
`limit` (1 to 50, default 25) and needs `flow.read`. The rates are averages over the
window. For the 95th-percentile rate of one candidate at one exchange, use the
peering estimate below.

## Preview peering estimate

A **peering estimate** answers: if I connect to this exchange and exchange
traffic with this peer ASN, what 95th-percentile (p95) rate would the traffic I
already carry have? It is a what-if over observed flows, not a measurement of
a live session.

Four surfaces share one service: the REST route, `probectl peering estimate`,
the generated clients and the native MCP tool `flow_peering_estimate`
([`v1.go:402`](../internal/control/v1.go),
[`surfaces.go:108`](../internal/cli/surfaces.go),
[`mcp/peering.go:50-54`](../internal/ai/mcp/peering.go)). Each call is an
audited sensitive read
([`audit_policy.go:197`](../internal/control/audit_policy.go),
`:410`).

### Who may call it

The caller must be a current tenant user with `flow.read`, `ai.query`,
`entities.read`, `metrics.read` and `events.read`
([`explorer_flow.go:276-286`](../internal/control/explorer_flow.go),
[`explorer_flow_roles.go:274`](../internal/control/explorer_flow_roles.go)),
including any credential, context or source restriction. The route's declared
permission is `flow.read`
([`v1.go:402`](../internal/control/v1.go)). The tenant comes from the
authenticated principal and is never accepted from the body
([`peering_estimate_service.go:38`](../internal/control/peering_estimate_service.go),
[`flow/peering_api.go:10-12`](../internal/flow/peering_api.go)). A tenant that
exceeds its query allowance gets [HTTP](glossary.md#http) (Hypertext Transfer Protocol) status 429 with `Retry-After: 1`
([`peering_api.go:118-122`](../internal/control/peering_api.go)). The
integration test `peering_estimate_realstack_integration_test.go` shows that
a sibling tenant's context and interface are refused (line 168).

### The request

```sh
probectl --json peering estimate --body-file peering-selection.json
```

`--body-file` needs a file with mode `0600` (or `-` for standard input). Running
the command with a `0644` file prints
`invalid --body-file: file permissions are 0644, want 0600`; with `0600` and
no server it prints `error: request failed: Post
"https://localhost:8443/v1/flows/peering-estimate": dial tcp [::1]:8443:
connect: connection refused`.

```json
{
  "context_id": "22222222-2222-4222-8222-222222222222",
  "interface_id": "33333333-3333-4333-8333-333333333333",
  "peer_asn": 64500,
  "ix_id": "71",
  "ix_lan_id": "11",
  "direction": "inbound",
  "from": "2026-11-01T00:00:00Z",
  "to": "2026-11-02T00:00:00Z",
  "bucket_seconds": 300,
  "dataseries": "auto"
}
```

Replace the IDs with your own resources and the public IDs of the exchange.
Rules the service enforces
([`peering_api.go:20-52`](../internal/control/peering_api.go),
[`query_plan.go:57-125`](../internal/flow/query_plan.go)):

| Field | Rule |
| --- | --- |
| `context_id`, `interface_id` | canonical lowercase universally unique identifiers (UUIDs), not nil |
| `peer_asn` | nonzero 32-bit |
| `ix_id`, `ix_lan_id` | positive decimal strings, so values above JavaScript's safe integer range survive |
| `direction` | `inbound` or `outbound` |
| `from`, `to` | `to` defaults to now, `from` to one hour before `to`; `from` must precede `to`; there is no fixed range cap (retained coverage and query admission still limit it) |
| `bucket_seconds` | whole seconds; default 60 |
| `dataseries` | `auto`, `raw` or `rollup`; default `auto` |

### How the estimate is built

1. **Check the target** ([`peering_target.go:48-121`](../internal/control/peering_target.go)).
   The interface must be one you own in this routing context, on the selected
   IX LAN, with an effective `ix_peering` role, and current public prefix and
   membership evidence must cover the peer. Otherwise the response is
   `eligible: false` with one reason:

   | `target.reason` | Meaning |
   | --- | --- |
   | `source_unavailable` | The IX prefix or membership input is disabled, stale or missing |
   | `interface_binding_unavailable` | No current [SNMP](glossary.md#snmp) (Simple Network Management Protocol) address binding for the interface |
   | `interface_not_on_ix_lan` | None of the interface's addresses fall in an IX prefix |
   | `ix_lan_ambiguous` | Its addresses match a different LAN than the one selected |
   | `interface_role_unavailable` | The interface does not hold the `ix_peering` role on current evidence |
   | `peer_not_on_ix_lan` | The membership file has no active port for this ASN, IX and LAN |
   | `current_owned_ix_evidence` | Eligible |

   Eligibility is not an operational peering session.

2. **Choose the traffic.** Inbound estimates use the original *source*-prefix
   path and the ingress interface; outbound estimates use the original
   *destination*-prefix path and the egress interface. Both router and public
   captures keep their original source authority, and a newer routing table
   cannot refill an old capture
   ([`peering_estimate_service.go:92-95`](../internal/control/peering_estimate_service.go)).
3. **Sort the bytes** per interval into the buckets below
   ([`peering_summary.go:57-98`](../internal/control/peering_summary.go)).
4. **Add before ranking.** The service sums all known eligible bytes in each
   interval, then takes the 95th percentile of those sums. It then reports
   each transit interface (a router interface that faces an upstream provider) separately. The rank is `count - floor(count/20)`
   ([`peering_partial.go:102`](../internal/flow/peering_partial.go)). Never add
   the per-interface percentiles: they peak at different times.
5. **Recheck.** Before it answers, the service re-reads the original selectors
   and the role catalog. If the digests moved, it returns 503 with `current
   peering routing or role authority changed; run a fresh estimate`
   ([`peering_estimate_service.go:100-108`](../internal/control/peering_estimate_service.go)).

| `bytes` key | Counts |
| --- | --- |
| `observed` | every byte the query read |
| `eligible_transit` | transit-interface bytes whose original path fits the selection |
| `not_on_path_transit` | transit bytes whose path does not |
| `ambiguous_transit`, `unavailable_transit` | transit bytes the evidence could not classify |
| `unmapped_interface` | bytes with no known interface |
| `nontransit_interface` | bytes on interfaces that are not transit |

Every value is a decimal string.

### Reading the answer

- `coverage.observed_intervals` and `expected_intervals` tell you whether every
  interval has data. With a gap there is no percentile: `known_eligible_p95` is
  absent and `reason` is `missing_observed_intervals`. The service never invents
  a zero
  ([`peering_summary.go:110-113`](../internal/control/peering_summary.go)).
- `coverage.complete_routing_classification: false` means some bytes were
  ambiguous, unavailable or unmapped. The percentile then covers only the known
  eligible bytes and `reason` is `partial_routing_evidence`
  ([`peering_summary.go:140-143`](../internal/control/peering_summary.go)).
- Rates are exact fractions: `bits_per_second_numerator` over
  `bits_per_second_denominator`. A final partial interval uses its true
  duration ([`peering_partial.go:89`](../internal/flow/peering_partial.go)).
- The response's own `interpretation` text says it is hypothetical eligibility
  of observed routing, and not a lossless-telemetry, live-session,
  forwarding-policy, cost or savings claim
  ([`peering_api.go:64-66`](../internal/control/peering_api.go)).

### Worked example: two transit links

The unit test fixture
[`peering_summary_test.go:23-45`](../internal/control/peering_summary_test.go)
models inbound traffic for IX 71, LAN 11 over 100 minutes in 300-second
buckets, which makes 20 intervals. Two eligible transit links each carry
1 Gbit/s, except link A bursts to 100 Gbit/s in the 19th interval and link B in
the 20th. The test asserts the result
(`TestPeeringSummaryCombinesTransitBeforeP95AndKeepsUnknownVolumes`, which
passes at this commit):

| Quantity | Value |
| --- | --- |
| Combined known-eligible p95 | 101 000 000 000 bit/s (`101000000000` over `1`) |
| Per-link p95, link A and link B | 1 000 000 000 bit/s each |
| Sum of the two per-link p95 values | 2 000 000 000 bit/s |

The combined number is 101 Gbit/s because in the 19th and 20th intervals one link
bursts to 100 Gbit/s while the other carries 1 Gbit/s, and the two add.
With 20 intervals the rank is 19, so the percentile skips only the single
highest interval. The two highest intervals are both 101 Gbit/s, so the 19th
ranked value is 101 Gbit/s. Adding the two per-link percentiles instead gives
2 Gbit/s and hides both bursts. That is why the service adds the links
first and ranks afterwards.

The same test then adds ambiguous, unavailable and unmapped bytes. The result
keeps `complete_routing_classification` false, reports
`reason: partial_routing_evidence`, and lists the extra volumes separately.
The CLI test
[`peering_test.go:20-52`](../internal/cli/peering_test.go) checks that the CLI
and generated software development kit (SDK) keep the exact qualified output.

### Failure modes

| Symptom | Cause | What to do |
| --- | --- | --- |
| `eligible: false`, any reason in the table above | A missing input; see the reason | Fix that input: load or refresh the membership or prefix file, set the interface role, or add the peer |
| `reason: missing_observed_intervals` | Flow data missing for at least one interval | Query a range inside retained coverage, or wait |
| `reason: partial_routing_evidence` | Some bytes lack original routing evidence | Read the unknown volumes; the percentile excludes them |
| HTTP 429 | Per-tenant query allowance used | Retry after one second |
| HTTP 503, `run a fresh estimate` | Routing or roles changed during the call | Run it again |
| MCP unavailable target | Public evidence does not prove the full IX target | The tool keeps your selection as untrusted text, which redaction still covers |

The last row follows from the MCP backend, which preserves exact IX and LAN
numbers through text redaction only for an eligible target
([`mcp_peering.go:63-69`](../internal/control/mcp_peering.go)). Every MCP tool
call also passes the per-tenant egress consent gate and has its output
redacted ([`mcp/server.go:129-135`](../internal/ai/mcp/server.go), gate at
[`:419-424`](../internal/ai/mcp/server.go), redaction at
[`:630`](../internal/ai/mcp/server.go)). A tenant without consent is refused:
the default is deny, and a missing or failing policy also denies
([`egressgate.go:44-59`](../internal/ai/egressgate.go)).

## Routing transfer estimates (preview)

A **routing transfer estimate** answers: if I make my router prefer a different
upstream (a different *handoff*, the router interface where traffic leaves toward
an upstream provider) for one exact destination prefix, what happens to that prefix's
traffic charges and to the peak load on the new link? The endpoint is
read-only. It changes no router.

`POST /v1/flows/routing-transfer-estimate` needs `flow.agreements.read`
([`v1.go:403`](../internal/control/v1.go)) and, for both handoffs and their
shared router, current scoped topology, flow, entity, metric and event reads;
a probe comparison also needs current test and agent read access
([`openapi.json:350`](../internal/control/openapi.json)). The CLI command is
`probectl --json routing-transfer estimate --body-file transfer.json`
([`surfaces.go:99`](../internal/cli/surfaces.go)), and the native MCP tool is
`flow_routing_transfer_estimate`, which also needs `topology.read`, `flow.read`,
`entities.read`, `metrics.read` and `events.read` and an interactive user
([`mcp/routing_transfer.go:15-37`](../internal/ai/mcp/routing_transfer.go)).
The calls are audited sensitive reads
([`audit_policy.go:198`](../internal/control/audit_policy.go)). When the
deployment requires multi-factor authentication, a credential without it gets
403 ([`capacity_agreements.go:90-92`](../internal/control/capacity_agreements.go)).
A response that exceeds the resource budget gets 413
([`routing_transfer_api.go:82`](../internal/control/routing_transfer_api.go)).

Operator-entered prices and names go through full redaction on MCP
([`mcp_capacity_agreements.go:145-147`](../internal/control/mcp_capacity_agreements.go),
[`server.go:630`](../internal/ai/mcp/server.go)).

The CLI takes the same JSON from a file with mode `0600`. Running it with a
`0644` file prints `invalid --body-file: file permissions are 0644, want 0600`,
and with `0600` and no server it prints `error: request failed: Post
"https://localhost:8443/v1/flows/routing-transfer-estimate": dial tcp [::1]:8443:
connect: connection refused`. The page shows no estimate output because producing
one needs two recorded agreements, counters and a router, which only the
integration lab has
([`routing_transfer_routes_integration_test.go`](../internal/control/routing_transfer_routes_integration_test.go)).

### What you supply

| Field | Meaning |
| --- | --- |
| `context_id` | the routing context; a canonical UUID owned by your tenant |
| `destination_prefix` | one canonical prefix, for example `203.0.113.0/24` |
| `local_preference` | the proposed value; it must be higher than every value observed for that exact route |
| `maximum_poll_gap` | the largest gap between counter polls the estimate may bridge; a string (see the OpenAPI schema for its format) |
| `source`, `candidate` | each with `agreement_id`, `agreement_version` (it must be the agreement's current version, [`routing_transfer.go:140`](../internal/flow/routing_transfer.go)), `egress_interface_id` and `physical_bounds` |
| `billing_at` **or** `observed_from` and `observed_to` | pick a completed billing period, or one closed window; the times are RFC 3339 ([`topology_failure_service.go:103-108`](../internal/control/topology_failure_service.go)) |
| `probe_comparison` | optional; see [below](#compare-two-probes) |

([`routing_transfer_api.go:30-35`](../internal/control/routing_transfer_api.go),
[`routing_transfer_billing.go:25-41`](../internal/control/routing_transfer_billing.go),
`routing_transfer_api.go:111-113`, `:130-132`.)

The `source` and `candidate` blocks name two different recorded
[capacity agreements](flow-capacity-agreements.md) and two different egress
interfaces. `physical_bounds` has the same format as the capacity bill check,
one bound per member of the agreement. For a circuit, `tags.read` is also
required ([`capacity_bill_plan.go:214-218`](../internal/control/capacity_bill_plan.go)).
`estimate_basis` in the response is `complete_billing_period` for `billing_at`,
or `observed_window_at_recorded_unit_rates` for a closed window, which applies
the recorded rates to that window only
([`routing_transfer_billing.go:97, 100`](../internal/control/routing_transfer_billing.go),
`:174`).

### How the estimate is built

1. **Bind the route** ([`routing_transfer_routes.go:90-125`](../internal/control/routing_transfer_routes.go)).
   Both handoffs must belong to one verified routing device in this context.
   The router's selected route for the exact prefix must have one path with one
   unique next hop and complete upstream evidence.
2. **Measure the traffic.** The service reads the original flow evidence for
   that prefix and reconciles it with interface counters. It needs an
   independently measured speed for the candidate handoff; your supplied
   `physical_bounds` only cap the simulation
   ([`routing_transfer_billing.go:25-28`](../internal/control/routing_transfer_billing.go),
   [`routing_transfer_api.go:118-143`](../internal/control/routing_transfer_api.go)).
3. **Move the traffic in 300-second intervals.** It shifts the identified
   traffic from the source to the candidate interface in each interval, then
   re-ranks both circuits from the full series, so the 95th percentiles come
   from the complete before and after series
   ([`flow/routing_transfer.go:62-120`](../internal/flow/routing_transfer.go),
   interval count at `:74`).
4. **Price both sides** with the recorded terms, and report the net charge
   change when both agreements use one currency.

Amounts and rates are exact fractions, not rounded floats
(`RatString` in `flow/routing_transfer.go`). The result reports
`candidate_egress_speed_bps` (observed) and `candidate_egress_limit_bps` (the
lower of the observed speed and your supplied physical bound)
([`routing_transfer.go:98-101`](../internal/flow/routing_transfer.go)).

`status` is `estimated` or `unavailable`. When it is `unavailable`, `reason`
says why, and no policy is returned
([`routing_transfer_api.go:171`](../internal/control/routing_transfer_api.go)).

| `reason` | Meaning |
| --- | --- |
| `candidate_capacity_unknown` | no usable observed or supplied speed for the candidate |
| `transfer_interval_incomplete` | an interval lacks counter data |
| `prefix_volume_exceeds_source_egress` | the prefix's traffic is more than the source link carried |
| `no_observed_traffic_to_move` | the prefix had no traffic in the window |
| `projected_egress_exceeds_capacity` | the projected peak is over the candidate's limit, so the policy is withheld |
| `billing_coverage_incomplete` | a bill is missing intervals |
| `agreement_currencies_differ` | status stays `estimated`, but no net charge change is computed |

([`routing_transfer.go:98-230`](../internal/flow/routing_transfer.go).)

When the status is `estimated`, the response carries a `policy` object: the
operation `set_inbound_local_preference_for_exact_prefix` with the router, the
exact prefix, the current and candidate peers and your local preference
([`routing_transfer_api.go:171-175`](../internal/control/routing_transfer_api.go)).
It is a preview for human review. The separate CLI commands `routing-transfer
dry-run`, `propose`, `approve`, `review`, `rollback` and `withdraw` start from
it ([`surfaces.go:100-106`](../internal/cli/surfaces.go)); this page does not
cover them.

`source_valid_until` is the earliest expiry across the routing, flow-exporter
and interface evidence the estimate used. With `probe_comparison`, the probe plan's
deadline is folded in too
([`routing_transfer_api.go:154-169, 187`](../internal/control/routing_transfer_api.go)).
Before the answer is returned, the handler checks that the credential's
authority and the evidence are unchanged
([`routing_transfer_api.go:88-96`](../internal/control/routing_transfer_api.go)).
A routine exporter refresh keeps the original measurement under a continuous
assignment, but assigning the exporter again invalidates earlier captures for
that handoff
([`routing_transfer_telemetry.go:30-42`](../internal/control/routing_transfer_telemetry.go)).

### Export absolute timestamps

[IPFIX](glossary.md#netflow) ([IP](glossary.md#ip) Flow Information Export) has no exporter boot time, so the decoder falls back to the datagram's
export time for relative start and end elements
([`ie.go:73-86`](../internal/flow/ie.go)). Boot-relative timestamps therefore
cannot show when traffic crossed the handoff. Configure the exporter to send
absolute flow start and end times. The repository's lab runs softflowd with
`-v 10 -A milli`
([`interface_role_realstack_integration_test.go:502`](../internal/bgp/interface_role_realstack_integration_test.go)),
and pins softflowd 1.1.0 ([`source_packets_test.go:28, 59`](../test/e2e/source_packets_test.go)).
The repository does not state what `-A milli` does; the flag name suggests
absolute millisecond timestamps *(inferred from the flag name)*. For another
exporter, check its manual for the equivalent option.

### Compare two probes

Add `probe_comparison` to compare two registered routing probes. Both are
enabled [ICMP](glossary.md#icmp) (Internet Control Message Protocol) tests
([`routing_probe_sources.go:46`](../internal/store/routing_probe_sources.go)) and share one literal destination inside the exact
prefix
([`routing_transfer_probe_sources.go:73-75`](../internal/control/routing_transfer_probe_sources.go)).

| Field | Rule |
| --- | --- |
| `source`, `candidate` | each a `test_id` and `agent_id` |
| `from`, `to` | a closed window in the past, inside the estimate's window, made of whole intervals of the shared cadence |
| `mode` | `improve_performance` or `reduce_cost` |
| `maximum_candidate_loss_ppm` | 0 to 1 000 000 parts per million |
| `maximum_candidate_p95_rtt_nanos` | a decimal string matching `^[1-9][0-9]{0,18}$`; a JSON number is refused |
| `maximum_added_charge` | a non-negative decimal string in the agreements' currency, matching `^(0|[1-9][0-9]{0,13})(\.[0-9]{1,8})?$` |

([`routing_transfer_performance.go:29-79`](../internal/control/routing_transfer_performance.go),
[`routing_transfer_probe_observations.go:75-76`](../internal/control/routing_transfer_probe_observations.go).)
The service needs a complete contemporaneous pair per interval, equal intervals
and timeouts, and the same packet profile
(`routing_transfer_probe_observations.go:118-124`, `:168`). The
[routing probe configuration](configuration.md#scheduled-canary-identity-and-cadence-evidence)
lists the test settings.

The recommendation is `move_prefix` only when `recommendation_reason` is
`thresholds_met`; otherwise it is `retain_current`
([`routing_transfer_performance.go:84-94`](../internal/control/routing_transfer_performance.go)).
The reasons, in the order the service checks them
([`:96-143`](../internal/control/routing_transfer_performance.go)):

| `recommendation_reason` | Meaning |
| --- | --- |
| `paired_performance_unknown` | no measured pair, or a loss or round-trip time (RTT) value unreadable |
| `candidate_unreachable` | the candidate probe did not reach the target |
| `candidate_exceeds_performance_ceiling` | loss or p95 RTT is above your ceiling |
| `candidate_regresses_performance` | loss or RTT is worse than the current path |
| `capacity_or_comparable_charges_unknown` | the transfer estimate has no comparable charge |
| `candidate_exceeds_charge_ceiling` | the added charge is above `maximum_added_charge` |
| `candidate_does_not_reduce_cost` | `reduce_cost` mode and no saving |
| `candidate_does_not_improve_performance` | `improve_performance` mode and no gain |
| `thresholds_met` | every check passed |

Without `probe_comparison`, `performance_status` is
`no_paired_upstream_measurement`
([`routing_transfer_api.go:154`](../internal/control/routing_transfer_api.go)).
When a comparison does not recommend a move, the `policy` is removed (`:188`).

### The Capacity planning screen

The Capacity planning screen compares two current agreements from the
catalog. For an interface agreement it uses the recorded interface. For a
circuit it asks for the selected egress and a physical upper bound for every
member. It shows the before and after 95th-percentile rates and the net charge
change from the response, and it clears the result when `source_valid_until`
passes or either selected agreement changes revision
([`CapacityRoutingTransfer.tsx:100-121`](../web/src/routes/CapacityRoutingTransfer.tsx),
`:566-634`, `:701-723`).

### Limits

- The route exists only for one exact prefix and one router; both handoffs must
  be interfaces of that router.
- Original flow evidence and counters decide the answer. Missing evidence makes
  the estimate unavailable instead of guessed.
- The estimate does not change routing. A policy is a proposal that people
  review.
