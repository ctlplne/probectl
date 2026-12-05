# Flow routing context and peering estimates

## Original routing capture references — implementation preview

Flow storage schema 7 can retain an original raw-record digest, a tenant-bound
routing capture key and an exact first processing clock alongside raw and
complete hourly inputs. Captured retries reuse the raw identity even when
open-data enrichment changes. A routing key is an identifier; reading its
retained source evidence requires independent current authorization.
Captured BGP routing metadata requires `events.read` and `entities.read`, in
addition to the query's `ai.query` and `flow.read`, for the current user and
actual credential. Global and original canonical-context permissions are
checked again for queries, frozen readers and reports. A stored receipt cannot
replace a revoked source-plane grant.

Public fallback retains the original source snapshot and each peer view's
independent generation, with an explicit association between them. These IDs
are provenance, never read grants. New associations use immutable capture
format 4; current readers retain formats 1–3 without rewriting their clocks
or identities. Use compatible readers when restoring or downgrading: an
unsupported format is refused rather than decoded as partial routing data.
Verifying a retained manifest does not issue a new source lease; original
expiry and current source authority remain independently checked.

Explorer's shared API, CLI, UI and MCP schema includes source and destination
`bgp_provenance`, `bgp_prefix`, `bgp_as_paths`, `bgp_next_hop_as`,
`bgp_origin_as`, `bgp_first_transit_as` and `bgp_rpki` fields, each prefixed
with `src_` or `dst_`. Complete paths retain their segment boundaries and
values; filter values share the whole-plan byte budget. A blank exact ASN
filter selects unknown independently of ASN zero; `in`/`not_in` lists can
combine blank with complete uint32 values. Nested exclusions retain unknown
traffic unless the predicate actually selects it. When a complete current local RPKI validator export is configured, authenticated
ingestion captures its exact source digest, original generation/expiry, full
covering VRPs and per-path verdicts. Valid/invalid/not_found require that
independent complete source and a known original route origin; AS_SET or
conflicting path verdicts remain unknown. AS0 never authorizes a route. Original
validation is immutable processing-time evidence, so a new validator export or
later expiry does not rewrite past captures. Missing original evidence remains
unknown; older hourly summaries do not reconstruct these fields. Current source authorization applies even when
all selected traffic has unavailable routing metadata.

Older rows and unsupported or unattested sources have no invented capture.
Raw-input expiry clears these references from complete hourly inputs while
preserving the existing hourly aggregates. Tenant export and deletion keep the
same storage-level tenant boundary. The migration extends pooled and routed
tenant stores without changing the checksums of earlier migrations.

The control-plane consumer records these references before enrichment. If raw
ingestion wins the race with the asynchronous evidence worker, its routing
candidate remains private. An exact digest and observed tuple from the existing
issued mTLS evidence channel can finalize that original snapshot, subject to
current sender, source and lifecycle checks. It cannot substitute a newer RIB.
Missing, erased or invalidated evidence stays unavailable. Raw bus publication
never waits for the evidence RPC; optional witness failures and queue drops are
counted in collector statistics.

The outward BGP join remains preview and incomplete. Stored reference support
alone does not establish a physical flow join, a current router path or a
forwarding claim. Readers still require independent current authorization.

## Local IX membership input

The peering-estimate input can load a complete, permitted local PeeringDB
`netixlan` projection with `PROBECTL_FLOW_ENRICH_IX_MEMBERSHIP_FILE`. It is
independent of IX prefixes: a LAN subnet does not establish ASN membership.
Nothing is downloaded. PeeringDB source terms and provider/MSP permission
requirements in [source terms](opendata-aup.md) still apply.

The canonical import format is:

```json
{
  "version": 1,
  "object": "netixlan",
  "observed_at": "2026-11-07T12:00:00Z",
  "complete": true,
  "record_count": 1,
  "data": [
    {"id": 7, "ix_id": 11, "ixlan_id": 13, "asn": 64500, "status": "ok", "operational": true}
  ]
}
```

Include every record in the complete projection; retain inactive statuses and
operational flags. Duplicate IDs, unknown/missing/null fields, invalid IDs or
ASNs, a mismatched count, partial data, future observation clocks and malformed
late rows refuse the whole input. A complete empty array explicitly withdraws
all memberships. Admission covers full bytes, decoding, indexes and copied
results; it does not truncate the population. Refresh by replacing the entire
file and restarting, preserving the true observation time. Reads recheck the
source's enabled state and expiry independently of per-IP cache lifetime.

Only active operational ports can establish the exact ASN + IX + LAN tuple.
Public membership grants no tenant access, owned interface identity, current
route or established peering. The estimate must combine it with current
tenant-owned FX-4 role/interface and routing evidence. This input is preview;
the shared read-only estimate is exposed as a preview; complete real joined-flow, lifecycle and physical-sender qualification remains required.


### Preview peering estimate

`POST /v1/flows/peering-estimate`, `probectl peering estimate`, the typed REST
clients and native `flow_peering_estimate` use the same current-authority
service. The caller needs a current tenant user with `flow.read`, `ai.query`,
`entities.read`, `metrics.read` and `events.read`, including current credential
and context/source restrictions. Tenant and router ownership are never accepted
from the body. The current canonical interface must be on the selected IX LAN
and have an effective IX role, with complete current public prefix and membership
evidence. These inputs establish eligibility, not an operational peering session.

```sh
probectl peering estimate --body-file peering-selection.json --json
```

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

Replace the example identities with owned resources and the public IDs of the
selected exchange. IX/LAN IDs and output counters/rates are exact decimal
strings, including values above JavaScript's safe integer range. No fixed day
cap is applied; retained source coverage and configured finite query admission
remain enforced. The default range is the last hour.

Inbound estimates use the original source-prefix path and ingress interface;
outbound uses the original destination-prefix path and egress interface. Both
router and explicitly labelled public capture paths retain their original
source authority; a newer RIB cannot refill an old capture. The ordinary flow
registry exposes those provenance fields for detailed inspection.

The service retains every owned-router input, including unknown interfaces,
and separately reports eligible, nonmatching, ambiguous and unavailable transit
bytes. It combines all known eligible bytes in each interval **before** p95,
then also reports each transit interface independently. A final partial interval
uses its actual duration. Read `bits_per_second_numerator` /
`bits_per_second_denominator` for the exact rate; never sum per-interface p95s.

Missing observed intervals have no p95. Complete observed inputs describe the
retained query population only, not lossless network telemetry. A known-eligible
p95 with `complete_routing_classification: false` excludes the explicitly
reported unknown volumes. It is neither guaranteed savings nor a forwarding,
routing-policy or live-session claim. The response remains labelled preview
while complete real-source and served-surface qualification is outstanding.

Native MCP preserves exact numeric IX/LAN identities only after current public
evidence proves the complete target. Unavailable targets retain untrusted
caller selections, which remain subject to mandatory text redaction.

### Routing transfer estimates (preview)

`POST /v1/flows/routing-transfer-estimate` estimates the cost and peak load of
moving one exact destination prefix from its current upstream handoff to another
eligible handoff on the same router. Supply the owned `context_id`, canonical
`destination_prefix`, proposed `local_preference`, and `maximum_poll_gap`.
Under both `source` and `candidate`, supply the `agreement_id`, current
`agreement_version`, `egress_interface_id`, and the same `physical_bounds`
format used by the capacity bill check for every member of that agreement.

```sh
probectl --json routing-transfer estimate --body-file transfer.json
```

Use `billing_at` to select matching completed billing periods, or provide both
`observed_from` and `observed_to` for a closed RFC3339 window covered by both
recorded agreement versions. `estimate_basis` identifies the period used.
`observed_window_at_recorded_unit_rates` applies the recorded rates to only
that sample window.

The estimate requires `flow.agreements.read` and current permissions for the
selected flow, context, routing, inventory and counter sources. Circuit terms
also require `tags.read`. The service reconciles the original flow evidence with
interface counters and requires an independently measured speed for the candidate
handoff. It calculates p95 from the full interval series before and after moving
the identified traffic. Missing evidence leaves the estimate unavailable, and
projected peaks over observed capacity withhold the policy preview. Amounts and
rates use exact integer fractions. The result reports the observed candidate
line speed and the effective ceiling, which also enforces the supplied physical
bound. `source_valid_until` is the earliest expiry across the current routing,
flow exporter and interface evidence used in the estimate. A routine exporter
refresh preserves the original measurement under a continuous assignment.
Reassigning the exporter invalidates earlier captures for that handoff.

For IPFIX, configure the exporter to report absolute flow start and end
timestamps. Boot-relative timestamps alone cannot establish when the traffic
crossed the handoff. With softflowd 1.1.0, use `-v 10 -A milli` to export
absolute millisecond timestamps. [Exporter options](https://github.com/irino/softflowd/blob/softflowd-v1.1.0/softflowd.c)

Add `probe_comparison` to the estimate to compare two registered routing probes.
Set `source` and `candidate` to their `test_id` and `agent_id`. Both probes use
the same literal destination inside the exact prefix. Set `from` and `to` to a
closed window inside the estimate's window with whole intervals of the shared
test cadence. The service requires a complete contemporaneous pair per interval.
See the [routing probe configuration](configuration.md#scheduled-canary-identity-and-cadence-evidence).

Choose `improve_performance` or `reduce_cost`, and supply
`maximum_candidate_loss_ppm`, `maximum_candidate_p95_rtt_nanos`, and
`maximum_added_charge` in the agreements' common currency. The performance mode
requires a measured improvement without higher loss or latency. The cost mode
requires a lower modeled charge without a performance regression. A candidate
also needs measured reachability and enough capacity for the projected peak.
The response includes the thresholds, statistics, and the recommendation reason.
When the comparison supports a transfer, its policy is available for human review.
`no_paired_upstream_measurement` identifies an estimate without a requested probe
comparison. The endpoint is read-only.

The Capacity planning screen compares two current agreements from the catalog.
For an interface agreement it uses the recorded interface. For a circuit it
requires the selected egress and a physical upper bound for every member. The
screen displays before and after charges and 95th-percentile rates as exact
fractions. It clears the result when its source validity window ends or either
selected agreement changes.

The native `flow_routing_transfer_estimate` tool takes the same request as
REST. It requires current tenant consent and financial and telemetry authority.
Native output applies the same financial text redaction as the bill check.
