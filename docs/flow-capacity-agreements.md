# Recorded capacity agreements and carrier SLAs

## Recorded capacity agreements (preview)

`/v1/flows/capacity/agreements` records complete operator financial terms for
one canonical interface, or one circuit selected by an immutable tag ID and its
complete value. This configuration does not assert that counters are available,
calculate a bill, or grant telemetry access. It is separate from the sampled
capacity series above.

Read with `flow.agreements.read`; create, replace and delete additionally need
`flow.agreements.write`. Only the administrator system role receives these
defaults. A delegated financial reader does not need `flow.read`, and an ordinary
telemetry reader cannot see prices. Current user grants, credential ceiling and
ABAC are read in the same tenant-isolated storage snapshot as the terms.

Create with POST to the collection and a complete `definition`. Replace with
PUT to `/{id}` and the observed exact decimal `version`; replacement appends an
immutable revision. GET `/{id}` returns the head, `?version=1` returns a recorded
revision, and `?at=2026-11-30T23:59:59.999999999Z` selects effective terms. DELETE
`/{id}?version=2` uses the observed head version. Foreign and unknown IDs both
return 404. Inventory retirement preserves financial history without granting
access to the retired source.

The definition requires `name`, `reference`, `valid_from`, `target`, `billing_day`
(1–31), offline IANA `timezone`, `direction`, `currency`, `commit_bps`, `unit_bps`
and `unit_price`. Numeric financial values are exact decimal strings. Interface
targets require `kind: interface`, `context_id` and `interface_id`; circuit
targets require `kind: circuit`, `tag_id` and nonempty `tag_value`. The five
direction conventions are `in`, `out`, `max_directional_percentiles`,
`interval_max` and `interval_sum`. The commit is a commercial term, not a
physical counter-wrap bound or forecast capacity threshold.

The collection and `/{id}/revisions` use `after`, `limit`, `next` and `has_more`.
Revisions page in descending recording order. A default page is 100; larger
complete pages are admitted by configured memory/work resources without a fixed
row ceiling or total-history cap. Retained revisions use
`PROBECTL_FLOW_QUERY_LIBRARY_BYTES`; execution, memory and read-work use the
existing flow-query operation policy. A refusal returns no partial page.

The **Capacity** screen opens this financial configuration independently of
telemetry permissions. It supports exact prices and revisions, interface or
tagged-circuit targets, effective-date lookup, complete catalog/history pages,
and explicit compare-and-delete confirmation. It clears loaded terms on an
identity or permission change and after a current authorization refusal.

The generated Go/TypeScript clients expose all six operations. CLI equivalents:
```sh
probectl --json capacity-agreements list --query limit=1001
probectl --json capacity-agreements create --body-file terms.json
probectl --json capacity-agreements get AGREEMENT_ID --query version=1
probectl --json capacity-agreements update AGREEMENT_ID --body-file revised-terms.json
probectl --json capacity-agreements revisions AGREEMENT_ID --query limit=100
probectl capacity-agreements delete AGREEMENT_ID --query version=2
```


MCP exposes `capacity_agreements_list`, `capacity_agreement_get`,
`capacity_agreement_revisions`, `capacity_agreement_create`,
`capacity_agreement_update` and `capacity_agreement_delete`. These use the same
financial permissions and current tenant/user authorization as REST. A delete
requires the observed exact head revision. Neither the caller nor the arguments
can select a tenant or confer a telemetry grant. Existing MCP consent and full
PII redaction apply to recorded text and prices, so a protected field can be
withheld by redaction. Authorized REST, CLI and the Capacity screen retain the
original financial values. Current canonical target identities and server
revision/cursor metadata keep their exact values.

The capacity calculation path uses retained integer SNMP counters and their
original authenticated poll receipts. Current canonical interface ownership,
source assignments, user grants, credential scope and context policy are checked
before reading history and again before returning measured facts. Reassignment,
revocation or erased receipts invalidate a calculation; another tenant's equal
interface index cannot select its observations.

Its explicit model is `poll_start_counter_poll_mean_overlap`: poll-start clocks
anchor rates, and each proven mean contributes its exact overlap with a
five-minute grid. SNMP poll bounds are not individual OID read timestamps.
Uptime and discontinuity must be present and consistent with the full poll
windows. Resets, ambiguous uptime wraps, overlapping polls and missing coverage
stay unknown. Counter wraps need a unique interpretation under a separately
recorded physical upper bound for the entire requested window. No commit value
or current advertised link speed silently supplies that historical assumption.

Circuit membership uses the existing effective-tag precedence across all
canonical interface contexts in the tenant. It includes contexts without flow
exporters. Manual and reviewed imported values, names, addresses and current
SNMP rules retain the same semantics as subject tag resolution. A required
unreadable context or ambiguous current source facts refuses the complete
calculation; neither is silently omitted. Membership is re-read before use of
the result, so a changed tag revision or member set requires a fresh calculation.

The internal source-to-percentile and bill comparison path preserves rational
values, sums distinct circuit members before ranking, and withholds amounts for
incomplete required coverage. The complete-month bill check is described below; forecast operations are described below.

The counter-backed forecast adapter uses those same summed grids for its exact
trend plus weekly pattern. Its interval is an `in_sample_residual_envelope`,
not a calibrated confidence level. The selected future horizon and capacity
threshold are explicit; a threshold not reached in that horizon has no invented
date. `max_directional_percentiles` returns separate inbound/outbound forecasts,
while `interval_max` and `interval_sum` forecast their stated per-interval series.

`POST /v1/flows/capacity/agreements/{id}/check` checks one complete configured
billing month. Supply the exact recorded `version`, an RFC3339 `at` within that
period, a positive `maximum_poll_gap` such as `5m`, and `physical_bounds`: one
canonical `context_id`, `interface_id` and exact positive `max_bps` string for
every current member. An optional signed decimal `invoiced` is compared in the
recorded currency. The selected immutable terms must be effective across the
whole period; a mid-period terms change cannot be silently priced as one rate.

This read operation requires `flow.agreements.read` plus current `metrics.read`
and `entities.read` for every selected context; circuits also require
`tags.read`. Current financial, source, circuit and original-receipt authority
share the publication snapshot. The HTTP credential is refreshed before output.
No financial write permission or persisted result is created. The generated
clients expose `checkCapacityAgreementBill`; the CLI is
`probectl --json capacity-agreements check AGREEMENT_ID --body-file check.json`.

The result includes the complete calendar period, member assumptions, exact
rational p95/overage/charge and optional invoice difference. Its
`membership_basis` explicitly applies the current member set to the full period;
it does not reconstruct historical tag membership. `observed_not_before` marks
each current interface/source binding: older same-index counters are not assigned
to a newly created identity. Incomplete coverage keeps the full expected sample
count and withholds the percentile and charge. `source_valid_until` is only an
upper bound on current source clocks, never a reusable or frozen reader grant.

The Capacity agreements screen checks the selected exact revision with explicit
period, poll gap, complete member bounds and optional invoice input. It displays
fractions without floating-point rounding, full coverage counts, source clocks
and all member assumptions (paged for rendering, plus complete result JSON).
Results remain in the current tenant/user/grant component only and are cleared
on input/identity changes, fresh-check failure and source validity expiry.

The native `capacity_agreement_bill_check` tool takes `id` and a `check` object
with the same input as REST. It uses the same tenant-scoped service, current
financial/context permissions and original source receipts; the existing MCP
consent, exact transport credential refresh and full PII/PAN redaction remain.
Names, assumptions, invoice terms and computed amounts have no redaction bypass.

`POST /v1/flows/capacity/forecast` and `probectl --json capacity forecast
--body-file forecast.json` train a measured forecast without financial access.
Input contains canonical `target`, complete RFC3339 `from`/`to` training bounds,
a later `until` horizon, `direction`, exact positive decimal `capacity_bps`,
`maximum_poll_gap` and complete `physical_bounds`. The threshold, physical wrap
bounds and any recorded financial commit are independent assumptions. The
caller needs current `flow.read`, `entities.read` and `metrics.read` for every
selected context; tagged circuits also need `tags.read`.

The native `capacity_forecast` tool takes the same input under `forecast` and
keeps current transport authority, consent and full redaction. The Capacity
planning screen provides the independent forecast form to telemetry readers;
financial terms remain hidden without their separate permission. Both surfaces
retain all directional models, exact fractions, full training coverage, source
clocks and current member assumptions. `max_directional_percentiles` forecasts
the two directional series separately. Missing coverage or weekly repetitions
withholds training; an unreached threshold has no date within the selected
horizon. The trend-plus-weekly model reports an empirical in-sample residual
envelope, never a calibrated confidence probability. These operations remain
preview pending the complete original sender, served-surface and lifecycle
acceptance; a modeled history test is not physical SNMP proof.

Forecast exact-arithmetic admission uses 32 work units per configured query
memory byte (64 GiB units with the default 2 GiB memory profile). These units
charge quadratic rational arithmetic; they do not allocate that amount of
memory or increase the history read budget. The same finite query timeout,
tenant fairness and complete-result memory admission remain. This admits the
complete two-week weekly training workload rather than shortening its samples.

Original routing witnesses use the collector's configured `queue_size` record
admission (at least one configured `batch_size`) for the restricted evidence
worker backlog. Queue slots do not multiply that retained-record allowance.
One active batch is additional, as on the raw flush path. Metadata and routing
witness RPCs still run in one worker, raw delivery never waits for them, and
actual overload remains counted as `evidence_queue_drops`; an unattested record
never gains routing facts. This preserves admitted bursts instead of losing
per-record provenance behind a fixed one-batch metadata queue.

### Carrier SLA terms (preview)

Capacity agreements can retain optional `sla` terms in the same immutable,
tenant-isolated revision as the existing interface or tagged-circuit target.
The Capacity screen offers **Add carrier SLA terms** for the carrier, circuit ID,
site, recurring charge/currency, contract measurement basis, goals, explicit
credit bands and aggregation/cap. REST, generated clients, the existing
agreement CLI and financial native tools use that same optional definition.
An edit appends a revision; it does not replace historical contract terms.
Old agreements without SLA metadata remain valid. No new source identity or
telemetry access is granted by a financial definition.

Circuit SLA terms may explicitly link configured test and agent identities.
Storage resolves their canonical context/device and assignment epoch under the
current tenant; composite references prevent another tenant from satisfying a
selector. Retiring a source removes its live reference while preserving the
immutable recorded terms. Replacing an assignment cannot revive an old recorded
link: a new operator revision must capture the new assignment. A recorded link is
not proof of valid measurements:
claim readers must still check current grants, identity, definition and source
authority, and missing or replaced bindings leave coverage unknown.

Availability and loss goals use exact ratios; latency and repair intervals use
nanoseconds. Credit ranges have inclusive lower and exclusive upper boundaries.
Only the operator's recorded terms determine credit ratios and the aggregate
cap, including zero-credit terms or penalties above one monthly recurring charge.
Missing, incomplete or incompatible measurements remain unknown. The calculation
retains exact rational values rather than rounding money or source measurements.
Financial permission and current source authorization remain separate.

The recorded terms drive the preview's sampled breach and credit calculations.
In Capacity planning, operators can group circuit revisions into a draft and
save a signed report for human review.


### Monthly carrier SLA calculation (preview)

For a recorded agreement with explicit probe links, use **Monthly carrier SLA**
on `/capacity`, `probectl capacity-agreements sla <id> --body-file request.json`,
`POST /v1/flows/capacity/agreements/{id}/sla`, the generated clients or native
`capacity_agreement_sla`. Input is an exact recorded `version` and RFC3339 `at`
within the desired calendar billing period. The recorded terms must cover that
whole period. Financial read permission never substitutes for current source,
`entities.read`, `metrics.read` and `test.read` access; circuit tags also require
`tags.read`. Only the revision's explicit tenant-owned probe/agent links count.
Retired or reassigned sources cannot silently revive an old financial revision.

The service streams every admitted original receipt and repeats the complete
read before publication. Each source reports full counts and a digest of the
original typed records. Certificate rotation does not erase valid historical
executions: the original certificate must have been valid during execution, and
today's identity, definition, revocation, tenant/user, source and erasure checks
still apply. Any failed admission returns an error, never a shortened population.

Recorded bases are `original_execution_ratio` (successful observed executions),
`original_packet_ratio` (lost/transmitted packets), `original_rtt_mean`,
`original_rtt_p95` (nearest-rank p95 over original nanoseconds), and
`original_failure_interval` (the maximum observed failed completion to the next
successful completion). These are sampled populations. Gaps between observations
are unmeasured; no continuous availability or physical carrier repair time is
inferred. Missing originals, incomplete local I/O, canceled work, missing legacy
RTTs, unclosed failure intervals, unsupported bases and unfinished periods keep
affected credit unknown. Exact fractions preserve thresholds, schedules and caps
without floating point or invented monetary rounding. Every result requires
human review; no claim is submitted and no payment is initiated.

The monthly calculation returns population digests for reproducibility. To
export a signed evidence package with the complete selected originals in a CSV
or PDF draft, use the [signed carrier SLA claim report preview](dashboard-reporting.md#signed-carrier-sla-claim-reports-preview).


For an unsigned grouped review draft, use **Carrier claim draft** on `/capacity`,
`probectl capacity sla-claim --body-file request.json`,
`POST /v1/flows/capacity/sla-claims`, the generated clients, or native
`capacity_sla_claim`. Supply `selections`, each with `agreement_id`, exact
`version` and RFC3339 `at`. Selections may span catalog pages and billing periods;
no tenant or telemetry grant is accepted from the request. The whole request
shares original-byte/row accounting, retained-memory admission and one deadline,
including every publication replay. Any unavailable or foreign selection refuses
the entire result. Duplicate resolved agreement revisions and periods are refused.

Each group retains every selected circuit assessment. Carrier names, currencies,
billing windows, timezones and billing days remain distinct. Exact rational
conditional credits and known lower bounds are added without currency conversion
or invented rounding. An unknown circuit withholds the group's exact total;
known lower bounds and every circuit remain visible. The draft is unsigned and
has status `not_submitted`. Choose **Save signed claim report** to package the
selected originals for offline verification and human review.
