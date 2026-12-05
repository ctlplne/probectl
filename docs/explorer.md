<!-- SPDX-License-Identifier: BUSL-1.1 -->

# Explorer

## Stateless flow questions

In the native flow workspace, **Ask a flow question → Preview query plan** proposes
registered flow grammar. Review its bounds, filters, metrics, comparison and assumptions
in the builder, then choose **Run flow query** to read telemetry. A clarification or
refusal does not execute or alter the builder. Applying a proposal disables auto-refresh
until you explicitly run it. Questions and answers are not saved as conversation history.
Saving a query remains a separate action that stores its structured configuration.

The same request is available through REST and CLI:

```json
{"source":"flow","plan_only":true,"question":"show bps all rows"}
```

Send it to `POST /v1/explorer/query`, or put it in a file and use
`probectl explorer query --body-file question.json`. The response has a `proposal`
with status `ready`, `clarify` or `refused`. A ready proposal carries a validated
`plan`, optional `comparison`/derived `previous`, display settings and assumptions.
It is configuration, not a query result or an authorization grant. Submit the reviewed
plan as `{"source":"flow","flow":...}` to execute, or use `/v1/explorer/compare`
with the explicit previous bounds. Planning accepts only source, question and plan_only;
no tenant selector, stored parent, execution overrides or user SQL.

MCP exposes `flow_explorer_plan` with `{"question":"show bps all rows"}`. It returns
the same proposal shape; explicitly call `flow_explorer_query` or `flow_explorer_compare`
to execute. Both permissions `ai.query` and `flow.read` and current ABAC policy are
required. Joined metadata requires its own current read permission. Execution rechecks
all source, saved-filter, retention, cost and tenant restrictions.

The default planner is deterministic and offline. Configured model inference uses the
existing shared AI egress consent, redaction and audit gate. Revoked consent refuses
publication. Authenticated user/tenant timezone and locale plus one server clock supply
time context; a question never supplies authority. Operator planning budgets bound
bytes, tokens, nesting and model response allocation; the existing 2 MiB Explorer
transport budget also applies. These resource limits do not reduce structured query
reach or impose a fixed day cap.

Explorer is probectl's shared query workbench at `/explore`. It joins a natural-language
question to a small structured grammar: time, source/plane, dimensions, exact filters,
groupings, measures, visualization, and row limit. The readable preview is the query receipt;
the table underneath always shows exact values even when a visual summary is selected.

ELI5: a recipe is a pre-filled worksheet, not a magic AI prompt. Choosing “Which SLO error
budgets are burning?” fills in `source=slo`, the SLO dimensions, burn measures, and a bar view.
Running it asks the existing SLO engine for the authenticated tenant's rows. The same pattern
covers the ten canonical operator questions an operator arrives with.

Dimensions, groupings, and measures accept comma-separated keyboard input. Separators stay
visible while editing; the query preview uses trimmed, distinct names, and leaving the field
normalizes its display.

## Query contract

`GET /v1/explorer/schema` returns the fixed catalog of ten recipes. `POST
/v1/explorer/query` accepts an `ExplorerQuery` and returns normalized rows, exact columns, a
readable preview, bounded value suggestions, truncation state, the native evidence path, and a
sanitized logical execution receipt. Legacy recipe queries retain their500-row,
12-exact-filter and90-day limits. The native flow workspace uses the richer
[flow grammar](#native-flow-explorer-preview): admitted selected table groups,
eight dimensions on either matrix axis,and any range covered by tenant retention.
It has no90-day cap. No source accepts arbitrary SQL,PromQL or ClickHouse syntax.

For native flow, the schema adds this tenant's `tag.<key>` text fields only
when the caller has `tags.read`. These fields can be grouped and filtered
through the same structured plan. The result's `tag_revision` names the
current rule set used to label retained flows; a fresh query after a rule
change may show different labels with the same underlying traffic totals.
Unknown or multiply owned exporters have an empty tag value, presented as
**Unmatched**. A comparison uses one tag revision for both periods.

Supported sources are `flow`, `changes`, `path`, `topology`, `endpoints`, `tls`, `cost`, and
`slo`. Each is dispatched to the production store already used by its native screen. Store
availability follows the documented [deployment limitations](limitations.md); Explorer returns
an honest empty result and never silently substitutes another source.

### Kubernetes flow dimensions

Group, filter or build a matrix using `src_k8s_*` and `dst_k8s_*`
dimensions. A blank value means the source lacks a complete clock or
ownership witness for that endpoint. In particular, excluding a named
workload keeps unknown endpoints out of the resulting set. An explicit
`eq` with a blank value selects unknown endpoints. Pages and CSV exports
check that the original inventory and exporter authority still hold.

The endpoint dimensions use Kubernetes object identity. `namespace` maps to
`k8s.namespace.name`. Pod and Service names and UIDs map to
`k8s.pod.name`, `k8s.pod.uid`, `k8s.service.name` and `k8s.service.uid`.
Workload name and UID correspond to the verified controller's attributes,
such as `k8s.deployment.name` and `k8s.deployment.uid`.
[OpenTelemetry Kubernetes attributes](https://opentelemetry.io/docs/specs/semconv/registry/attributes/k8s/)

See [Kubernetes inventory configuration](configuration.md#kubernetes-inventory-collector).

### Period comparison

`POST /v1/explorer/compare` accepts the normal query as the current absolute window plus
explicit `previous_from` and `previous_to` bounds. The server normalizes both windows, applies
the same authenticated tenant and source permission to both reads, and aligns numeric measures
by the selected groupings. The response contract is identified as
`explorer-comparison/v1`.

ELI5: this is two copies of the same local worksheet with different clocks. The server reads
both from the same tenant drawer, lines up matching labels, and shows current, previous,
absolute delta, and percent change. A previous value of zero is `zero_baseline`; a missing
side is `missing_current` or `missing_previous`. These states remain undefined instead of
quietly turning missing evidence into zero.

Additive measures (`events`, `edges`, `affected_endpoints`, `bytes`, and `usd`) use a declared
`sum`; rate and gauge measures use a declared `mean`. Each row reports its aggregation. Flow,
changes, topology, endpoints, and TLS support exact historical-window comparison. Path, cost,
and SLO currently expose latest/current state through Explorer, so the schema omits them from
`comparison_sources` and the comparison endpoint rejects them rather than pretending a current
snapshot is historical data.

For legacy recipe comparison,both input windows and the aligned output stay under
the query's bounded row limit (at most500). Its `current_truncated`,
`previous_truncated`, and `rows_truncated` flags explicitly identify a partial
legacy result. Native flow comparison instead uses a shared selected population
under positive query/snapshot resource admission and the snapshot integer
representation, with explicit Other statistics. See the native flow contract
for frozen pagination and complete source coverage; an insufficient execution
budget refuses the complete operation.

## Logical execution receipt

Legacy recipe query responses include `execution` with contract
`explorer-execution/v1`;native flow uses `flow-explorer-execution/v2`. It is a server-authored “nutrition label” for the work
that just completed:

- allow-listed recipe and logical source;
- `tenant_scoped: true`, asserted only after the authenticated tenant is
  resolved and supplied to the source;
- normalized `from`, `to`, and `row_limit` bounds;
- selected dimensions, groupings, measures, and filter **keys**;
- rows produced by the tenant-scoped source, rows returned, and a bounded
  truncation reason;
- source, response-shaping, and total elapsed milliseconds.

Legacy comparison responses include `explorer-comparison-execution/v1`;native
flow uses `flow-explorer-comparison-execution/v2`: the current
and previous receipts plus the bounded alignment row count, truncation reason,
and timing. The native Explorer page exposes these facts in a keyboard-operable
details panel for normal, empty, partial, and one-sided results. The generic CLI
prints the same versioned JSON receipt.

The receipt never contains tenant identity, literal filter values, SQL,
physical database plans, index names, secrets, or datastore-wide cardinality.
ELI5: it shows the rules and the size of the authenticated tenant drawer that
was just opened; it does not reveal the drawer label or the warehouse floor
plan.

## Tenant and authorization boundary

There is no `tenant_id` field in `ExplorerQuery`. The server resolves the tenant from the
authenticated principal first, checks `ai.query`, then checks the selected source's existing
read permission. The store call receives that authoritative tenant. Semantic tenant filter
variants such as `tenant`, `tenant_id`, `tenant-id`, and `tenant.name` are rejected.

Value suggestions are calculated from the already-authorized result rows. There is no global
suggestion index to leak another tenant's site, endpoint, service, or certificate names.
Cross-tenant tests insert distinguishable flow rows in both comparison windows and prove that
the exact table, aligned values, suggestion list, and receipt-derived row counts stay inside
the caller's store partition. Receipt construction occurs only after that tenant-scoped source
call succeeds.

Saved Explorer views reuse `/v1/inventory/views`. That store's outer key is `tenant_id` and its
next key is the authenticated owner. A saved view contains grammar/filter choices only;
opening it reruns the current tenant's telemetry query. A copied foreign view ID is
indistinguishable from a missing ID (`404 saved view not found`).

Saved views restore the source, dimensions, groupings, measures, visualization, exact filter,
and absolute time bounds. A comparison also restores both previous-window bounds; those dates
encode comparison mode within the legacy12-field saved-view limit. Native flow
uses complete saved-query definitions at `/v1/explorer/flow-views`,rather than
the flat inventory-view format. Loading a view restores
the worksheet; choose **Run query** or **Compare periods** to fetch fresh authorized results.

## Context and evidence

Legacy recipe links contain the recipe, source, dimensions, groupings, measures,
visualization, row limit, absolute UTC time range, exact filters, and—when enabled—the
explicit previous UTC window. Custom grammar survives reopening even without a recipe.
It never contains tenant identity or credentials; authentication routing context is ignored
when decoding the worksheet and is never copied into the API request.
Running a query pushes that stable view into browser history. Opening the link, including by
returning from native evidence with browser Back, re-executes the same read-only query inside
the newly authenticated tenant boundary so the result receipt is current rather than cached
client state. “Open evidence” uses the common short-lived pivot contract to carry the same
time/filter context to the source screen, and “Explain this view” uses the tenant/RBAC-scoped
AI evidence engine. The exact result table remains available beside both paths so a chart or
explanation never hides the source values.

FX-2 adds an on-demand **Current identity pivot** beside the exact result
table. It offers up to 100 IP literals already present in the authorized rows;
the reader chooses one and an operator-owned routing context before any
canonical lookup runs. `GET /v1/entities/resolve` uses the authenticated tenant,
that explicit context and current evidence, checks `entities.read` and every
returned source-plane permission, and shows resolved, conflicting or unresolved
state with provenance. The original Explorer row, query receipt and historical
time are never relabelled. A tenant switch clears the selected context and
does not reuse the previous tenant's resolution cache.

Back and Forward restore and execute the selected URL's worksheet. Typing an unsent draft
does not trigger another request. Older recipe-only links remain readable, including links
whose parameter order or UTC timestamp formatting differs from newly generated links.

Native flow URLs contain a saved `flow_view` ID within the authenticated tenant;
they do not grant access to another owner's private definition or share a cached
result. Open **Native flow Explorer (preview)** from the all-plane Explorer,or
use `/ui/explore?native_flow=1` for an unsaved query. Loading a saved native view
restores its configuration;choose **Run flow query** to execute. Every page and
CSV download rechecks current owner,tenant,source and joined-field permissions.

Open **Retained dimension coverage** in the native flow builder to see fields
available in retained inputs, fields in the older hourly schema, and fields
that require raw inputs. These lists follow the current registry. Running the
query still checks coverage for the selected time range and current access.

## Operator and CLI examples

```sh
probectl explorer schema
probectl explorer query --body '{
  "question":"Show service dependencies",
  "source":"topology",
  "dimensions":["from","to","kind"],
  "groupings":["kind"],
  "measures":["edges"],
  "visualization":"topology",
  "limit":100
}'
probectl explorer compare --body '{
  "query":{
    "question":"Show service dependencies",
    "source":"topology",
    "from":"2026-07-14T11:00:00Z",
    "to":"2026-07-14T12:00:00Z",
    "dimensions":["from","to","kind"],
    "groupings":["kind"],
    "measures":["edges"],
    "visualization":"topology",
    "limit":100
  },
  "previous_from":"2026-07-14T10:00:00Z",
  "previous_to":"2026-07-14T11:00:00Z"
}'
```

The CLI and web client both use the versioned API. Authentication supplies tenant scope; do not
put a tenant selector in the body or URL.

### Passive DDoS assessment

Open a saved flow query with a moving lookback of at least 60 seconds.
In **DDoS assessment**, choose the protected prefix, observed direction, and
**Observation window**. Select five or ten seconds for a short raw window.
A 60-, 120- or 300-second lookback also offers its full window. The prefix
narrows the saved filters on the selected side of each flow. The assessment
compares the latest completed UTC window with the same clock in the previous
week or a representative week selected from the preceding four. Both windows
require original flow coverage.

Set the byte and packet floors for one window, a minimum traffic increase
and the minimum share for a qualifying vector. One positive traffic measure
can satisfy the traffic and growth floors. The record floor counts observed
flow records independently of the corrected byte and packet totals.

The result shows exact corrected counters, source resolution, both clocks
and observed addresses. A suspected UDP reflection classification points to
an observed source-service association. Confidence describes the supporting
measurements. The preview provides evidence for operator review.

Use `probectl explorer ddos-assess ID --body-file assessment.json` with the
input defined by `POST /v1/explorer/flow-views/{id}/ddos-assessment`. The
generated SDK and native MCP `flow_view_ddos_assess` use the same saved
revision and current source grants.

### Saved flow field changes

Save a grouped table with a moving lookback of 60, 120 or 300 seconds, or
604800 seconds for seven-day comparisons. A 3600-second view also offers one
or four weeks of hourly rankings for detecting a new top key. Open the saved revision and select
**Compare fields**. The server compares the latest completed UTC window with
its predecessor, the same UTC window last week, or the preceding seven
complete UTC days when using a seven-day view. An hourly history check considers
each completed hour within the selected history and gives its bounds and count
in the receipt.

Rank mode reports entries, departures and rank changes among up to 300 keys.
The saved primary metric sets rank. Two optional secondary metric floors
can qualify a change. Amount mode compares observed values. Share mode uses
the complete population total and expresses the threshold in basis points.
Destination fan-out uses `src_addr` and the primary `unique_dst:total` metric.
Each result includes both source clocks, measured original values and source
references. If measured groups fall outside the selected ranking, the receipt
includes the last included and first excluded amounts. An outside-top-set
observation has an absent value. Tied cutoffs and incomplete source coverage
return a refusal for the comparison.

```sh
probectl --json explorer field-compare "$VIEW_ID" --body '{
  "version":"4",
  "mode":"rank",
  "measure":"bytes:total",
  "cadence":"previous_week",
  "period_seconds":300,
  "top_keys":25,
  "minimum_change":"1000"
}'
```

The REST operation is `POST /v1/explorer/flow-views/{id}/field-comparison`.
The SDK exposes `CompareFlowViewFields`. Current view visibility and source
permissions apply before and after telemetry reads.

### Complete snapshot manifests

A result is stored in encrypted physical chunks with one authenticated private
manifest containing their exact digests and keys. The manifest has no separate
64 KiB or reference-count quota: its encrypted bytes must fit both
`PROBECTL_FLOW_SNAPSHOT_OBJECT_BYTES` and `PROBECTL_FLOW_SNAPSHOT_MAX_BYTES`,
and count toward the tenant's stored-byte admission. Increase these positive
profiles for the intended complete workload; a refused result is never presented
as a complete truncated one. Physical row chunks and continuation page sizes do
not cap the total selected population.

Readers apply the same byte profile in the tenant/owner SQL projection before
materializing encrypted metadata. Lowering a profile can therefore refuse an
older larger result until the operator restores sufficient admission. Reclaim
batches share the manifest byte allowance and retain their storage charge on
failure; a smaller physical batch can make progress without raising admission.
Tenant erasure still uses its existing object-prefix and storage/lifecycle fence.
The expand/contract migration preserves existing encrypted bodies, ownership,
RLS, epoch invalidation and current-source authorization.

### Saved library capacity

`PROBECTL_FLOW_QUERY_LIBRARY_BYTES` defaults to 256 MiB and accepts positive
operator allowances above that default. The same configured value reaches both
REST and native MCP, including lightweight memory mode. It applies independently
per tenant to the saved-filter library, saved-query library and query preference
set. This is logical stored-configuration byte admission, not memory preallocation.
The configured value appears as `flow_query_library_bytes` in the safe startup
log and as `flow_query_cost.library_bytes` in the redacted configuration view.

A full library returns a storage-budget refusal for the complete mutation, with
no partial save, eviction or shortened expression. Raise admission for the intended
complete population. Listings retain explicit continuation positions and current
tenant, private-owner and source permissions. Physical page limits do not restrict
the retained population. Stored definitions and mutations keep their existing
FORCE-RLS, version, audit and lifecycle-fence boundaries.

## Native flow Explorer (preview)

`POST /v1/explorer/query` accepts the structured `flow` plan advertised by
`GET /v1/explorer/schema`. Tenant scope comes from authentication. Queries
require `ai.query` and `flow.read`; current device interface names additionally
require `metrics.read`. Reusable filters are tenant-owned; changing them
requires `flow.filters.write`. There is no user SQL.

The grammar supports eight grouping dimensions, eight dimensions on each matrix
axis, nested all/any include/exclude filters, and exact decimal statistics.
Selected table and chart detail groups follow deployment query and snapshot
admission rather than a fixed row quota. The selected count fits the existing
Postgres integer metadata representation (2,147,483,647); this is distinct from
the default of 100 detail groups and 5,000-row page granularity. Charts retain 40
plotted groups plus a separate Other series. Matrix columns are ranked within
the selected row population. Time bounds may cover any available retained
history; unavailable historical fields/resolutions produce a coverage refusal.
Execution/read/memory/storage budgets refuse explicitly rather than silently
shortening a query or returning partial statistics.

Filters support equals/not equals,case-insensitive contains/not contains,RE2
match/no match,greater/less than,bitwise AND,CIDR membership and port ranges.
Groups support nested all/any and include/exclude,plus reusable saved filters.
The structural guards are250entries per group,1,000expanded conditions,five
levels and1KiB per regex. These bounds supplement execution and fairness limits.

Metrics include bits/s,packets/s,flows/s,sampling-corrected bytes and packets,
and unique source/destination IPs,ports,ASNs and countries. Each supports average,
p95,p99,maximum and total,with exact decimal text. Charts have one primary and up
to three secondary metrics;additional table selections are bounded by the registry.
Raw bucket widths start at one whole second and may be monthly, yearly or coarser, up to
the signed nanosecond duration representation (9,223,372,036 whole seconds).
The default remains 60 seconds. Retained rollups keep their actual minute/hour
resolution and refuse unavailable finer queries. Existing query cost admission
bounds the work independently of bucket width. Explicit previous periods need not
be adjacent. Longer ranges automatically select retained rollup inputs,or refuse
if the requested fields/resolution are unavailable;the UI reports that coverage.

The deployment operator sets native query cost policy with
`PROBECTL_FLOW_QUERY_*` in the [configuration reference](configuration.md).
The serving process and standalone MCP use the same policy, and REST/MCP schema
discovery reports its current values. These settings do not change selected-row,
dimension or retention reach. Zero is refused at startup. The existing
ClickHouse response-allocation default stays 64 MiB; native flow can use an
explicit, positive operator budget with the same fail-closed sentinel read.

For non-table queries, `total_series` contains source-authoritative bucket
observations over every matching tenant input, independently of selected chart
groups, matrix axes and Other. Each point has an empty group and `other=false`.
Distinct identities are evaluated together in that bucket; adding group unique
counts would overcount identities shared between groups. Absent buckets represent
zero observed matching flow, and the final point carries its actual partial-bucket
duration. Current and previous streams remain frozen across snapshot pages and
replicas. Whole-window `totals` retain the selected statistical calculations;
table queries return an empty `total_series`. The prepared group CSV exports
whole-window totals, rather than a separate bucket-series CSV format.

Every answer describes one moment of the stored flows. The selected rows,
Other, the totals and the series are separate reads of the same tenant input,
and ClickHouse offers no single snapshot across them. So each query first lists
the stored parts that hold the tenant's window, and every read then skips any
part inserted after that list. Flows that arrive while a query is being
answered are therefore in none of its pieces, and all appear in the next
answer. Background merges of the listed parts do not affect this. The one case
the bound cannot separate is a merge that folds a newly arrived part into an
older one while the statement is being planned. The statement reports that
itself, and the query is read again, up to four times within its original time
limit. `probectl_flow_plan_snapshot_retries_total` on the control plane's
`/metrics` counts those repeated reads. A query whose input never held still
is refused with `503` and logged with the store's reason. Each query costs two extra narrow reads of the tenant's window
for the two lists, which count toward the same read budget.

Table results use shared encrypted, creator-private snapshots. A page contains
up to 5,000 selected groups. `flow_paging` identifies the snapshot, its expiry,
selected-group count, offset and next cursor. Other/totals and chart/matrix
membership describe the complete frozen result. Late ingestion and edits to
saved filters do not change later pages. Continue with only:

```json
{"source":"flow","flow":{"cursor":"<next_cursor>"}}
```

`POST /v1/explorer/compare` uses the same query plus explicit `previous_from`
and `previous_to`. Both periods share selected group and matrix-axis membership;
Other is recomputed from each period's underlying identities. Missing periods
remain missing, rather than becoming zero measurements. Comparison pages count
**groups**, independently of how many metrics each group expands into. Continue
with only `{"query":{"source":"flow","flow":{"cursor":"<next_cursor>"}}}`.
A query cursor cannot be used on the comparison endpoint or vice versa.

Continuation values are opaque control tokens and must be copied unchanged.
Current writers use a letter-only payload/MAC encoding with a non-DNS separator
so mandatory secret/PII/hostname redaction cannot mistake random authentication
bytes for display data. Every result still passes through the same redactor.
Readers also accept intact legacy continuations; older binaries refuse the new
encoding, so coordinate the reader upgrade across control-plane replicas before
using new continuations. Payload canonicality, MAC, creator, tenant, expiry and
current source/permission checks remain mandatory.


`GET /v1/explorer/flow-snapshots/{id}/csv` exports every selected group from the
same frozen result, with explicit `detail`, `other` and `totals` record types.
Single-query metrics are columns; comparison records name the metric/calculation
and exact current/previous/delta/percent values. Empty comparison values denote
a missing period. Exact decimal strings preserve counters above JavaScript's
integer range. Untrusted label cells with formula-like prefixes use a quoted tab prefix
followed by the complete original text, including Unicode, whitespace and controls.
ASCII and full-width formula introducers are covered. Validated numeric metrics
and comparison deltas retain their separate exact decimal representation. Native CSV
record pages also preserve CRLF inside quoted cells; record separators stay LF
and source byte/hash provenance describes the untouched export file. All chunks, current permissions, both periods' input coverage and the
export audit are checked before successful headers. Verify `Content-Length` and
`X-Probectl-SHA256` before accepting a downloaded file.

The CLI shares these operations:

```sh
probectl explorer query --body-file query.json
probectl explorer compare --body-file comparison.json
probectl explorer snapshot-csv <snapshot_id> > flows.csv
```

The CSV client stages and verifies the complete download before writing stdout.
Its default 256 MiB download budget can be set with `--max-bytes`; this is
independent of the generic JSON response byte budget.

Snapshots default to a 15-minute lifetime, bounded further by actual contributing
input expiry, with a 512 MiB tenant cache budget, 128 MiB per snapshot and
64 MiB per encrypted object. They require at-rest encryption, shared Postgres and
object storage, and at least four total Postgres connections for the nested
writer/cache/audit coordination (the deployment default remains 25). Tenant
retention changes, subject erasure and source pruning invalidate derived caches;
ordinary portability exports source flow data and excludes transient cache keys.
A missing, expired or invalidated result requires a fresh query. Snapshots grant
no permission to another owner or tenant, and are not share links.

### Complete saved queries

The preview complete-query API preserves a native plan, metadata/labels,
visibility, time mode, optional previous window and refresh setting. This is
separate from transient result snapshots and the legacy flat inventory views.

```text
GET    /v1/explorer/flow-views
POST   /v1/explorer/flow-views
GET    /v1/explorer/flow-views/{id}
PUT    /v1/explorer/flow-views/{id}
DELETE /v1/explorer/flow-views/{id}?version=<observed_version>
PUT    /v1/explorer/flow-views/{id}/preferences
POST   /v1/explorer/flow-views/{id}/query
```

Create/update bodies contain `definition` and, for updates, the observed
`version`. Versions are decimal **strings**, including above JavaScript's exact
integer range. Create omits the version. Delete uses that same exact text in its
query parameter. A definition contains `name`, `description`, `labels`,
`visibility` (`private` default or `tenant`), `plan`, `time`, optional
`comparison`, and `auto_refresh_seconds` (0,60,90,120). `time.mode=lookback`
requires `lookback_seconds` of at least60; absolute mode uses plan bounds.
`comparison.mode` is `absolute` (explicit `from`/`to`) or `preceding` (the equal
period immediately before the current window). Relative bounds are materialized
from one server clock at execution. A saved definition cannot contain a result
cursor.

Tenant tag fields in a saved flow query require `tags.read`. The server records
each referenced tag's immutable definition ID in the returned `tag_ids` map,
including fields reached through saved filters. Clients do not choose these
IDs. A rename, deletion, replacement under the old key, or a changed saved
filter that introduces another tag makes the view stale and execution refuses
with a conflict; create a refreshed view after reviewing the new definition.
Runs use one tenant tag revision for both comparison periods. A new run applies
current rules to retained history; frozen result pages keep their original
revision and totals.

Reads/runs require `ai.query`, `flow.read` and any joined-field permissions,
including those in current tenant-resolved saved filters. Creating, updating or
deleting additionally requires `flow.views.write`, initially seeded to system
administrators. Only the creator may update/delete; tenant sharing grants
source-authorized reading while preserving ownership. Favorites and recent-open
state are private to each reader. The preference body is `{"favorite":true}` or
`false`; successful run admission records that user's recent-open state.

List filters include `search`, `label`, `visibility`, `owner`, `sort`
(`name`, `created_at`, `updated_at`) and `tab` (`all`, `favorites`, `recents`).
Use `after` and `limit` (1–1000) to follow the explicit `next` cursor. Row and
8MiB response budgets bound a page without concealing later views. Definitions
use the same2MiB grammar-byte budget; view data and private preferences each have
a64MiB per-tenant storage budget. Quota/audit failures refuse atomically.

Run accepts no overrides and dispatches through the existing native query or
comparison service. It returns the same frozen paging and CSV result identity,
with current source/reference permissions rechecked. The same definitions are
available in the native Explorer preview:private/shared view libraries,labels,
favorites,comparison,chart controls and explicit Run. URLs carry the saved
configuration ID,never an authorization grant or a shared result snapshot.

CLI operations are `explorer view-list`, `view-get`, `view-create`,
`view-update`, `view-delete`, `view-favorite` and `view-run`. Mutations take JSON
through `--body-file`; delete takes `--query version=<text>`. Ordinary/subject
portability includes saved configuration, while subject/full erasure deletes
matching views/preferences and preserves sibling tenants.

### Saved chart display

For time queries, `display.time_style` selects `line` (the default),
`stacked_area`, `stacked_columns` or `percent_area`. Each comparison period stacks separately.
The stack adds displayed group observations: unique identities can overlap
between groups, so its height is not a deduplicated global total. A total
overlay remains an independent source statistic. Previous stacks use dashed
outlines. Columns span the source bucket's actual interval, including a partial
final bucket; snapshots missing valid interval metadata require a fresh query.
Column pointer values come from each period's containing source interval;
the readout clock follows the pointer on the aligned current-period axis.
The exact sample inspector, keyboard readouts and CSV keep the original source
values. Logarithmic fill boundaries at zero clip to the plot edge without
changing those observations.

`display.time_style=horizon` draws five folded bands in equal-height group
lanes. `display.horizon_scale` is `shared` (the default) or `lane`: `shared`
uses one amplitude across all visible groups, and `lane` uses a separate
amplitude per group. The plot grows with the lane count so the labels stay
readable. A zero value draws a baseline
([`query_views.go`](../internal/flow/query_views.go),
[`TimeSeries.tsx`](../web/src/components/TimeSeries.tsx),
[`horizonGeometry.ts`](../web/src/lib/horizonGeometry.ts)).

Percentage area uses a linear 0–100% axis. `display.percent_basis` selects
`returned` (default: all returned chart groups, including Other) or `visible`
(the groups currently shown). Hiding groups with the returned basis leaves
their share unpainted; the visible basis recomputes shares. Generated charts
share this same denominator rather than treating each facet as its own total.
Unique identities can overlap across groups, so these are shares of group
observations. Zero or absent denominators have no defined percentage; exact
source zeros remain inspectable. Source total overlays use separate absolute
figures, where saved logarithmic choices still apply. The sample inspector,
keyboard readouts and CSV retain the original source values.
The filled steps follow actual source bucket intervals, including isolated
observations and partial final buckets, and leave undefined intervals empty.
Pointer values select the containing interval independently for each period.
Older results without valid interval metadata require a fresh query.

A complete saved query may include `display`. `total_overlay` draws the
source-authoritative `total_series` over time plots, or the whole-period
`totals` reference on bar charts. Current and previous totals remain separate.
An old frozen result without total-stream metadata requires a fresh query;
the UI does not invent a total by adding group statistics.

Time plots also accept `log_metrics` (selected plotted `measure:calculation`
keys), `sync_axes`, `one_chart_per_series`, `charts_per_row` (1–4, default 1)
and `chart_height` (`short`, `medium`, `tall`; default `medium`). Generated
charts include every visible selected group and Other, with responsive columns.
Logarithmic geometry omits nonpositive coordinates while exact sample tables
and keyboard readouts retain their original values. A plot without positive
values falls back to its complete paged sample table. Synchronized axes use a
shared numeric range; mixed logarithmic/linear metrics use positive bounds and
disclose values outside that range.
Logarithmic grid lines and labels stay spaced for readable short charts;
this does not remove any observations from exact tables or keyboard readouts.

Changing display settings does not rerun a frozen query. Save changes persists
them through the ordinary owner/version/audit checks. Group hide/show/solo
choices remain temporary and do not change snapshots, CSV or independent totals.
These controls apply to bar/time views; matrix and table views retain their own
exact result presentation.

The production-build Chromium gate includes a separate synthetic native-flow
matrix in `native_flow_checks`: bar, line and matrix in both themes at desktop
and touch-mobile sizes. Missing, duplicate or failed cases fail the gate. This
checks rendered behavior and accessibility; authenticated sender/store isolation
requires the separate real-stack proofs.
