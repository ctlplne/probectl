# Explorer

> - **Kind:** Reference
> - **What it is:** The reference for Explorer, the probectl query workbench: structured queries over eight telemetry sources, the native flow grammar, query budgets, the planned query that turns a question into a reviewable plan, saved views, snapshots and CSV export, and the flow assessments built on saved views.
> - **Why it exists:** Explorer lets an operator ask a question of stored telemetry without writing SQL (Structured Query Language) or PromQL (the [Prometheus](glossary.md#prometheus) query language). That only stays safe if the grammar, the permissions, the budgets and the receipts are written down in one place, so a reader can predict what a query will read and what it will refuse.
> - **Use it when:** You run a flow query from the web user interface (UI), the command-line interface (CLI), the REST (Representational State Transfer) [API](glossary.md#api) (application programming interface) or [MCP](glossary.md#mcp) (Model Context Protocol), save a view, read an execution receipt, export a result as comma-separated values (CSV), or tune the limits that bound a query.
> - **Read before:** [Flow analytics](flow.md), for the stored flow records that Explorer reads, and [The unified semantic query layer](ai-query.md), for why a query carries no [tenant](glossary.md#tenant) field.
> - **Read after:** [Tenant-defined tags](tenant-tags.md), to group flows by `tag.<key>`, and [Flow routing and peering](flow-routing-and-peering.md), for the routing fields a query can filter on.

## How Explorer works

Explorer is the page at `/explore` in the web UI. It has two query languages that share one set of routes.

1. **Recipe queries.** Eight sources (`flow`, `changes`, `path`, `topology`, `endpoints`, `tls`, `cost`, `slo`) each expose a short list of dimensions and measures. `GET /v1/explorer/schema` returns ten ready-made **recipes**, such as `top-talkers-site` or `slo-budget-burn`. A recipe is a pre-filled query, not an AI prompt ([`ai/explorer.go`](../internal/ai/explorer.go), `ExplorerTemplates`).
2. **Native flow queries.** The `flow` source also accepts a richer structured `flow` plan: up to eight grouping fields, a matrix, nested filters, many metrics and any time range that [tenant](glossary.md#tenant) retention covers. This is the [native flow grammar](#native-flow-explorer-preview).

Neither language accepts SQL, PromQL or [ClickHouse](glossary.md#clickhouse) syntax. A request carries field names and operators from a fixed registry. The server maps a name to a column, so a caller cannot choose a column or an expression ([`query_fields.go`](../internal/flow/query_fields.go), `LookupQueryField`).

Every query follows the same path.

1. The [control plane](glossary.md#control-plane) reads the tenant from the authenticated principal. The body never carries it.
2. It checks `ai.query`, then the read permission of the selected source (table in [Recipe queries](#recipe-queries)).
3. It normalizes the request against the grammar and refuses what does not fit.
4. It sends the tenant and the normalized request to the store of that source.
5. It builds an [execution receipt](#execution-receipts) after the store call succeeds.

Saved flow filters and views additionally require their explicit tenant key to
match the authenticated tenant in the request context before selecting an
in-memory partition or opening a [PostgreSQL](glossary.md#postgres) `FORCE RLS` transaction. Missing or
contradictory tenant context is refused as an unavailable saved item
([`query_storage_scope.go`](../internal/flow/query_storage_scope.go)).

The routes live in [`v1.go`](../internal/control/v1.go) (lines 211-229) and the CLI wraps every one of them:

```sh
go run ./cmd/probectl explorer -h
```

```text
explorer: unknown subcommand "-h"
explorer — structured and natural-language telemetry explorer

Subcommands:
  compare            POST /v1/explorer/compare
  ddos-assess <id>   POST /v1/explorer/flow-views/{id}/ddos-assessment
  field-compare <id> POST /v1/explorer/flow-views/{id}/field-comparison
  filter-create      POST /v1/explorer/flow-filters
  ...
  query              POST /v1/explorer/query
  schema             GET /v1/explorer/schema
  snapshot-csv <id>  GET /v1/explorer/flow-snapshots/{id}/csv
  subscriber-usage <id> POST /v1/explorer/flow-views/{id}/subscriber-usage
  view-create        POST /v1/explorer/flow-views
  ...
  view-run <id>      POST /v1/explorer/flow-views/{id}/query
  view-update <id>   PUT /v1/explorer/flow-views/{id}

Flags: --query k=v (repeatable), --body JSON, global --json
exit status 2
```

That output is real (the `...` lines hide filter and view subcommands). The flag `-h` is not a subcommand, so the command lists them and exits with status 2.

The rest of this page follows one running example. The tenant is `example`, and the operator asks for bits per second across all flow rows. Every example uses the question `show bps all rows`, which the repository's own tests use ([`ai_flow_question_stateless_test.go`](../internal/control/ai_flow_question_stateless_test.go)).

## Stateless flow questions

A **flow question** is one sentence that the planner turns into a plan you can review. The planner never reads telemetry and never saves a conversation ([`ai_flow_question.go`](../internal/control/ai_flow_question.go), `planFlowQuestion`).

In the native flow workspace, choose **Ask a flow question**, then **Preview query plan**. Review the bounds, filters, metrics, comparison and assumptions in the builder. Then choose **Run flow query** to read telemetry ([`NativeFlowPage.tsx`](../web/src/routes/NativeFlowPage.tsx), lines 561-584 and 775). A clarification or a refusal does not execute and does not change the builder.

The same request works over REST and the CLI:

```json
{"source":"flow","plan_only":true,"question":"show bps all rows"}
```

Send it to `POST /v1/explorer/query`, or save it to `question.json` and run `probectl explorer query --body-file question.json`.

What happens inside:

1. The handler sees `plan_only` and refuses any other field except `source` (which must be `flow`) and `question` ([`explorer.go`](../internal/control/explorer.go), lines 185-188). A tenant selector, a stored parent, an execution override or user SQL all fail this check.
2. `planFlowQuestion` checks `ai.query` and `flow.read`, then checks that the planner exists ([`ai_flow_question.go`](../internal/control/ai_flow_question.go), lines 30-37).
3. It supplies the authenticated user's time zone and locale, or the tenant's, and one server clock. A question never supplies authority.
4. The planner builds a proposal. The default planner is built in and works offline. A configured model planner uses the shared AI egress gate: the gate checks tenant consent and writes the egress audit row before the call, then masks the prompt as it sends it ([`egressgate.go`](../internal/ai/egressgate.go), lines 196-219), and a denial returns `403` ([`ai_flow_question.go`](../internal/control/ai_flow_question.go), lines 36-90 and 123-134).
5. The server normalizes the proposal against the grammar and checks permission for every joined field the plan uses.

The response holds a `proposal` with a `status` of `ready`, `clarify` or `refused` ([`flow_question.go`](../internal/ai/flow_question.go), lines 62-82). A `ready` proposal carries a validated `plan`, and may carry `comparison`, a derived `previous` period, `display` settings and `assumptions`. A proposal is configuration. It is not a result and not an authorization grant. To execute it, submit the reviewed plan as `{"source":"flow","flow":...}`, or call `POST /v1/explorer/compare` with explicit previous bounds. Applying a proposal in the UI turns auto-refresh off until you run it yourself.

MCP exposes `flow_explorer_plan` with `{"question":"show bps all rows"}` and returns the same proposal. Call `flow_explorer_query` or `flow_explorer_compare` to execute ([`native_tools.go`](../internal/ai/mcp/native_tools.go), lines 107-114). See [MCP](mcp.md#native-flow-preview) for the tool list. Execution rechecks the source, saved-filter, retention, cost and tenant restrictions.

The `PROBECTL_FLOW_QUESTION_*` keys bound the planner: question bytes, lexer tokens, nesting depth and the model response and output size. Their defaults live in [Configuration](configuration.md#flow-collector-probectl-flow-agent). The shared 2 MiB request limit also applies ([`surfaces.go`](../internal/cli/surfaces.go), line 385). These limits cap resources. They do not cap which fields or how many days a query may reach.

A failed plan maps to a domain error ([`ai_flow_question.go`](../internal/control/ai_flow_question.go), lines 88-100):

| Cause | Response |
| --- | --- |
| Question over the planner budget | `422`, "flow question exceeds the operator planning resource budget" |
| Empty or malformed question | `422`, "flow question is empty or malformed" |
| The tenant has not allowed a remote model | `403`, "remote AI model egress is disabled for this tenant", with where an admin can allow it |
| Planner unavailable | `503`, "flow question planning is unavailable; retry or use the structured builder" |

## Recipe queries

`POST /v1/explorer/query` accepts an `ExplorerQuery` and returns normalized rows, exact columns, a readable preview, bounded value suggestions, a truncation state, the evidence path and an [execution receipt](#execution-receipts). The table under a chart always shows the exact values.

The recipe language has fixed limits ([`ai/explorer.go`](../internal/ai/explorer.go), lines 107-180):

| Limit | Value |
| --- | --- |
| Question | 1 to 500 characters |
| Time range | ordered, at most 90 days (default: the last hour) |
| Rows | at most 500 (default 100) |
| Exact filters | at most 12, each value at most 200 characters |
| Dimensions, groupings, measures | at most 8, 4 and 6 |
| Visualization | `table`, `bar`, `line`, `timeline` or `topology` |

Each source has its own read permission and its own allowed fields ([`explorer.go`](../internal/control/explorer.go), lines 605-624; [`ai/explorer.go`](../internal/ai/explorer.go), `explorerFields`):

| Source | Permission | Dimensions | Measures |
| --- | --- | --- | --- |
| `flow` | `flow.read` | `site`, `interface`, `direction` | `bps`, `pps` |
| `changes` | `change.read` | `id`, `source`, `actor`, `target`, `prefix`, `kind`, `incident_id` | `events` |
| `path` | `test.read` | `target`, `hop`, `node` | `loss_ratio`, `rtt_avg_ms` |
| `topology` | `topology.read` | `from`, `to`, `kind` | `edges` |
| `endpoints` | `agent.read` | `endpoint`, `cause`, `summary` | `affected_endpoints` |
| `tls` | `threat.read` | `target`, `subject`, `issuer` | `days_remaining` |
| `cost` | `metrics.read` | `from_zone`, `to_zone`, `service` | `bytes`, `usd` |
| `slo` | `metrics.read` | `slo`, `service`, `team` | `burn_rate`, `budget_remaining` |

`GET /v1/explorer/schema` returns this table as `source_fields`. The form shows a source's fields beneath each entry, and choosing another source starts it with that source's own fields.

When the store behind `endpoints` or `tls` is not configured, the source returns an empty result, and each source reads only its own store, so Explorer never substitutes another source ([`explorer.go`](../internal/control/explorer.go), lines 626-655 and 793-820). The `cost` and `slo` sources ignore the time range and return current state ([`explorer.go`](../internal/control/explorer.go), lines 652-654). So does `path`, which the schema also leaves out of `comparison_sources`.

Dimensions, groupings and measures accept comma-separated input in the UI. The preview shows trimmed, distinct names.

**Download a spreadsheet**, beside the results, saves the table as CSV: the same rows, with every value as the server gave it and not rounded. Your browser writes the file. It holds what the page shows, so a capped result is capped there too. For all rows of a flow question, see [CSV export](#csv-export).

### Period comparison

`POST /v1/explorer/compare` takes the normal query as the current window, plus `previous_from` and `previous_to`. The server normalizes both windows, applies the same tenant and source permission to both reads, and aligns numeric measures by the selected groupings ([`explorer.go`](../internal/control/explorer.go), lines 240-347). It returns current, previous, absolute delta and percent change for each row, with a `delta_state`:

| `delta_state` | Meaning |
| --- | --- |
| `comparable` | both sides have a value, and the previous value is not zero |
| `zero_baseline` | the previous value is zero, so no percent change exists |
| `missing_current` | the group has no current value |
| `missing_previous` | the group has no previous value |

Missing evidence never becomes zero ([`explorer.go`](../internal/control/explorer.go), lines 490-500). The measures `events`, `edges`, `affected_endpoints`, `bytes` and `usd` aggregate by `sum`. Every other measure aggregates by `mean`. Each row reports its aggregation. Only `flow`, `changes`, `topology`, `endpoints` and `tls` support a historical comparison ([`explorer.go`](../internal/control/explorer.go), line 161). The endpoint refuses `path`, `cost` and `slo` rather than present a current snapshot as history. A legacy comparison returns at most 500 aligned rows and flags a partial result with `current_truncated`, `previous_truncated` or `rows_truncated`.

The response contract is `explorer-comparison/v1` for recipes and `flow-explorer-comparison/v2` for native flow ([`explorer.go`](../internal/control/explorer.go), line 321; [`explorer_flow_compare.go`](../internal/control/explorer_flow_compare.go), line 201). Example (a recipe comparison of service dependencies for tenant `example`):

```sh
probectl explorer compare --body '{
  "query": {
    "question": "Show service dependencies",
    "source": "topology",
    "from": "2026-07-14T11:00:00Z",
    "to": "2026-07-14T12:00:00Z",
    "dimensions": ["from", "to", "kind"],
    "groupings": ["kind"],
    "measures": ["edges"],
    "visualization": "topology",
    "limit": 100
  },
  "previous_from": "2026-07-14T10:00:00Z",
  "previous_to": "2026-07-14T11:00:00Z"
}'
```

`probectl explorer schema` and `probectl explorer query --body '{...}'` use the same form. Authentication supplies the tenant: do not put a tenant selector in the body or the URL.

## Execution receipts

A recipe response includes `execution` with contract `explorer-execution/v1`. Native flow uses `flow-explorer-execution/v2`. The server writes the receipt after the store call returns. It holds ([`explorer.go`](../internal/control/explorer.go), lines 38-74):

| Field | Meaning |
| --- | --- |
| `recipe`, `source` | the recipe id (or `custom`) and the logical source |
| `tenant_scoped` | `true`, set only after the authenticated tenant reached the source |
| `bounds` | normalized `from`, `to` and `row_limit` |
| `projection` | selected dimensions, groupings and measures |
| `filter_keys` | the filter **keys**, never the values |
| `source_rows`, `returned_rows` | rows the source produced, rows returned |
| `truncated`, `truncation_reason` | whether and why the result was cut |
| `timings` | `source_ms`, `shaping_ms`, `total_ms` |

The receipt carries no tenant identity, literal filter value, SQL, physical plan, index name, secret or datastore-wide count. A comparison returns `explorer-comparison-execution/v1` (native flow: `flow-explorer-comparison-execution/v2`) with the current and previous receipts, the aligned row count, the truncation reason and the timings. The web page shows these facts in a keyboard-operable details panel. The CLI prints the same JSON.

## Tenant and authorization boundary

`ExplorerQuery` has no `tenant_id` field. The server takes the tenant from the authenticated principal, checks `ai.query`, then checks the source's read permission, and passes that tenant to the store ([`explorer.go`](../internal/control/explorer.go), lines 170-237). A filter key is refused when, after removing `_`, `-` and `.`, it starts with `tenant`. That covers `tenant`, `tenant_id`, `tenant-id` and `tenant.name`, and also any other key that starts with those letters ([`ai/explorer.go`](../internal/ai/explorer.go), lines 186-188 for the refusal "tenant scope comes from authentication and cannot be filtered", and 256-259 for `isTenantSelector`). The reason for the design is in [The unified semantic query layer](ai-query.md#the-core-idea-the-query-has-no-tenant-field).

The stores enforce the boundary below the handler. For flow, the ClickHouse tables lead their partition key and sort key with `tenant_id` ([`clickhouse.go`](../internal/store/flowstore/clickhouse.go), lines 47-48, 72-73 and 177-178), and every native query statement filters `tenant_id={tenant:String}` before it applies the time range and the user's filter, in the raw lane ([`explorer_plan_sql.go`](../internal/store/flowstore/explorer_plan_sql.go), lines 47, 79 and 459) and in the rollup lane ([`explorer_rollup.go`](../internal/store/flowstore/explorer_rollup.go), lines 65, 122, 170 and 295). Saved filter and view tables in [Postgres](glossary.md#postgres) use FORCE-RLS (forced [RLS](glossary.md#rls): Postgres applies the tenant test to every query, even for the table owner) ([`0132_flow_query_filters.sql`](../migrations/0132_flow_query_filters.sql), line 24; [`0134_flow_query_views.sql`](../migrations/0134_flow_query_views.sql), lines 36-38). See [Tenant isolation at the storage layer](security/tenant-isolation.md) for the full model.

Value suggestions come from the rows the caller was already allowed to read, so no global index can leak another tenant's site, endpoint, service or certificate name. Tests prove it: `TestExplorerQuerySuggestionsAndExecutionReceiptAreTenantScoped` and `TestExplorerComparisonRowsSuggestionsAndExecutionReceiptsAreTenantScoped` insert distinguishable rows for two tenants and check the table, aligned values, suggestions and receipt counts ([`explorer_test.go`](../internal/control/explorer_test.go), lines 23 and 89). `TestExplorerSemanticTenantFilterFailsClosed` checks that `tenant`, `tenant_id` and `tenant.name` filters return `422` (line 304), and `TestExplorerSavedViewTenantIsolation` covers saved views (line 451).

A legacy saved view lives at `/v1/inventory/views` and needs `agent.read` to read and `agent.write` to write ([`v1.go`](../internal/control/v1.go), lines 155-157). The Postgres store reads a view with the tenant (through the tenant-scoped transaction) and the owner ID in the `WHERE` clause ([`views_pg.go`](../internal/inventory/views_pg.go), lines 113-139). It holds up to 12 filters ([`inventory/views.go`](../internal/inventory/views.go), line 196) and the grammar choices only. Opening it runs a fresh query. A view ID from another owner or tenant returns `404 saved view not found` ([`inventoryviews.go`](../internal/control/inventoryviews.go), line 129). A comparison view stores both previous-window dates in the same filter fields. Native flow uses the [complete saved queries](#complete-saved-queries) instead.

## Native flow Explorer (preview)

`POST /v1/explorer/query` accepts the structured `flow` plan that `GET /v1/explorer/schema` describes (contract `flow-explorer/v2`). Open it in the UI with **Open native flow explorer** in the all-plane Explorer, or at `/ui/explore?native_flow=1` for an unsaved query ([`ExplorerPage.tsx`](../web/src/routes/ExplorerPage.tsx), lines 601 and 804).

A native query needs `ai.query` and `flow.read`. A field that joins other data needs its own read permission on top (see [Field reference](#field-reference)). Reusable filters belong to the tenant, and changing them needs `flow.filters.write` ([`explorer_flow.go`](../internal/control/explorer_flow.go), lines 276-286; [`auth.go`](../internal/control/auth.go), lines 58-60).

### The plan

A plan has these parts ([`query_plan.go`](../internal/flow/query_plan.go), lines 20-60 and 85-180):

| Part | Rule |
| --- | --- |
| `from`, `to` | `from` must be before `to`. No fixed day cap: tenant retention and stored coverage decide what is available. Default: the last hour. |
| `group_by`, `matrix_with` | up to 8 fields each, no duplicates on one axis. `matrix_with` needs `view: matrix`. |
| `view` | `table` (default), `bar`, `line`, `timeline` or `matrix` |
| `filter` | a nested group, see [Filters](#filters) |
| `metrics` | one `primary`, up to three `secondary`, other table-only `additional` metrics. Default: `bps` average. |
| `dataseries` | `auto` (default), `raw` or `rollup` |
| `bucket_seconds` | 1 to 9,223,372,036 whole seconds. Default 60. |
| `series_depth`, `matrix_depth` | at most 40 chart series (default 40) and 15 values per matrix axis (default 15) |
| `row_limit`, `page_size` | row limit defaults to 100 and fits a 32-bit integer. Page size defaults to the lower of 1,000 and the row limit, with a maximum of 5,000. |
| `ipv4_prefix_length`, `ipv6_prefix_length` | defaults 24 and 48. They size the `src_prefix` and `dst_prefix` fields. |
| `cursor` | a continuation token, see [Paging](#paging-and-snapshots) |

The selected table and chart detail groups follow the deployment's query and snapshot admission, not a fixed row quota. A chart keeps 40 plotted groups plus a separate **Other** series. Matrix columns rank within the selected row population. Raw buckets start at one second. Retained rollups keep their real minute or hour resolution and refuse a finer request. A query over a long range picks retained rollup inputs on its own, and refuses when the requested fields or resolution are not stored. The UI reports that coverage.

### Field reference

The registry is the single list of fields for the API, the UI, the CLI and MCP ([`query_fields.go`](../internal/flow/query_fields.go), lines 66-174). Fields come in six types, and the type fixes the operators:

| Type | Operators |
| --- | --- |
| all types | `eq`, `ne`, `in`, `not_in` |
| `text`, `prefix` | plus `contains`, `not_contains`, `regex`, `not_regex` |
| `address` | plus `cidr`, `not_cidr`, `contains`, `not_contains`, `regex`, `not_regex` |
| `unsigned` | plus `between`, `not_between`, `gt`, `lt`, `bit_and` |
| `timestamp` | plus `between`, `not_between`, `gt`, `lt` |
| `flags` | plus `has_any`, `has_none`, `bit_and`, `contains`, `not_contains`, `regex`, `not_regex` |

Regular expressions use RE2 (the regular-expression syntax of Google's RE2 library, which has no backtracking) *(unverified here: the engine is the one ClickHouse and Go provide)*. The stored fields include addresses, ports, protocol, [ASN](glossary.md#asn) (autonomous system number) and country on each side, interface numbers, `tos`, `tcp_flags`, sampling, raw and sampling-corrected byte and packet counts, and `row_id`. Derived and joined fields add more:

| Fields | What they are | Extra permission | Where to read more |
| --- | --- | --- | --- |
| `in_if_name`, `out_if_name` | current device interface names | `metrics.read` | [`query_fields.go`](../internal/flow/query_fields.go), lines 142-144 |
| `in_if_role`, `out_if_role` | the role of the interface (`transit`, `ix_peering`, ...) | `entities.read`, and see [Role fields](#role-fields) | [Interface role configuration](features/interface-roles.md#flow-and-explorer-use) |
| `src_service`, `src_service_region`, `src_service_provider`, `src_service_status`, and the `dst_` set | the cloud or SaaS service that owns the address | none beyond `flow.read` | [Open-data sources](opendata-sources.md#service-attribution-on-stored-flows) |
| `src_k8s_*`, `dst_k8s_*` | [Kubernetes](glossary.md#kubernetes) endpoint identity, see [Kubernetes flow dimensions](#kubernetes-flow-dimensions) | `entities.read` | [Configuration](configuration.md#kubernetes-inventory-collector) |
| `tag.<key>` | the tenant's own tags | `tags.read` | [Tenant-defined tags](tenant-tags.md#tags-in-query-results) |
| routing fields | original routing capture references | see the page | [Flow routing and peering](flow-routing-and-peering.md) |
| `src_prefix`, `dst_prefix`, `dscp`, `tcp_flag_names` | values derived from stored fields | none | [`query_fields.go`](../internal/flow/query_fields.go), lines 128-150 |

`GET /v1/explorer/schema` lists the fields the caller may use. The `tag.<key>` fields appear only when the caller has `tags.read` ([`explorer_flow_tags.go`](../internal/control/explorer_flow_tags.go), line 302). The service fields are columns on stored flows, filled at ingest. Their `_status` field reads `unknown` when no current range applies ([Open-data sources](opendata-sources.md#service-attribution-on-stored-flows)).

Complete retained inputs support every field. The older hourly schema supports fewer, and a few fields need raw inputs. **Retained dimension coverage** in the builder lists the three groups. Running a query still checks coverage for the chosen range and the current access.

#### Role fields

`in_if_role` and `out_if_role` return the role that probectl derives at query time for an interface number. The page [Interface role configuration](features/interface-roles.md#flow-and-explorer-use) owns the rules and the failure modes. Two facts are specific to Explorer. The registry marks both fields `entities.read` ([`query_fields.go`](../internal/flow/query_fields.go), lines 145-147). When a role is evaluated for a [routing context](glossary.md#routing-context), the server checks five permissions on that context: `ai.query`, `flow.read`, `entities.read`, `metrics.read` and `events.read` ([`explorer_flow_roles.go`](../internal/control/explorer_flow_roles.go), lines 272-281). A context the caller cannot read is left out.

#### Kubernetes flow dimensions

Group, filter or build a matrix on `src_k8s_` or `dst_k8s_` plus one of `cluster`, `namespace`, `pod`, `pod_uid`, `workload`, `workload_uid`, `service` or `service_uid` ([`query_kubernetes.go`](../internal/flow/query_kubernetes.go), lines 9-20). These fields need `entities.read`, and they are not available from rollups. A blank value means the stored flow did not match a Kubernetes ownership record with the same capture key and clock ([`explorer_kubernetes.go`](../internal/store/flowstore/explorer_kubernetes.go), lines 177-190). A saved page or CSV export checks that the inventory authority still holds. Set up the inventory source in [Kubernetes inventory configuration](configuration.md#kubernetes-inventory-collector).

#### Tag fields

Tag values come from the tenant's current rule set. The result's `tag_revision` names that set. A fresh query after a rule change can label the same traffic differently, while the totals stay the same ([`explorer_plan.go`](../internal/store/flowstore/explorer_plan.go), line 102). An exporter that no rule owns uniquely has an empty value, shown as **Unmatched** ([`explorer_tags.go`](../internal/store/flowstore/explorer_tags.go), line 198). A comparison reads both periods under one tag revision ([`explorer_flow_csv.go`](../internal/control/explorer_flow_csv.go), line 186).

### Filters

A filter is a nested group of conditions, groups and references to saved filters, combined with all or any, and each part included or excluded. The structural guards are 250 entries per group, 1,000 expanded conditions, five levels and 1,024 bytes per regular expression ([`query_predicates.go`](../internal/flow/query_predicates.go), lines 25-28). They add to the execution and fairness limits.

### Metrics

Six base metrics exist: `bps` (bits per second), `pps` (packets per second), `fps` (flows per second), `bytes`, `packets` and `flows`. Eight more count distinct values: `unique_src`, `unique_dst`, and each with `_port`, `_asn` or `_country` ([`query_metrics.go`](../internal/flow/query_metrics.go), lines 26-52). Each metric supports the calculations `avg`, `p95`, `p99`, `max` and `total`. A distinct-count metric also supports `bucket_total`, the sum of per-bucket distinct counts. The API returns decimal values as text with up to 18 places, so a counter above the JavaScript integer range keeps every digit ([`explorer_flow.go`](../internal/control/explorer_flow.go), lines 37-39). Byte and packet counts are corrected for sampling.

### Query budgets

Four things bound a native flow query: the grammar limits above, the deployment's resource budgets, tenant fairness, and the snapshot budgets. The operator sets the resource budgets with the `PROBECTL_FLOW_QUERY_*` keys, and [Configuration](configuration.md#native-flow-query-budgets) states what each key bounds. The serving process and the standalone MCP server read the same values. `GET /v1/explorer/schema` reports the live ones under `flow.limits` (`execution_seconds`, `read_bytes`, `read_rows`, `response_bytes`, `memory_bytes`, `intermediate_groups`, `interface_items`, `threads`) ([`explorer_flow.go`](../internal/control/explorer_flow.go), lines 28-41).

A budget never shortens a query or returns a partial statistic. When a query exceeds it, the control plane refuses the whole operation with [HTTP](glossary.md#http) `422` and the code `flow_query_budget_exceeded` (`CodeFlowQueryBudget`) and the message "flow query resource budget exceeded; narrow the time window, filters, or grouping" ([`explorer_flow.go`](../internal/control/explorer_flow.go), lines 140-141; [`apierror.go`](../internal/apierror/apierror.go), line 76). Three causes map to it: the budget error from the store, a deadline, and a response over the ClickHouse response budget. That read fails closed: the client reads one byte more than the budget, and hitting that extra byte refuses the whole result ([`chclient.go`](../internal/store/chclient/chclient.go), lines 68-70).

| Refusal | HTTP | Code |
| --- | --- | --- |
| Over budget, deadline or response too large | 422 | `flow_query_budget_exceeded` |
| Requested fields or resolution not stored for the range | 422 | `flow_query_coverage_unavailable` |
| Snapshot inputs gone, run a fresh query | 422 | `flow_query_coverage_unavailable` |
| Store unreachable, or inputs kept changing (see below) | 503 | `unavailable` |

Source: [`explorer_flow.go`](../internal/control/explorer_flow.go), lines 129-145, and [`errors_test.go`](../internal/control/errors_test.go), lines 26-41, for the status mapping.

To fix a budget refusal, narrow the range, add a filter, group by fewer fields, or ask the operator to raise the matching key. A fixed day cap does not exist, so a wide range is refused on cost, not on length.

### One moment of the stored flows

The selected rows, Other, the totals and the series are separate reads of the same tenant input, and ClickHouse has no single snapshot across them. So each query first lists the stored parts that hold the tenant's window, and every read then skips any part inserted after that list ([`explorer_plan_sql.go`](../internal/store/flowstore/explorer_plan_sql.go), lines 71-73). Flows that arrive during the query are in none of its pieces and appear in the next answer. Background merges of the listed parts do not matter.

One case cannot be separated: a merge that folds a newly arrived part into an older one while the statement is planned. The statement reports it, and the query reads again. The read makes up to four attempts in all, within the original time limit ([`explorer_plan_clickhouse.go`](../internal/store/flowstore/explorer_plan_clickhouse.go), lines 202 and 229-259). The counter `probectl_flow_plan_snapshot_retries_total` on the control plane's `/metrics` counts the repeated reads ([`explorer_flow.go`](../internal/control/explorer_flow.go), lines 129-130 and 182-187). A query whose input never holds still returns `503` and logs the store's reason. Each query adds two narrow reads of the tenant window for the two lists, and they count toward the read budget.

For a chart or matrix query, `total_series` holds the bucket observations across every matching tenant input, independent of the selected groups and Other. Each point has an empty group and `other=false`. Distinct identities are counted together in a bucket, so adding the group counts would overcount shared identities. An absent bucket means zero matching flow. The last point carries its real, possibly partial, duration. Table queries return an empty `total_series`. Whole-window `totals` keep the selected statistics.

### Paging and snapshots

A table result is stored as a **snapshot**: shared, encrypted and private to the creator. A page holds up to 5,000 selected groups. `flow_paging` carries `snapshot_id`, `expires_at`, `selected_rows`, `offset`, `page_size`, `more` and `next_cursor` ([`explorer_flow_snapshot.go`](../internal/control/explorer_flow_snapshot.go), lines 26-34). Other, totals and chart or matrix membership describe the whole frozen result. Late ingestion and edits to saved filters do not change later pages. Continue with only the cursor:

```json
{"source":"flow","flow":{"cursor":"<next_cursor>"}}
```

`POST /v1/explorer/compare` uses the same query plus explicit `previous_from` and `previous_to`. Both periods share their selected groups and matrix axes, and Other is recomputed per period. A comparison page counts groups, not metric columns. Continue with `{"query":{"source":"flow","flow":{"cursor":"<next_cursor>"}}}` and no previous bounds ([`explorer.go`](../internal/control/explorer.go), lines 255-260). A query cursor does not work on the comparison endpoint, and the reverse.

Copy a cursor unchanged. A current cursor starts with `fc2~` and is written with the 16 letters `a` to `p` only, for the signed payload and its MAC. The letter-only form keeps random MAC bytes from looking like a credential, phone number or host name when the result passes the mandatory redactor ([`cursor_encoding.go`](../internal/store/flowsnapshot/cursor_encoding.go), lines 11-35). Readers still accept intact older cursors of the form `payload.mac` in base64 (line 63). An older binary has no decoder for the `fc2~` form *(unverified: the older decoder is not in this tree)*, so upgrade every control-plane replica before you rely on new cursors. Every continuation passes the creator, tenant, expiry and current source and permission checks again. A missing, expired or invalidated snapshot needs a fresh query. A snapshot grants nothing to another owner or tenant, and it is not a share link.

Keeping pages needs an object store (`PROBECTL_OBJECTSTORE_DIR`, or S3) and encryption at rest. A server without them answers every question whose result fits one page, and keeps nothing. It refuses a longer result with `503`, "this answer has more than one page", and it offers no CSV of the frozen result. A snapshot expires at the earlier of two times: its creation time plus `PROBECTL_FLOW_SNAPSHOT_LIFETIME`, and the earliest expiry of the inputs it was built from. A snapshot whose expiry is not after its creation time is refused with not found ([`stage.go`](../internal/store/flowsnapshot/stage.go), lines 92-95; [`snapshot.go`](../internal/store/flowsnapshot/snapshot.go), lines 117-130). The keys and defaults for the lifetime, the tenant and per-snapshot byte budgets, the object size and the export budget are the `PROBECTL_FLOW_SNAPSHOT_*` rows in [Configuration](configuration.md#flow-collector-probectl-flow-agent). Snapshots need a Postgres pool of at least four connections ([`admission.go`](../internal/store/flowsnapshot/admission.go), line 26); the pool size is `PROBECTL_DATABASE_MAX_CONNS` in [Configuration](configuration.md#control-plane-probectl-control). The ClickHouse response budget defaults to 64 MiB ([`chclient.go`](../internal/store/chclient/chclient.go), line 59), and native flow can use a larger positive budget. Snapshots need configured at-rest encryption ([`snapshot.go`](../internal/store/flowsnapshot/snapshot.go), line 39). A result that does not fit is refused. It is never presented as a complete truncated result. A result is stored as encrypted chunks with one private manifest, and the manifest has no separate quota: its encrypted bytes must fit `PROBECTL_FLOW_SNAPSHOT_OBJECT_BYTES` and `PROBECTL_FLOW_SNAPSHOT_MAX_BYTES`. Lowering either key can refuse an older, larger result. The read withholds an oversized encrypted private field instead of loading it, and the reader then treats that snapshot as not found, so it never discloses the metadata size ([`postgres.go`](../internal/store/flowsnapshot/postgres.go), lines 113-125; [`service.go`](../internal/store/flowsnapshot/service.go), lines 304-324). Run a fresh query after changing a budget.

### CSV export

`GET /v1/explorer/flow-snapshots/{id}/csv` exports every selected group of the frozen result with record types `detail`, `other` and `totals` ([`explorer_flow_csv.go`](../internal/control/explorer_flow_csv.go), line 58; [`explorer_flow_compare_csv.go`](../internal/control/explorer_flow_compare_csv.go), lines 55-70). A single query has one column per metric. A comparison names the metric and calculation and gives exact current, previous, delta and percent values. An empty comparison value means a missing period.

The server checks every chunk, the current permissions, both periods' input coverage and the audit write before it sends headers, and then sets `Content-Length` and `X-Probectl-SHA256` ([`explorer_flow_csv.go`](../internal/control/explorer_flow_csv.go), lines 326-327). Check both before you accept the file. A text cell that starts with a formula character (`=`, `+`, `-`, `@`, their full-width forms, or leading whitespace and control characters) gets a leading tab so spreadsheets read it as text ([`reporting/csv.go`](../internal/reporting/csv.go), lines 15-26). Numeric columns keep their exact decimal form.

```sh
probectl explorer snapshot-csv <snapshot_id> > flows.csv
```

The CLI downloads and verifies the whole file before it writes to standard output. Its local budget is 256 MiB, and `--max-bytes` changes it ([`generic.go`](../internal/cli/generic.go), lines 236-238). This budget is independent of the server's `PROBECTL_FLOW_SNAPSHOT_EXPORT_BYTES`.

## Complete saved queries

The saved-query API keeps a native plan, its labels, visibility, time mode, an optional previous window, display settings and a refresh setting ([`query_views.go`](../internal/flow/query_views.go), lines 40-70). It is separate from transient snapshots and from the legacy flat views.

```text
GET    /v1/explorer/flow-views
POST   /v1/explorer/flow-views
GET    /v1/explorer/flow-views/{id}
PUT    /v1/explorer/flow-views/{id}
DELETE /v1/explorer/flow-views/{id}?version=<observed_version>
PUT    /v1/explorer/flow-views/{id}/preferences
POST   /v1/explorer/flow-views/{id}/query
```

A create or update body holds `definition` and, for an update, the observed `version`. A version is a decimal string, so it survives clients that lose precision above 2^53. A definition has these fields:

| Field | Rule |
| --- | --- |
| `name`, `description`, `labels` | free text and labels |
| `visibility` | `private` (default) or `tenant` |
| `plan` | the native plan, with no result cursor |
| `time` | `mode` is `absolute` (the plan's bounds) or `lookback` with `lookback_seconds` of at least 60 |
| `comparison` | optional. `mode` is `absolute` (explicit `from`, `to`) or `preceding` (the equal period immediately before the current window) |
| `auto_refresh_seconds` | 0, 60, 90 or 120 |
| `display` | chart settings, see [Chart display](#chart-display) |
| `tag_ids` | set by the server, see below |

([`query_views.go`](../internal/flow/query_views.go), lines 216-310.) Relative bounds are fixed from one server clock at run time. A run takes no overrides and goes through the normal query or comparison service, with the current permissions rechecked ([`explorer_flow_views.go`](../internal/control/explorer_flow_views.go)).

Permissions: reading and running need `ai.query`, `flow.read` and any joined-field permission, including those inside saved filters. Create, update and delete also need `flow.views.write` ([`v1.go`](../internal/control/v1.go), lines 212-221). Only the creator may update or delete. The migration seeds `flow.views.write` to the system `admin` role of each active or suspended tenant ([`0134_flow_query_views.sql`](../migrations/0134_flow_query_views.sql), lines 48-55). A `tenant` view lets other readers run it, and the creator still owns it. Favorites and recent-open state are private to each reader. The preference body is `{"favorite":true}` or `false`, and a successful run records the reader's recent-open state.

A saved query that uses `tag.<key>` fields needs `tags.read`. The server writes each referenced tag's immutable definition ID into `tag_ids`, including tags reached through saved filters. A renamed, deleted or replaced tag, or a saved filter that adds another tag, makes the view stale, and a run refuses with a conflict. Create a refreshed view after you review the new definition.

List with `search`, `label`, `visibility`, `owner`, `sort` (`name`, `created_at`, `updated_at`) and `tab` (`all`, `favorites`, `recents`). Page with `after` and `limit` from 1 to 1,000 and follow `next` ([`explorer_flow_views.go`](../internal/control/explorer_flow_views.go), lines 161-168). A page stops at 8 MiB ([`query_views_store.go`](../internal/flow/query_views_store.go), line 22). A request body is limited to 2 MiB (`MaxPlanGrammarBytes`, [`query_plan.go`](../internal/flow/query_plan.go), line 32).

The CLI commands are `view-list`, `view-get`, `view-create`, `view-update`, `view-delete`, `view-favorite` and `view-run`. Mutations take JSON through `--body-file`. Delete takes `--query version=<text>`. Reusable filters have `filter-list`, `filter-get`, `filter-create`, `filter-update` and `filter-delete` ([`surfaces.go`](../internal/cli/surfaces.go), lines 384-407). Portability exports include saved configuration. Subject and full erasure delete the matching views and preferences and leave sibling tenants alone *(unverified here: read from the old page, not re-checked in the erasure code)*.

### Saved library capacity

`PROBECTL_FLOW_QUERY_LIBRARY_BYTES` bounds the stored configuration bytes for each tenant, separately for the saved-filter library, the saved-query library and the preference set. The same value reaches REST and MCP, including lightweight memory mode ([`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go), line 387; [`mcp_flow_sources.go`](../cmd/probectl-control/mcp_flow_sources.go), line 171). The key, its default and its range live in [Configuration](configuration.md#flow-collector-probectl-flow-agent). The value shows as `flow_query_library_bytes` in the startup log and as `flow_query_cost.library_bytes` in the redacted configuration view ([`config.go`](../internal/config/config.go), lines 2495 and 2558).

A full library refuses the whole mutation. It never evicts an entry or shortens an expression. The saved-query store takes its byte budget from the same key ([`query_views_pg.go`](../internal/flow/query_views_pg.go), lines 37-41).

### Chart display

`display` is part of a saved query and does not rerun it. Save the change to persist it, under the usual owner, version and audit checks. Hide, show and solo choices on groups stay temporary. The settings apply to bar and time views, and matrix and table views keep their own exact presentation.

| Setting | Values |
| --- | --- |
| `time_style` | `line` (default), `stacked_area`, `stacked_columns`, `percent_area`, `horizon` |
| `percent_basis` | `returned` (default: every returned group including Other) or `visible` |
| `horizon_scale` | `shared` (default, one amplitude for all lanes) or `lane` |
| `total_overlay` | draws `total_series` on time plots, or the whole-period `totals` on bar charts |
| `log_metrics` | the plotted `measure:calculation` keys drawn on a logarithmic axis |
| `sync_axes`, `one_chart_per_series` | booleans |
| `charts_per_row` | 1 to 4 (default 1) |
| `chart_height` | `short`, `medium` (default), `tall` |

([`query_views.go`](../internal/flow/query_views.go), lines 330-362.)

A stacked chart adds the displayed group observations. Distinct identities can overlap between groups, so a stack's height is not a deduplicated total, and the same holds for percentage shares. A total overlay is an independent source statistic and uses its own absolute figures. A zero or absent denominator has no defined percentage. A logarithmic axis omits non-positive coordinates, while the exact sample table and the keyboard readouts keep every original value. Old frozen results without interval or total-stream metadata need a fresh query. The web components are [`TimeSeries.tsx`](../web/src/components/TimeSeries.tsx) and [`horizonGeometry.ts`](../web/src/lib/horizonGeometry.ts).

The production-build Chromium gate runs a synthetic native flow matrix named `native_flow_checks`: bar, line and matrix, in both themes, at desktop and touch-mobile sizes. It checks rendering and accessibility. It does not check sender or store isolation, which the real-stack proofs cover.

## Context, links and evidence

A recipe link carries the recipe, source, dimensions, groupings, measures, visualization, row limit, absolute range in Coordinated Universal Time (UTC), exact filters and the previous window when comparison is on. It never carries tenant identity or credentials. Running a query pushes that view into browser history, and opening the link, or going Back to it, reruns the same read-only query under the tenant that is signed in. **Open evidence** carries the time and filter context to the source screen, and **Explain this view** uses the tenant-scoped AI evidence engine. A native flow link holds a saved `flow_view` ID and grants no access to another owner's private definition. Loading a saved view restores its configuration, and you choose **Run flow query** to execute.

**Current identity pivot** sits beside the exact result table. It offers up to 100 [IP](glossary.md#ip) literals from the authorized rows ([`entityObservedIPs.ts`](../web/src/routes/entityObservedIPs.ts), line 23). You choose one and an operator-owned routing context, and then `GET /v1/entities/resolve` runs under `entities.read`. The server checks `entities.read` and then the read permission of every returned evidence source, and the page shows `resolved`, `conflict` or `unresolved` ([`entityapi.go`](../internal/control/entityapi.go), lines 262-290; [`EntityCurrentPivot.tsx`](../web/src/routes/EntityCurrentPivot.tsx), lines 144-148). A tenant switch clears the selected IP, context and submitted lookup, and the resolution cache key includes the tenant ID, so the previous tenant's result is not reused ([`EntityCurrentPivot.tsx`](../web/src/routes/EntityCurrentPivot.tsx), lines 54-80; [`entities.ts`](../web/src/api/entities.ts), line 135). The original row, receipt and historical time are never relabelled. See [Canonical entity registry](entity-registry.md#canonical-entity-evidence).

## Saved flow field changes

A **field change** compares the ranked values of one saved grouped table across two completed windows. Save a grouped table with a moving lookback of 60, 120 or 300 seconds, or 604,800 seconds for seven-day comparisons. A 3,600-second view also offers the hourly history cadences. Open the saved revision and select **Compare fields**, or call `POST /v1/explorer/flow-views/{id}/field-comparison`. The software development kit (SDK) method is `CompareFlowViewFields`.

| Field | Rule |
| --- | --- |
| `version` | the exact saved revision, a decimal string |
| `mode` | `rank`, `amount`, `fanout` or `share` |
| `measure` | the primary `measure:calculation`, for example `bytes:total` |
| `cadence` | `previous_period`, `previous_week`, `complete_week` (two seven-day windows), `hourly_1w` or `hourly_4w` (hourly history) |
| `period_seconds` | 60, 120 or 300 for the first two cadences, 3,600 for hourly history, absent for `complete_week` |
| `top_keys` | 1 to 300, default 25 |
| `minimum_change` | a decimal floor in `rank`, `amount` and `fanout` mode |
| `minimum_rank_change`, `secondary_thresholds` | `rank` mode only, up to two secondary measure floors |
| `share_basis_points` | `share` mode only, 1 to 10,000 |

([`field_comparison.go`](../internal/flow/field_comparison.go), lines 15-170; [`field_flow_calendar.go`](../internal/anomaly/field_flow_calendar.go), lines 13-30.) Rank mode reports entries, departures and rank changes among up to 300 keys. Amount mode compares observed values. Share mode uses the whole population total and expresses its threshold in basis points (hundredths of a percent, so 10,000 is 100 percent). Fan-out mode compares destination counts: it needs a plan grouped by `src_addr` and the primary measure `unique_dst:total` ([`flow_field_comparison.go`](../internal/control/flow_field_comparison.go), line 85; [`field_movement.go`](../internal/anomaly/field_movement.go), line 177), and the floor is in whole destinations ([`field_comparison.go`](../internal/flow/field_comparison.go), lines 141-144). Each result carries both source clocks, the original measured values and source references. When measured groups fall outside the selected ranking, the receipt gives the last included and the first excluded amount. Tied cutoffs and incomplete source coverage return a refusal.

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

The reader needs the current view visibility and source permissions, checked before and after the telemetry read. [Alerting](alerting.md) can schedule the same comparison.

## Passive DDoS assessment

A **passive DDoS (distributed denial of service) assessment** compares the traffic toward or from one protected prefix in the latest completed UTC window with a reference window. It reads stored flow only. It is evidence for a person to review: it blocks nothing and sends nothing.

In the UI, open a saved flow query with a moving lookback of at least 60 seconds. In **DDoS assessment**, choose the protected prefix, the observed direction and the **Observation window**. REST is `POST /v1/explorer/flow-views/{id}/ddos-assessment`. The CLI is `probectl explorer ddos-assess ID --body-file assessment.json`. The SDK and the MCP tool `flow_view_ddos_assess` use the same saved revision and current source grants.

| Input | Rule |
| --- | --- |
| `version` | the exact saved revision |
| `prefix` | a canonical network, not an IPv4-mapped IPv6 address |
| `direction` | `ingress` or `egress` |
| `period_seconds` | 5, 10, 60, 120 or 300 |
| `reference_mode` | empty for the same clock in the previous week, `weekly_representative` for a representative week chosen from the previous four, or `fixed_limit` to compare with nothing: traffic above a floor counts, whatever last week was like. A fixed limit works from the first minute of flow data. It needs windows of 60, 120 or 300 seconds, takes no application and ignores `growth_basis_points` |
| `bytes_floor`, `packets_floor` | positive floors for one window |
| `growth_basis_points`, `vector_share_basis_points` | the minimum traffic increase and the minimum share of a qualifying vector |
| `min_observed_records`, `min_observed_addresses` | coverage floors, independent of the corrected byte and packet totals |
| `application` | optional: an exact ingress host, an HTTP service name and a positive port |
| `required_exporters` | up to eight distinct canonical IP addresses |

([`ddos_assessment.go`](../internal/flow/ddos_assessment.go), lines 17-31, 66-79 and 92-134; [`ddos.go`](../internal/anomaly/ddos.go), lines 38-46.) Five and ten seconds are short raw windows. Both windows need original flow coverage. The result shows exact corrected counters, the source resolution, both clocks and the observed addresses. A suspected [UDP](glossary.md#tcp-and-udp) reflection points to an observed source-service association, and the confidence describes the supporting measurements ([`ddos_vector_coverage.go`](../internal/anomaly/ddos_vector_coverage.go)). For the response side, see [DDoS response runbook](ddos-response-runbook.md).

## Subscriber usage

`POST /v1/explorer/flow-views/{id}/subscriber-usage` (CLI `explorer subscriber-usage`) reports exact observed usage by current subscriber prefix assignment. [Regional ISP usage](regional-isp-usage.md) owns the inputs, permissions and the report format.

## Metrics for Explorer itself

The control plane counts and times every native flow operation under `/metrics`. The operations are `plan`, `query`, `comparison`, `page`, `comparison_page`, `csv_prepare` and several estimate services ([`otel/flow_explorer.go`](../internal/otel/flow_explorer.go), lines 20-40). For each operation `<op>`, the names are:

| Metric | Type | Labels |
| --- | --- | --- |
| `probectl_flow_explorer_<op>_operations_total` | counter | `outcome`: `success`, `validation`, `budget`, `coverage`, `canceled`, `unavailable`, `authorization` |
| `probectl_flow_explorer_<op>_duration_seconds` | histogram | none |
| `probectl_flow_explorer_<op>_active` | gauge | none |

The labels carry no tenant and no query text ([`explorer_flow_metrics.go`](../internal/control/explorer_flow_metrics.go), lines 30-48). These metrics are registered at server start and are not a no-op ([`server.go`](../internal/control/server.go), line 605). `TestNativeFlowMetricsSharedServicesStayTenantFreeAndCountOnce` passes at this commit and checks the counter and histogram values after real calls ([`explorer_flow_metrics_test.go`](../internal/control/explorer_flow_metrics_test.go), lines 149-158). An operation name outside the fixed list returns a no-op closer, which only protects against a typo in code ([`explorer_flow_metrics.go`](../internal/control/explorer_flow_metrics.go), lines 50-54).

## Failure modes

| You see | Cause | What to do |
| --- | --- | --- |
| `422` `flow_query_budget_exceeded` | the query cost passed a `PROBECTL_FLOW_QUERY_*` budget | narrow the range, filters or grouping, or raise the key |
| `422` `flow_query_coverage_unavailable` | the stored data lacks the requested field or resolution for the range | pick a field or resolution the coverage list shows |
| `503` after several attempts | stored parts kept merging under the read, or the store is down | retry. Check `probectl_flow_plan_snapshot_retries_total` and the control plane log |
| `503` "this answer has more than one page" | the server keeps no pages: it has no object store or no encryption at rest | ask for fewer groups, or set `PROBECTL_OBJECTSTORE_DIR` |
| `503` "shared flow results are unavailable" | a result could not be kept or read back | the control plane log names the reason ("flow results could not be kept or read back") |
| `403` "selected flow metadata requires ..." | the plan uses a joined field the caller cannot read | request the named permission |
| `404 saved view not found` | the ID is missing or belongs to another owner or tenant | list the views you can see |
| a saved flow view refuses with a conflict | a tag it uses changed | create a refreshed view |

The `403` text comes from [`explorer_flow.go`](../internal/control/explorer_flow.go), line 54.
