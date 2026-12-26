# Recorded capacity agreements and carrier SLAs

> - **Kind:** Reference
> - **What it is:** The reference for a recorded capacity agreement: an immutable, versioned record of the commercial terms an operator holds for one network interface or one circuit, plus the optional carrier service-level agreement (SLA) terms kept in the same record, and the operations that read those terms.
> - **Why it exists:** Prices, commit levels and credit schedules live in contracts, not in telemetry. A record keeps those terms next to the traffic data, under its own permissions, so a bill check or a credit calculation can use them without anyone retyping them.
> - **Use it when:** You record, revise, read or delete agreement terms, delegate access to prices, or need to know what a stored agreement does and does not do.
> - **Read before:** [Flow](flow.md), for the traffic data a capacity check reads, and [Cost, SLO and chaos](features/cost-slo-and-chaos.md), the feature overview that links here.
> - **Read after:** [Flow routing and peering](flow-routing-and-peering.md), whose transfer estimate reads these prices, and [Dashboards and tenant report delivery](dashboard-reporting.md), for the signed carrier SLA claim report.

To see what a link costs this month, you do not need this page: [What your links cost](finops.md#what-your-links-cost) takes a price and an interface's name. A recorded agreement is for exact terms, their history and the evidence for a dispute.

## Recorded capacity agreements (preview)

### What a capacity agreement is

A **capacity agreement** is a [tenant](glossary.md#tenant)-owned record of operator-entered terms. One record names one target: either one canonical interface, or one **circuit**. A circuit is the set of interfaces that carry one tag value, chosen by an immutable tag ID and its complete value ([`CapacityTarget`](../internal/flow/capacity_agreements.go)).

The record holds terms. Saving it does not read counters, compute a bill, or grant any telemetry access. The definition type says so in its own comment: it "neither grants telemetry access nor infers pricing or a physical line-rate upper bound" ([`capacity_agreements.go`](../internal/flow/capacity_agreements.go) lines 40-41). Saving a record validates the terms, locks the tenant's audit stream, checks the revision-history budget, inserts a revision (a database trigger writes any SLA source references) and writes an audit record ([`capacity_agreements_pg.go`](../internal/flow/capacity_agreements_pg.go) lines 211-315 and 244-284; migration [`0191`](../migrations/0191_capacity_agreements.sql) trigger `capacity_agreement_reference`).

Two separate operations read the traffic data against a stored record: the [bill check](#bill-check-preview) and the [monthly SLA calculation](#monthly-carrier-sla-calculation-preview). Each one needs its own permissions, listed in the operations table below.

### What it stores

The `definition` object holds these fields ([`CapacityAgreementDefinition`](../internal/flow/capacity_agreements.go), checked by `NormalizeCapacityAgreement`, same file lines 102-180):

| Field | Rule |
| --- | --- |
| `name` | Required text. No leading or trailing space, no control characters. |
| `reference` | Optional text with the same character rule. The key is always present in stored JSON. |
| `valid_from` | RFC 3339 (Request for Comments 3339) date and time with up to nanosecond precision. Stored as exact nanoseconds in Coordinated Universal Time (UTC). |
| `target` | `kind: interface` with `context_id` and `interface_id` (both UUIDs, universally unique identifiers), or `kind: circuit` with `tag_id` (UUID) and a non-empty `tag_value`. Any other combination is refused. |
| `billing_day` | Integer from 1 to 31. |
| `timezone` | A time-zone name from the IANA (Internet Assigned Numbers Authority) database that Go can load. The name `Local` is refused. The binary embeds the zone database, so no network lookup occurs ([`capacity_calendar.go`](../internal/flow/capacity_calendar.go) line 13). |
| `direction` | One of `in`, `out`, `max_directional_percentiles`, `interval_max`, `interval_sum`. |
| `currency` | Required text. The code checks the character rule only, not an ISO (International Organization for Standardization) currency list. |
| `commit_bps` | Unsigned decimal string, in bits per second (bps). |
| `unit_bps` | Unsigned decimal string. Zero is refused. |
| `unit_price` | Signed decimal string. |
| `sla` | Optional carrier SLA terms. See [Carrier SLA terms](#carrier-sla-terms-preview). |

Numbers are decimal strings, never floating point, so the stored value is exactly what the operator typed. The commit is a commercial term. It is not a physical wrap bound and not a forecast threshold ([`capacity_bill_check.go`](../internal/flow/capacity_bill_check.go) lines 133-176 parse the strings as exact fractions).

Every response wraps the definition with `id`, `version`, `current_version`, `target_present`, `created_at`, `updated_at` and `recorded_at`. `target_present` is `false` after the target interface or tag is retired from inventory. The recorded terms stay readable ([`capacity_agreements_pg.go`](../internal/flow/capacity_agreements_pg.go) line 163; migration comment, [`0191_capacity_agreements.sql`](../migrations/0191_capacity_agreements.sql) lines 6-7).

### How tenant isolation is enforced

The tenant comes from the authenticated caller, never from the request body. The save request type has no tenant field, and the handler reads the principal from the request context ([`capacity_agreements.go`](../internal/control/capacity_agreements.go) line 82 in the control package).

Isolation sits in the storage layer, not only in the handler:

- All three tables (`flow_capacity_agreements`, `flow_capacity_agreement_revisions`, `flow_capacity_agreement_refs`) carry a non-null `tenant_id`, and each has an [RLS](glossary.md#rls) policy named `tenant_isolation` that compares `tenant_id` with the session's tenant setting. The policy is forced for the table owner too ([`0191_capacity_agreements.sql`](../migrations/0191_capacity_agreements.sql) lines 93-109). See [Tenant isolation models](isolation.md).
- The store query repeats an explicit `a.tenant_id=$1` predicate ([`capacity_agreements_pg.go`](../internal/flow/capacity_agreements_pg.go) lines 125-137).
- The foreign keys include `tenant_id`, so a record cannot point at another tenant's interface or tag ([`0191_capacity_agreements.sql`](../migrations/0191_capacity_agreements.sql) lines 44-47).
- A foreign or unknown ID returns the same not-found result. The integration test saves the same agreement UUID under two tenants and proves each tenant reads only its own terms and cannot find the other's ([`capacity_agreements_pg_integration_test.go`](../internal/flow/capacity_agreements_pg_integration_test.go) lines 100-142).

### How versioning works

A record is a header plus an append-only list of revisions.

1. `POST` creates the header at `version` 1 and inserts revision 1. A create body that sets `version` is a conflict (409), not a validation error ([`capacity_agreements_pg.go`](../internal/flow/capacity_agreements_pg.go) lines 234-235).
2. `PUT /{id}` carries the `version` you last read, in the request body, together with a complete new `definition`. The store locks the header row and compares. A match increments the header version and inserts the next revision. A mismatch returns a conflict and writes nothing ([`capacity_agreements_pg.go`](../internal/flow/capacity_agreements_pg.go) lines 247-304).
3. Old revisions are never rewritten. The application database role has `SELECT`, `INSERT` and `DELETE` on the revisions table and no `UPDATE` ([`0191_capacity_agreements.sql`](../migrations/0191_capacity_agreements.sql) lines 106 and 109), and the integration test confirms an `UPDATE` of a revision fails (lines 243-247 of the test).
4. `version` is a canonical positive decimal string such as `2`. A value like `02` or `0` is a conflict ([`capacity_agreements_pg.go`](../internal/flow/capacity_agreements_pg.go) lines 103-109).

`DELETE /{id}?version=N` removes the whole agreement, with every revision, and only when `N` is the exact current head. There is no route that deletes one revision. The revisions are removed by a cascading foreign key. The web screen warns "Delete this agreement and all recorded terms" and asks for confirmation ([`CapacityAgreementsPage.tsx`](../web/src/routes/CapacityAgreementsPage.tsx) lines 392-398). The integration test deletes at version 2 and then proves revision 1 is gone (lines 276-281 of the test). A stale `N` returns a conflict ([`capacity_agreements_pg.go`](../internal/flow/capacity_agreements_pg.go) lines 338-342).

To read a record:

| Query | Result |
| --- | --- |
| `GET /{id}` | The head revision. |
| `GET /{id}?version=1` | That recorded revision. |
| `GET /{id}?at=2026-11-30T23:59:59.999999999Z` | The revision in force at that instant: the one with the latest `valid_from` at or before `at`, with the higher version winning a tie. |

Sending both `version` and `at` is a validation error ([`capacity_agreements.go`](../internal/control/capacity_agreements.go) lines 190-195). The head can differ from the revision in force now, for example when a new revision has a future `valid_from`. The integration test pins the boundaries at nanosecond precision (lines 226-238 of the test).

### Permissions

| Permission | Allows | Default holder |
| --- | --- | --- |
| `flow.agreements.read` | List, get, list revisions, bill check, SLA calculation, SLA claim draft. | Administrator system role |
| `flow.agreements.write` | Create, update and delete. A write also needs `flow.agreements.read`. | Administrator system role |

Evidence: the route table ([`v1.go`](../internal/control/v1.go) lines 438-446), the permission keys ([`auth.go`](../internal/control/auth.go) lines 61-62), and the check that adds the read permission to every write ([`capacity_agreements.go`](../internal/control/capacity_agreements.go) lines 39-44). Migration [`0192`](../migrations/0192_capacity_agreement_permissions.sql) creates the two keys, grants them to the administrator system role and removes them from the system `viewer` and `editor` roles.

These permissions are independent of `flow.read`. The code comment reads: a terms reader cannot query counters, and a telemetry reader cannot see prices ([`capacity_agreements.go`](../internal/control/capacity_agreements.go) lines 25-26). Custom roles can be given either permission. See [SCIM and ABAC](scim-abac.md) for delegation.

Before any read or write, the handler checks, in this order ([`capacity_agreements.go`](../internal/control/capacity_agreements.go) lines 80-108):

1. The server's multi-factor authentication ([MFA](glossary.md#mfa)) requirement is met, when the deployment requires it (line 90).
2. The tenant is `active` (lines 52-58).
3. The caller is a user of the current tenant. A credential with no user is refused (line 28).
4. The caller's current permissions, read inside the same tenant snapshot as the terms (lines 31-47).
5. Tenant query fairness admission (line 102).

The list, get and save handlers repeat the permission check after the store call and before they write the response (lines 176, 203 and 228). The delete handler has no such repeat check (lines 239-250).

### REST API

The REST (Representational State Transfer) routes below are part of the [control plane](glossary.md#control-plane)'s [API](glossary.md#api). All six agreement routes are `preview` in the OpenAPI document (the machine-readable description of the [HTTP](glossary.md#http) API) ([`openapi.json`](../internal/control/openapi.json), `x-probectl-lifecycle` stage `preview`).

| Method and path | Operation | Success |
| --- | --- | --- |
| `GET /v1/flows/capacity/agreements` | `listCapacityAgreements` | 200 |
| `POST /v1/flows/capacity/agreements` | `createCapacityAgreement` | 201 |
| `GET /v1/flows/capacity/agreements/{id}` | `getCapacityAgreement` | 200 |
| `PUT /v1/flows/capacity/agreements/{id}` | `updateCapacityAgreement` | 200 |
| `DELETE /v1/flows/capacity/agreements/{id}?version=N` | `deleteCapacityAgreement` | 204, no body |
| `GET /v1/flows/capacity/agreements/{id}/revisions` | `listCapacityAgreementRevisions` | 200 |

A save body is `{"version": "...", "definition": {...}}`. A create body has no `version`; one that sets it returns 409. A body that carries `id` is refused, because the identity belongs in the path ([`capacity_agreements.go`](../internal/control/capacity_agreements.go) lines 220-223).

**Paging.** The collection and the revisions route take `after` and `limit` and return `items`, `next`, `has_more` and `as_of`. The collection lists each agreement's head, ordered by agreement ID, and `after` is an agreement ID. The revisions route lists newest first, and `after` is a version number. `next` is set only when `has_more` is true. The default `limit` is 100. Total stored history is capped: a save past the byte total set by `PROBECTL_FLOW_QUERY_LIBRARY_BYTES` is refused (`capacity_agreements_pg.go` line 282; `control/capacity_agreements.go` line 114). There is no fixed page-size ceiling: the largest page comes from the memory and work budgets (`pg_list.go` line 43; the integration test asks for `limit=1001` and gets a complete page, lines 137-138). A `limit` that is not a positive canonical integer is a validation error. A limit the memory and work budgets cannot admit is refused whole, with no partial page ([`capacity_agreements_pg_list.go`](../internal/flow/capacity_agreements_pg_list.go) lines 40-47 and 63-138; the integration test, lines 270-277).

**Errors.** The [control plane](glossary.md#control-plane) maps the domain errors like this ([`capacity_agreements.go`](../internal/control/capacity_agreements.go) lines 124-146; [`errors.go`](../internal/control/errors.go) lines 36-62):

| Status | Cause |
| --- | --- |
| 400 | The body fails the strict JSON decode (`decodeJSONLimit`, `v1.go` lines 985-998). |
| 415 | The `Content-Type` is a form type. OpenAPI does not list 415 for these routes. |
| 401 | No valid credential. OpenAPI declares 401 on all six routes. |
| 403 | No current tenant user, inactive tenant, MFA unmet, or a missing permission. |
| 404 | Unknown or foreign ID, or a target that is not in this tenant's inventory. |
| 409 | The `version` is not the exact head, or is not a canonical decimal. |
| 413 | The body exceeds the size cap, or the definition, a page or the tenant's revision history exceeds resource admission. |
| 422 | An incomplete or invalid definition, a bad `limit`, or both `version` and `at`. |
| 429 | Tenant query concurrency or budget limit reached. |
| 503 | Storage or admission is unavailable. |

The error message never carries database detail. The unit test feeds backend errors holding "private" strings and checks none escape (`TestCapacityAgreementStorageErrorsWithholdBackendDetails`).

**Limits and audit.** `PROBECTL_FLOW_QUERY_LIBRARY_BYTES` caps each tenant's stored agreement revisions, and `PROBECTL_FLOW_QUERY_MAX_MEMORY_BYTES` and `PROBECTL_FLOW_QUERY_MAX_READ_BYTES` bound one operation. Names, defaults and tuning are in [Configuration](configuration.md#flow-collector-probectl-flow-agent). Each save and delete writes a tenant audit record, `flow.capacity.agreement.save` or `flow.capacity.agreement.delete`, in the same transaction. A save record holds the new version and a hash of the definition, not the definition ([`capacity_agreements_pg.go`](../internal/flow/capacity_agreements_pg.go) lines 305 and 347). A save with no audit recorder does not commit (the integration test, lines 172-175).

### Command line

The command-line interface (CLI) is `probectl capacity-agreements`. This is its real output at this commit, from `go run ./cmd/probectl capacity-agreements`:

```text
capacity-agreements — tenant financial terms and immutable capacity agreement revisions

Subcommands:
  check <id>         POST /v1/flows/capacity/agreements/{id}/check
  create             POST /v1/flows/capacity/agreements
  delete <id>        DELETE /v1/flows/capacity/agreements/{id}
  get <id>           GET /v1/flows/capacity/agreements/{id}
  list               GET /v1/flows/capacity/agreements
  revisions <id>     GET /v1/flows/capacity/agreements/{id}/revisions
  sla <id>           POST /v1/flows/capacity/agreements/{id}/sla
  update <id>        PUT /v1/flows/capacity/agreements/{id}

Flags: --query k=v (repeatable), --body JSON, global --json
```

`create` and `update` also take `--body-file`, a file with mode 0600, or `-` for standard input ([`generic.go`](../internal/cli/generic.go) lines 53-55 and 228). The command table is in [`surfaces.go`](../internal/cli/surfaces.go) lines 90-98.

### Running example

One agreement follows the page: a wide-area contract on one interface. The values come from the unit-test fixture `capacityAgreementFixture` ([`capacity_agreements_test.go`](../internal/flow/capacity_agreements_test.go) lines 23-25), so the same body passes the same validation the server runs. Save it as `terms.json`, a JSON (JavaScript Object Notation) file:

```json
{
  "definition": {
    "name": "WAN contract",
    "reference": "operator-recorded terms",
    "valid_from": "2026-11-01T05:45:00.123456789+05:45",
    "target": {
      "kind": "interface",
      "context_id": "22222222-2222-4222-8222-222222222222",
      "interface_id": "33333333-3333-4333-8333-333333333333"
    },
    "billing_day": 31,
    "timezone": "Asia/Kathmandu",
    "direction": "max_directional_percentiles",
    "currency": "USD",
    "commit_bps": "1000000000",
    "unit_bps": "1000000",
    "unit_price": "1.250000000000000001"
  }
}
```

The two IDs are placeholders. A real call needs the IDs of an interface and its context from your inventory, or the server answers 404.

```sh
probectl --json capacity-agreements create --body-file terms.json
probectl --json capacity-agreements list --query limit=1001
probectl --json capacity-agreements get AGREEMENT_ID --query version=1
probectl --json capacity-agreements update AGREEMENT_ID --body-file revised-terms.json
probectl --json capacity-agreements revisions AGREEMENT_ID --query limit=100
probectl capacity-agreements delete AGREEMENT_ID --query version=2
```

`revised-terms.json` is the same body plus `"version": "1"` at the top level. This page shows no server response because the repository has no recorded one for these commands. The validation and the nanosecond date handling the example relies on are proved by these tests, run at this commit:

```text
$ go test -count=1 -v -run "TestCapacityAgreement" ./internal/flow/
=== RUN   TestCapacityAgreementRejectsIncompleteTermsAndContradictoryTargets
--- PASS: TestCapacityAgreementRejectsIncompleteTermsAndContradictoryTargets (0.00s)
=== RUN   TestCapacityAgreementStorageErrorsWithholdBackendDetails
--- PASS: TestCapacityAgreementStorageErrorsWithholdBackendDetails (0.00s)
=== RUN   TestCapacityAgreementEffectiveDatesKeepFullCalendarNanoseconds
--- PASS: TestCapacityAgreementEffectiveDatesKeepFullCalendarNanoseconds (0.00s)
=== RUN   TestCapacityAgreementDefinitionKeepsFullTargetsTermsPrecisionAndTenantBoundary
--- PASS: TestCapacityAgreementDefinitionKeepsFullTargetsTermsPrecisionAndTenantBoundary (0.00s)
=== RUN   TestCapacityAgreementRetainsCarrierSLATermsWithoutChangingLegacyDefinitions
--- PASS: TestCapacityAgreementRetainsCarrierSLATermsWithoutChangingLegacyDefinitions (0.00s)
PASS
ok  	github.com/ctlplne/probectl/internal/flow	0.466s
```

Per the fixture test, the `+05:45` date is stored as `2026-11-01T00:00:00.123456789Z`.

### Model Context Protocol tools

The [MCP](glossary.md#mcp) (Model Context Protocol) server exposes `capacity_agreements_list`, `capacity_agreement_get`, `capacity_agreement_revisions`, `capacity_agreement_create`, `capacity_agreement_update` and `capacity_agreement_delete`. The tool catalog, with permissions, is in [MCP](mcp.md#capacity-peering-and-routing-transfer). This page does not restate it, nor the consent and redaction rules that apply to MCP answers; see [MCP](mcp.md).

The tools call the same operation boundary as REST, not an [HTTP](glossary.md#http) round trip and not an unchecked store, so the same user, tenant status, fairness, deadline and tenant-isolated snapshot checks apply ([`mcp_capacity_agreements.go`](../internal/control/mcp_capacity_agreements.go) lines 63-65). The tool input has no tenant field. A create with an `id` or `version`, and an update without an `id`, are validation errors (line 102). A delete returns `{"deleted":true}` (line 119).

### Web screen

The **Capacity planning** page at `/capacity` ([`AppRoutes.tsx`](../web/src/routes/AppRoutes.tsx) line 190) shows the **Recorded terms** card only to a user with `flow.agreements.read`. Without it the page says financial read permission is required. Delete shows only with `flow.agreements.write` ([`CapacityAgreementsPage.tsx`](../web/src/routes/CapacityAgreementsPage.tsx) lines 76-95 and 387-389). The card lists terms by page, opens a revision by number or by effective instant, lists revisions, and appends revised terms. The component is keyed by tenant, user and permission set, and clears every loaded term when that identity changes (lines 58-63 and 140-148). Loaded terms also clear on a 401 or 403 response (line 163). A code comment states that no shared query cache or browser storage retains prices (lines 103-105).

### Status and limits

This feature is **preview**:

- The REST routes carry `x-probectl-lifecycle` stage `preview` in OpenAPI.
- The product contract lists it under feature F17 (Flow analytics, status `delivered`) and says capacity measurement and carrier SLA terms are preview ([`product-contract.json`](contract/product-contract.json), feature F17 `evidence`).
- The web surface record says the screens are "implemented in preview" and that complete current-source service, browser and accessibility proofs plus original [SNMP](glossary.md#snmp), lifecycle and exact-main acceptance remain required ([`surfaces.ts`](../web/src/surfaces.ts) lines 486-511). Its own note reads: "implementation is not completed qualification." A test with modeled counter history is not proof against a real [SNMP](glossary.md#snmp) device. See [Limitations](limitations.md#built-not-yet-served-edges) for the standing list of built-but-not-yet-served edges.

No edition gate exists for these operations: none is a feature in `tierFeatures` ([`license.go`](../internal/license/license.go) lines 108-123), and the route table names only permissions ([`v1.go`](../internal/control/v1.go) lines 438-446).

What a recorded agreement does not do:

- It grants no telemetry access, and no telemetry permission grants access to it (definition comments and `authorizeCapacityAgreement`).
- It does not read counters or compute a bill when you save it. Only the separate check, forecast and SLA operations below read traffic data.
- It does not supply a physical line rate. The bill check needs the caller to pass `physical_bounds` ([`capacity_bill_request.go`](../internal/flow/capacity_bill_request.go) lines 14-24).
- It cannot be edited in place. A change appends a revision.
- It has no per-revision delete. Deleting removes the whole agreement.
- It does not validate the currency code against a list, and `reference` follows the same character rule as `name` (no leading or trailing space, no control characters; `capacity_agreements.go` lines 95-96).

## Operations that read a stored agreement

All of these are `POST` operations that change nothing in the agreement table.

| Operation | Route | Permissions | CLI | MCP tool |
| --- | --- | --- | --- | --- |
| Bill check | `/v1/flows/capacity/agreements/{id}/check` | `flow.agreements.read`, plus `entities.read` and `metrics.read`; a circuit also needs `tags.read` | `capacity-agreements check` | `capacity_agreement_bill_check` |
| Forecast | `/v1/flows/capacity/forecast` | `flow.read`, plus `entities.read` and `metrics.read`; a circuit also needs `tags.read` | `capacity forecast` | `capacity_forecast` |
| Monthly SLA | `/v1/flows/capacity/agreements/{id}/sla` | `flow.agreements.read`, plus `metrics.read`, `entities.read` and `test.read`; a circuit also needs `tags.read` | `capacity-agreements sla` | `capacity_agreement_sla` |
| SLA claim draft | `/v1/flows/capacity/sla-claims` | `flow.agreements.read`, plus the same source permissions per selection; a circuit also needs `tags.read` | `capacity sla-claim` | `capacity_sla_claim` |

Evidence: routes ([`v1.go`](../internal/control/v1.go) lines 437-446); source permissions ([`capacity_bill_plan.go`](../internal/control/capacity_bill_plan.go) lines 163 and 214, [`client_report_capture.go`](../internal/control/client_report_capture.go) line 291, [`carrier_sla_service.go`](../internal/control/carrier_sla_service.go) lines 113-135, [`carrier_sla_claim_authority.go`](../internal/control/carrier_sla_claim_authority.go) line 49); CLI names ([`surfaces.go`](../internal/cli/surfaces.go) lines 88-100); MCP names ([`mcp.md`](mcp.md#capacity-peering-and-routing-transfer)). A caller holding `flow.agreements.read` alone cannot run a bill check: the source permissions are checked separately and a missing one fails the request.

### Bill check (preview)

`POST /v1/flows/capacity/agreements/{id}/check` prices one complete billing month of a stored revision against measured traffic.

The body has `version` (the exact recorded revision), `at` (an RFC 3339 instant inside the month), `maximum_poll_gap` (a positive duration such as `5m`), `physical_bounds` (one `context_id`, `interface_id` and positive `max_bps` per current member) and an optional signed decimal `invoiced` ([`capacity_bill_request.go`](../internal/flow/capacity_bill_request.go) lines 13-25).

Inside, the service checks current authority, reads retained octet counter history, checks authority again, measures each member, computes the 95th percentile (p95), computes the bill, checks authority a third time, and only then returns ([`capacity_bill_service.go`](../internal/control/capacity_bill_service.go) lines 31-122). The counters are the device interface octet counters `probectl.device.if.in.octets` and `probectl.device.if.out.octets` (`capacity_bill_service.go`, `capacityBillObservation`). The result carries `membership_basis` set to `current_member_set_applied_to_complete_period`, so the current members apply to the whole month and history of tag membership is not rebuilt. Each member shows `observed_not_before`. `source_valid_until` is the earliest source validity time. The check writes no result.

Four more rules apply. The selected terms must cover the whole billing period: a mid-period terms change is refused (`capacity_bill_plan.go` lines 145-148). `physical_bounds` must cover the complete current member set, and a missing bound is a validation error (lines 178-188). If the terms, membership or source set change between the authority checks, the request fails with a retry message (`capacity_bill_plan.go` line 119). `observed_not_before` is the latest of the interface creation time and the source and agent assignment times (`capacity_bill_service.go` lines 113-120). Polls that start before the source or agent assignment time are rejected (`capacity_counter_source.go` lines 196-204).

The user interface (UI) is the bill check on `/capacity` ([`CapacityBillCheck.tsx`](../web/src/routes/CapacityBillCheck.tsx)). It clears the result when any input changes and when `source_valid_until` passes (lines 45-63 and 101-127).

### Forecast (preview)

`POST /v1/flows/capacity/forecast` trains on measured counters and needs no financial permission. The body has `target`, `from`, `to`, `until`, `direction`, `capacity_bps`, `maximum_poll_gap`, `physical_bounds` and an optional `group` ([`capacity_forecast_request.go`](../internal/flow/capacity_forecast_request.go) lines 17-26; the service branches on it at `capacity_forecast_service.go` line 92). The model is `weighted_linear_weekly_5m_v1` and its interval method is `in_sample_residual_envelope`, which is an in-sample residual envelope and not a calibrated confidence level ([`capacity_forecast.go`](../internal/flow/capacity_forecast.go) line 64). The threshold (`capacity_bps`), the physical bounds and any recorded commit are independent inputs. Missing training coverage (`training_coverage_incomplete`) or too few weekly repetitions (`weekly_repetitions_missing`) withholds the forecast; a threshold not reached in the horizon returns the reason `threshold_not_reached_in_horizon` and no date (`capacity_forecast.go` lines 104-136). `max_directional_percentiles` produces separate `in` and `out` forecasts, and `interval_max` and `interval_sum` each forecast their own series (`capacity_measured_forecast.go` lines 84-131). Work units equal memory bytes multiplied by 32 (`CapacityForecastWorkUnits`, `capacity_forecast_request.go` lines 62-73; used at `capacity_forecast_service.go` lines 77-81). The code comment says the function "scales the existing finite query memory profile into exact-arithmetic work units" and that "a two-week weekly fit needs more work than its retained grids". The memory key is `PROBECTL_FLOW_QUERY_MAX_MEMORY_BYTES` in [Configuration](configuration.md#flow-collector-probectl-flow-agent). The UI is `CapacityForecastCheck.tsx`, shown with `flow.read`.

### How the counter model works

The bill check and the forecast share one measurement model, named `poll_start_counter_poll_mean_overlap` ([`capacity_counter_source.go`](../internal/flow/capacity_counter_source.go) line 239; [`capacity_counter_grid.go`](../internal/flow/capacity_counter_grid.go) line 18).

- **Grid.** Time is cut into five-minute slots (`capacity_counter_grid.go` lines 103 and 134). The clock of each rate is the poll start.
- **Poll bounds.** [SNMP](glossary.md#snmp) does not attest when each object was read. The code keeps the poll start and end and checks uptime against the whole interval (`capacity_counter_source.go` lines 130-132).
- **Uptime and discontinuity.** Both must be present and consistent between two polls. Otherwise the interval is unknown, with reason `uptime_or_discontinuity_unavailable`, `uptime_wrap_or_restart_ambiguous`, `uptime_elapsed_inconsistent`, `counter_discontinuity_changed`, `counter_poll_windows_overlap`, `uptime_interval_unrepresentable` or `uptime_restart_ambiguous` (lines 207-232).
- **Wraps.** The interval is accepted only if exactly one interpretation fits under a separately recorded physical upper bound, even for a rising counter, because whole wraps can hide; otherwise the reason is `ambiguous_counter_wraps` (`capacity_counter.go` lines 43-46 and 129). No commit and no advertised link speed fills that role. Without a bound the reason is `physical_capacity_unavailable`; a delta above the bound is `counter_exceeds_physical_capacity` (`capacity_counter.go` lines 44 and 111-127; `capacity_bill_request.go` lines 10-12).
- **Ownership.** Interface ownership and source assignments are checked before history is read and again before the result is returned (`capacity_bill_service.go` lines 55-103; snapshots at lines 57, 80 and 103).
- **Circuit membership.** A circuit uses the existing effective-tag resolver over every canonical interface context in the tenant. It may span contexts and needs no flow exporter. An unreadable context never silently shortens the circuit, and the result is the current set, not history ([`tag_capacity_circuit.go`](../internal/store/tag_capacity_circuit.go) lines 25-38).

### Carrier SLA terms (preview)

An agreement can hold optional `sla` terms in the same immutable revision: `carrier`, `circuit_id`, `site`, `currency`, `monthly_charge`, `aggregation`, `credit_cap_ratio`, a list of `rules`, and optional `sources` ([`CarrierSLATerms`](../internal/flow/carrier_sla.go) lines 47-57). Each rule has an `id`, a `metric`, a `basis`, `good_when`, a `threshold` and `credit_bands`. A band has `from_inclusive`, an optional `to_exclusive` and a `credit_ratio` (lines 25-38), so a range includes its lower bound and excludes its upper bound. Agreements saved without `sla` stay valid (`TestCapacityAgreementRetainsCarrierSLATermsWithoutChangingLegacyDefinitions`).

A `source` links an agent ID and a test ID. Storage resolves the context and device under the current tenant and keeps the link in a tenant-scoped table, so another tenant cannot satisfy a selector ([`capacity_agreements_pg.go`](../internal/flow/capacity_agreements_pg.go) lines 353-374 and migration [`0218_carrier_sla_sources.sql`](../migrations/0218_carrier_sla_sources.sql)). Retiring a source removes the live reference and keeps the recorded terms (`0218_carrier_sla_sources.sql` lines 6-8). Replacing an assignment cannot revive an old link: the trusted-link query joins on the recorded `source_assigned_at` (`capacity_agreements_pg.go` line 371). A recorded link is a requirement, not a grant: each calculation checks the caller's current authority again.

The **Add carrier SLA terms** button in the screen opens the editor ([`CapacitySLATerms.tsx`](../web/src/routes/CapacitySLATerms.tsx) line 78).

### Monthly carrier SLA calculation (preview)

`POST /v1/flows/capacity/agreements/{id}/sla` takes an exact recorded `version` and an RFC 3339 `at` inside the billing month, reads the original probe results of the explicitly linked tests, and computes the credit the recorded rules imply. Supported bases are `original_execution_ratio`, `original_packet_ratio`, `original_rtt_mean`, `original_rtt_p95` and `original_failure_interval` ([`carrier_sla_measure.go`](../internal/control/carrier_sla_measure.go) lines 217-238). The selected terms must cover the whole billing period (`carrier_sla_service.go` lines 109-111). Each source reports its full counts (originals, successful, failed, unknown, transmitted, lost, RTT samples) and a [SHA-256](glossary.md#sha-256) digest of the original records (`carrier_sla_measure.go` lines 183-189). The bases are: `original_execution_ratio`, successful over all executions; `original_packet_ratio`, lost over transmitted packets; `original_rtt_mean`; `original_rtt_p95`, the nearest-rank value at `rank = n - n/20` over original nanosecond RTTs (line 235); and `original_failure_interval`, the longest failure interval. If the population exceeds resource admission the route returns an error, not a shortened population (`carrier_sla_api.go` lines 66-74). The UI is **Monthly carrier SLA** ([`CapacitySLACheck.tsx`](../web/src/routes/CapacitySLACheck.tsx) line 60).

For a signed evidence package as a CSV (comma-separated values) or PDF (portable document format) file, see the [signed carrier SLA claim report](dashboard-reporting.md#signed-carrier-sla-claim-reports-preview).

### Carrier claim draft (preview)

`POST /v1/flows/capacity/sla-claims` takes `selections`, each with `agreement_id`, `version` and `at`. It groups the results by carrier, currency and billing period. A group has `complete`, `known_credit_lower_bound` and an optional `exact_credit` ([`carrier_sla_claim.go`](../internal/flow/carrier_sla_claim.go) lines 28-36). The draft carries the contract version `probectl-carrier-sla-draft/v1`, `source_valid_until`, `human_review_required` and `submission_state`, which is `not_submitted` (lines 42-44 and 73). A repeated agreement, version and period is refused (lines 85-92). The group key is carrier, currency, time zone, billing window and billing day (lines 47-51 and 93). Credits add as exact rational numbers with no currency conversion (lines 108-113). An unknown circuit withholds the group's `exact_credit` but keeps `known_credit_lower_bound` and every circuit (lines 117-132). The UI is **Carrier claim draft**, with **Save signed claim report** for the signed package ([`CapacitySLAClaim.tsx`](../web/src/routes/CapacitySLAClaim.tsx) lines 70 and 186).
