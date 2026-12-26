# Dashboards and tenant report delivery

> - **Kind:** Reference
> - **What it is:** The one page for the native `/dashboards` screen, the custom dashboards you build from panels, and reporting: how a saved dashboard becomes an immutable PDF or CSV report, how reports are scheduled, stored, listed, downloaded and emailed, and the monthly client pack and signed carrier claim report built on that path.
> - **Why it exists:** A client report is only worth sending if the reader can trust it. This page shows what a report contains, which permissions it needs every time it is made or read, where its bytes live, and the one way a report can leave the network.
> - **Use it when:** You save a dashboard, generate or schedule a report, wire the report [API](glossary.md#api), command-line interface (CLI), [MCP](glossary.md#mcp) or software development kit (SDK) into automation, or size the limits for a large report.
> - **Read before:** [Explorer](explorer.md), because a saved flow query is the data source a report pins, and the [glossary](glossary.md) for any term you do not know.
> - **Read after:** [Incident evidence](incident-evidence.md), for the signed package format and the offline verify command, and [Configuration](configuration.md), for every report key and its default.

Reporting is a preview feature while its complete source, release and surface
acceptance is being qualified (the product contract says so in
[`product-contract.json`](contract/product-contract.json)). The sections marked
"(preview)" below are preview as well.

## How reporting works

Think of three objects.

1. A **dashboard** is a saved recipe. It names the data to report on and
   records how to describe it (provenance, redaction state, coverage notes).
   It holds no report bytes.
2. A **report artifact** is one frozen result of a recipe: a PDF (Portable Document Format) or CSV (comma-separated values) file,
   stored in the database with its [SHA-256](glossary.md#sha-256) digest. It never changes after it is
   published.
3. A **schedule** asks the [control plane](glossary.md#control-plane) to make an artifact on a cadence and
   to deliver it to a **destination**.

Every object belongs to one [tenant](glossary.md#tenant). The path from recipe
to reader is the same for a person at the screen, the CLI, the SDK, a native
[MCP](glossary.md#mcp) tool and the scheduler:

| Step | What happens inside | Where |
| --- | --- | --- |
| 1. Save | The server validates the recipe (name, preset, bounds, sources) and stores it with the caller's tenant and owner. | [`dashboardreporting.go`](../internal/control/dashboardreporting.go) |
| 2. Generate | The server re-reads every pinned source with the caller's current permissions, renders the file, and checks the cost against the report budget. | [`dashboard_report_generate.go`](../internal/control/dashboard_report_generate.go) |
| 3. Publish | One short database transaction rechecks the recipe and the permissions, then writes the metadata, the 64 KiB body chunks and an audit event together. | [`report_artifact_body.go`](../internal/store/report_artifact_body.go) |
| 4. Deliver | The artifact lands in the tenant report inbox. A schedule may also queue it for email. | [`report_email_delivery.go`](../internal/control/report_email_delivery.go) |
| 5. Read | A download rechecks the permissions, verifies every chunk against the stored digest, and only then sends bytes. | [`dashboard_report_download.go`](../internal/control/dashboard_report_download.go) |

A failure at any step publishes nothing. There is no partial report
([`reportGenerationError`](../internal/control/dashboard_report_generate.go)
maps a budget miss to `429` and a lifecycle race to `409`).

## Dashboards and the time controller

The `/dashboards` screen has two presets, **Operator** and **Executive**
([`DashboardsPage.tsx`](../web/src/routes/DashboardsPage.tsx)). Operator shows
detailed plane evidence. Executive shows summary and risk panels
([`messages.ts`](../web/src/i18n/messages.ts) lines 791-792) and hides five
operator cards: Active tests, the [BGP](glossary.md#bgp) card, Flow contributors, Device
inventory and [eBPF](glossary.md#ebpf) / [L7](glossary.md#l4-and-l7) (`DashboardsPage.tsx` lines 626-681).

The time controller offers `15m`, `1h`, `6h` and `24h`, held in one `range`
query parameter ([`dashboardTimeScope.ts`](../web/src/routes/dashboardTimeScope.ts)).

- A missing, repeated, unknown or oversized `range` becomes `1h`.
- The page removes any `tenant` or `tenant_id` parameter. The server session
  decides the tenant.
- The controller reads and writes only the URL. It stores nothing in the
  browser. Because the scope lives only in the URL, reload, Back, Forward and
  a copied same-tenant link reproduce it
  ([`dashboards.test.tsx`](../web/src/test/dashboards.test.tsx) lines 226-240;
  `dashboardTimeScope.ts` lines 66-76).
- Flow top talkers, flow capacity, flow anomalies and synthetic result
  history use the selected duration. Other panels keep their own clocks
  ([`DashboardsPage.tsx`](../web/src/routes/DashboardsPage.tsx) lines 134-136 and 195).

The screen shows the tenant name and ID, the selected interval, and a
"Coverage, provenance, and redaction details" panel. **Save** stores exactly
what the screen shows: the absolute interval, the exact metric strings and the
disclosure notes (lines 271-295 of the same file).

## Is all well?

**Get started** and **Dashboards** begin with a verdict as soon as something is measured:

| Verdict | When |
| --- | --- |
| **All is well** | Every test that is switched on gives results and none is in trouble, no [incident](glossary.md#incident) is open and no [alert](glossary.md#alert) fires. |
| **Something is not as it should be** | The worst is a warning: a test works poorly or gives no new results, or an incident or alert of severity warning. |
| **Something is wrong** | A test fails, or an incident or an alert is critical. |
| **Nobody can tell right now** | Nothing wrong is known, but the tests, the incidents or the alerts cannot be read, or nobody judges the alert rules. |

Each thing is told once, the worst first: an alert about a test or an incident that is on the list adds nothing to it. An incident in which everything works again does not count. The verdict needs `test.read`, `incident.read` and `alert.read`. Whoever lacks one of them sees no verdict, because half of the truth would be a wrong one ([`judge.ts`](../web/src/now/judge.ts)).

## Custom dashboards

A custom dashboard is a board you build yourself: you choose each panel, its
size and order, and one rolling window for the whole board. It is the screen to
leave up on a NOC wall. It stores only your choice of panels, never a copy of the
data.

**Build one.** On **Dashboards**, open **Build a dashboard** (or
**Custom dashboards → Build a dashboard** once you have one). Give it a name,
pick a window (`15m`, `1h`, `6h` or `24h`), decide whether everyone in the
tenant may open it, and add panels:

| Panel | What it shows | Choices |
| --- | --- | --- |
| Is all well? | One word for everything, and below it what is wrong: open incidents with who is on them, tests that fail, work poorly or give no new results, and alerts that nothing else explains | none |
| How tests are doing now | A tile for each test: **Works**, **Poor**, **Fails** or **No results**, with what is wrong, such as "20% of the packets are lost" | 1 to 10 tests, or none for all of them, those in trouble first |
| A test's measurement over time | A chart of one measurement for 1 to 10 of your tests, one line per test and agent | Latency, availability, packet loss or round-trip time |
| Tests by agent, in color | A grid with a row for each of 1 to 10 tests and a column for each agent: the average over the window, green, yellow or red | Latency, availability, packet loss or round-trip time |
| A live count | One number | Open incidents, firing alerts, failing tests or agents online |
| Firing alerts | The alerts firing now | Optionally only those for up to 10 tests |
| Traffic over time | A chart of the six largest, in bits a second | Split by service, site, network, sender, receiver, or sender and receiver |
| Top talkers | The ten largest in the window, with their average rate | The same |

A panel is half or full width; move panels up and down before saving. A board
holds at most 24 panels, and one user may own 100 boards. Each panel refreshes
on its own every 30 seconds.

**Where the numbers come from.** Panels read the same tenant-scoped APIs as the
rest of the UI. A test chart reads the `probectl_probe_*` series that the alert
rules evaluate (`probectl_probe_duration_seconds`, `probectl_probe_success`,
`probectl_probe_loss_ratio`, `probectl_probe_rtt_avg_ms`) through the
[Prometheus](glossary.md#prometheus)-compatible range API, which forces your tenant onto the query
([`prometheus.go`](../internal/control/prometheus.go)). A deployment without a
metric store shows "Metric history is not available on this deployment" in
that panel and keeps the others working. The colors of the grid have fixed limits for
availability (green from 99%, yellow from 95%) and for loss (green up to 1%, yellow up to
5%). Time is compared with the fastest agent of the same test: yellow takes twice as long,
red four times. An average over the window hides what is wrong at this moment, and a line
that loses packets is available all the same, so the grid says beneath a test's name when
it fails or works poorly now. Traffic comes from the flow records and needs `flow.read`
([Traffic in Grafana](ecosystem-integrations.md#traffic-in-grafana) describes the series).

**Put it on a wall.** Open the board and press **Show on a screen**. Give the
screen a name, such as where it hangs, and you get a code. On the computer behind the
screen, open `https://<your server>/ui/screen` and type the code. The screen then shows
that board and nothing else, as large as it fits, and stays signed in for up to a year.

- Nobody signs in there as themselves. The screen has a credential of its own, in a
  cookie that no page can read. It opens the board and what the panels of this board show,
  by reading only, and refuses everything else, whatever you yourself may do
  ([`screens.go`](../internal/control/screens.go),
  [`screen_board.go`](../internal/control/screen_board.go)). A board about two tests gets
  these two tests, and one without a panel about traffic gets no traffic. It is no API
  token for anybody who takes it out of the cookie, and never in an address.
- Whoever can reach the computer behind the screen can see all that the board could show,
  also what does not fit on the screen, such as the names of all tests under **Is all
  well?**. Choose the panels of a board for a lobby with that in mind.
- The code works once, for ten minutes. Wrong codes lock out the address they come from
  for a while, and nobody else.
- To switch a screen off, revoke it under **Admin & Settings > API tokens**, where it is
  called "Screen:" and its name. It also ends with its board, and with your account,
  because it belongs to you. Making one needs `security.keys`, as every API token does. The audit trail has
  `screen.code` and `screen.sign_in`.
- When the server cannot be reached, the screen says so and since when, because an old
  green board is worse than none.

The letters grow until the board fills the screen, so a few panels are easier to read
from afar than many: **Is all well?** and **How tests are doing now** fit well together.
For a meeting, **Full screen** does the same in your own session. From the command line,
`probectl custom-dashboard screen <id> --body '{"name":"2nd floor"}'` prints a code.

**Show it to somebody without an account.** Open the board and choose **Save a
snapshot**. You get one HTML file with what the panels show at that moment. It runs no
script and fetches nothing, so it opens on any computer, offline too, and prints to PDF.
Send it the way you send any file. It shows the names and addresses that the board shows:
look at it before you send it. There is no public link to a board, because nobody outside
the tenant can reach the server's data.

**Who can do what.** Reading needs `metrics.read`; saving, changing and
deleting need `metrics.write`. Only the owner can change or delete a board. A
shared board can be opened by anyone in the same tenant with `metrics.read`,
and by no one outside it. Every test a panel names must be a test in your
tenant, or the save is refused. Creating, changing and deleting a board are
written to the tenant's audit stream (`dashboard.custom_create`,
`dashboard.custom_update`, `dashboard.custom_delete`). Boards live in the
`custom_dashboards` table under forced row-level security
([`0289_custom_dashboards.sql`](../migrations/0289_custom_dashboards.sql)).

**API and command line.** `GET` and `POST /v1/custom-dashboards`, and `GET`,
`PUT` and `DELETE /v1/custom-dashboards/{id}`. The command line has the same
operations:

```bash
probectl custom-dashboard list
probectl custom-dashboard create --body '{"name":"NOC","layout":{"window":"1h","panels":[{"kind":"stat","title":"Firing alerts","metric":"firing_alerts"}]}}'
```

The proof is `TestCustomDashboardsStayWithTheirOwnerAndTenant` (real
[PostgreSQL](glossary.md#postgres): owner-only edits, shared reads inside the tenant, nothing across
tenants, a foreign test refused, audit rows) and
[`custom-dashboards.test.tsx`](../web/src/test/custom-dashboards.test.tsx).

## Saved recipes

A recipe is a definition with exactly one data mode. The server accepts the
modes below ([`DashboardDefinition`](../internal/reporting/contracts.go)).

| Mode | Definition field | What a report carries |
| --- | --- | --- |
| Screen snapshot | `absolute_from`, `absolute_to`, `metrics` | The stored interval and metric strings, unchanged. Save another view to change them. |
| Saved flow sources | `flow_sources` | Rows from pinned [Explorer](explorer.md#complete-saved-queries) saved queries, read again at each generation. |
| Monthly client pack | `client_report` | See [Monthly client packs](#monthly-client-packs-preview). |
| Carrier claim | `carrier_claim` | See [Signed carrier SLA claim reports](#signed-carrier-sla-claim-reports-preview). |
| DDoS and compliance | `ddos_report`, `compliance_control`, `compliance_flow` | Owned by [Compliance](compliance.md) and [Regional ISP usage](regional-isp-usage.md). This page covers only the shared storage and delivery path. |

Validation limits ([`dashboardreporting.go`](../internal/control/dashboardreporting.go) lines 119-191):
the name is 1 to 120 characters; the preset is `operator` or `executive`; a
screen snapshot needs `absolute_from` before `absolute_to` and at most 366
days between them; `redaction_state` is 1 to 120 characters; `provenance` and
`coverage_limitations` each hold 1 to 20 entries of at most 240 characters; a
snapshot holds at most 100 metrics, with names up to 80 and values up to 240
characters.

A saved-source recipe selects queries by exact reference:

```json
{"flow_sources":[{"id":"<saved-query UUID>","version":"<decimal version>"}]}
```

The UUID (universally unique identifier) is the saved query's ID. Leave out `metrics`, `absolute_from` and `absolute_to`. At generation the
server checks that each query is owned by the caller or shared in the tenant,
runs the whole selected row set, and freezes the actual source and comparison
intervals and the query, filter and tag revisions in the artifact. Editing a
query does not change an existing recipe: you select the new version
explicitly. In the UI, choose **Build from saved flow queries**
([`DashboardReportingCard.tsx`](../web/src/routes/DashboardReportingCard.tsx)).

A report states tenant scope, source intervals, generation time, generator,
provenance, redaction and coverage notes. Field keys and immutable IDs stay
complete, and numeric cells keep exact decimal strings.

## Worked example: a monthly flow report for one client

This example uses one tenant, `Example MSP`, and one saved query, and follows
it from recipe to verified download. The commands are the CLI forms
([`surfaces.go`](../internal/cli/surfaces.go) lines 357-377). The CLI prints
this help at this commit:

```text
$ probectl dashboard-report
dashboard-report — local dashboard report inbox

Subcommands:
  artifacts          GET /v1/dashboard-report-artifacts
  create-schedule    POST /v1/dashboard-report-schedules
  delete-artifact <id> DELETE /v1/dashboard-report-artifacts/{id}
  delete-schedule <id> DELETE /v1/dashboard-report-schedules/{id}
  download <id>      GET /v1/dashboard-report-artifacts/{id}
  generate           POST /v1/dashboard-reports
  schedules          GET /v1/dashboard-report-schedules
  update-schedule <id> PATCH /v1/dashboard-report-schedules/{id}

Flags: --query k=v (repeatable), --body JSON, global --json
```

The API URL and token come from the CLI environment (see
[Getting started](getting-started.md)). The server responses are not shown because the repository holds
no fixture for them.

1. Save the recipe. `dashboard.json` holds `name`, `preset`, `definition` with
   `flow_sources`, `redaction_state`, `provenance` and `coverage_limitations`.

   ```sh
   probectl dashboard create --body-file dashboard.json
   ```

   The response carries the dashboard `id`. The call writes the audit event
   `dashboard.save`.

2. Generate a CSV. `report-request.json` is `{"dashboard_id":"<id>","format":"csv"}`.

   ```sh
   probectl dashboard-report generate --body-file report-request.json
   ```

   The server answers `201` with a `Location` header and the artifact
   metadata, including `download_url`, `body_bytes` and `body_sha256`. It
   writes `dashboard.report_export`.

3. List and download.

   ```sh
   probectl dashboard-report artifacts
   probectl dashboard-report download ARTIFACT_ID > report.csv
   ```

   The download writes `dashboard.report_download`.

4. Check the file. The digest of what you saved must equal `body_sha256`
   from the metadata:

   ```sh
   sha256sum report.csv
   ```

5. Schedule it. `schedule.json` holds `dashboard_id`, `name`, `format`,
   `cadence` (`daily`, `weekly` or `monthly`), `destination_id` and
   `first_run_at`. Use `tenant-report-inbox` as the destination to keep the
   report in the tenant only.

   ```sh
   probectl dashboard-report create-schedule --body-file schedule.json
   ```

If a step fails, [Failure modes](#failure-modes) lists the status code and the
cause.

## API

Every route sits behind authentication. The handler takes the tenant from the
authenticated principal ([`v1.go`](../internal/control/v1.go) lines 456-463),
and the route table sets the permission
([`v1.go`](../internal/control/v1.go) lines 258-272).

| Route | Permission | Purpose |
| --- | --- | --- |
| `GET /v1/dashboards` | `metrics.read` | List owned and shared views |
| `POST /v1/dashboards` | `metrics.write` | Save a recipe |
| `GET /v1/dashboards/{id}` | `metrics.read` | Read an accessible view |
| `DELETE /v1/dashboards/{id}` | `metrics.write` | Delete a dashboard you own, with every schedule and report made from it |
| `GET /v1/dashboards/{id}/manifest` | `metrics.read` | Export a portable recipe |
| `POST /v1/dashboard-manifests/import` | `metrics.write` | Preview or confirm an import |
| `GET /v1/dashboard-report-schedules` | `metrics.read` | List your schedules and the destinations |
| `POST /v1/dashboard-report-schedules` | `metrics.write` | Create a schedule you own |
| `PATCH /v1/dashboard-report-schedules/{id}` | `metrics.write` | Pause, resume or change destination |
| `DELETE /v1/dashboard-report-schedules/{id}` | `metrics.write` | Delete a schedule you own |
| `POST /v1/dashboard-reports` | `metrics.write` | Generate one artifact |
| `GET /v1/dashboard-report-artifacts` | `metrics.read` | List metadata, never bodies |
| `GET /v1/dashboard-report-artifacts/{id}` | `metrics.read` | Download a verified body |
| `DELETE /v1/dashboard-report-artifacts/{id}` | `metrics.write` | Delete one report, for the owner of its dashboard or schedule or the user who generated it |

Deleting a shared dashboard also deletes the schedules other people made on it,
because nothing can be generated without it. Deleting a schedule keeps the
reports it already made, but one still waiting to be mailed is not sent. The
dashboard and the assessment of a prospect engagement that is still open cannot
be deleted (`409`). Each delete writes its audit record in the same transaction
(`dashboard.delete`, `dashboard.report_schedule_delete`,
`dashboard.report_artifact_delete`). Reports can also age out: set
[`PROBECTL_REPORT_RETENTION_DAYS`](configuration.md#control-plane-probectl-control).

`metrics.read` and `metrics.write` are the entry gate only. A source-backed
report also needs the permissions of its sources, checked again at each
generation and each download: `ai.query` and `flow.read` for flow queries, the
metadata permissions such as `tags.read`, `entities.read` and `events.read`
for the contexts involved ([`dashboard_report_source_scheduler.go`](../internal/control/dashboard_report_source_scheduler.go)
line 25, [`dashboard_report_contexts.go`](../internal/control/dashboard_report_contexts.go)
lines 34-38). A reader who holds a bearer token also stays under that token's
original permission ceiling. A stored source requirement only records what a
reader must prove. It grants nothing, and sharing a view or importing a recipe
grants nothing.

### Status codes

| Code | When | Evidence |
| --- | --- | --- |
| `400` | Malformed JSON, an unknown field or trailing data | [`v1.go`](../internal/control/v1.go) lines 968-980 |
| `413` | A body above its cap; a manifest above 64 KiB | [`dashboardreporting.go`](../internal/control/dashboardreporting.go) lines 36 and 541 |
| `422` | A validation failure: bounds, duplicate names, kinds, versions, missing destination | [`errors.go`](../internal/control/errors.go) line 49 |
| `404` | The object is missing, private or in another tenant. All three look the same | [`dashboard_report_download.go`](../internal/control/dashboard_report_download.go) lines 222 and 236 |
| `409` | The recipe changed during generation, a lifecycle change is in progress, or the artifact changed during verification | [`dashboardreporting.go`](../internal/control/dashboardreporting.go) line 979 |
| `429` | The report exceeds an output, memory or time budget, or tenant fairness refuses it | [`dashboard_report_generate.go`](../internal/control/dashboard_report_generate.go) lines 321-333 |

## Tenant isolation

Isolation is enforced in the database, not only in handlers.

- All three first-generation tables (`dashboard_views`,
  `dashboard_report_schedules`, `dashboard_report_artifacts`) have a non-null
  `tenant_id`, a composite `(tenant_id, id)` primary key, `FORCE ROW LEVEL
  SECURITY` and a `tenant_isolation` policy that compares `tenant_id` with the
  session's `probectl.tenant_id`
  ([`0061_dashboard_reporting.sql`](../migrations/0061_dashboard_reporting.sql)
  lines 6-27 for views, 29-56 for schedules and 58-90 for artifacts). The chunk table has the same shape and a composite
  foreign key to its artifact
  ([`0168_dashboard_report_artifact_chunks.sql`](../migrations/0168_dashboard_report_artifact_chunks.sql)
  lines 73-88). In plain words, this is [RLS](glossary.md#rls) (row-level security) with `FORCE`: the database filters every
  query to the current [tenant](glossary.md#tenant)'s rows, so a handler bug
  cannot read another tenant's report.
- The store's queries also name `tenant_id` explicitly in their `WHERE`
  clause: views and schedules ([`dashboardreports.go`](../internal/store/dashboardreports.go)
  lines 160, 188, 264, 299, 342, 359), artifacts
  ([`report_artifact_body.go`](../internal/store/report_artifact_body.go) lines
  79, 92), the inbox list
  ([`report_artifact_page.go`](../internal/store/report_artifact_page.go) line
  45), artifact and chunk reads
  ([`report_artifact_read.go`](../internal/store/report_artifact_read.go) lines
  91, 113) and email state ([`report_email.go`](../internal/store/report_email.go)
  lines 25, 34, 60, 64, 72, 79).
- The migration test checks the policy, the `FORCE` clause and the composite
  keys ([`dashboardreports_test.go`](../internal/store/dashboardreports_test.go)
  lines 18-39). Real-database tests cover cross-tenant refusal
  ([`dashboardreporting_integration_test.go`](../internal/control/dashboardreporting_integration_test.go)
  lines 24 and 184).
- Deleting a tenant cascades through views, schedules, artifacts and chunks
  (`ON DELETE CASCADE` in both migrations).
- The app role cannot update artifact bodies. `UPDATE` on chunks is revoked
  (0168 line 90) and on artifacts at line 71 and the only later update grant on artifacts is the five email
  retry-state columns ([`0210_report_email_delivery.sql`](../migrations/0210_report_email_delivery.sql)
  line 19).
- The global tenant registry stays provider-only. A security-definer function
  returns only the current tenant's name and slug
  ([`0062_current_tenant_identity.sql`](../migrations/0062_current_tenant_identity.sql)
  lines 7-20, tested in `dashboardreports_test.go` lines 41-65).

Each route carries a permission
([`v1.go`](../internal/control/v1.go) lines 258-272), and the handler takes the
tenant from the authenticated principal when it opens its tenant transaction ([`v1.go`](../internal/control/v1.go) lines 454-463).
The permission and source checks above
run against that principal. See
[Tenant isolation](security/tenant-isolation.md) for the general model.

## Generation and publication

Generation releases its database connection before it reads sources or
renders. One tenant fairness admission and one deadline cover the whole
batch: source reads, projection, staging and publication. Rows read, bytes
read, response bytes, workspace and output are charged across every
comparison, coverage probe and retry. A missing or malformed [ClickHouse](glossary.md#clickhouse) cost
receipt refuses the batch. No budget ever shortens a result to make it fit.

The short publication transaction rechecks the recipe, the lifecycle
generation, the current grants and credential, and the exact query, filter and
tag capture. It then commits metadata, chunks and the export audit event
together. A changed source, a subject erasure, a cancellation, a render
failure or a failed audit leaves no published body.

A schedule's background run follows the same path, with one difference: the
scheduler rebuilds the owner's current permissions as a read-only grant. It
refuses any permission that is not a read permission or `ai.query`, and it
sets the multi-factor flag to false, so a deployment that requires multi-factor authentication ([MFA](glossary.md#mfa))
cannot turn a schedule into an MFA-free grant
([`current_user_authority.go`](../internal/control/current_user_authority.go)
lines 125-143).

## Storage and reading

Each artifact has metadata plus a body in one of three forms: an inline body
of at most 2 MiB (older rows), ordered 64 KiB chunks for source-aware
reports, and ordered chunks for large static PDF or CSV documents
([`report_artifact_read.go`](../internal/store/report_artifact_read.go) lines
36-60; chunk size `BodyChunkBytes` in
[`body_stage.go`](../internal/reporting/body_stage.go) line 21; migration
[`0172_static_report_artifact_chunks.sql`](../migrations/0172_static_report_artifact_chunks.sql)).
Publication writes up to four chunks per statement, inside the tenant
transaction ([`report_artifact_body.go`](../internal/store/report_artifact_body.go)
line 23). Migration
[`0169_report_output_capacity.sql`](../migrations/0169_report_output_capacity.sql)
lifts the first chunk-ordinal cap. The 2 MiB figure is the inline/chunk
boundary, not a total limit. [Configuration](configuration.md) holds the total
size, memory, time and row keys (`PROBECTL_REPORT_MAX_BYTES`,
`PROBECTL_REPORT_RENDER_MEMORY_BYTES`, `PROBECTL_REPORT_OPERATION_TIMEOUT`,
`PROBECTL_REPORT_CSV_ROWS`, `PROBECTL_REPORT_PDF_ROWS`) and the
`PROBECTL_FLOW_QUERY_*` keys that bound source reads. Raise them together:
rows, bytes, memory and time all have to fit. No limit is a promise that a
given size has been measured.

Inside, a report built from a flow source takes its memory from the flow query budget
(`PROBECTL_FLOW_QUERY_MAX_MEMORY_BYTES`). Staging the body reserves half of it, and the
CSV or PDF renderer gets a quarter ([`dashboard_report_output.go`](../internal/control/dashboard_report_output.go)
line 40; [`dashboard_report_generate.go`](../internal/control/dashboard_report_generate.go)
lines 225 and 231). The renderer's table-row limit is twice the configured CSV or PDF row
count (lines 224 and 230).

A download stages one consistent snapshot in the tenant transaction, checks
each chunk ordinal, the total byte count and a full-body SHA-256, and sends
nothing until all of it passes. A missing, extra or corrupt chunk produces no
body. The response carries `Content-Length`, `X-Report-SHA256`, a strong
`ETag` (an [HTTP](glossary.md#http) validator header), `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`
([`dashboard_report_download.go`](../internal/control/dashboard_report_download.go)
lines 240-252). The download also checks current source ownership, sharing and
context grants before it reads the body, and again in the final audited
transaction. A later edit to a query does not replace the frozen values, but a
visibility or grant change can still withdraw access.

Response and request timeouts follow the report allowance, not the ordinary
write deadline. The Go SDK's own default client waits five minutes plus a
margin for generation and download ([`report_http.go`](../pkg/sdk/report_http.go));
a client you supply keeps its own timeout, so use `WithHTTPClient` for a longer
allowance. The CLI waits the same time for generation
([`cli.go`](../internal/cli/cli.go) line 208); raise `--request-timeout` or
`--download-timeout` when your workload needs longer. Use
`DownloadDashboardReportArtifactTo` to stream a large artifact to a writer
with an explicit byte maximum ([`report_download.go`](../pkg/sdk/report_download.go)
lines 17-23). The caller owns the target and must discard it on any error,
including cancellation or an oversized response (lines 20-22).

Older readers refuse the new formats. The `report_artifact_format` policy
raises SQLSTATE `0A000`, "report artifact format requires an upgraded reader",
for any source-aware or chunked row unless the session declares the new format
([`0168_dashboard_report_artifact_chunks.sql`](../migrations/0168_dashboard_report_artifact_chunks.sql)
lines 45-70). Upgrade readers before source-aware publication. Legacy inline
bodies (no source capture) stay readable and take the same verified path.
Chunk writers share the tenant erasure barrier with their parent artifact
([`0170_report_artifact_chunks_write_fence.sql`](../migrations/0170_report_artifact_chunks_write_fence.sql)
lines 20-24, the `tenant_write_fence` trigger), so subject erasure can fence an in-flight capture.

Silo and hybrid tenants get the same shape. The silo catch-up plan installs the
tenant composite foreign key, the body-shape checks (inline, chunks and
document-chunks, with source JSON up to 64 MiB) and the narrow email-column
update grant in each physical schema
([`report_artifact_plan.go`](../ee/silo/report_artifact_plan.go) lines 22-45,
76 and 82; migration
[`0211_report_monthly_silo_catchup.sql`](../migrations/0211_report_monthly_silo_catchup.sql)).
The in-database source-JSON cap is also the report store's limit
([`report_artifact_body.go`](../internal/store/report_artifact_body.go) line
21). The format bound is 2^31 chunks of 64 KiB. It is a representation limit,
not a tested capacity or an allocation
([`output_policy.go`](../internal/reporting/output_policy.go) lines 11-13).

Each source-aware artifact stores a **source requirement** receipt, which
records what a reader must prove. Its `version` depends on the report kind:
1 ordinary flow or tag sources, 2 with canonical role or [routing contexts](glossary.md#routing-context), 3
monthly client pack, 4 carrier claim, 5 monthly pack with flow sources, then 6,
7 and 8 for compliance and DDoS reports
([`dashboard_report_requirements.go`](../internal/control/dashboard_report_requirements.go)
lines 57-79). Role and routing contexts keep their full lineage. A later
reader needs `flow.read`, `entities.read`, `metrics.read` and `events.read` for
role contexts, and `flow.read`, `entities.read` and `events.read` for routing
contexts
([`dashboard_report_contexts.go`](../internal/control/dashboard_report_contexts.go)
lines 33-39).

### The inbox

`GET /v1/dashboard-report-artifacts` pages all retained owned and shared
metadata. A page holds up to 200 items by default
([`report_artifact_page.go`](../internal/store/report_artifact_page.go) line
19); `limit` asks for a different positive size, and `next_cursor` continues
([`dashboard_report_cursor.go`](../internal/control/dashboard_report_cursor.go)
lines 30-50). The cursor is a position in already-visible metadata, bound to the caller and
tenant ([`dashboard_report_cursor.go`](../internal/control/dashboard_report_cursor.go)
lines 20-32, 70-72). Hidden source identifiers never become a cursor. It is
not an authority, and every page rechecks current source access. A page that would
exceed a budget returns `429` and no partial page. Metadata lists never load a
body. The CLI form is
`probectl dashboard-report artifacts --query limit=250 --query cursor=...`.

### Lifecycle

Subject portability includes reports a subject generated and reports owned
through that subject's same-tenant schedule. Subject erasure deletes every
report chunk except those of static documents with no source capture, then
counts what remains and fails if any remain
([`subject.go`](../internal/tenantlife/subject.go) lines 1324-1345). Opaque
documents cannot prove the erased subject is absent, so all source-aware
reports in that tenant are invalidated. Unrelated static documents keep their
bytes. [What a subject erase reports](data-retention.md#what-a-subject-erase-reports) covers erasure in general.

## Scheduling and delivery

A schedule has a format (`pdf` or `csv`), a cadence (`daily`, `weekly` or
`monthly`), a destination and a first run time that is not in the past
([`dashboardreporting.go`](../internal/control/dashboardreporting.go) lines
615-633). The report supervisor in the control plane scans active tenants
once a minute ([`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go)
line 678; [`dashboardreportsupervisor.go`](../internal/control/dashboardreportsupervisor.go)
lines 49-53 and 100). For a due schedule it:

1. reloads the owner's current read-only authority;
2. renders and verifies the artifact;
3. rechecks ownership, sharing, enabled state and the exact due time;
4. commits the artifact, the next run time and the audit event in one
   transaction.

An overdue schedule delivers once and advances beyond now
([`nextDashboardReportRun`](../internal/control/dashboardreportsupervisor.go)
lines 318-333). A competing pause, edit, revocation or delivery discards the
obsolete render. A rendering, storage or audit failure leaves the schedule
due. Creating or resuming a source schedule first proves that the caller's own
credential can run every selected source. That preflight runs outside
publication and discards its rows. Pausing grants no source read, and switching a schedule back to the inbox
needs none either: the server demands source authority only when the update
enables a schedule, selects another destination or turns on provider
triggering ([`dashboardreporting.go`](../internal/control/dashboardreporting.go)
lines 730-749). Screen
snapshots deliver their stored observation: every delivery holds the same numbers.
Saved-source recipes run their pinned queries at every delivery.

For a readable message about the last day, week or month, use **Send me a summary** on
the Dashboards page instead. It needs no recipe ([Summaries](alerting.md#summaries)).

### Where a report can go

There are two destination kinds. Only one sends anything out.

| Destination | Kind | Sent outside the deployment? | Evidence |
| --- | --- | --- | --- |
| `tenant-report-inbox` | local | No. The artifact stays in the tenant's tables. | `Kind: "local"` ([`report_email_destinations.go`](../internal/control/report_email_destinations.go) line 53); `outbound_default: false` ([`dashboardreporting.go`](../internal/control/dashboardreporting.go) line 808) |
| Configured email destination | email | Yes, over SMTP (Simple Mail Transfer Protocol) | `Kind: "email"`, `Outbound: true` ([`report_email_destinations.go`](../internal/control/report_email_destinations.go) line 60) |

Migration `0061_dashboard_reporting.sql` describes the original local-only
destination. Later report-email migrations and the configured delivery worker
added the optional SMTP destination shown here; its old comment is historical,
not the current outbound-delivery contract.

An unknown or reconfigured destination fails validation with `422` and the
message "report destination is not configured for this tenant or its
recipients changed"
([`report_email_destinations.go`](../internal/control/report_email_destinations.go)
lines 31-47); the UI offers only destinations marked ready
([`DashboardReportingCard.tsx`](../web/src/routes/DashboardReportingCard.tsx)
line 280). Reports have no webhook or object-store destination. An operator defines email
destinations in `PROBECTL_REPORT_EMAIL_DESTINATIONS` (see
[Tenant report email destinations](configuration.md#tenant-report-email-destinations)),
each bound to a tenant and exact recipients. The request never supplies
recipient addresses or relay credentials. The schedule owner selects a ready
destination, and the destination list shows its recipients
(`report_email_destinations.go` line 60).

When a schedule delivers by email, this is what leaves:

- **What:** the complete PDF or CSV as a base64 MIME (Multipurpose Internet Mail Extensions) attachment, a subject of
  the form `[<brand>] <filename>`, the recipient list and a fixed Message-ID of
  the form `<probectl-report-<hash>@probectl.invalid>`
  ([`report_email_delivery.go`](../internal/control/report_email_delivery.go)
  lines 232-234;
  [`mail_attachment.go`](../internal/alert/mail_attachment.go) lines 40-95).
- **Where:** the SMTP relay named by `PROBECTL_ALERT_SMTP_*`
  ([Configuration](configuration.md)). The sender dials it, and requires
  STARTTLS (the command that upgrades a plain SMTP connection to [TLS](glossary.md#tls)) or implicit TLS, with a validated certificate before any
  credential or message byte is sent
  ([`channel.go`](../internal/alert/channel.go) lines 206-242). A relay without
  STARTTLS is refused.
- **After the relay:** probectl cannot control how the relay and the
  recipient's mail system store or forward the message. The body inside the
  attachment is the full report, so choose recipients as you would for the
  report itself.

Before every send, the supervisor rechecks the owner's current grants and the
complete body digest, then writes `dashboard.report_email_attempt` (line 187); after a
successful send it writes `dashboard.report_email_sent` (line 228)
([`report_email_delivery.go`](../internal/control/report_email_delivery.go)
lines 195-262). A failed send retries after one minute, doubling per attempt
up to one hour (lines 94-95). The inbox keeps the immutable artifact the whole
time, and the metadata shows `pending`, `sent` or `withdrawn` with attempt
timing. Only the five retry-state columns can change.

Delivery is at least once. The Message-ID is stable across retries, but a lost SMTP acknowledgement can
still send a duplicate.
Changing a schedule's destination withdraws pending mail to the old
recipients ([`report_email.go`](../internal/store/report_email.go) lines
66-82); a mail already in flight may finish. A recipient change produces a new
destination ID (`reportEmailDestinationID`, `report_email_destinations.go`
lines 17-21), so an old job cannot be redirected.

### Audit

The tenant audit stream records these events: `dashboard.save`,
`dashboard.manifest_export`, `dashboard.manifest_import`,
`dashboard.report_schedule`, `dashboard.report_schedule_update`,
`dashboard.report_export`, `dashboard.report_delivery`,
`dashboard.report_email_attempt`, `dashboard.report_email_sent`,
`dashboard.report_download` and, for a provider-requested run,
`dashboard.provider_report_request`
([`provider_report_queue.go`](../internal/control/provider_report_queue.go)
line 175)
(the request-driven ones are in [`audit_policy.go`](../internal/control/audit_policy.go)
lines 326-338; `dashboard.report_delivery` is written by the scheduler at
[`dashboardreportsupervisor.go`](../internal/control/dashboardreportsupervisor.go)
line 288 and
[`dashboard_report_source_scheduler.go`](../internal/control/dashboard_report_source_scheduler.go)
line 135; the two email events are at
[`report_email_delivery.go`](../internal/control/report_email_delivery.go)
lines 218 and 260). A preview import is also audited, with
`confirmed: false`. Payloads hold IDs, format, destination and redaction
state, never artifact bytes or exact telemetry values.

## Portable manifests, CLI, MCP and SDK

A manifest (`probectl.io/dashboard/v1`, kind `Dashboard`) carries the name,
preset, tenant-local sharing and the redacted disclosure notes. It never
carries query, tenant, owner or dashboard IDs, credentials or storage
locations ([`dashboardreporting.go`](../internal/control/dashboardreporting.go)
lines 33-35). A saved-source recipe exports ordered slots, `flow-1`,
`flow-2` and so on ([`dashboard_report_native_sources.go`](../internal/control/dashboard_report_native_sources.go)
lines 23-45).

To import, bind every slot to a current query in the destination tenant:

```json
{"source_bindings":{"flow-1":{"id":"<destination UUID>","version":"<version>"}}}
```

In the UI, editing the manifest text clears the preview, and a binding
draft is used only while it matches the current manifest text
([`DashboardReportingCard.tsx`](../web/src/routes/DashboardReportingCard.tsx)
lines 151-196 and 930-932).

The server refuses a missing, extra, foreign or stale binding. It checks the
destination's query metadata and fetches no telemetry. Without `confirm`, the
call returns a normalized preview and creates no dashboard. With `confirm`, it
validates again and creates the dashboard with the tenant and owner taken from
authentication (`201` and a `Location` header)
([`dashboardreporting.go`](../internal/control/dashboardreporting.go) lines
537-607). CLI forms:

```sh
probectl dashboard list
probectl dashboard export VIEW_ID > dashboard.json
probectl dashboard import --file dashboard.json --source-bindings-file bindings.json
probectl dashboard import --file dashboard.json --source-bindings-file bindings.json --confirm
probectl dashboard-report generate --body-file report-request.json
probectl dashboard-report artifacts
probectl dashboard-report download ARTIFACT_ID > report.csv
```

`--file` defaults to standard input, and binding files must be real files
([`commands.go`](../internal/cli/commands.go) lines 505-539). Besides
`--source-bindings-file`, `dashboard import` accepts
`--agreement-bindings-file` and `--compliance-bindings-file`. A recipe with no
source slots needs no bindings file. The UI offers the same library binding,
preview and confirmation.

Eleven native [MCP](glossary.md#mcp) tools reuse the same services:
`report_dashboards`, `report_dashboard`, `report_dashboard_save`,
`report_dashboard_export`, `report_dashboard_import`, `report_schedules`,
`report_schedule_create`, `report_schedule_update`, `report_generate`,
`report_artifacts` and `report_artifact_link`
([`reports.go`](../internal/ai/mcp/reports.go) lines 178-198). They run with
the caller's current grants and return typed metadata, never binary bodies or
stored source requirements. `report_artifact_link` returns an authenticated
REST path, with no token and no durable grant, and its description says that
metadata alone does not verify the body. The page
[MCP](mcp.md#native-report-operations) lists the tools.

## Monthly client packs (preview)

A monthly client pack is a report derived from the tenant's retained data for
one calendar month or one explicit interval. Set `definition.client_report`
on an owned dashboard. Leave out `flow_sources`, `metrics` and absolute
bounds
([`client_report_generate.go`](../internal/control/client_report_generate.go)
lines 19-35). For a calendar month:

```json
{"client_report":{"month":"2026-10","capacity_targets":[]}}
```

The fields are `timezone`, `period`, `month`, `assessment` and
`capacity_targets` ([`client_definition.go`](../internal/reporting/client_definition.go)
lines 37-42).

| `period` | Meaning | Rule |
| --- | --- | --- |
| omitted or `completed_month` | One whole calendar month in `timezone` (default `UTC`). An omitted `month` selects the previous month. | [`client_month.go`](../internal/reporting/client_month.go) lines 57-120 |
| `month_to_date` | The current month through generation time. The output is labelled partial. | `client_month.go` lines 104-121 |
| `assessment` | An explicit interval for a prospect: exact past RFC3339 `from` and `to` (the end is exclusive) and a `preparer`. Do not set `month`. | `client_month.go` lines 125-139 |

```json
{"client_report":{"period":"assessment","timezone":"UTC","assessment":{"from":"2026-10-01T00:00:00Z","to":"2026-10-15T00:00:00Z","preparer":"Example MSP"},"capacity_targets":[]}}
```

An assessment may also pin `flow_sources`, using the same selector as a flow
report. Every current and comparison window must fit inside the assessment
interval, or generation refuses the query rather than trimming it. A flow
sample does not show that collection was continuous across the engagement.
Both the assessment permissions and the flow query permissions are needed to
generate, schedule and download.

**What the pack contains.** Availability, configured-window [SLOs](glossary.md#slo), [incidents](glossary.md#incident) with
deterministic verdicts, changes, capacity and runout, and an offline signed
evidence index. Capacity targets name canonical interfaces or circuits, explicit
physical bounds, an operator threshold and a forecast horizon in calendar
months ([`client_definition.go`](../internal/reporting/client_definition.go)
lines 13-30). An empty target list means the report makes no capacity claim.
Inventory speed is never treated as measured spare capacity. Assessment
findings show exact failed-test counts, observed breaches of configured SLOs
and measured exceedances of explicit capacity thresholds, each linked to its
source section and original digest. Coverage rows separate unknown outcomes,
missing forecast samples and unconfigured sections. The pack infers no
security score, link speed, continuous uptime or complete scheduled coverage.

**Inventory and physical topology.** The inventory section walks the tenant's
canonical registry. It is current registry metadata at the capture clock, not
a reconstruction of past discovery or proof of present reachability. The
physical topology section holds the current authorized
[LLDP](glossary.md#lldp-and-cdp) and CDP (Link Layer Discovery Protocol and Cisco Discovery Protocol) adjacency receipts at capture, and needs
`topology.read` on the tenant, and `topology.read`, `entities.read` and
`metrics.read` for both endpoints
([`client_assessment_topology.go`](../internal/control/client_assessment_topology.go)
lines 25, 44, 98). An empty section
means no eligible adjacencies were captured, not that the network is empty.

**Reads and signing.** Both CSV and PDF are stored in chunks. Every download
rechecks reader permissions, context attributes, source assignments,
definitions, renewed identities, revocation and lifecycle generation, because
the report metadata caches no grant. Display and source-description cells apply the configured redaction policy;
canonical counts, digests and the signed envelope stay exact
([`client_report_generate.go`](../internal/control/client_report_generate.go)
lines 109-125). Verify the index envelopes with the configured public
key (see [Offline verification](incident-evidence.md#offline-verification)).

**Calendar rules.** Bundled IANA zone data works offline. A skipped local time
uses the first following instant, a repeated one uses its first occurrence, and
a forecast horizon keeps local wall time and clamps an absent day.

**Schedules and import.** An owned schedule uses the same path with the usual
delivery and read-only checks. An unattended principal never gets an MFA
assertion, so a deployment that requires MFA keeps requiring it for the
counter-backed capacity calculation. A refused calculation publishes no pack.
A manifest keeps capacity references literally. When importing into another
tenant, supply that tenant's canonical references, because foreign references
never gain source authority.

Source drafts in the UI reset when the tenant, user, permissions or scoped
grants change ([`DashboardReportingCard.tsx`](../web/src/routes/DashboardReportingCard.tsx)
lines 71-96); the server stays authoritative.

**In the UI**, open **Saved views and report delivery**, choose **Build a
client report (preview)**, set the period and timezone, add capacity targets,
save, then generate or schedule.

**Provider-triggered runs.** In an [MSP](glossary.md#msp) deployment the schedule owner can tick
**Allow provider-triggered monthly runs for this schedule**. It defaults to off
([`DashboardReportingCard.tsx`](../web/src/routes/DashboardReportingCard.tsx)
line 787). The server accepts it only when provider triggering is enabled and
the schedule is a monthly client, DDoS or compliance schedule
([`dashboardreporting.go`](../internal/control/dashboardreporting.go) lines
649-666). Granting it needs the same current source permissions as running the pack,
and a write-only token cannot delegate them, because background authority is
read-only (`dashboardreporting.go` lines 747-749;
[`current_user_authority.go`](../internal/control/current_user_authority.go)
lines 125-135). A provider operator can request a run and sees only
operational counts (eligible, queued, pending, delivered and inactive, plus a
replay flag;
[`provider_queue.go`](../internal/reporting/provider_queue.go) lines 32-40).
The worker still runs as the tenant owner with the owner's current authority.
No provider credential, source grant or MFA assertion is lent to it
([`provider_report_queue.go`](../internal/control/provider_report_queue.go)
lines 45-47), and artifacts stay in the tenant inbox (lines 177-189). The owner can revoke
it at any time, even without read permissions, and revocation withdraws
pending provider work.

## Signed carrier SLA claim reports (preview)

A carrier claim report assembles the measured evidence for a service-level
agreement (SLA) credit claim. It is a draft for human review and carrier adjudication. Saving, signing
and scheduling do not submit a claim: the screen says "Unsigned review draft;
no claim is submitted"
([`CapacitySLAClaim.tsx`](../web/src/routes/CapacitySLAClaim.tsx) line 71;
[`carrier_sla_report_tables.go`](../internal/control/carrier_sla_report_tables.go)
line 224).

**Create it.** In **Capacity planning → Carrier claim draft**, add recorded
circuit revisions and choose **Save signed claim report**
([`CapacitySLAClaim.tsx`](../web/src/routes/CapacitySLAClaim.tsx) lines 70
and 186; the card sits on the Capacity planning page,
[`CapacityAgreementsPage.tsx`](../web/src/routes/CapacityAgreementsPage.tsx)
lines 66 and 461). The saved view opens in Dashboards (the component links to
`/dashboards`, `CapacitySLAClaim.tsx` line 156) for PDF or CSV generation and
monthly scheduling through the normal inbox and delivery. Saving is `POST /v1/dashboards`, which needs `metrics.write`
([`v1.go`](../internal/control/v1.go) line 260), and the save path
checks `flow.agreements.read` for the selected agreements
([`capacity_agreements.go`](../internal/control/capacity_agreements.go) lines
27-48; [`carrier_sla_report_definition.go`](../internal/control/carrier_sla_report_definition.go)
line 105). Generation and
every read also need current financial, test, entity and measurement access
for every selected source.

**Definition.** `carrier_claim.selections` is a list of `agreement_id`, an
exact recorded `version` and an optional RFC3339 `at`
([`carrier_sla_definition.go`](../internal/reporting/carrier_sla_definition.go)
lines 8-20). An omitted `at` selects the previous complete billing period in
that revision's billing calendar at each run. An explicit `at` pins the
period. Newer terms apply only when you select them, and a historical pack keeps
its recorded financial revision when later terms are added (an unrelated
future revision cannot revoke it:
[`carrier_sla_report_integration_test.go`](../internal/control/carrier_sla_report_integration_test.go)
lines 312-329). A claim definition cannot
carry other source modes, `metrics` or absolute bounds. Terms are in
[Flow capacity agreements](flow-capacity-agreements.md).

**Contents.** Circuits are grouped by carrier, currency and billing
calendar. Every rule assessment and conditional credit is shown, and the
complete selected population of original measurements goes into a signed
`probectl-evidence/v1` envelope with profile `carrier-sla`
([`carrier_sla_report_capture.go`](../internal/control/carrier_sla_report_capture.go)
line 361). Exact rational credit and original nanosecond timings stay as
strings. Unknown or unfinished populations withhold exact totals. Observed
probe availability is not continuous uptime, and the observed time from a
failure to the next success is not physical repair time.

**Path and flow context.** The signed originals also carry stored path rounds
for configured tests on the circuit's devices; each round must have been
started by that test ([`carrier_sla_report_paths.go`](../internal/control/carrier_sla_report_paths.go)
lines 24-40). If the reader has current flow access, they can carry raw flow
counters from authenticated exporter captures: capture identity, interval,
clock basis, interface indexes, observed bytes, packets and sampling, with
endpoint addresses left out
([`carrier_sla_report_flows.go`](../internal/control/carrier_sla_report_flows.go)
lines 28-50). Neither changes the credit. Unavailable context is recorded.
Download needs the original rounds, flows and the current circuit, test and
exporter permissions. A flow read that exceeds its budget reports flow
context as unavailable. A draft uses the earlier of its calculation time and
the billing-period end as the upper bound for flow observations, so a later
draft can include newly retained rows, while an existing signed report keeps
the captures it recorded.

**Signing key.** Capture refuses to start when the control plane has no evidence
signing key ([`carrier_sla_report_capture.go`](../internal/control/carrier_sla_report_capture.go)
line 51). [Incident evidence](incident-evidence.md) covers the key.

**Read allowance.** All selected circuits and their integrity replays share
one read allowance, set by `PROBECTL_FLOW_QUERY_MAX_READ_BYTES` (default in
[Configuration](configuration.md)). An incomplete artifact is refused.

**Verify the claim offline.**

- **CSV:** the evidence table holds the whole envelope in ordered base64
  chunks. Decode the `signed_package_base64_chunk` cells in `ordinal` order,
  check the package ID, chunk count and byte count agree, and save the joined
  bytes as `claim.json`
  ([`signed_report_table.go`](../internal/control/signed_report_table.go)
  line 31).
- **PDF:** the PDF keeps the totals readable and embeds the signed JSON as
  `carrier-sla-<package_id>.json`, prints its filename, byte count and SHA-256,
  and the attachment is passive data with no action or script
  ([`pdf_files.go`](../internal/reporting/pdf_files.go) lines 21, 79)
  ([`carrier_sla_report_tables.go`](../internal/control/carrier_sla_report_tables.go)
  line 227). Extract it from your PDF reader's attachments panel.

Then verify, using a fingerprint you obtained from the deployment operator
by another route:

```sh
probectl incident verify claim.json --trusted-key-fingerprint sha256:...
```

The offline file allowance defaults to 1 GiB and `--max-bytes` raises it
([`incident.go`](../internal/cli/incident.go) lines 31 and 173-174). There is
no shortened fallback. Revoking a grant, retiring or reassigning a source,
erasing observations or changing the captured financial head stops the stored
artifact being read under stale authority.

**Portable recipes.** A recipe replaces financial IDs with `agreement-N`
slots. Bind every slot in the destination tenant:

```json
{"agreement_bindings":{"agreement-1":{"agreement_id":"<destination agreement UUID>","version":"<recorded revision>"}}}
```

The UI and `--agreement-bindings-file` take these bindings. Native tools
return metadata and authenticated links, so financial evidence stays out of
unreviewed model text.

## What CI proves

CI, not this page, is the evidence for the large-report claims. The relevant
tests, which need real services and do not run in a plain `go test`:

- A 500,000-row CSV built from ten disjoint 50,000-row queries, with an
  independent streamed parse and digest check
  ([`dashboard_report_complete_source_integration_test.go`](../internal/control/dashboard_report_complete_source_integration_test.go)
  line 48). Its recorded operator profile is 120 seconds, 16 GiB operation
  memory, 8 GiB read bytes, and ten times the per-source defaults for rows,
  response bytes, groups and interface items (lines 77-91; the defaults are in
  [`explorer_budget.go`](../internal/store/flowstore/explorer_budget.go) lines
  133-141). These are test workload settings, not product maxima, and they
  are not a measured peak-memory claim.
- An independent extraction of a 4,000-row source PDF, using Poppler in CI
  only: the CI jobs install `poppler-utils`
  ([`ci.yml`](../.github/workflows/ci.yml) line 516) and the tests call
  `pdftotext`
  ([`client_report_pdf_integration_test.go`](../internal/control/client_report_pdf_integration_test.go)
  lines 203-208; [`dashboard_report_pdf_independent_integration_test.go`](../internal/control/dashboard_report_pdf_independent_integration_test.go)).
- Corruption, missing and extra chunks, old readers, foreign tenants and
  lifecycle refusals ([`dashboard_report_download_integration_test.go`](../internal/control/dashboard_report_download_integration_test.go)).

The PDF renderer is offline Go code with bundled, hash-verified Noto fonts. It
refuses a document with an unsupported glyph, an invalid record or an
exhausted budget ([`internal/reporting/fonts`](../internal/reporting/fonts),
[`pdf_fonts.go`](../internal/reporting/pdf_fonts.go)).

## Failure modes

| Symptom | Cause | What to do |
| --- | --- | --- |
| `404` on a dashboard or artifact you expect | It is private to another user, in another tenant or gone; all look the same | Ask the owner to share it, or list with `dashboard list` |
| `422` "preset must be operator or executive" and similar | A validation rule in [Saved recipes](#saved-recipes) | Fix the field named in the message |
| `422` on import | A missing, extra, foreign or stale slot binding | Bind every slot to a current destination query |
| `429` "complete report exceeds the current output or execution budget" | A row, byte, memory or time budget is too small for the full result | Raise the report and `PROBECTL_FLOW_QUERY_*` keys together; the server never truncates |
| `409` on generate | The dashboard changed while the report was generated, or a lifecycle change is running | Retry with the current definition |
| `404` "provider report triggering is unavailable" | The deployment has no provider triggering | Leave the option off |
| A schedule produces nothing | The owner lost a source permission, or the render, storage or audit step failed. The schedule stays due | Restore the permission and wait for the next minute scan |
| Mail stays `pending` | The relay refused, or it lacks STARTTLS | Fix the relay; the report is already in the inbox |
| `report email transport is not configured` | No SMTP relay is configured | Set `PROBECTL_ALERT_SMTP_*` |
| `500` "stored report body failed integrity verification" on download | A chunk is missing, extra or corrupt | No body is sent ([`dashboard_report_download.go`](../internal/control/dashboard_report_download.go) line 178) |

## Related pages

- [Explorer](explorer.md): the saved queries that source reports.
- [Alerting](alerting.md): the SMTP relay settings and [alert](glossary.md#alert) email channel.
- [Incident evidence](incident-evidence.md): signing keys and offline verification.
- [Flow capacity agreements](flow-capacity-agreements.md): the terms a claim report uses.
- [Configuration](configuration.md): every `PROBECTL_REPORT_*` key.
