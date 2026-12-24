# Provider console: MSP operator workflows

> - **Kind:** Reference
> - **What it is:** The web screen at `/provider` where an operator of a managed service provider ([MSP](glossary.md#msp)) runs the [provider plane](glossary.md#provider-plane): [tenant](glossary.md#tenant) lifecycle, fleet health, usage, fairness limits, governance, [break-glass](glossary.md#break-glass) requests and tenant-consented reports.
> - **Why it exists:** An MSP operator runs the platform for many customers. The console gives them one separate page for that work, so they never mistake "I run the platform" for "I am inside a customer's tenant".
> - **Use it when:** You operate an MSP deployment and need to know what each card does, which [API](glossary.md#api) route it calls, who may use it, and how the report and prospect workflows run.
> - **Read before:** [Provider / management plane](provider-plane.md) — the operator accounts, sessions and break-glass model the console sits on.
> - **Read after:** [Per-tenant metering](metering.md), [Tenant fairness](fairness.md), [Data governance](governance.md) and [MSP customer branding](white-label.md) — the cards that link out to them.

## The console

The console is a separate screen of the web app. It has its own header, a
banner that reads "probectl · PROVIDER PLANE" with the badge "operator domain —
no tenant context", and no tenant indicator. The tenant navigation does not list
it: the screen registry marks the route `/provider` as `offNav`, "a separate
privilege domain, hidden when unlicensed"
([`surfaces.ts`](../web/src/surfaces.ts), lines 963-979). The registry is the
web app's machine-checked list of every screen and how a user reaches it.

### Who gets it

Only an MSP deployment has the console, because the provider plane exists only
when the license carries the `provider_plane` feature. The [control plane](glossary.md#control-plane) builds
the provider API inside `if lic.Has(license.FeatureProviderPlane)`
([`ee_attach.go`](../cmd/probectl-control/ee_attach.go), line 271). The
customer-branding store is built inside the same block (lines 300-301). See
[Editions](editions.md) for the tiers.

The console source lives in [`ee/web/provider/`](../ee/web/provider/), the
commercial tree. The web build reaches it through the `@ee` alias. A core-only
build aliases `@ee` to a stand-in that renders only the product identity
([`edition-core/provider/ProviderConsole.tsx`](../web/src/edition-core/provider/ProviderConsole.tsx)).

### What happens when you open `/provider`

The root component ([`ProviderConsole.tsx`](../ee/web/provider/ProviderConsole.tsx))
runs one probe, `GET /provider/v1/me`, and picks a screen:

| The probe or URL | The screen |
| --- | --- |
| URL has `?demo=1` | "The demo workspace does not cover the provider plane". The console fetches nothing, so it never labels live data as a sample. |
| `/provider/v1/me` answers 404 (no license) | "Provider plane not enabled" and "No provider license". |
| Any other failure, such as no session | The operator sign-in: email, password and authenticator code. All three are required. |
| Success | The dashboard. |

The console does not need a tenant session. A tenant sign-in is not required to
reach it ([`provider-console.test.tsx`](../web/src/test/provider-console.test.tsx),
"reachable with NO tenant session"). The header carries a theme switch and, once
you sign in, your email, your role and a **Sign out** button that posts
`/provider/v1/auth/logout` and returns you to the sign-in screen.

### The dashboard: one page with a task rail

The dashboard is a single page. A numbered **task rail** at the top lists the
cards in the order an operator usually needs them, and each entry jumps to its
card. Each entry also has a keyboard shortcut: the link sets `accessKey` and
`aria-keyshortcuts="Alt+<key>"`. The test asserts the `Alt+X` declaration on
the first entry.

| Rank | Entry | Key | Shown when |
| --- | --- | --- | --- |
| 01 | Fleet exceptions (count) | X | always |
| 02 | Provision & lifecycle | T | always |
| 03 | Usage & showback | U | the metering API answers (not 404) |
| 04 | Fairness | F | always |
| 05 | Break-glass (count pending) | B | always |
| 06 | Governance | G | always |
| 07 | Operators | O | you are an admin |
| 08 | Activity | A | you are an admin |
| — | Export usage CSV | E | the metering API answers |

The code is in `ProviderTaskNavigation`
([`ProviderConsole.tsx`](../ee/web/provider/ProviderConsole.tsx)); the test
`one-page task rail ranks exceptions, lifecycle, usage, fairness, break-glass,
and governance` asserts the order and the `Alt+X` declaration. The Fairness
and Governance entries show even when their cards hide themselves (see the next
section).

Above the rail, one line shows the license: tier, state, pricing model and tenant
band, from `GET /provider/v1/license`. In **grace** the line adds a warning. In
**read-only** state every button that changes data is disabled and a notice
explains why. Reading stays available ([Editions](editions.md) explains
the ladder).

### The cards

Every card calls the provider API, `/provider/v1/*`
([`openapi.json`](../ee/provider/openapi.json), routes in
[`handler.go`](../ee/provider/handler.go)). Operators see every card except
Operators and Activity, and the **Brand** action is admin-only too. Forms that
change policy (quotas, fairness, governance) are admin-only as well: the API
returns 403 to an `operator` role even if you reach the route.

| Card | What it shows or does | API | Role |
| --- | --- | --- | --- |
| Fleet across tenants | Agent counts, stale agents and versions per tenant, sorted by an exception score. Counts only: no telemetry. **Triage** opens a metadata-only note and a link to the lifecycle card. | `GET /fleet` | any |
| Quarantined tenants | Each tenant a replica (one running copy of the control plane) has quarantined: failed check, plane, cause, fix, replica and since. Empty when none. | `GET /tenants/quarantine` | any |
| Tenants | Inventory, a **Provision** form (name, a slug made from it, isolation `pooled`, `siloed` or `hybrid`, optional residency), and **Set up**, **Suspend**, **Resume** and **Offboard…** per tenant. | `GET/POST /tenants`, `POST /tenants/{id}/suspend`, `/resume`, `/offboard` | any |
| **Brand** (per tenant) | Product name, custom domain, PNG logo and color overrides for one customer. | `GET/PUT /tenants/{id}/brand` | admin |
| Report card | Queues tenant-consented reports. Its title follows the report family you select. See the sections below. | `/tenants/{id}/...-reports` | any |
| Usage & showback | Month-to-date meters per tenant, export links for comma-separated values (CSV) and JSON Lines (JSONL), and an admin quota form. | `GET /usage`, `GET /usage/export`, `PUT /tenants/{id}/quotas` | any; quotas admin |
| Fairness | Shed units and query rejections per tenant, the bounds in force, and an admin policy form. | `GET /fairness`, `PUT /tenants/{id}/fairness` | any; policy admin |
| Break-glass | Request access (tenant, reason, a time to live ([TTL](glossary.md#ttl)) of 30 minutes, 1 hour or 4 hours), list grants with their audited-use counts, and **Revoke** a pending or active grant. | `GET/POST /breakglass`, `POST /breakglass/{id}/revoke` | any |
| Data governance | Load one tenant's composed view (residency, isolation, retention, [BYOK](glossary.md#byok), redaction) and, as admin, change the redaction policy. | `GET/PUT /tenants/{id}/governance` | any; edit admin |
| Operators | Provider operators with status, and a form that creates one and shows a one-time [enrollment token](glossary.md#enrollment-token). **Dismiss** clears the token from the page. | `GET/POST /operators` | admin |
| Activity | The provider plane's own audit stream, newest first, 50 rows shown, with action, actor and target substring filters. | `GET /audit?order=desc&limit=50` | admin |

What to know about each card:

- **Fleet across tenants.** The score adds 10 per stale agent, 5 per offline
  agent, and 1 if the tenant is not active. Rows with a score above zero get a
  "P1 exception" badge. The triage note says it grants no tenant telemetry
  access. Reading tenant data still needs a break-glass grant. The fleet route
  returns counts and versions only; [Fleet counts](provider-plane.md#fleet-counts)
  defines online and stale.
- **Quarantined tenants.** A replica quarantines a siloed or hybrid tenant whose isolation it could not prove at
  startup; see [Quarantine: one tenant fails, the rest run](isolation.md#quarantine-one-tenant-fails-the-rest-run).
  The route is at [`openapi.json`](../ee/provider/openapi.json) line 754 and the
  `PROBECTL_SILO_FAILURE_MODE` key is in [Configuration](configuration.md). Each
  read writes a `provider.quarantine_read` audit entry.
- **Tenants.** Suspension blocks the tenant's users at the API. **Offboard…**
  asks you to type the tenant's slug before it sends the request. The API then
  stops access and frees the tenant's band slot; the tenant's data and isolated
  stores stay for the separate verifiable-deletion flow. See the
  [provider plane](provider-plane.md) for the lifecycle rules.
- **Set up.** Opens by itself after a tenant is provisioned, and from its row. It shows
  what is left to do: the brand, the command that names the customer's first
  administrator, ready with the tenant's ID, and the address where they sign in. The
  command runs on the server, because an operator of this console has no way into a
  tenant's data ([Bind the customer's first
  administrator](journeys/tenant-setup.md#step-5-bind-the-customers-first-administrator)).
- **Brand.** The button appears for admins on active or suspended tenants. The
  editor loads the saved brand with its `ETag` and saves with `If-Match`, so a
  stale edit is refused. **Main color** colors the buttons. A logo must be a Portable Network Graphics (PNG) file of 32 KiB or less. The editor has
  no field for the "Powered by probectl" attribution; [MSP customer
  branding](white-label.md) explains why it is fixed.
- **Usage & showback.** Metering has its own page: [Per-tenant
  metering](metering.md). The card disappears when `/provider/v1/usage` answers 404. A quota field left blank means
  unlimited, and a value that is not a whole number blocks the save.
- **Fairness.** The card shows the policy and accounting from the [fairness
  gate](fairness.md). A 0 or blank override inherits the deployment default,
  which may still impose a bound ([`ProviderConsole.tsx`](../ee/web/provider/ProviderConsole.tsx);
  [`store.go`](../internal/fairness/store.go); see [Fairness](fairness.md)).
  The card also disappears on a 404.
- **Break-glass.** The console only requests and revokes. The tenant's own admin
  approves or denies the request in the tenant app, under **Admin**. The
  security model, the consent step and the audit rules are in the
  [provider plane](provider-plane.md) page.
- **Data governance.** The page for the policy itself is
  [Data governance](governance.md). The card disables **Save governance** if you
  edit the tenant field after loading, so a save cannot reach a different tenant
  than the one on screen. It hides on a 404.
- **Activity.** The console applies the API's `action`, `actor` and `target`
  substring filters together. The card text lists the events it covers:
  bootstrap, logins and lockouts, operator changes, tenant lifecycle, break-glass
  request, consent, audited access and revoke, and provisioning outcomes.
  Reading never appends to the stream. The same
  rows feed the audit export and the [SIEM](glossary.md#siem) feed (see the
  [provider plane](provider-plane.md)).

### Failure modes

| You see | Cause | What to do |
| --- | --- | --- |
| "Provider plane not enabled" | The API answered 404: the license has no `provider_plane` feature. | Check the license in [Editions](editions.md). |
| "Login failed. Check the email, password, and authenticator code." | Any sign-in failure, including a 429: the sign-in screen catches every error and shows this text, and does not say which factor was wrong ([`ProviderConsole.tsx`](../ee/web/provider/ProviderConsole.tsx), `LoginScreen`). | Retry; an admin can see lockouts in **Activity**. |
| "Too many requests. Retry after Ns." | A card's API call answered 429 ([`providerData.ts`](../ee/web/provider/providerData.ts), `providerResponse`); only the cards show it, not the sign-in screen. The console reads `Retry-After`. | Wait the stated time. |
| A card is missing | Usage, Fairness and Data governance hide on a 404 from their API. Operators and Activity hide for the `operator` role. | Expected: unlicensed features are hidden. |
| Buttons disabled and a read-only notice | The license is in read-only state. | Renew the license. |

## Tenant-consented monthly and compliance reports

A tenant's owner decides whether the provider may trigger its reports. The
console never sees report content: it queues work and reads counts.

**What it does.** The report card queues scheduled client reports for the
tenants you select. It starts from the **Monthly client reports** family. You
can select all active tenants, or tick them one by one, 100 to a page. The card
sends one request per selected tenant, one after another.

**What happens inside.** Each request is
`POST /provider/v1/tenants/{id}/monthly-reports` with a `request_id`. The handler accepts a universally unique identifier (UUID)
written as lowercase 8-4-4-4-12 hex digits with at least one nonzero digit; it
checks no version bits (`canonicalReportID`,
[`monthly_reports.go`](../ee/provider/monthly_reports.go), lines 90-109). The
handler then:

1. refuses the call in read-only license state;
2. writes a `provider.monthly_reports_requested` entry to the separate provider
   audit stream;
3. calls the control plane's queue
   ([`provider_report_queue.go`](../internal/control/provider_report_queue.go)),
   which runs inside that tenant's scope and its audit lock.

The queue selects only schedules that are enabled and carry the tenant owner's
`provider_trigger_allowed` opt-in. It moves their next run to now, keeps the
original run time, and writes a `dashboard.provider_report_request` entry on the
tenant's own audit stream. A schedule already due, or already requested, is not
queued again. The tenant's report worker later checks the owner's current
authority before it publishes. Reports stay in the tenant's inbox. When the
owner turns the opt-in off, the schedule gets its original next run back and its
request ID is cleared, so pending provider work is withdrawn without moving the
normal delivery time
([`dashboardreports.go`](../internal/store/dashboardreports.go), lines 425-428).
Email delivery writes a `dashboard.report_email_sent` entry on the tenant
stream with `destination_id`, `body_sha256` and `body_bytes`, plus
`prospect_revision` for prospects. It does not record the recipient address
([`report_email_delivery.go`](../internal/control/report_email_delivery.go), lines
246-260).

**What you should see.** The response is `202` with counts:
`eligible`, `queued`, `pending`, `delivered`, `inactive` and `replay`
([`MonthlyReportProgress`](../ee/provider/openapi.json)). No report content,
source fact, owner ID or download link is returned. If the queue is
unavailable, the API answers `503` `report_queue_unavailable`; retry with the
same `request_id`.

**Retry and progress.** The tenant audit stream binds a `request_id` to the
operator, tenant and report family that first used it. A repeat from the same
operator returns the first result with `replay: true`. A repeat with a different
operator or family is refused inside the queue, but the handler maps every queue
error on the POST to `503` `report_queue_unavailable` (`monthly_reports.go`,
lines 79-84), so the caller sees that `503`, not a `403`. In the OpenAPI, `403`
means operator write authority is required. The progress GET maps every lookup
error to `404` (lines 130-132). `GET /provider/v1/tenants/{id}/monthly-reports/{request_id}`
reads progress without queuing and does not check the license state, so it
works in read-only grace. Both routes need a live operator session, and both
write to the provider audit. Neither gives break-glass access. In the console,
**Retry same report request** reuses one ID for the whole selected batch, and
**Refresh report progress** calls the read route.

The command-line interface (CLI) offers the same two calls. It reads the body from a file:

```sh
probectl provider monthly-reports <tenant-id> --body-file <request.json>
probectl provider monthly-report-progress <tenant-id> <request-id>
```

`<request.json>` holds `{"request_id": "<uuid>"}`. The command table is
[`surfaces.go`](../internal/cli/surfaces.go), lines 576-549. Both commands need
a live control plane, so this page shows no output for them.
The real-stack test
[`monthly_reports_integration_test.go`](../ee/provider/monthly_reports_integration_test.go)
drives the rendered card and checks that one run uses one request ID.

**Compliance evidence.** Choose **Compliance control evidence** in the report
family list (the card is then titled **Compliance evidence**) to queue evidence
reports for schedules that name a compliance control. The
schedule owner enables consent in the tenant app. The counts, audit and
revocation rules are the same. The routes are
`POST /provider/v1/tenants/{id}/compliance-reports` and
`GET /provider/v1/tenants/{id}/compliance-reports/{request_id}`, with the CLI
verbs `probectl provider compliance-reports` and
`probectl provider compliance-report-progress`. A retry belongs to its original
tenant, operator and report family. The compliance report carries an
Ed25519-signed auditor package: an attachment in the Portable Document Format
(PDF) report, and `signed_package_base64_chunk` cells in the CSV
([`compliance_control_report.go`](../internal/control/compliance_control_report.go),
lines 147-174). See [Compliance](compliance.md) for the detail.

## Prospect assessments

A prospect is a tenant on a time-boxed engagement. Choose **Prospect
assessments** in the report family list to see where each prospect stands and to
ask for a due assessment again.

**What it does.** For each selected tenant that granted provider access, the card
shows the engagement phase: `collecting`, `due` or `filed`. It also shows
whether a retry is pending. You can select up to 100 tenants. **Select this
page** picks the current page of up to 100; the checkboxes stop at 100.

**What happens inside.**

1. **Refresh report progress** sends `GET /provider/v1/tenants/{id}/prospect-report`.
   The response carries the phase, `ends_at`, `request_pending` and the current
   `engagement_revision` and `access_revision`.
2. **Request due assessments** does the GET first. When the phase is `due`, it
   sends `POST` to the same path with a `request_id` in that same form and those
   two revisions. A tenant not yet due is not posted.
3. **Retry same report request** posts again with the same three fields.

The POST answers `202` ([`prospect_provider_handler.go`](../ee/provider/prospect_provider_handler.go)).
It refuses a missing request ID or a revision below 1 with a validation error,
and refuses the call in read-only license state. Both methods write an entry to
the provider audit. A withdrawn grant or a conversion makes the earlier request
invalid. The control plane stores a pending retry durably before it wakes the worker. If
the wake-up channel is full, the work waits for the ordinary pass of the report supervisor (the background loop that files scheduled reports)
([`prospect_provider_control.go`](../internal/control/prospect_provider_control.go),
lines 174-181; [`prospect_provider_worker.go`](../internal/control/prospect_provider_worker.go),
lines 16-45). The report supervisor checks the owner's current source
permissions and the exact grant before it files provider-requested work. The
tenant's own scheduled assessment follows its original authorization. Report
content and downloads stay in the tenant's report inbox.

**What you should see.** Each row reads `<phase>` and, when a retry is waiting,
`· retry requested`. A tenant with no grant shows "Prospect assessment
unavailable" (the API answered 404).

The CLI verbs, with the request body in a file:

```sh
probectl provider prospect-report-status <tenant-id>
probectl provider request-prospect-report <tenant-id> --body-file <request.json>
```

Tenant owners control access from [Prospect engagement](#provider-operation-for-multiple-prospects).
The end-to-end behaviour is exercised by
[`prospect_provider_integration_test.go`](../ee/provider/prospect_provider_integration_test.go).

### Tenant-consented DDoS incident reports

Choose **DDoS [incident](glossary.md#incident) reports** in the same report family list to queue a
tenant's exact incident report schedule after its owner opts in. The routes are
`POST /provider/v1/tenants/{id}/ddos-reports` and
`GET /provider/v1/tenants/{id}/ddos-reports/{request_id}`. The request and the
progress carry counts only. Report eligibility, generation and delivery stay
scoped to the owning tenant. The [DDoS response
runbook](ddos-response-runbook.md#queue-tenant-report-packs) describes the
operator workflow and the matching CLI commands.

## Prospect engagement consent

This section is the tenant-side half of the workflow. You do it in the tenant
console, not the provider console.

In **Admin → Prospect engagement**, you choose an owned saved client report, a
preparer and an end time, and you decide whether to authorize scheduled
erasure. The card also shows the current assessment and has **Convert to
client** and **Withdraw scheduled erasure** actions
([`ProspectEngagementCard.tsx`](../web/src/routes/admin/ProspectEngagementCard.tsx)).

An engagement records an owned assessment view and revision, the report
preparer and the exact end time. If you give no end and no erasure consent, the
engagement ends 14 days after it starts
([`prospect_lifecycle.go`](../internal/control/prospect_lifecycle.go), line 124).
Scheduled-erasure consent has stricter rules. It needs:

- an explicit future end, with at most microsecond precision;
- the exact tenant slug;
- an interactive session (a bearer token is refused);
- the `lifecycle.export` permission, as the API states, on top of
  `lifecycle.erase`, which every prospect route requires
  ([`v1.go`](../internal/control/v1.go), lines 181-186);
- a configured durable delivery destination for that tenant. The tenant report
  inbox is not accepted, because erasure deletes it.

`GET /v1/lifecycle/prospect` reads the current record, including
`assessment_artifact_id` once the PDF exists. It answers 204 with no body when the
tenant has no engagement. `POST /v1/lifecycle/prospect/convert`
and `POST /v1/lifecycle/prospect/revoke-consent` take the exact revision. Both
invalidate earlier consent and record the change in the tenant audit
chain ([`openapi.json`](../internal/control/openapi.json)).

### What happens at the deadline

1. The existing report supervisor files one PDF after the engagement ends. It
   uses the original view revision, the owner's current report access and the
   exact stored dates. Read the PDF through the normal authorized report
   download.
2. With current delivery consent, the report worker sends the PDF through the
   configured email transport. `assessment_delivery_state` reports the state
   for that artifact and destination: `pending` is queued, `retrying` is
   pending after an attempt, `sent` records accepted delivery and `withdrawn`
   means delivery was canceled. The recipient and transport error are private
   and are not in the JSON ([`prospect_engagement.go`](../internal/store/prospect_engagement.go), lines 21-37). Conversion and consent withdrawal cancel queued
   delivery. A delivery the worker has already handed off cannot be recalled.
3. At the deadline, writers refuse new records for that tenant: the external
   telemetry writers and the [PostgreSQL](glossary.md#postgres) writers for device and entity
   observations (migration
   [`0233`](../migrations/0233_prospect_observation_write_fence.sql)). An empty
   neighbor snapshot cannot replace the previous observations after the cutoff.
   The assessment worker waits for writers admitted before the cutoff, then
   reads the evidence. The report and lifecycle writers stay available.
   Conversion clears the collection deadline.
4. The mutual-TLS ([mTLS](glossary.md#mtls)) agent listener stops handing that
   tenant new signed test sets and coordination assignments
   ([`service.go`](../internal/agenttransport/service.go), lines 655-700;
   signed test sets come through
   [`testbundle.go`](../internal/agenttransport/testbundle.go), line 67). The
   tenant comes from the agent certificate, so sibling tenants keep normal
   dispatch.

Install temporary agents with `prospect_collection_ends_at` set to the same
deadline, so local tests and collection also stop if the agent is offline. The
key is in [Configuration](configuration.md). Conversion clears the control-plane
deadline. Redeploy temporary collectors without the local deadline when they
become ordinary client collectors.

### Scheduled erasure

Scheduled erasure matches the original consent and the exact archived PDF to the
tenant audit events. The account must still hold current erasure, export and
report source access. The report worker verifies the assessment bytes and the
original owned revision before it enters the tenant write fence
([`prospect_erasure_worker.go`](../internal/control/prospect_erasure_worker.go)).
Conversion, withdrawn consent, a changed destination or unavailable evidence
keeps the engagement from entering offboarding. If an erasure store is
unavailable after the authorized fence, the retry resumes the same erasure
(`ResumeProspectErasure`,
[`prospect_erasure.go`](../internal/tenantlife/prospect_erasure.go)).

Engagement writes take the same tenant writer lease and database trigger as
other lifecycle data. Once the erasure fence closes, PostgreSQL refuses
engagement inserts and updates (migration
[`0230`](../migrations/0230_prospect_engagement_write_fence.sql)).

Native [MCP](glossary.md#mcp) tools can read the current engagement, start one without scheduled
erasure, convert it and withdraw consent. Conversion and withdrawal need the
current revision and explicit confirmation. Record scheduled-erasure consent in
the interactive tenant workflow. See [Native prospect
tools](mcp.md#native-prospect-engagement).

### Provider operation for multiple prospects

In an MSP deployment, the engagement owner can grant operational provider access
in **Admin → Prospect engagement**. The store accepts a grant only from the
owner; a withdrawal needs no owner check
([`prospect_provider.go`](../internal/store/prospect_provider.go), line 66).
Both need an interactive session and the `lifecycle.erase` permission
([`v1.go`](../internal/control/v1.go), lines 185-186). The grant binds the exact
engagement revision. It lets the provider see the phase and request a retry of
the due assessment. A conversion or a new engagement revision expires the grant.
The report, evidence, owner and destination still need tenant authorization. The
engagement deadline, conversion and scheduled erasure stay under tenant control.

The tenant API reads the grant with `GET /v1/lifecycle/prospect/provider-access`.
Its `POST` requires both current revisions and an explicit grant decision. The
CLI verbs are `probectl lifecycle prospect-provider-access` and
`probectl lifecycle set-prospect-provider-access --body-file request.json`. The
provider side of this grant is described under
[Prospect assessments](#prospect-assessments).
