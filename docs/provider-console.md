# Provider console: MSP operator workflows

## The console

The console lives at `/provider` in the web app and is a **deliberately
visually-separate surface** — its own shell, a loud "PROVIDER PLANE — operator
domain, no tenant context" banner, no tenant indicator, and no entry in the
tenant navigation (it is marked `offNav` in the surface registry — the web
app's machine-checked list of every screen and where it is reachable). The separation
is intentional: an operator should never be able to confuse "I'm running the
platform" with "I'm inside a tenant." Its source lives in **`ee/web/provider`**
(the editions boundary applies to frontend code too — the `@ee` Vite alias,
pointing at `ee/web`, is the web seam). When the API returns 404 (unlicensed), the
console honestly renders "Provider plane not enabled." The screens: MFA login;
tenant inventory with lifecycle actions and a provision form; a
fleet-across-tenants table (counts and versions only — no telemetry); a
**Quarantined tenants** card (D-62) listing each quarantined tenant with the
failed isolation check, plane, cause, fix and replica;
break-glass request/list/revoke with per-grant audited-use counts; an
**Activity** card (admins) that pages the plane's own audit stream newest-first
— every bootstrap, login, lockout, operator change, tenant lifecycle step,
break-glass request/consent/access/revoke and provisioning outcome, with
actor/action/target filters (DPR-037; the same rows the WORM export and the
SIEM feed carry, and reading never appends to the stream); usage,
fairness, and governance cards (each documented on its own page —
[`metering.md`](metering.md), [`fairness.md`](fairness.md),
[`governance.md`](governance.md)); and operator management with one-time
enrollment tokens for admins. The **Brand** action lets admins set each
customer's identity and hostname alongside fixed **Powered by probectl**
attribution. See [MSP customer branding](white-label.md).

## Tenant-consented monthly and compliance reports

The console's **Monthly client reports** card queues the complete selected set
of active tenants, one tenant-scoped request at a time. Only enabled monthly
source schedules explicitly opted in by their owner are eligible. The provider
receives `eligible`, `queued`, `pending`, `delivered` and `inactive` counts, never
report content, source facts, owner IDs or download links. Reports remain in
the tenant inbox. Current owner authority is checked again at execution and
publication; revocation withdraws pending provider work without shifting the
schedule's normal delivery time. Already-due work is coalesced with the normal
worker run rather than duplicated.

`POST /provider/v1/tenants/{id}/monthly-reports` takes a canonical UUID
`request_id`. Retry the same ID after a lost response: the tenant audit stream
binds it to this operator and preserves the original queue result.
`GET /provider/v1/tenants/{id}/monthly-reports/{request_id}` reads progress
without queuing work and remains available in read-only licence grace. Both
routes require a live provider operator and append to the separate provider
audit; they provide no break-glass grant. The CLI commands are
`probectl provider monthly-reports <tenant-id> --body-file <request.json>` and
`probectl provider monthly-report-progress <tenant-id> <request-id>`.
The console's **Retry same report request** preserves the ID for the entire
selected batch. **Refresh report progress** uses the read route.

Select **Compliance evidence** in the same card to queue signed CSV or PDF
from enabled schedules for a named control. The schedule owner enables consent
for that schedule in the tenant app. The same counts, audit and revocation rules
apply. Use `POST /provider/v1/tenants/{id}/compliance-reports` with the same
request shape and `GET /provider/v1/tenants/{id}/compliance-reports/{request_id}`
to read progress. A retry belongs to its original tenant, provider operator
and report family. The CLI verbs are `probectl provider compliance-reports`
and `probectl provider compliance-report-progress` with the same arguments.

## Prospect assessments

Choose **Prospect assessments** in the reports card. You can select up to 100
active tenants for **Refresh report progress** or **Request due assessments**.
The console shows the engagement phase and whether a retry is pending for each
tenant that granted access. The report supervisor checks the owner's current
source permissions and the exact grant before filing provider-requested work.
The tenant's scheduled assessment follows its original authorization. Tenant
owners control access from [Prospect engagement](lifecycle.md#provider-operation-for-multiple-prospects).

`GET /provider/v1/tenants/{id}/prospect-report` returns the phase and the current
engagement and access revisions. The POST requires those two revisions and a
canonical UUID `request_id`. The existing operator session and audit apply to
both methods. To retry your request, send the same three fields. Withdrawal or
conversion invalidates the previous request. A pending retry remains eligible
for the existing supervisor pass. Report content and downloads remain
available through the tenant's report inbox.

Use `probectl provider prospect-report-status <tenant-id>` to read status and
`probectl provider request-prospect-report <tenant-id> --body-file <request.json>`
to request the assessment retry.

### Tenant-consented DDoS incident reports

The provider console can queue a tenant's exact incident report schedule after
its owner opts in. The operator's request and progress expose counts. Report
eligibility, generation and delivery are scoped to the owning tenant. Choose
**DDoS incident reports** in the report family selector. The [DDoS response
runbook](ddos-response-runbook.md#queue-tenant-report-packs) describes the
operator workflow and the matching CLI commands.
