# On-call + ITSM integration

> - **Kind:** Reference
> - **What it is:** The connectors that mirror a probectl [incident](glossary.md#incident) into the paging, chat and [ITSM](glossary.md#itsm) (IT service management) tools a team already runs, and the signed webhook that lets a ticket system resolve the incident back.
> - **Why it exists:** A team does its work in a pager, a chat room and a ticket queue, not in probectl. Connectors put each incident in those tools without making them the place where probectl keeps the incident.
> - **Use it when:** You wire PagerDuty, Opsgenie, Slack, Teams, ServiceNow, Jira or a professional services automation ([PSA](glossary.md#psa)) tool to a [tenant](glossary.md#tenant), you need to know what data a connector sends out, or you build the inbound webhook that closes an incident from a ticket.
> - **Read before:** [Alerting](alerting.md), which explains how signals become [alerts](glossary.md#alert) and feed the incident correlator.
> - **Read after:** [Configuration](configuration.md#on-call--itsm-integration), for the keys that turn each connector on.

## What the integration does

A **connector** is one outbound integration between one tenant and one external tool. It calls that tool's [API](glossary.md#api) (application programming interface) or webhook over [HTTP](glossary.md#http) (Hypertext Transfer Protocol). probectl has nine kinds: PagerDuty and Opsgenie **page** the engineer who is on call (the person who holds the pager this week), Slack and Teams **post** to chat, and ServiceNow, Jira, a vendor-neutral PSA bridge, Autotask and HaloPSA **open and update tickets**. The code is in [`internal/notify`](../internal/notify/notify.go) and is wired from [`internal/control/notify.go`](../internal/control/notify.go).

A **PSA** (professional services automation) system is the [MSP](glossary.md#msp) (managed service provider)'s tool for customers, contracts, tickets, time and billing.

Two rules shape the design.

1. **probectl owns the incident.** The connectors mirror it. The package comment says so ([`notify.go:7-10`](../internal/notify/notify.go)). Think of a stadium scoreboard: everyone sees it, but the referee's scorecard decides the result.
2. **A connector only pages, posts or edits a ticket.** The `Connector` interface has two operations, open and resolve. Update and reopen are optional interfaces (`ticketUpdater`, and `LifecycleConnector` for reopen) that only some ticket connectors implement ([`notify.go:63-90`](../internal/notify/notify.go)). Nothing in them changes the network, so the integration notifies and does not remediate.

**The integration is off by default.** Each connector is an outbound connection to your tooling, so the [control plane](glossary.md#control-plane) builds no dispatcher: `BuildDispatcher` returns none unless `PROBECTL_NOTIFY_CONNECTORS` holds at least one valid connector ([`control/notify.go:178-187`](../internal/control/notify.go)). Without a dispatcher the control plane registers no incident observer ([`serve_runtime.go:262-265`](../cmd/probectl-control/serve_runtime.go)).

## How it works

```mermaid
flowchart LR
  S[cross-plane signal] --> C[incident correlator]
  C -- opened or updated --> O[observer]
  O --> D[dispatcher]
  D -- page --> PD[PagerDuty / Opsgenie]
  D -- post --> CH[Slack / Teams]
  D -- open or update ticket --> IT[ServiceNow / Jira / PSA / Autotask / HaloPSA]
  D -. persist external ref .-> L[(incident_integrations)]
  IT -- "ticket resolved (inbound webhook)" --> W["POST /ingest/itsm/{provider}/{id}"]
  W -- "verify, then reverse-lookup" --> R[resolve incident]
  R -- "sync the others, skip the origin" --> D
```

The **dispatcher** is the part of the control plane that fans one incident change out to a tenant's connectors. Each tenant has its own bounded queue of 64 jobs. When the queue is full, the producer waits instead of dropping a committed change ([`dispatch.go:21`](../internal/notify/dispatch.go), [`dispatch.go:161-172`](../internal/notify/dispatch.go)). The dispatcher records each result as a **link**: one row in `incident_integrations` per tenant, incident and connector. The row holds the external reference (a ticket ID or a page key) and the status. The table has `UNIQUE (tenant_id, incident_id, connector)` and an [RLS](glossary.md#rls) policy on `tenant_id` ([`0020_incident_integrations.sql:13-40`](../migrations/0020_incident_integrations.sql)).

| Event | What the dispatcher does | What you see |
| --- | --- | --- |
| A signal opens a **new** incident | Skips any connector that already has a link. Otherwise pages, posts or creates the ticket, then stores the link ([`dispatch.go:233-278`](../internal/notify/dispatch.go)). | A page, a chat post or a ticket, and a `notify.delivery` audit record. |
| A later signal joins an open incident | Updates the ticket on connectors that support updates, once per new signal count. Pagers and chat do nothing, so a follow-up signal does not page again ([`dispatch.go:127-131`](../internal/notify/dispatch.go), [`dispatch.go:362-391`](../internal/notify/dispatch.go)). | The ticket text changes. No new page. |
| Someone resolves the incident with `PATCH /v1/incidents/{id}` | Resolves every linked connector except the origin, then marks each link `resolved` ([`dispatch.go:326-360`](../internal/notify/dispatch.go), [`incidents.go:729-739`](../internal/control/incidents.go)). | The page closes, a chat post says resolved, the ticket moves to its resolved state. |
| Someone sets the incident back to `open` | Reopens the connectors that support it: `psa`, `autotask` and `halopsa`. ServiceNow, Jira, the pagers and chat are not reopened ([`dispatch.go:393-423`](../internal/notify/dispatch.go)). | The PSA ticket returns to its open status. |
| A ticket system posts a resolved status | Verifies the delivery, resolves the incident, and syncs the other connectors ([Inbound status sync](#inbound-status-sync)). | `202` with `"resolved": true`. |
| Every minute | The reconciler repairs missed work ([Idempotency and recovery](#idempotency-and-recovery)). | Late pages and tickets after a restart. |

## Connectors

| Provider | Kind | On open | On new evidence | On resolve | Inbound status back |
| --- | --- | --- | --- | --- | --- |
| **PagerDuty** | page | Events API v2 `trigger`, dedup key `probectl-<incident id>` | nothing | `resolve`, same dedup key | portable contract |
| **Opsgenie** | page | Alerts API create, alias `probectl-<incident id>` | nothing | close by alias | portable contract |
| **Slack** | chat | post "incident opened" | nothing | post "incident resolved" | none |
| **Teams** | chat | post "incident opened" as an Adaptive Card | nothing | post "incident resolved" | none |
| **ServiceNow** | ticket | create an incident through the Table API, `correlation_id` set to the incident ID | patch summary, description and urgency | patch state `6` (Resolved) with a close code and note | native POST from a ServiceNow Business Rule (a ServiceNow script that posts when a record changes; [`inbound.go:95-96`](../internal/notify/inbound.go)) *(unverified: ServiceNow behavior)*, or portable contract |
| **Jira** | ticket | create a `Task` issue through REST (representational state transfer) v2 | put summary and description | transition, default transition ID `31` | native issue webhook, or portable contract |
| **PSA** (vendor-neutral) | ticket | signed `create` | signed `update` | signed `resolve`, and `reopen` on reopen | portable signed contract |
| **Autotask** | ticket | create a mapped ticket through REST v1.0 | patch the progress field | set the mapped resolved status, and the open status on reopen | authenticated status readback, or portable signed contract |
| **HaloPSA** | ticket | create a mapped ticket through the Halo API | post the progress field | set the mapped resolved status, and the open status on reopen | authenticated status readback, or portable signed contract |

Evidence for each cell: PagerDuty and Opsgenie in [`oncall.go:59-129`](../internal/notify/oncall.go); Slack and Teams in [`chat.go:33-87`](../internal/notify/chat.go); ServiceNow and Jira in [`itsm.go:52-168`](../internal/notify/itsm.go); PSA in [`psa.go:65-82`](../internal/notify/psa.go); Autotask in [`autotask.go:306-374`](../internal/notify/autotask.go); HaloPSA in [`halopsa.go:197-283`](../internal/notify/halopsa.go).

Routing is **per tenant**. Each entry in `PROBECTL_NOTIFY_CONNECTORS` names one tenant, and the dispatcher only fans an incident out to connectors registered for that incident's tenant ([`dispatch.go:95-100`](../internal/notify/dispatch.go), [`dispatch.go:186-193`](../internal/notify/dispatch.go)).

For ServiceNow and Jira, an update replaces the summary and description that probectl wrote. ServiceNow also replaces urgency. The connector uses the stored ticket reference and the tenant's credentials, and records the delivered revision after the provider accepts the update ([`itsm.go:43-50`](../internal/notify/itsm.go), [`dispatch.go:377-389`](../internal/notify/dispatch.go)). The account behind the connector must be allowed to update the records it creates *(unverified: the provider's permission model is outside this repository)*. Provider references: [ServiceNow Table API](https://www.servicenow.com/docs/r/api-reference/rest-apis/c_TableAPI.html), [Jira REST v2 issue updates](https://developer.atlassian.com/cloud/jira/platform/rest/v2/api-group-issues/#api-rest-api-2-issue-issueidorkey-put).

### What each connector sends out

The destination is the endpoint you configure. probectl contacts no other address on behalf of a connector. The table lists what leaves the control plane in the request.

| Provider | Credential, and where it travels | Incident data in the body |
| --- | --- | --- |
| PagerDuty | routing key, in the JSON (JavaScript Object Notation) body ([`oncall.go:39-43`](../internal/notify/oncall.go)) | on open: incident title, severity, source `probectl` ([`oncall.go:44-49`](../internal/notify/oncall.go)); on resolve: only the key and action |
| Opsgenie | `Authorization: GenieKey <key>` header ([`oncall.go:105-107`](../internal/notify/oncall.go)) | on open: title, alias, priority ([`oncall.go:110-114`](../internal/notify/oncall.go)); on resolve: a note |
| Slack, Teams | none; the webhook URL is the credential ([`chat.go:17-19`](../internal/notify/chat.go)) | on open: the product or customer display name, title, severity and target (or prefix, or `-`) ([`chat.go:33-36`](../internal/notify/chat.go), [`chat.go:89-97`](../internal/notify/chat.go)); on resolve: display name and title |
| ServiceNow | HTTP Basic header from `user:password` ([`itsm.go:20-23`](../internal/notify/itsm.go)) | title, incident ID, target, signal count, urgency ([`itsm.go:43-50`](../internal/notify/itsm.go)) |
| Jira | HTTP Basic header from `email:api_token` ([`itsm.go:20-23`](../internal/notify/itsm.go)) | title, incident ID, severity, target, signal count, project key ([`itsm.go:131-145`](../internal/notify/itsm.go)) |
| PSA | [HMAC](glossary.md#hmac) (hash-based message authentication code) signature header; the secret itself is not sent ([`psa.go:111-115`](../internal/notify/psa.go)) | no title, no target, no raw tenant ID; see [Vendor-neutral PSA lifecycle](#vendor-neutral-psa-lifecycle) |
| Autotask | `UserName`, `Secret` and `ApiIntegrationCode` headers ([`autotask.go:53-57`](../internal/notify/autotask.go)) | `probectl incident <id>` as the title; severity, signal count and a console link; no incident title or target ([`autotask.go:224-234`](../internal/notify/autotask.go)) |
| HaloPSA | OAuth (open authorization) bearer token, fetched with the client credentials ([`halopsa_auth.go:116-152`](../internal/notify/halopsa_auth.go)) | the same fields as Autotask ([`halopsa.go:216-221`](../internal/notify/halopsa.go)) |

When the tenant has a customer brand, the customer's display name and the fixed attribution `Powered by probectl` with the link `https://probectl.com` go out with the notification. Where they appear differs by connector: the text of a ticket or alert description ([`notify.go:35-41`](../internal/notify/notify.go)), a PagerDuty `custom_details` field and link ([`oncall.go:50-53`](../internal/notify/oncall.go)), or an extra block in a chat card ([`chat.go:46-84`](../internal/notify/chat.go)). Without a customer brand, chat posts use the name `probectl` ([`output.go:28-33`](../internal/branding/output.go)). [White-label](white-label.md) explains the branding.

## Configure a connector

[Configuration](configuration.md#on-call--itsm-integration) is the home for every key and default. This page describes the entry format and what each provider needs.

**Running example.** Tenant `00000000-0000-4000-8000-000000000001` pages PagerDuty and files Jira tickets, and Jira can resolve the incident back.

```text
PROBECTL_NOTIFY_CONNECTORS=00000000-0000-4000-8000-000000000001|pagerduty|https://events.pagerduty.com/v2/enqueue|<routing-key>,00000000-0000-4000-8000-000000000001|jira|https://jira.example.com/rest/api/2/issue?project=OPS&resolve_transition=31|alice@example.com:<api-token>
PROBECTL_NOTIFY_INBOUND=jira1:00000000-0000-4000-8000-000000000001:jira:<webhook-secret-of-at-least-32-bytes>
```

[Configuration](configuration.md#on-call--itsm-integration) is the home for the entry formats (`tenant|provider|endpoint|secret` and `id:tenant:provider:secret`), the [HTTPS](glossary.md#tls) (HTTP over [TLS](glossary.md#tls)) rule for remote endpoints and the [CA](glossary.md#ca) (certificate authority) file. Bad entries stop startup with a message that names the key and entry number ([`config.go:3126-3227`](../internal/config/config.go)).

One rule is not documented there. An inbound secret must be at least 32 bytes. The loader measures the configured text **before** it resolves secret references, so a reference such as `env:X` must itself be 32 characters or longer, and the resolved value is not measured again ([`config.go:3215-3224`](../internal/config/config.go), [`resolve.go:90-100`](../internal/config/resolve.go)).

The Jira entry above carries `project` and `resolve_transition` in the query string. The connector reads them and strips the query before it sends a request ([`itsm.go:111-126`](../internal/notify/itsm.go)). Treat the Slack and Teams URLs as credentials, because the URL authorizes delivery.

**Secrets.** The connector secret and the inbound secret may be secret references such as `env:NAME`. The control plane replaces each reference in memory at startup, and a failed resolution stops startup ([`resolve.go:15-68`](../internal/config/resolve.go)). The endpoint is not resolved. [Secrets](secrets.md#secret-references) lists the reference schemes.

**Teams.** Configure `teams` with the URL of a Teams Workflows webhook. The connector posts an Adaptive Card ([`chat.go:61-84`](../internal/notify/chat.go)) and ignores the connector secret, so leave it empty ([`factory.go:67-68`](../internal/notify/factory.go)). Microsoft's trigger setting for that webhook (the "Anyone" option) is described in [Microsoft's documentation](https://learn.microsoft.com/en-us/connectors/teams/#when-a-teams-webhook-request-is-received) *(unverified: the repository does not exercise Microsoft's service)*.

**What you should see.** At startup the control plane logs `on-call/itsm integration enabled` with the connector count ([`serve_runtime.go:263-264`](../cmd/probectl-control/serve_runtime.go)). A connector whose settings do not parse is skipped with `notify: connector configuration is invalid; skipping`, and if every connector is skipped the dispatcher stays off ([`control/notify.go:198-209`](../internal/control/notify.go)).

### Inspect and test

- `GET /v1/oncall/status`, or `probectl oncall status`, returns the posture of the caller's tenant only. It needs the `incident.read` permission ([`v1.go:83`](../internal/control/v1.go), [`surfaces.go:552`](../internal/cli/surfaces.go)). The response lists provider counts, the host of each endpoint, and each inbound webhook path. It returns no secret and no endpoint path or query ([`oncallapi.go:149-160`](../internal/control/oncallapi.go), [`oncallapi.go:289-367`](../internal/control/oncallapi.go)). The test `TestOncallStatusIsTenantScopedAndRedacted` plants secrets in both tenants and checks that none appears ([`oncallapi_test.go:23`](../internal/control/oncallapi_test.go)).
- Each connector has an ID of the form `<provider>-<n>`, counted per provider in configuration order for that tenant ([`oncallapi.go:378-396`](../internal/control/oncallapi.go)).
- `POST /v1/oncall/test` with `{"connector_id":"jira-1"}`, or `probectl oncall test`, sends a **real** open request to that connector. It needs `incident.write` ([`v1.go:84`](../internal/control/v1.go)). It writes the `notify.test_delivery` audit record first, then sends an incident titled `probectl test delivery` ([`oncallapi.go:162-217`](../internal/control/oncallapi.go)). It stores no link and never resolves, so the page or ticket it creates stays open until you close it in the provider.
- The status list reports `supported_providers` without `psa` ([`oncallapi.go:82`](../internal/control/oncallapi.go)), although `psa` is a supported connector.
- The **Tickets and paging** card at the end of the console's Alerts page shows the connectors of your tenant and sends a test. While none is set up it links to **Docs & API → Notification routing setup** for the offline prerequisites ([`AlertsPage.tsx`](../web/src/routes/AlertsPage.tsx), [`ApiDocsPage.tsx`](../web/src/routes/ApiDocsPage.tsx)).
- To send incidents to a chat, a pager, a mailbox or a webhook without a server setting, a tenant sets up its own [notification channels](alerting.md#channels). The connectors on this page add tickets and status sync.

## Transport security and secrets

- **[TLS](glossary.md#tls) (Transport Layer Security).** Every connector uses the hardened HTTP client from `internal/crypto`. It validates server certificates and sets a minimum of TLS 1.2 ([`http.go:37-40`](../internal/notify/http.go), [`tls.go:40-42`](../internal/crypto/tls.go), [`tls.go:203-219`](../internal/crypto/tls.go)). The code never sets `InsecureSkipVerify` ([`tls.go:101`](../internal/crypto/tls.go)).
- **Private [CA](glossary.md#ca) (certificate authority).** `PROBECTL_NOTIFY_CA_FILE` replaces the system roots for connector delivery and `POST /v1/oncall/test` ([`configuration.md`](configuration.md#on-call--itsm-integration), [`control/notify.go:217-229`](../internal/control/notify.go), [`oncallapi.go:175-178`](../internal/control/oncallapi.go)). A privately signed endpoint without the bundle fails certificate validation *(unverified: no test in this repository exercises that failure; it follows from the system-root default at [`tls.go:40-52`](../internal/crypto/tls.go))*. If the bundle cannot be loaded when the control plane builds the dispatcher, it logs an error and leaves **all** delivery off ([`control/notify.go:189-195`](../internal/control/notify.go)).
- **HTTPS endpoints.** Remote endpoints must be `https://` ([`config.go:3180-3190`](../internal/config/config.go)). The Autotask and HaloPSA connectors require `https://` even on loopback ([`http.go:91-98`](../internal/notify/http.go)).
- **Redirects.** The default client follows at most 5 redirects and rejects an HTTPS-to-HTTP downgrade, a cross-origin hop on a request that carries credential headers, and loopback, link-local or metadata targets ([`tls.go:238-284`](../internal/crypto/tls.go)). The Autotask and HaloPSA connectors follow no redirect at all, so a form body or API key never reaches another host ([`http.go:100-111`](../internal/notify/http.go)).
- **Proxy.** The client honors `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` ([`tls.go:208-212`](../internal/crypto/tls.go)).
- **Timeouts.** One HTTP client call is bounded at 15 seconds ([`http.go:40`](../internal/notify/http.go)). The dispatcher also bounds each attempt at 10 seconds ([`dispatch.go:22`](../internal/notify/dispatch.go)).
- **Failure text.** An endpoint URL can carry a credential in its path or query. The delivery code replaces request and transport errors with fixed messages, and reports a provider rejection as the method and status code only. The endpoint and the response body stay out of the logs ([`http.go:55-81`](../internal/notify/http.go)). Provider responses are read up to 64 KiB ([`http.go:26`](../internal/notify/http.go)).
- **Signing.** Signatures use HMAC-SHA256 through `internal/crypto` ([`psa.go:113`](../internal/notify/psa.go), [`inbound.go:40`](../internal/notify/inbound.go)).

## Inbound status sync

An on-call engineer closes the ServiceNow ticket. probectl resolves the incident and syncs that resolution to the other connectors, but **never echoes it back to the origin**. The ticket is already closed, and re-closing it could ping-pong between two systems. The webhook handler passes the provider name as the `source`. The dispatcher skips the connector with that name, and still marks the origin's link `resolved` so the mirror stays accurate ([`dispatch.go:116-125`](../internal/notify/dispatch.go), [`dispatch.go:340-358`](../internal/notify/dispatch.go), [`control/notify.go:318-322`](../internal/control/notify.go)). A resolution that starts in probectl uses source `api`, which matches no connector, so every linked system is resolved ([`incidents.go:729-739`](../internal/control/incidents.go)).

### The webhook

A **webhook** is an HTTP POST another system makes to you when something happens. Anyone who can reach the URL can attempt one, so probectl authenticates each delivery and does not use a session.

`POST /ingest/itsm/{provider}/{id}` is mounted off `/v1`, like the change webhook ([`server.go:750-753`](../internal/control/server.go)). The served OpenAPI document declares two security schemes for it: a signature header or a token header. Session cookies and API bearer tokens do not authenticate it ([`openapi.json`](../internal/control/openapi.json), checked by [`openapi_itsm_test.go:11-62`](../internal/control/openapi_itsm_test.go)). The generated SDK (software development kit) method `IngestItsmStatus` takes only the provider, the ID and a body ([`sdk.gen.go:6379-6383`](../pkg/sdk/sdk.gen.go)), so a caller must add the webhook header itself. Its normal bearer token does not replace it.

Send one of:

- `X-Probectl-Signature: sha256=<hex HMAC-SHA256 of the exact body bytes>`; or
- `X-Probectl-Token: <the shared secret>`, over HTTPS.

A signature, when present, takes precedence: a bad signature is rejected even if a correct token comes with it ([`inbound.go:27-46`](../internal/notify/inbound.go)). An **HMAC** is a keyed hash over the body. Only a sender that holds the secret can produce a valid one, and it covers the content, so a tampered body fails. The token comparison runs in constant time, so response timing does not leak the secret byte by byte ([`crypto.go:158-166`](../internal/crypto/crypto.go)). A delivery sent with no secret configured is rejected ([`inbound.go:32-34`](../internal/notify/inbound.go)).

The handler runs these steps in order ([`control/notify.go`](../internal/control/notify.go)):

| Step | Check | Response when it fails |
| --- | --- | --- |
| 1 | The body is at most 1 MiB for any credential ID. | `413`; `400` when unreadable |
| 2 | The `id` is configured and its provider matches the URL (case-insensitive). | `401`, the same body for every authentication failure ([`change.go`](../internal/control/change.go)) |
| 3 | The signature or token verifies. | `401`, before any lifecycle lookup or state change |
| 4 | The authenticated credential's tenant is not suspended or offboarded. | `403`; `503` with code `tenant_quarantined` for a quarantined tenant ([`errors.go:176-182`](../internal/control/errors.go)); `503` when the lifecycle state cannot be read ([`tenantstatus.go:148-173`](../internal/control/tenantstatus.go)) |
| 5 | The body parses. | `400` |
| 6 | The link lookup, the incident update and the audit record run in one tenant transaction. | `500` |

A rejected delivery (`400`, `401` or `403`) counts against a per-client-IP and a per-credential-ID rate limit. A limited caller gets `429` with a `Retry-After` header ([`authlimit.go:118-154`](../internal/control/authlimit.go)).

The delivery is **bound to the credential's tenant**. The `id` selects the tenant, never a value in the payload. The link lookup runs inside that tenant's transaction, so one tenant cannot resolve another's incident even when two tenants hold the same external reference ([`control/notify.go`](../internal/control/notify.go)). The body is untrusted and is read with a size limit by the same handler.

### Accepted payloads

probectl understands ServiceNow and Jira shapes natively. Every provider, PagerDuty and Opsgenie included, also accepts the portable contract ([`inbound.go:55-144`](../internal/notify/inbound.go)).

| Shape | Body | Counts as resolved |
| --- | --- | --- |
| Portable | `{"external_ref": "probectl-<incident id>", "status": "resolved"}` | `status` is `resolved` or `closed` |
| ServiceNow | `{"sys_id": "...", "number": "...", "state": "6"}` | `state` is `6`, `7`, `resolved` or `closed` |
| Jira | an issue webhook with `issue.key` and `issue.fields.status.statusCategory.key` | the category key is `done` |

The `external_ref` is the reference probectl stored when it opened the object. For PagerDuty and Opsgenie that is the dedup key or alias, for ServiceNow the `sys_id`, for Jira the issue key, and for Autotask and HaloPSA the numeric ticket ID as a string ([`oncall.go:64`](../internal/notify/oncall.go), [`itsm.go:68`](../internal/notify/itsm.go), [`itsm.go:154`](../internal/notify/itsm.go), [`autotask.go:327`](../internal/notify/autotask.go), [`halopsa.go:233`](../internal/notify/halopsa.go)).

A valid status that is not a resolution, `acknowledged` included, is an accepted no-op. It does not acknowledge an alert or change the incident. An unknown external reference, an incident that is already resolved, and a duplicate delivery also return `202` with `"resolved": false` ([`control/notify.go:291-312`](../internal/control/notify.go)). A resolution sets the incident to resolved, writes an `incident.resolve` audit record with the actor `webhook:<provider>`, and then syncs the other connectors ([`control/notify.go:306-322`](../internal/control/notify.go)). The handler logs `itsm webhook ingested` with the provider, tenant and result ([`control/notify.go:323`](../internal/control/notify.go)).

The offline API explorer builds its example body from the first documented payload alternative, which is the portable one ([`ApiDocsPage.tsx:282-286`](../web/src/routes/ApiDocsPage.tsx)). Replace its reference with the linked external reference before you send it. Webhook authentication is still required.

The handler uses the provider name from the URL as typed for the link lookup, so use the lowercase connector name ([`control/notify.go:292`](../internal/control/notify.go)).

## Vendor-neutral PSA lifecycle

The `psa` connector sends a portable `probectl-psa-ticket/v1` JSON envelope for `create`, `update`, `resolve` and `reopen`. The receiving workflow maps the envelope to its own PSA. A create succeeds only when the receiver answers `2xx` with JSON that holds a non-empty `external_ref`; `status` is optional and defaults to `open` ([`psa.go:120-130`](../internal/notify/psa.go)).

Each request carries these headers ([`psa.go:111-115`](../internal/notify/psa.go), [`http.go:62-63`](../internal/notify/http.go)):

| Header | Value |
| --- | --- |
| `X-Probectl-Contract` | `probectl-psa-ticket/v1` |
| `X-Probectl-Signature` | `sha256=` and the hex HMAC-SHA256 of the exact body bytes |
| `Idempotency-Key` | `probectl:<incident id>:<action>:<signal count>`; for `resolve` and `reopen`, `probectl:<incident id>:<action>` ([`psa.go:92-95`](../internal/notify/psa.go)) |
| `User-Agent` | `probectl-oncall` |

The body has these fields ([`psa.go:29-47`](../internal/notify/psa.go)):

| Field | Content |
| --- | --- |
| `contract`, `idempotency_key`, `action` | the contract version, the same key as the header, and the action |
| `tenant_scope_digest` | `sha256:` and the hex [SHA-256](glossary.md#sha-256) (Secure Hash Algorithm, 256-bit) of the tenant ID ([`psa.go:96`](../internal/notify/psa.go)) |
| `external_ref` | the receiver's ticket reference; omitted on `create` |
| `ticket.external_key` | the incident ID |
| `ticket.title` | `probectl incident <incident id>` |
| `ticket.status`, `ticket.severity` | incident status (`open` when empty) and severity |
| `ticket.opened_at`, `ticket.last_seen_at`, `ticket.signal_count` | start time, last-seen time, number of correlated signals |
| `ticket.evidence` | a fixed text that says the redacted evidence stays in probectl and points to a signed incident export |

The body holds **no** raw tenant ID, target, incident title, signal payload or credential ([`psa.go:49-51`](../internal/notify/psa.go), checked by `TestPSALifecycleContractIsSignedRedactedAndStable` at [`notify_test.go:476`](../internal/notify/notify_test.go)). The empty-secret case is refused before any request ([`psa.go:85-87`](../internal/notify/psa.go)).

New correlated signals emit idempotent `update` transitions. An explicit `incident.write` resolve emits `resolve`. Setting the incident back to `open` emits `reopen` and is audited as `incident.reopen` ([`incidents.go:705-711`](../internal/control/incidents.go), [`audit_policy.go:393`](../internal/control/audit_policy.go)).

[Provider-plane](glossary.md#provider-plane) operators have no implicit write path into a tenant. Before they act as an authorized tenant principal they need the tenant-consented, time-bounded [break-glass](glossary.md#break-glass) flow ([`guardrails.md`](guardrails.md) G7-1, [Provider plane](provider-plane.md)).

### Autotask ticket mapping

Set one `autotask` connector per tenant ([`config.go:3169-3173`](../internal/config/config.go)). The endpoint is the tenant's Autotask zone URL: `https`, no credentials, query or fragment, and a path that ends in `/atservicesrest/v1.0` ([`autotask.go:40-44`](../internal/notify/autotask.go), [`http.go:91-98`](../internal/notify/http.go)). The fourth field is a secret reference that resolves to a JSON document, which the control plane loads at startup. Unknown JSON fields and trailing documents are rejected ([`autotask.go:146-165`](../internal/notify/autotask.go)).

```sh
PROBECTL_NOTIFY_CONNECTORS='00000000-0000-4000-8000-000000000001|autotask|https://webservices4.autotask.net/atservicesrest/v1.0|env:AUTOTASK_CONNECTOR_JSON'
```

```json
{
  "username": "<Autotask API user>",
  "api_secret": "<Autotask API secret>",
  "integration_code": "<Autotask integration code>",
  "company_id": 101,
  "contract_id": 203,
  "queue_id": 7,
  "priority": 2,
  "open_status": 1,
  "resolved_status": 5,
  "due_after": "48h",
  "progress_field": "probectl progress",
  "console_origin": "https://probectl.example.com"
}
```

| Field | Rule |
| --- | --- |
| `username`, `api_secret`, `integration_code` | required, no line breaks ([`autotask.go:45-49`](../internal/notify/autotask.go)) |
| `company_id`, `priority` | required, greater than 0 |
| `open_status`, `resolved_status` | required, greater than 0, and different from each other |
| `due_after` | required Go duration such as `48h`; the ticket due time is the creation time plus this value ([`autotask.go:158-163`](../internal/notify/autotask.go), [`autotask.go:318`](../internal/notify/autotask.go)) |
| `progress_field` | required name of a user-defined ticket field that receives `<n> signals, last seen <RFC 3339 time>` ([`autotask.go:231-234`](../internal/notify/autotask.go)) |
| `console_origin` | required HTTPS origin of the probectl console, no path |
| `contract_id`, `queue_id` | optional; when omitted, probectl leaves the field out of the request ([`autotask.go:195-207`](../internal/notify/autotask.go)) |

The IDs come from the tenant's Autotask setup *(unverified: the repository only checks that they are positive)*. The connector sets `externalID` to `pbctl-` followed by 40 hex characters of the SHA-256 of the tenant and incident IDs ([`autotask.go:214-222`](../internal/notify/autotask.go)). The description holds the severity, the signal count and a link of the form `<console_origin>/ui/incidents?incident=<id>`. The text tells the reader to open the incident in the authenticated console to export its signed evidence ([`autotask.go:224-229`](../internal/notify/autotask.go), [Incident evidence](incident-evidence.md)).

The API user must be able to query, read, create and patch tickets, because the connector makes those calls ([`autotask.go:241-251`](../internal/notify/autotask.go), [`autotask.go:319-328`](../internal/notify/autotask.go), [`autotask.go:363-373`](../internal/notify/autotask.go)) *(unverified: how Autotask names those permissions)*.

**Ownership checks.** Before every update the connector reads the ticket and requires the ticket ID, the company, the external ID and, when `contract_id` is set, the contract to match ([`autotask.go:236-239`](../internal/notify/autotask.go), [`autotask.go:354-369`](../internal/notify/autotask.go)).

**Create recovery.** Before it creates a ticket, the dispatcher reserves the link in the tenant's incident store ([`integrations.go:50-60`](../internal/store/integrations.go)). Then the connector queries Autotask for a ticket with the same company and external ID, and creates one only when none exists ([`autotask.go:306-313`](../internal/notify/autotask.go)). If the answer to a create is lost, a later pass recovers the ticket by the same query. The dispatcher publishes the link once the query finds a single matching ticket. The reservation is released when the create definitely failed or was never attempted: a rejection (HTTP 400, 401, 403, 404 or 422), or a lookup, validation or OAuth token failure that returns `errTicketCreateRejected` ("rejected or never attempted"). A later pass can then try again ([`dispatch.go:27`](../internal/notify/dispatch.go), [`dispatch.go:280-324`](../internal/notify/dispatch.go), [`http.go:113-123`](../internal/notify/http.go), [`autotask.go:306-317`](../internal/notify/autotask.go), [`halopsa.go:197-227`](../internal/notify/halopsa.go)). An ambiguous failure keeps the reservation.

**Status readback.** Each reconciliation pass (every minute) reads up to 50 of the tenant's open linked tickets in one authenticated query. The query asks for those ticket IDs with the mapped resolved status, and it must come back as a complete page ([`status.go:14-79`](../internal/notify/status.go), [`autotask.go:266-304`](../internal/notify/autotask.go), [`autotask.go:98-100`](../internal/notify/autotask.go)). The cursor rotates through the open tickets, so an older incident is still reached ([`status.go:46-52`](../internal/notify/status.go)). A confirmed resolved status updates the incident and its link together, after the store checks that both local row versions are still current. The change is audited as `incident.resolve` with the actor `connector:autotask`, and the other connectors are notified ([`control/notify.go:133-165`](../internal/control/notify.go), [`integrations.go:104-118`](../internal/store/integrations.go)). The readback skips a tenant whose lifecycle status is not active ([`control/notify.go:119-122`](../internal/control/notify.go)). Reference: [Autotask REST query fields and pagination](https://www.autotask.net/help/developerhelp/content/apis/rest/API_Calls/REST_Advanced_Query_Features.htm).

An Autotask workflow can instead send `{"external_ref":"12345","status":"resolved"}` to `/ingest/itsm/autotask/<id>`, using a separate tenant-bound inbound credential. Use the numeric ticket ID as a string and sign the body. probectl matches the ticket through the tenant's stored link and does not echo the resolution back to Autotask. Reference: [Autotask tickets and field requirements](https://autotask.net/help/developerhelp/content/apis/rest/Entities/TicketsEntity.htm).

### HaloPSA ticket mapping

Set one `halopsa` connector per tenant ([`config.go:3169-3173`](../internal/config/config.go)). The endpoint is the HTTPS origin of the Halo instance, with no path. The fourth field is a secret reference that resolves to a JSON object ([`halopsa.go:54-82`](../internal/notify/halopsa.go), [`halopsa_auth.go:38-40`](../internal/notify/halopsa_auth.go)).

```sh
PROBECTL_NOTIFY_CONNECTORS='00000000-0000-4000-8000-000000000001|halopsa|https://tenant.halopsa.example.com|env:HALOPSA_CONNECTOR_JSON'
```

```json
{
  "client_id": "<Halo API application ID>",
  "client_secret": "<Halo API application secret>",
  "customer_id": 42,
  "contract_id": 17,
  "ticket_type_id": 5,
  "priority_id": 2,
  "open_status": 1,
  "resolved_status": 9,
  "progress_field_id": 123,
  "due_after": "48h",
  "console_origin": "https://probectl.example.com"
}
```

| Field | Rule |
| --- | --- |
| `client_id`, `client_secret` | required, from a Halo API application that uses client credentials |
| `scope` | optional OAuth scope; defaults to `all` ([`halopsa_auth.go:45-48`](../internal/notify/halopsa_auth.go)) |
| `customer_id`, `ticket_type_id`, `priority_id` | required, greater than 0 |
| `open_status`, `resolved_status` | required, greater than 0, and different from each other |
| `progress_field_id` | required ID of the custom field that receives the progress text |
| `due_after`, `console_origin` | required, as for Autotask |
| `contract_id`, `site_id`, `user_id` | optional; omit `contract_id` to use the customer mapping alone |

The rules are in [`halopsa.go:54-82`](../internal/notify/halopsa.go). The type, priority and status IDs come from the Halo instance. Set `site_id` and `user_id` when the ticket type requires them *(unverified: which ticket types require them is Halo-side)*.

The connector asks Halo for an OAuth token at `<origin>/auth/token` with the `client_credentials` grant, caches it per connection, refreshes it after 90% of its lifetime, and drops it on a `401`. It never replays a write ([`halopsa_auth.go:116-164`](../internal/notify/halopsa_auth.go)). API calls go to `<origin>/api/...`. The account behind the application needs rights to read and write tickets for the mapped customer, and to read the contract when `contract_id` is set ([`halopsa.go:142-158`](../internal/notify/halopsa.go)) *(unverified: how Halo names those permissions)*. Reference: [Halo client credentials](https://api.usehalo.com/reference/get_new-endpoint).

The ticket links to the authenticated incident view, where an authorized operator can export signed evidence ([`halopsa.go:212-221`](../internal/notify/halopsa.go)). probectl stores the incident key in Halo's third-party ticket ID field (`third_party_id_string`) and uses it to recover a create after an interrupted response ([`halopsa.go:236-255`](../internal/notify/halopsa.go)). It verifies the customer, the incident's key and the configured contract before it changes a ticket ([`halopsa.go:160-169`](../internal/notify/halopsa.go)). Periodic readback checks the resolved status of up to **eight** linked tickets per reconciliation pass ([`halopsa.go:285-336`](../internal/notify/halopsa.go)). A resolution applies only while the same local incident and link versions remain current ([`integrations.go:104-118`](../internal/store/integrations.go)). Reference: [Halo Swagger](https://www.usehalo.com/swagger).

For the portable signed webhook, use `/ingest/itsm/halopsa/<id>` with the tenant's separate inbound credential and the numeric Halo ticket ID as a string.

### HaloPSA usage billing (MSP)

HaloPSA billing sync remains preview pending an authorized sandbox test ([`product-contract.json:420`](contract/product-contract.json)).

The sync sets the count on two existing Halo subscriptions, one for monitored devices and one for registered agents. It reads and writes the `SoftwareLicence` resource of the Halo instance (the Halo record type that holds a subscription's count; [`halopsa.go:50-59`](../ee/billing/halopsa.go)), and creates no invoice ([`halopsa.go:61-98`](../ee/billing/halopsa.go)). Set the subscriptions up in Halo first, and link each to its recurring invoice line *(unverified: the repository does not exercise Halo's invoicing)*. Limiting the Halo API application to the intended customer, and keeping this credential apart from the ticket connector, is sensible practice *(unverified: the code accepts any credential that works)*. Reference: [Halo usage billing and recurring invoices](https://www.usehalo.com/guides/2789?891281fb_page=2).

Point `PROBECTL_HALO_PSA_BILLING_CONFIG` at a deployment secret reference, such as `env:HALO_BILLING_ROUTES_JSON`, that resolves to a JSON array. A value that is not a secret reference stops startup ([`ee_attach.go:157-172`](../cmd/probectl-control/ee_attach.go)).

```json
[
  {
    "tenant_id": "00000000-0000-4000-8000-000000000001",
    "origin": "https://tenant.halopsa.example.com",
    "client_id": "<Halo API application ID>",
    "client_secret": "<Halo API application secret>",
    "customer_id": 42,
    "devices_subscription_id": 123,
    "agents_subscription_id": 124
  }
]
```

Set at most one mapping per tenant, and no tenant may appear in both the Halo and the Autotask billing configuration. Each Halo instance (host and port) may use a subscription only once across tenants ([`psa_sync.go:111-153`](../ee/billing/psa_sync.go)). The optional `scope` limits the OAuth permissions requested from Halo ([`halopsa_auth.go:45-48`](../internal/notify/halopsa_auth.go)).

The worker runs only when the license includes metering ([`ee_attach.go:71-73`](../cmd/probectl-control/ee_attach.go), [`ee_attach.go:157`](../cmd/probectl-control/ee_attach.go)). It runs as a single cluster-wide singleton, checks quantities on startup and every 15 minutes, and stops writing when the license becomes read-only ([`ee_attach.go:184-189`](../cmd/probectl-control/ee_attach.go), [`psa_sync.go:171-199`](../ee/billing/psa_sync.go)). It does not use `PROBECTL_NOTIFY_CA_FILE`: the billing writer gets the default hardened client with the system roots ([`ee_attach.go:183`](../cmd/probectl-control/ee_attach.go), [`http.go:84-89`](../internal/notify/http.go)).

The inventory comes from one database query ([`psa_sync.go:310-344`](../ee/billing/psa_sync.go)):

- A **monitored device** is a canonical device with a current configured device target in a [routing context](glossary.md#routing-context). Several pollers on the same device count once.
- The **agent count** is every registered agent, offline ones included. An agent whose identity was permanently revoked drops out, and its targets drop out of the device count at the next calculation.

The worker reads both subscriptions, sends only the quantities that changed, then reads them back to confirm ([`halopsa.go:80-121`](../ee/billing/halopsa.go)). Before it sends, it commits `billing.psa.sync.requested` in the tenant audit stream **with a tenant-owned pending row in the same database transaction**. That event records the device and agent counts, the customer ID and the subscription IDs. After confirmed readback, the worker deletes only that attempt's pending row and commits `billing.psa.sync.result` with outcome `confirmed` in one transaction. If inventory changes before sending, it records `unconfirmed` instead. A lost response or process restart leaves the row pending; the next pass reads the configured subscriptions again and retries only the same absolute quantities, so a write already applied by Halo is confirmed without a second POST ([`psa_sync.go`](../ee/billing/psa_sync.go), [`halo_journal.go`](../ee/billing/halo_journal.go)). A changed subscription mapping or unavailable vendor keeps the attempt pending and logs a warning until readback can establish the result. The pending row is tenant scoped by FORCE-RLS and is not pruned with audit retention.

### Autotask usage billing (MSP)

Autotask billing sync remains preview pending an authorized sandbox test ([`product-contract.json:420`](contract/product-contract.json)).

The route names two distinct contract services, one for monitored devices and one for registered agents. The worker verifies that the contract belongs to the company and has the configured contract type before it uses either service. It calls four Autotask resources: it reads the contract, the contract service and the contract service units, and it creates Contract Service Adjustments ([`autotask.go:115-157`](../ee/billing/autotask.go), [`autotask_write.go:185-202`](../ee/billing/autotask_write.go)). The API user needs rights for those calls *(unverified: how Autotask names them)*. Reference: [Autotask contract service adjustments](https://autotask.net/help/developerhelp/content/apis/rest/entities/ContractServiceAdjustmentsEntity.htm).

Set `PROBECTL_AUTOTASK_PSA_BILLING_CONFIG` to a deployment secret reference, such as `env:AUTOTASK_BILLING_ROUTES_JSON`, that resolves to a JSON array.

```json
[
  {
    "tenant_id": "00000000-0000-4000-8000-000000000001",
    "zone_url": "https://webservices4.autotask.net/atservicesrest/v1.0",
    "username": "<Autotask API user>",
    "api_secret": "<Autotask API secret>",
    "integration_code": "<Autotask integration code>",
    "company_id": 42,
    "contract_id": 17,
    "recurring_contract_type": 6,
    "devices_contract_service_id": 123,
    "agents_contract_service_id": 124
  }
]
```

Every ID must be greater than 0, and the two contract service IDs must differ ([`autotask.go:38-52`](../ee/billing/autotask.go)). `recurring_contract_type` must equal the contract's `contractType` value, which the worker compares ([`autotask.go:127-129`](../ee/billing/autotask.go)). The contract service IDs identify existing lines on that contract. The worker counts the same tenant inventory as the Halo sync and checks every 15 minutes. Configure one route per tenant, and give each route its own contract services ([`autotask_write.go:26-57`](../ee/billing/autotask_write.go)).

The worker reads each line on its own. If one service is unavailable, reconciliation can still proceed for the other service on the same verified contract ([`autotask_write.go:59-72`](../ee/billing/autotask_write.go)). Before it uses a line, the worker verifies the contract: company, contract type, bill-to company and billing period ([`autotask.go:123-131`](../ee/billing/autotask.go)). A calendar end date, including one serialized as midnight UTC, includes the last UTC billing day. A non-midnight timestamp keeps its exact cutoff ([`autotask.go:75-86`](../ee/billing/autotask.go)).

An adjustment changes the vendor's count by a signed delta ([`autotask_journal.go:55-66`](../ee/billing/autotask_journal.go)). Each send has a durable journal row and two audit events. The row and the `requested` event share one transaction at reservation; the `resolved` event is written later, in its own transaction, when the row is deleted:

1. `billing.autotask.adjustment.requested` records the company, contract, effective time, previous units, desired units and unit change ([`autotask_journal.go:85-98`](../ee/billing/autotask_journal.go)).
2. The worker sends the adjustment and reads the units back for the original effective period.
3. `billing.autotask.adjustment.resolved` records the outcome (`quantity_observed` or `not_sent`) and deletes the journal row ([`autotask_journal.go:143-179`](../ee/billing/autotask_journal.go)).

If the response is uncertain, the journal row stays. Each later run reads the original effective period and waits for the desired quantity before it attempts another adjustment on that line ([`autotask_write.go:85-94`](../ee/billing/autotask_write.go)). The tenant audit request shows the original effective time and target quantity. If Autotask confirms the adjustment never applied, reconcile that dedicated line in Autotask to the logged quantity for the effective period. The worker then sees the desired quantity and closes the journal row. Keep the line assigned to the same tenant while an adjustment is pending. Reference: [Autotask contract service units](https://ww16.autotask.net/help/developerhelp/content/apis/rest/Entities/ContractServiceUnitsEntity.htm).

## Idempotency and recovery

The dispatcher checks the durable link before it opens anything. Pager connectors also send a stable `dedup_key` or `alias` derived from the incident ID, so the pager service coalesces repeated triggers ([`oncall.go:59-65`](../internal/notify/oncall.go), [`notify.go:160-163`](../internal/notify/notify.go)). The PSA `Idempotency-Key` does the same for a PSA receiver. Jira and ServiceNow revisions replace fields on the linked ticket. Their create requests, and a chat post, can repeat if the provider commits the request and its response is lost before probectl records the link.

Autotask and HaloPSA use the reservation described above, so a lost create is recovered by lookup instead of repeated.

A provider call has a 10-second deadline per attempt, and the dispatcher makes three attempts with a short pause between them (50 ms, then 100 ms) ([`dispatch.go:20-25`](../internal/notify/dispatch.go), [`dispatch.go:509-523`](../internal/notify/dispatch.go)). A ticket create through the reservation path is attempted once per pass and is recovered by the next pass ([`dispatch.go:280-324`](../internal/notify/dispatch.go)). A failure is logged with the connector and incident, and never stops the other connectors ([`dispatch.go:259-262`](../internal/notify/dispatch.go)).

The queue lives in the process. To cover a crash, `RunReconciler` runs at startup and then every minute ([`serve_runtime.go:689-695`](../cmd/probectl-control/serve_runtime.go)). For each tenant that has connectors it lists the tenant's incidents and compares each with its durable link. It then repairs a missed create, update, resolve or reopen, and polls ticket status ([`dispatch.go:425-479`](../internal/notify/dispatch.go)). The list holds the 500 most recently seen incidents of the tenant ([`control/notify.go:167-176`](../internal/control/notify.go), [`incidents.go:170-192`](../internal/store/incidents.go)), so an older incident that missed a transition is not repaired.

If a crash happens after the receiver accepted a request but before probectl stored the link and revision, the receiver **must** honor the supplied idempotency key so the replay coalesces. The result is durable final-state convergence. It is not a transactional, exactly-once event outbox, and it does not deliver every brief intermediate state.

## Audit

Each page or ticket that the dispatcher opens, resolves or reopens adds a `notify.delivery` record to the tenant's audit stream, in the same transaction as the stored link ([`control/notify.go:59-89`](../internal/control/notify.go)). The actor is `connector:<provider>`, the target is the incident ID, and the data holds the connector, its status, the external reference and the incident revision. A ticket refresh for new evidence keeps the same status and adds no record. A failed delivery adds no record, because the record is written with the confirmed link. The record holds no credential and no endpoint URL.

| Action | When | Actor |
| --- | --- | --- |
| `notify.delivery` | a link is created or changes status | `connector:<provider>` |
| `notify.test_delivery` | an operator sends a test, recorded before the request ([`oncallapi.go:187-194`](../internal/control/oncallapi.go)) | the calling principal |
| `incident.resolve`, `incident.reopen` | `PATCH /v1/incidents/{id}` ([`incidents.go:705-724`](../internal/control/incidents.go)) | the calling principal |
| `incident.take`, `incident.release` | `PATCH /v1/incidents/{id}` with `taken`, or acknowledging an alert ([`incident_taken.go`](../internal/control/incident_taken.go)) | the calling principal |
| `incident.resolve` | an inbound webhook resolves the incident ([`control/notify.go:311-312`](../internal/control/notify.go)) | `webhook:<provider>` |
| `incident.resolve` | status readback resolves the incident ([`control/notify.go:157-158`](../internal/control/notify.go)) | `connector:<provider>` |
| `billing.psa.sync.requested`, `billing.psa.sync.result`, `billing.autotask.adjustment.requested`, `billing.autotask.adjustment.resolved` | PSA billing sync | `system:psa-billing` |

[Audit](audit.md) explains the stream.

## Configuration

[Configuration](configuration.md#on-call--itsm-integration) lists `PROBECTL_NOTIFY_CONNECTORS`, `PROBECTL_NOTIFY_INBOUND`, `PROBECTL_NOTIFY_CA_FILE`, `PROBECTL_HALO_PSA_BILLING_CONFIG` and `PROBECTL_AUTOTASK_PSA_BILLING_CONFIG`. This page gives the formats and examples.

Vendor-neutral PSA example. It is off unless you configure it:

```text
PROBECTL_NOTIFY_CONNECTORS=00000000-0000-4000-8000-000000000001|psa|https://psa-bridge.example.com/probectl|<hmac-secret>
PROBECTL_NOTIFY_INBOUND=psa1:00000000-0000-4000-8000-000000000001:psa:<hmac-secret-of-at-least-32-bytes>
```

The outbound HMAC secret and the inbound secret are separate settings. Use a secret of at least 32 bytes for the inbound one.

## Failure modes

| Symptom | Cause | Where to look |
| --- | --- | --- |
| The control plane stops at startup with `PROBECTL_NOTIFY_CA_FILE must be a readable PEM bundle` | the CA file is unreadable or holds no certificate | [`config.go:1636-1638`](../internal/config/config.go) |
| Startup error `entry N: ...` for a connector or inbound credential | wrong field count, unknown provider, plain `http` on a remote host, empty required secret, or a short inbound secret | [`config.go:3129-3227`](../internal/config/config.go) |
| Log `notify: connector configuration is invalid; skipping` | the connector's JSON settings do not parse or fail a rule | [`control/notify.go:198-203`](../internal/control/notify.go) |
| Log `notify: PROBECTL_NOTIFY_CA_FILE is unusable; on-call/ITSM delivery stays off` | the CA bundle failed to load when the dispatcher was built | [`control/notify.go:189-195`](../internal/control/notify.go) |
| Log `notify: open failed` (or `resolve failed`, `update failed after retries`) with `HTTP <status>` | the provider rejected the request | [`http.go:28-35`](../internal/notify/http.go), [`dispatch.go:259-262`](../internal/notify/dispatch.go) |
| Webhook returns `401` | unknown ID, provider mismatch, missing or wrong signature or token | [`change.go:45-47`](../internal/control/change.go) |
| Webhook returns `202` with `"resolved": false` | unknown reference, already-resolved incident, or a status that is not a resolution | [`control/notify.go:291-312`](../internal/control/notify.go) |
| Webhook returns `403` | the credential's tenant is suspended or offboarded | [`tenantstatus.go:169-173`](../internal/control/tenantstatus.go) |
| `POST /v1/oncall/test` returns an unavailable error | the test delivery failed; check the connector ID and the provider | [`oncallapi.go:206-208`](../internal/control/oncallapi.go) |

## Out of scope

probectl is not a [SIEM](glossary.md#siem) (security information and event management; see [SIEM export](siem.md)) and not a [CMDB](glossary.md#cmdb) (configuration management database). It does not own on-call schedules or escalation policies; those stay in PagerDuty and Opsgenie. Connectors mirror the incident outward, and nothing here remediates.
