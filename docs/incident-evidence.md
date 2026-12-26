# Incident evidence

> - **Kind:** Concept
> - **What it is:** How probectl turns signals from every [telemetry plane](glossary.md#telemetry-plane) into one tenant-scoped [incident](glossary.md#incident), and the records an operator keeps about it: the investigation journal, shared snapshots and the signed evidence package.
> - **Why it exists:** An outage touches several planes at once. This page explains how the evidence is grouped, how much of it one read returns, and which record to use to take it out of probectl: a private note, a redacted snapshot for a colleague, or a signed package for a third party.
> - **Use it when:** You are reading an incident, writing down what you found, sharing a redacted view, handing evidence to a carrier or auditor, or checking why an incident has fewer signals than you expect.
> - **Read before:** [Alerting](alerting.md), which owns the rules and the [alert](glossary.md#alert) state that raise most signals.
> - **Read after:** [AI root-cause analysis](ai-rca.md), which explains how the cited answer inside a snapshot or package is built.

An [incident](glossary.md#incident) is a library shelf: the correlator puts every related book (signal) on one shelf. The [journal](#the-investigation-journal) is your pencil notes on that shelf. A [shared snapshot](#shared-snapshots) is a library card: it lets a colleague in the same [tenant](glossary.md#tenant) read a redacted copy until the card expires. A [signed package](#signed-package-contents) is a sealed photocopy: the receiver can check the seal offline, and nothing later changes the copy.

## Incident timeline and correlation

A **signal** is one observation from one telemetry plane. It is a generic envelope: a free-form plane and kind, a severity, a `target` and a `prefix` that act as the correlation key, and an attribute map ([`incident.go`](../internal/incident/incident.go) lines 95-126). A new plane needs no schema change, because the attributes are stored as `jsonb` ([`0012_incidents.sql`](../migrations/0012_incidents.sql)).

```mermaid
flowchart LR
    P["Producers<br/>alerts, BGP, threat, device,<br/>path, flow, cost, SLO, ..."] -->|map to Signal| C["Correlator<br/>time window + target or prefix"]
    C -->|append or open| I["Incident + timeline<br/>incidents, incident_signals"]
    I --> A["/v1/incidents<br/>list, read, resolve, reopen"]
    A --> U["Incident room"]
```

### What raises a signal

Each producer maps its own event onto a signal and calls the correlator. These are the producers in the code at this commit. The list is not a promise that every one runs on every deployment: several need a feature or a rule to be configured first.

| Producer | Plane | Kind | Mapped in |
| --- | --- | --- | --- |
| Alert firing or resolved | `network` (`device` for trap and path-error rules, `flow` for saved-query rules) | `alert.firing`, `alert.resolved` | [`incidents.go`](../internal/control/incidents.go) lines 406-444 |
| Seasonal-baseline alert | `flow` | `alert.*` | [`alert_seasonal_incident.go`](../internal/control/alert_seasonal_incident.go) lines 190-193 |
| Saved flow-field alert | `flow` | `alert.field_change` | [`alert_field_source.go`](../internal/control/alert_field_source.go) line 128 |
| Distributed denial-of-service (DDoS) alert | `flow` | `alert.ddos_assessment` | [`alert_ddos_source.go`](../internal/control/alert_ddos_source.go) line 167 |
| Border Gateway Protocol ([BGP](glossary.md#bgp)) event from the analyzer, read off the bus | `bgp` | `bgp.<event type>` | [`incidents.go`](../internal/control/incidents.go) lines 452-472 and 625-640 |
| BGP visibility monitor | `bgp` | `bgp.visibility_*` | [`bgp_visibility_publish.go`](../internal/control/bgp_visibility_publish.go) lines 159-168 |
| BGP Monitoring Protocol ([BMP](glossary.md#bmp)) session loss | `bgp` | `bgp.session_loss` | [`bmp_session_detection.go`](../internal/store/bmp_session_detection.go) lines 105-110 |
| The route or path to a target changed | `network` | `path.change` | [`path_changes.go`](../internal/control/path_changes.go) lines 390-392 |
| Threat-intelligence indicator match | `threat` | `ioc.<category>` | [`threatintel.go`](../internal/control/threatintel.go) lines 159-162 |
| Transport Layer Security ([TLS](glossary.md#tls)) findings | `threat` | `tls.<kind>` | [`signals.go`](../internal/threat/signals.go) lines 62-65 |
| Network detection rules | `threat` | `ndr.<kind>` | [`ndr.go`](../internal/threat/ndr.go) lines 337-340 |
| Device syslog fault | `device` | `device.syslog.<kind>` | [`device_syslog_faults.go`](../internal/control/device_syslog_faults.go) line 150 |
| Device configuration policy violation | `device` | `device.config_policy_violation` | [`device_config_policy_archive.go`](../internal/control/device_config_policy_archive.go) lines 75-83 |
| Resolver Domain Name System ([DNS](glossary.md#dns)) finding from an agent | `device` | `dns.resolver.<kind>` | [`resolver_dns.go`](../internal/agenttransport/resolver_dns.go) lines 203-204 |
| Entity fault from an authenticated agent | per fault | per fault | [`entity_fault.go`](../internal/agenttransport/entity_fault.go) lines 74-79 and 106 |
| Agent-to-agent mesh degradation | `synthetic` | `a2a.mesh.degraded` | [`mesh.go`](../internal/a2a/mesh.go) lines 420-423 |
| Outage detection | `outage` | `outage.vantage_detected`, `outage.external_correlated` | [`outage/engine.go`](../internal/outage/engine.go) lines 266-269 and 304-307 |
| Service level objective ([SLO](glossary.md#slo)) burn | `slo` | `slo.burn_rate`, and `slo.over` at its end | [`slo/engine.go`](../internal/slo/engine.go) lines 480-506 |
| Cost budget exceeded | `cost` | `cost.budget_exceeded` | [`cost/engine.go`](../internal/cost/engine.go) lines 307-310 |
| Segmentation violation | `compliance` | `compliance.segmentation_violation` | [`validator.go`](../internal/compliance/validator.go) lines 267-270 |
| Real user monitoring ([RUM](glossary.md#rum)) | `rum` | per signal | [`rum/engine.go`](../internal/rum/engine.go) lines 419-422 |

Two rules shape what a producer may send.

- **No target and no prefix means no signal.** The correlator refuses a signal that has neither, and the error names the plane and kind ([`incident.go`](../internal/incident/incident.go) lines 198-216; [`correlator.go`](../internal/incident/correlator.go) line 284). Without a key the signal could never join anything and would open one incident of its own.
- **A plain route announcement is not a signal.** The BGP consumer drops `ROUTE_OBSERVATION` events. Only genuine anomalies such as an origin change, a possible hijack or leak, or an RPKI-invalid route correlate ([`incidents.go`](../internal/control/incidents.go) lines 625-632).

A silenced alert stops both its notifications and its incident signal, while the series stays listed as firing ([`active.go`](../internal/alert/active.go) lines 20-22; [`engine.go`](../internal/alert/engine.go) lines 374-383 and 987-994). [Alerting](alerting.md) owns silences.

### How the correlator groups signals

`Correlator.ingest` runs these steps for each signal ([`correlator.go`](../internal/incident/correlator.go) lines 268-340):

1. It refuses a signal with no tenant ID (lines 273-275) and one with no correlation key (line 284).
2. It clamps an `OccurredAt` that lies more than five minutes in the future to the ingest time and logs a warning (lines 290-300). `MaxFutureSkew` is `5 * time.Minute` (line 39). A far-future time would otherwise stretch the incident's window and swallow unrelated later signals.
3. It takes a per-tenant lock, and for the [Postgres](glossary.md#postgres) store a tenant-keyed advisory lock, so two replicas cannot both open an incident for one event (lines 311-330; [`incidents.go`](../internal/control/incidents.go) lines 375-382).
4. It loads the tenant's active correlation overrides and skips any incident an operator excluded the signal from ([`correlator.go`](../internal/incident/correlator.go) lines 367-448).
5. It joins the signal to an open incident of the same tenant when both tests pass ([`correlate.go`](../internal/incident/correlate.go) lines 18-47):
   - The signal is close in time. It may arrive up to one window before the incident started and up to one window after its last activity. `PROBECTL_INCIDENT_WINDOW` sets the window; [Configuration](configuration.md) holds the default.
   - The signal shares a target or prefix: the same target, an address inside the other's prefix (either direction), or overlapping prefixes ([`correlate.go`](../internal/incident/correlate.go) `targetsRelated`).
   - Two services on one host stay apart. A synthetic test alert names the probed port (`10.0.0.5:5432`), and a TLS finding names its URL, so two failures on different ports of one address or name are two incidents. A signal that names only the host (an address from BGP, a device, an [eBPF](glossary.md#ebpf) edge, or the name that a DNS test looks up) still joins any of them.
6. A signal that an agent measured looks for a common cause before it looks at targets: it joins the open incident that holds the same alert already, or the one whose cause explains it too, or one whose signals are all explained by the cause that this signal brings along ([below](#what-several-failures-have-in-common)).
   - An incident in which everything has been well again for more than a minute takes back its own alerts, and whatever its cause explains while that cause holds. Any other trouble is a new incident, however close it lies ([`correlator.go`](../internal/incident/correlator.go) `isOver`).
   - The title is that of the worst signal. A page that was slow and then fails is called after the failure, unless the incident has a common cause: that names it.
7. Two kinds of signal look further than the window:
   - **The end of an alert** joins the open incident that holds the alert, whether the test failed for five minutes or for five days. When a person has already resolved that incident, the recovery is only logged: good news alone opens no incident.
   - **A detection that comes back** joins its open incident for 24 hours after its last signal, when title and target are the same. A detector reports a steady caller about once an hour, and that is one incident, not one an hour ([`correlate.go`](../internal/incident/correlate.go) `repeats`).
8. No match opens a new incident. An alert's incident is titled after its test and the newest error that test reported, in words: `checkout failing: nothing listens at 10.0.0.5:8080`. The error as the network library wrote it stays in the test's results. A rule other than the default `Test failing` stays named, as in `checkout failing (service down): connection refused`, so two rules on one test stay apart ([`alert_describe.go`](../internal/control/alert_describe.go)); other alerts name the rule and the target. An incident's severity is the highest severity among its signals ([`incident.go`](../internal/incident/incident.go) lines 59-67; [`correlator.go`](../internal/incident/correlator.go) line 667).

When a signal or an incident went through an authenticated entity lookup that could not resolve a device, the two join only if they carry the same resolved context and entity. A reused private address never joins them ([`correlate.go`](../internal/incident/correlate.go) lines 22-38).

#### What several failures have in common

One bad line makes many tests fail: every page, ping and call of an office. Grouped by target that would be an incident for each of them, and none would name the line. So the [control plane](glossary.md#control-plane) asks which one thing explains the most of what is in trouble at that moment ([`cause.go`](../internal/incident/cause.go)):

| Cause | It explains | Title of the incident |
| --- | --- | --- |
| The place of an agent | What it measures, and what others measure to it | Connection trouble at probe-b |
| The way between two agents | What the two measure of each other | Connection trouble between probe-a and probe-b |
| The name service | Tests that got no address for a name, at one agent or everywhere | Names cannot be looked up |
| A network | Machines in one `/24` (IPv6: `/64`) that do not answer | Nothing answers in 10.20.0.0/24 |
| The server itself | Agents that go silent together | Several agents went silent at once |
| The routes of one place | Destinations that an agent reaches another way than before, all within ten minutes, while nothing fails | Several routes from probe-a changed |

What works at the same time speaks against a cause. It holds only if more speaks for it than against it, and only if it brings at least two things together. So one page that is down for everybody stays an incident about that page, and an agent with hundreds of tests does not get one because a few of them fail. A page that answers with an error speaks against a bad line, because the answer came.

The newest three rounds of each test count, with the limits of the [default rules](alerting.md#default-rules) for loss, calls and delay. They come from the tenant's own results alone ([`common_causes.go`](../internal/control/common_causes.go)).

The incident says in one sentence each how much is in trouble, how bad it is, who reaches the same targets without trouble and where to look first. The [API](glossary.md#api) returns it as `cause`. It may grow: what looked like the way between two offices becomes the line of one of them when its other tests fail too. A target of the incident that later fails for another agent as well opens an incident of its own, so that it is not hidden. A signal that was put in by mistake can be moved out like any other ([Explainable grouping](alerting.md#explainable-grouping-and-reversible-false-positive-overrides)).

The join is the payoff. A loss alert on `192.0.2.10` and a BGP possible-hijack on `192.0.2.0/24` land in one incident because the address is inside the prefix. The operator reads one story, not two alerts.

Every HTTPS result re-observes the same certificate, so an unchanged TLS finding on the same target is sent once an hour, not once per probe ([`finding_repeats.go`](../internal/control/finding_repeats.go)).

The bus delivers events at least once, and analyzers re-run. So every signal carries a content fingerprint of its tenant, plane, kind, target, prefix, time, text and attributes, and an event already on the timeline changes nothing ([`incident.go`](../internal/incident/incident.go) lines 128-156; [`correlator.go`](../internal/incident/correlator.go) lines 761-767; [`store/incidents.go`](../internal/store/incidents.go) line 611).

### Who is on it

Press **I'm on it** on the page of an incident, and your colleagues see your name in the list and on the page, with the time. **Give it back** takes your name off again, and **Take it over** puts yours in place of a colleague's. If two people press at the same moment, one of them is told who was faster.

You are then on all its firing alerts too, so these send no more reminders while you are at work ([Alerting](alerting.md#semantics-the-operator-contract)). It works the other way round as well: if you acknowledge an alert whose incident nobody has yet, that is yours now.

```sh
probectl incident take <incident-id>
probectl incident release <incident-id>
probectl incident resolve <incident-id>
```

These send `PATCH /v1/incidents/{id}` with `{"taken":true}`, `{"taken":false}` and `{"status":"resolved"}`. To take one from a colleague, name who has it: `{"taken":true,"taken_from":"<their user_id>"}`. Without that, or if somebody else took it meanwhile, the answer is `409` and says who has it. The audit trail records `incident.take` and `incident.release`, and what happened to the alerts ([`incident_taken.go`](../internal/control/incident_taken.go)). An incident that is opened again belongs to nobody.

### How an incident ends

Nobody has to clean up what ended by itself. Once a minute, one control-plane replica closes the incidents in which everything is over ([`incident_endings.go`](../internal/control/incident_endings.go)):

| `resolution` | When | Example |
| --- | --- | --- |
| `alerts_over` | Every alert in it has stopped, and every SLO in it is within its goal again, and one `PROBECTL_INCIDENT_WINDOW` has passed since. An alert that comes and goes within that time stays one incident. | A test failed from 10:00 to 10:20. The incident ends at 10:30, and shows 10:20 as its end. |
| `quiet` | It holds something whose end nobody reports (a detection, a route change, or an alert whose rule was deleted), none of its alerts fires, and nothing new came for `PROBECTL_INCIDENT_QUIET_AFTER`. | A host stopped its hourly calls yesterday. |
| `person` | A person resolved it, or its ticket was closed. | |

While it waits, an incident in which every alert has stopped says so: the list and the page show **well again**, the API returns the time as `recovered_at`, Ask and the tools of an [AI app](mcp.md) tell of it in the past, and its cause does too.

An incident never ends while one of its alerts fires, silenced or not. Right after a restart no alert fires yet, so incidents with alerts wait until the rules have been judged for a full window again. When a person opens an incident again, it stays open until something new happens in it or a person resolves it. An ending closes the incident's page or ticket, tells the [notification channels](alerting.md#channels) that heard of its beginning, and is audited as `incident.resolve` by `system`. `PROBECTL_INCIDENT_QUIET_AFTER=0` turns all of this off.

### Caps

Every read of incident data is bounded, and the response says when it was cut. Compare the counters before you conclude that coverage is whole.

| What is bounded | Cap | Where the response says so | Evidence |
| --- | --- | --- | --- |
| Signals returned for one incident | 500 | `signal_count` is the full durable count. `signals_truncated` is `true` and `signals_limit` is `500` when the list was cut. | [`incident.go`](../internal/incident/incident.go) line 34; [`store/incidents.go`](../internal/store/incidents.go) lines 286-328 |
| Incidents in `GET /v1/incidents` | 500 | `effective_limit` and `truncated` | [`store/incidents.go`](../internal/store/incidents.go) line 170; [`incidents.go`](../internal/control/incidents.go) lines 648-668 |
| Future-dated signal time | 5 minutes ahead of ingest | a warning in the server log | [`correlator.go`](../internal/incident/correlator.go) lines 39 and 290-300 |
| Journal entries in one read | 200 | `truncated` and `limit` | [`incidentjournals.go`](../internal/store/incidentjournals.go) line 18 |
| Journal entry body | 4,000 characters and 16,000 bytes | a validation error | [`incidentjournal.go`](../internal/control/incidentjournal.go) lines 28-30 and 194-197 |
| Filters in a snapshot context | 24 filters, 512 bytes per value | a validation error | [`incidentshare.go`](../internal/control/incidentshare.go) lines 31-32 and 236-243 |

The incident list also reports `correlation_running`. It is `false` when the correlator is off on this deployment, and an empty list then says nothing about health ([`incidents.go`](../internal/control/incidents.go) line 662).

### Tenancy

Incidents are tenant-owned. The `incidents` and `incident_signals` tables carry a `tenant_isolation` [RLS](glossary.md#rls) policy, which makes Postgres filter every query to the tenant's rows ([`0012_incidents.sql`](../migrations/0012_incidents.sql) lines 53-58), and every handler reads inside a tenant transaction (`inTenant`, for example [`incidents.go`](../internal/control/incidents.go) line 650). The correlator groups only one tenant's own signals: its store interface is tenant-parameterized, ingest refuses a signal with no tenant, and `AppendSignal` inserts the signal and updates last-seen, severity and count atomically inside the tenant transaction ([`correlator.go`](../internal/incident/correlator.go) lines 41-44, 273-275 and 367-424; [`correlate.go`](../internal/incident/correlate.go) lines 19-36). A foreign incident ID and a missing one return the same not-found error ([`store/incidents.go`](../internal/store/incidents.go) lines 277-281).

Operators resolve or reopen an incident with `PATCH /v1/incidents/{id}`; each change is audited as `incident.resolve` or `incident.reopen` ([`incidents.go`](../internal/control/incidents.go) lines 687-725). An operator detaches one falsely grouped signal with a correlation override, audited as `incident.correlation_override_create` and `incident.correlation_override_reverse` ([`incidents.go`](../internal/control/incidents.go) lines 785 and 821).

## What the incident room reads

The incident room asks for a cited answer with the **Explain this incident** button ([`ExplainView.tsx`](../web/src/routes/ExplainView.tsx)). The evidence export and snapshot creation do not use that button. Each builds its own question on the server from the incident's target, prefix or title ([`incidentevidence.go`](../internal/control/incidentevidence.go) lines 71-71; [`incidentshare.go`](../internal/control/incidentshare.go) lines 112-119).

The incident analysis reads the **current** topology graph, not the graph at incident time, because its question sets no `At` instant ([`incidentevidence.go`](../internal/control/incidentevidence.go) line 71). An old incident can therefore show a graph that changed since. [Topology](topology.md) explains the versioned graph.

The two change readers disagree on purpose. The analysis's changes source keeps a change only when it matches the incident's subject, a yes/no test ([`change.go`](../internal/control/change.go) line 457). `GET /v1/incidents/{id}/changes` returns a scored ranking ([`change.go`](../internal/control/change.go) line 206). [Change intelligence](change-intel.md) explains the scoring.

## The investigation journal

The journal is a tenant-local list of notes on one incident. A **note** is text you write. A **checkpoint** is text you write plus a citation to one exact evidence item inside a live [shared snapshot](#shared-snapshots). The journal is inert: the repository's AI code never reads it, and nothing executes it. `incidentjournal.go` and the journal store are the only code that touches the table ([`incidentjournals.go`](../internal/store/incidentjournals.go); [AI root-cause analysis](ai-rca.md) states the same rule).

### Routes and permissions

| Action | Route | Permission | CLI | Evidence |
| --- | --- | --- | --- | --- |
| Read the journal | `GET /v1/incidents/{id}/journal` | `incident.read` | `probectl incident journal <id>` | [`v1.go`](../internal/control/v1.go) line 74; [`surfaces.go`](../internal/cli/surfaces.go) line 465 |
| Append an entry | `POST /v1/incidents/{id}/journal` | `incident.write` | `probectl incident journal-append <id>` | [`v1.go`](../internal/control/v1.go) line 75; [`surfaces.go`](../internal/cli/surfaces.go) line 466 |

An append body is `{"kind": "note" | "checkpoint", "body": "...", "citation": {"share_id": "...", "evidence_id": "..."}}`. The server trims the text, then applies these rules ([`incidentjournal.go`](../internal/control/incidentjournal.go) lines 185-215):

- `kind` must be `note` or `checkpoint`.
- `body` must not be empty and may hold at most 4,000 characters and 16,000 bytes of valid UTF-8 (a standard text encoding).
- A note must not carry a citation. A checkpoint must carry one, with a `share_id` of at most 128 characters and an `evidence_id` of at most 256.

### What happens on an append

1. The handler requires an authenticated principal with a tenant, validates the body and works out the expiry ([`incidentjournal.go`](../internal/control/incidentjournal.go) lines 116-138).
2. Inside the tenant transaction it reads the incident, which returns not-found for an ID that is missing or belongs to another tenant (line 143).
3. For a checkpoint it looks up the cited share. The share must be live (not expired or revoked), in this tenant, and made for this incident, and the evidence ID must appear in the share's answer. Otherwise the append returns `cited incident evidence not found` (lines 245-270).
4. It inserts the row, deletes this tenant's expired journal rows, and records the audit event `incident.journal_append` with the incident ID, the kind and whether the entry cites evidence (lines 157-178).

Each entry in the response has `format: "plain_text"`, so a client must render the body as text and never as markup ([`incidentjournal.go`](../internal/control/incidentjournal.go) line 239). When a read finds that a checkpoint's share has since expired or vanished, it returns the entry with the citation state `unavailable` and no evidence details (lines 213-231).

### Retention, erasure and export

- **Retention.** The period and the tenant policy that shortens it are in [Data retention](data-retention.md#tenant-records-in-postgres) (code: [`incidentjournal.go`](../internal/control/incidentjournal.go) lines 28 and 285-302; test: [`incidentjournal_test.go`](../internal/control/incidentjournal_test.go) lines 58-72). If the tenant's policy cannot be read, the append is refused with an unavailable error.
- **Reads hide expired rows.** The list query filters on `expires_at > clock_timestamp()`, orders by creation time, and returns at most 200 rows ([`incidentjournals.go`](../internal/store/incidentjournals.go) lines 72-101).
- **Expired rows are deleted opportunistically.** Each append deletes this tenant's expired rows ([`incidentjournals.go`](../internal/store/incidentjournals.go) lines 103-113). An expired row that nobody appends after can stay in the table, but no read returns it.
- **Tenant erasure.** The table's `tenant_id` references `tenants(id) ON DELETE CASCADE`, so erasing a tenant removes its entries ([`0064_incident_investigation_journal.sql`](../migrations/0064_incident_investigation_journal.sql) line 13). Deleting an incident removes its entries through the composite foreign key (lines 24-26).
- **Subject export and erasure.** A data-subject request matches entries by author (`created_by`, exact) and by `body` (contains), for both export and erasure ([`subject.go`](../internal/tenantlife/subject.go) lines 510-514, 717-733 and 1475-1502).
- **Isolation.** The table has a `tenant_isolation` RLS policy, and each statement also filters on `tenant_id` ([`0064_incident_investigation_journal.sql`](../migrations/0064_incident_investigation_journal.sql) lines 43-48; [`incidentjournals.go`](../internal/store/incidentjournals.go) lines 12-14). The integration test [`TestIncidentJournalTenantIsolationCitationReauthorizationAndRetention`](../internal/control/incidentjournal_integration_test.go) exercises isolation, citation checks and retention.

Journal reads and appends are both audited, by different mechanisms. The route policy wraps `GET /v1/incidents/{id}/journal` as a sensitive read, so a route audit event with the action `access.read.incidents.id.journal` is written before the handler runs ([`audit_policy.go`](../internal/control/audit_policy.go) lines 385 and 67-85, and 115-153). An append writes the explicit event `incident.journal_append` ([`audit_policy.go`](../internal/control/audit_policy.go) line 386; [`incidentjournal.go`](../internal/control/incidentjournal.go) line 173).

## Shared snapshots

A shared snapshot is a fixed, redacted copy of an incident and its cited answer. It is not a public link. Every read needs an authenticated user in the same tenant ([`0056_incident_share_artifacts.sql`](../migrations/0056_incident_share_artifacts.sql) lines 1-5).

### Create a snapshot

`POST /v1/incidents/{id}/shares` is registered with the `incident.read` permission ([`v1.go`](../internal/control/v1.go) line 76). The handler also requires `ai.query`, because creating a snapshot runs the cited analysis. It checks that permission before it gathers any evidence ([`incidentshare.go`](../internal/control/incidentshare.go) lines 79-93). A user with only `incident.read` receives a forbidden error. The CLI form is `probectl incident share <id>` ([`surfaces.go`](../internal/cli/surfaces.go) lines 468-471).

The body names the view you want to freeze:

```json
{"context": {"from": "2026-11-12T10:00:00Z", "to": "2026-11-12T10:15:00Z", "filters": {"plane": "bgp"}, "selection": {"kind": "evidence", "id": "<evidence id>"}}}
```

The server validates it ([`incidentshare.go`](../internal/control/incidentshare.go) lines 226-255):

- `from` defaults to the incident's start and `to` to its last activity. `from` must not be after `to`.
- Filter keys must match `^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$`. A key that selects a tenant (`tenant`, `tenant_id` and spellings that normalize to them) is refused, so a caller cannot widen the scope.
- A selection must be of kind `evidence` or `entity`, and the server keeps it only if its ID names evidence that is in the incident or in the answer ([`incidentshare.go`](../internal/control/incidentshare.go) lines 257-279).

Then the handler, in order ([`incidentshare.go`](../internal/control/incidentshare.go) lines 95-174):

1. Reads the incident in the tenant transaction.
2. Runs the analysis over the window with a question it builds itself. A remote model that the tenant has not consented to returns a forbidden error. A busy analyzer returns a rate-limit error.
3. Redacts the incident and the answer (below) and clears the tenant ID from both.
4. Works out the expiry: seven days by default, and shorter when the tenant's `object_retention_days` is shorter ([`incidentshare.go`](../internal/control/incidentshare.go) lines 30 and 209-224; test: [`incidentshare_test.go`](../internal/control/incidentshare_test.go) lines 160-170).
5. Stores the artifact, deletes this tenant's expired or revoked artifacts, and records the audit event `incident.share_create` with the incident ID and the expiry (lines 157-171).

The response holds the share `id` (prefix `share_`), the redacted incident, the context, the answer, `created_at` and `expires_at`.

### Replay a snapshot

`GET /v1/incident-shares/{id}` needs `incident.read` only ([`v1.go`](../internal/control/v1.go) line 81). It returns the stored payload and records `incident.share_read` with the incident ID ([`incidentshare.go`](../internal/control/incidentshare.go) lines 176-200). The CLI form is `probectl incident shared <share-id>` ([`surfaces.go`](../internal/cli/surfaces.go) lines 488-491).

A missing, expired, revoked or other-tenant ID all return the same not-found error. The query filters on `tenant_id`, `revoked_at IS NULL` and `expires_at > clock_timestamp()` ([`incidentshares.go`](../internal/store/incidentshares.go) lines 52-67), so a caller cannot tell the cases apart. Test: [`TestIncidentShareArtifactTenantIsolationAndExpiry`](../internal/control/incidentshare_integration_test.go).

### Revoke a snapshot

`DELETE /v1/incident-shares/{id}` requires `incident.write`; the CLI form is `probectl incident share-revoke <share-id>`. A writer can also revoke a snapshot from its incident room. The server changes only a live share in the authenticated tenant's FORCE-RLS transaction and appends `incident.share_revoke` with the incident ID in the same transaction. If the audit append fails, the revocation rolls back. A missing, foreign, expired, or already revoked ID returns the same 404. After a successful 204, replay and new journal citations to the share fail closed; existing journal entries retain their text but their cited evidence resolves as unavailable. The snapshot also ends at its expiry or tenant erasure.

### What redaction removes

Redaction runs before the artifact is stored, so the stored copy never holds the original text ([`incidentshare.go`](../internal/control/incidentshare.go) lines 132-141 and 281-392):

- The tenant ID is cleared from the incident, from every signal and from the answer.
- Text fields (titles, summaries, targets, prefixes, evidence fields, plan steps) pass through the deployment's AI redaction policy, which masks addresses, hostnames, personal data and custom patterns as configured. [AI egress](ai-egress.md) and [Configuration](configuration.md) own those settings.
- An attribute or field whose key contains `authorization`, `credential`, `password`, `passwd`, `passphrase`, `token`, `secret`, `api_key`, `api-key`, `apikey`, `private_key`, `private-key` or `privatekey`, in any letter case, becomes `[secret]` ([`incidentshare.go`](../internal/control/incidentshare.go) line 38).
- A key that names a tenant becomes `[tenant]`.

Test: [`TestIncidentShareArtifactRedactsSecretsAndTenant`](../internal/control/incidentshare_test.go) and the nested-field test beside it.

### Live actions in a snapshot

When the incident room opens a snapshot, it turns the live parts off. It hides the fault-domain, impact, carrier and draft cards, the investigation journal, the change evidence, the field and DDoS receipts, the current-entity pivot, the correlation decision and the next-step card. It does not offer instant tests and does not load remediation proposals ([`IncidentRoom.tsx`](../web/src/routes/IncidentRoom.tsx) lines 180-196, 656-663 and 718-854). The page says that the view is a redacted snapshot and when it expires.

## Signed package contents

`POST /v1/incidents/{id}/exports`, the incident room's download button and `probectl incident export <id>` all return the same bytes ([`incidentevidence.go`](../internal/control/incidentevidence.go) lines 30-189; [`surfaces.go`](../internal/cli/surfaces.go) lines 472-475):

- one canonical JavaScript Object Notation (JSON) manifest, contract `probectl-evidence/v1` ([`package.go`](../internal/evidence/package.go) line 27);
- one content-addressed JSON attachment for each retained, redacted incident signal;
- optional attachments for an impact, verdict or carrier selection (below);
- a detached Ed25519 signature over the exact manifest bytes;
- the public key and its [SHA-256](glossary.md#sha-256) fingerprint.

The route is registered with `incident.read`. The handler also requires `ai.query`, because the package carries a cited analysis ([`incidentevidence.go`](../internal/control/incidentevidence.go) lines 51-60). Each export records the audit event `incident.evidence_export` with the incident ID, the contract, the evidence and statement counts and whether impact or verdict evidence is included ([`incidentevidence.go`](../internal/control/incidentevidence.go) lines 175-180). A foreign incident ID and a missing one return the same 404 (`Incidents.Get`, [`store/incidents.go`](../internal/store/incidents.go) lines 277-281).

Every factual statement names at least one `evidence:sha256:...` record, and every record names a `sha256:...` attachment ([`package.go`](../internal/evidence/package.go) lines 180-200). Verification follows one closed chain: statement, record, attachment digest, signed manifest. A signal-derived record carries one of five states that must not be treated as synonyms: `observed`, `inferred`, `unknown`, `stale` and `unsupported` ([`package.go`](../internal/evidence/package.go) lines 33-41).

Every record carries provenance ([`package.go`](../internal/evidence/package.go) lines 52-65):

| Field | Meaning |
| --- | --- |
| `source` | the collector or feed that made the observation |
| `vantage_id`, `vantage_owner` | where it ran and who controls it |
| `trust_tier` | the authentication and integrity posture |
| `independence` | whether it is an independent observation |
| `captured_at`, `freshness` | the time and a freshness label |
| `clock_quality` | the declared clock quality; `unknown` stays explicit |
| `sample_cadence_seconds` | the expected interval, when known |
| `missing_intervals` | known gaps; an empty list does not claim the source was healthy |

The manifest holds a SHA-256 digest of the tenant ID, never the ID. `Build` refuses an incident whose tenant ID is still set and a signal that was not tenant-redacted ([`package.go`](../internal/evidence/package.go) lines 153-185 and 258-266). Before packaging, the handler redacts the incident and answer with the deployment's AI redaction policy plus a pattern that matches the literal tenant ID, even when [IP](glossary.md#ip) and personal-data masking are off ([`incident_impact_export.go`](../internal/control/incident_impact_export.go) lines 230-235). The package carries the signal count and `signals_truncated` from the bounded read, so a reader can see when the 500-signal cap cut the list ([`package.go`](../internal/evidence/package.go) lines 103 and 271).

A conclusion is `inference` only when the analysis was grounded and had enough evidence. Otherwise it is `unknown` ([`package.go`](../internal/evidence/package.go) lines 209-216).

### Offline verification

```sh
probectl incident export <incident-id> --out incident-evidence.json
probectl incident verify incident-evidence.json
```

`verify` checks the package against the key embedded in it. It prints a line shaped `INTEGRITY-ONLY probectl-evidence/v1 package=<id> incident=<id> evidence=<n> signer=<fingerprint>` and exits 3, because anyone can re-sign a package with their own key ([`incident.go`](../internal/cli/incident.go) lines 207-222; test: [`incident_test.go`](../internal/cli/incident_test.go) line 117). To authenticate the signer, get the expected fingerprint from the operator over a separate trusted channel and pin it:

```sh
probectl incident verify incident-evidence.json \
  --trusted-key-fingerprint 'sha256:<operator-published-fingerprint>'
```

Only the pinned command prints `VERIFIED` and exits 0. A package whose signer does not match the pin is rejected ([`incident.go`](../internal/cli/incident.go) lines 223-232). Verification reads one file and does no network request. The pinned form matches checking whose seal is on the envelope. The unpinned form only checks that the seal is intact.

### Key operations

The [control plane](glossary.md#control-plane) signs each package with one Ed25519 key. [Configuration](configuration.md) owns the two ways to supply it (`PROBECTL_EVIDENCE_SIGNING_KEY_FILE` and `PROBECTL_EVIDENCE_SIGNING_KEY`), the file mode and the high-availability rule. Three behaviors are specific to evidence:

- With no signing key, the export route returns an unavailable error ([HTTP](glossary.md#http) 503), and an invalid configured key stops startup ([`incidentevidence.go`](../internal/control/incidentevidence.go) lines 31-33; [`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go) lines 599-611). Packages that already exist stay verifiable offline, because verification needs only the package.
- When the control plane generates a key file itself, it logs a warning that tells you to back the key up and publish its fingerprint (line 614).
- A rotation changes the fingerprint, so keep old fingerprints to verify old packages. Publish only the public fingerprint.

## Observed impact comparison (preview)

**Choosing the window in the incident room.** The Fault domain, Traffic and customer impact, Carrier ticket pack and incident draft tools are folded under **More tools** at the end of the incident room. Each opens on the incident's own window, from when it started to when it ended, or to now while it is open; an incident that was over at once gets a minute. A window menu offers the incident with 15 minutes or an hour either side, the last hour, or a custom range picked with the browser's date and time control in the page's display time zone (UTC or the user's or tenant's zone, as the header toggle shows), to the millisecond. Nobody types an ISO 8601 timestamp ([`IncidentWindowPicker.tsx`](../web/src/routes/IncidentWindowPicker.tsx)). The [API](glossary.md#api), CLI and [MCP](glossary.md#mcp) tools still take exact RFC 3339 times.


The incident room's **Traffic and customer impact** card, `POST /v1/incidents/{id}/impact`, `probectl incident impact <id> --body '<JSON>'` and the native [MCP](glossary.md#mcp) (Model Context Protocol) tool `incident_impact` compare an explicit half-open window (start included, end excluded) with the window of the same length one week earlier ([`v1.go`](../internal/control/v1.go) line 70; [`surfaces.go`](../internal/cli/surfaces.go) lines 443-444; [`incident_impact_service.go`](../internal/control/incident_impact_service.go) line 63). The rest of this page follows one running incident, `<incident-id>`, and one window, 10:00 to 10:15 UTC on 12 November 2026.

The body has these fields ([`impact.go`](../internal/incident/impact.go) lines 14-20):

| Field | Meaning |
| --- | --- |
| `from`, `to` | the explicit window; both are required |
| `dataseries` | optional flow data series |
| `customer_tag_key` | the key of an owned customer tag. When set, traffic is grouped by the tag values on the customer's prefixes. The key must exist in this tenant, or the request is refused. |
| `include_tests` | when `true`, also summarize the configured-test outcomes on the affected entities |

```json
{"from":"2026-11-12T10:00:00Z","to":"2026-11-12T10:15:00Z","customer_tag_key":"customer"}
```

```sh
probectl incident impact <incident-id> --body '{"from":"2026-11-12T10:00:00Z","to":"2026-11-12T10:15:00Z","customer_tag_key":"customer"}'
```

The repository holds no recorded response for this call, so the page shows none.

### How impact is computed

1. **Membership.** The service reads every persisted canonical incident member and signal reference, independent of the 500-signal display cap ([`incident_impact_inputs.go`](../internal/store/incident_impact_inputs.go) lines 43-48).
2. **Measurement points.** Only a server-selected source can authorize an original flow capture. A retained row cannot add a context or device ([`incident_impact_source_coverage.go`](../internal/control/incident_impact_source_coverage.go) lines 18-37). A row counts only when the exporter's current ownership and the original capture receipt both match it ([`incident_impact_service.go`](../internal/control/incident_impact_service.go) lines 356-361). An interface index is a local identity under its router, so an older observation is never assigned to an interface created or rebound later (lines 233-247).
3. **Counting.** A capture counted for two selections that share a router or interface counts once (`seen` by capture key, [`incident_impact_customers.go`](../internal/control/incident_impact_customers.go) lines 69-76). Separate exporters stay separate measurement points, because the point key includes the exporter ([`incident_impact_source_coverage.go`](../internal/control/incident_impact_source_coverage.go) line 51). Counters are exact decimal strings, raw and sampling-adjusted, so they survive values above 64 bits ([`impact.go`](../internal/incident/impact.go) lines 21-30).
4. **Customer membership.** With `customer_tag_key`, each flow record joins the closest customer prefix. An empty or ambiguous closer prefix blocks broader labels, and a source and destination match for the same customer count the record once ([`incident_customer_prefixes.go`](../internal/store/flowstore/incident_customer_prefixes.go) lines 18-21 and 41-47). Records with no membership count as unclassified ([`incident_impact_customers.go`](../internal/control/incident_impact_customers.go) lines 77-82).
5. **Test outcomes.** With `include_tests`, each observation keeps its evidence ID and digest ([`incident_impact_test_summary.go`](../internal/control/incident_impact_test_summary.go) lines 78-111). A complete [ICMP](glossary.md#icmp) (Internet Control Message Protocol) batch reports exact requested, transmitted, received and lost counts. Incomplete local input and output, and a canceled execution, stay `unknown` or `canceled`. A non-ICMP outcome only says `successful` or `failed`, carries no packet counts, and so supports no loss claim.
6. **Service level objectives (SLOs).** Failed test inputs are matched to each SLO definition's current executable selectors. The result keeps the definition digest and objective ratio, and its basis is `observed_failed_sli_inputs_only_not_a_rolling_budget_verdict` ([`incident_impact_slos.go`](../internal/control/incident_impact_slos.go) lines 59-60 and 110-135). It does not show a rolling error-budget violation.
7. **Customer joins for tests and SLOs.** With a customer tag key and `include_tests`, tests join customers through their current effective test tags. The tag revision and current disclosure are rechecked, and a change returns an error that asks you to retry ([`incident_impact_test_customers.go`](../internal/control/incident_impact_test_customers.go) lines 119-121 and 125-155; [`incident_impact_customers.go`](../internal/control/incident_impact_customers.go) lines 143-185).

A weekly traffic decrease does not establish incident-caused loss. The response states this itself ([`incident_impact_service.go`](../internal/control/incident_impact_service.go) line 110).

### Impact permissions and admission

| Need | Permission or check | Evidence |
| --- | --- | --- |
| Any impact read | a current tenant user in an active tenant, with the current context and credential restrictions, plus `incident.read`, `flow.read`, `entities.read`, `metrics.read`, `events.read` | [`incident_impact_snapshot.go`](../internal/control/incident_impact_snapshot.go) lines 42-55 and 66-86 |
| `customer_tag_key` | also `tags.read` | [`incident_impact_customers.go`](../internal/control/incident_impact_customers.go) lines 22-48; [`explorer_flow_tags.go`](../internal/control/explorer_flow_tags.go) lines 114-120 |
| `include_tests` | also `test.read`, checked for each owning context and for each exact test | [`incident_impact_snapshot.go`](../internal/control/incident_impact_snapshot.go) line 90; [`incident_impact_test_snapshot.go`](../internal/control/incident_impact_test_snapshot.go) lines 23-32 |
| Admission | the tenant fairness gate; a refusal returns a rate-limit error with `Retry-After: 1` | [`incident_impact_api.go`](../internal/control/incident_impact_api.go) lines 29-50 |
| Resource limits | the flow cost budget refuses the whole operation, and a failed read returns no usable prefix | [`incident_impact_inputs.go`](../internal/store/incident_impact_inputs.go) lines 43-48; [`incident_impact_snapshot.go`](../internal/control/incident_impact_snapshot.go) lines 87-89 and 143 |

The read needs no `ai.query` grant; only the export route adds it ([`incident_impact_snapshot.go`](../internal/control/incident_impact_snapshot.go) lines 42-52).

To sign the comparison, add an `impact` object with the same fields to the export body:

```json
{"impact":{"from":"2026-11-12T10:00:00Z","to":"2026-11-12T10:15:00Z","customer_tag_key":"customer"}}
```

```sh
probectl incident export <incident-id> --body-file selections.json --out incident-evidence.json
```

The server recomputes the comparison under the caller's current permissions and adds one content-addressed attachment. The client supplies no counters and no reusable source grant ([`incidentevidence.go`](../internal/control/incidentevidence.go) lines 103-108; [`incident_impact_export.go`](../internal/control/incident_impact_export.go) lines 98-130; [`package.go`](../internal/evidence/package.go) lines 222-227). The export masks the literal tenant ID in label text even when IP and personal-data masking are off, while canonical citation IDs and exact decimal counters keep their types and values ([`incident_impact_export.go`](../internal/control/incident_impact_export.go) lines 191-193 and 227-235). The export refuses the whole operation when the complete signed output would exceed the configured report memory or output allowance, and the error names the allowance to raise. It never truncates ([`incidentevidence.go`](../internal/control/incidentevidence.go) lines 138-144 and 155-162). [Dashboard reporting](dashboard-reporting.md) owns those allowances.

Qualification status, not a code fact: the real-flow and week-baseline proof, and the served and accessibility qualification of test and SLO attribution, are still pending *(unverified here: the product contract records the status)*. See [`product-contract.json`](contract/product-contract.json). The code in the files above implements the attribution.

## Fault-domain verdict preview

`POST /v1/incidents/{id}/verdict` evaluates an explicit half-open window and sorts the evidence into four hypotheses. The same read is `probectl incident verdict <incident-id> --body-file <file|->`, the native `incident_verdict` tool and **Fault domain** in the incident room.

```sh
probectl incident verdict <incident-id> --body '{"from":"2026-11-12T10:00:00Z","to":"2026-11-12T10:15:00Z"}'
```

The caller needs `incident.read`, `entities.read`, `metrics.read`, `events.read` and `test.read`, and no `ai.query` ([`incident_verdict_snapshot.go`](../internal/control/incident_verdict_snapshot.go) lines 38-48; [`v1.go`](../internal/control/v1.go) line 72). The native tool also passes the tenant's MCP egress consent gate and redaction policy, and agent labels keep full redaction ([`server.go`](../internal/ai/mcp/server.go) lines 439-450; [`mcp_incident_verdict.go`](../internal/control/mcp_incident_verdict.go) lines 60-68).

### Verdict rules

The classifier returns all four hypotheses every time: `your_network`, `carrier`, `wider_internet` and `remote_service`. Each lists its supporting and its contradicting citations and what coverage is missing ([`incident_verdict_classifier.go`](../internal/control/incident_verdict_classifier.go) lines 71-79). The overall `domain` is `unknown` with confidence `insufficient` unless one hypothesis is proven. Confidence is an evidence category (`insufficient`, `corroborated` or `direct`), not a probability ([`verdict.go`](../internal/incident/verdict.go) line 48).

| Hypothesis | What proves it | What does not | Evidence |
| --- | --- | --- | --- |
| `your_network` (confidence `direct`) | a currently owned backbone interface with original administrative-up and operational-down evidence (`ifOperStatus` down or lowerLayerDown) | a role label alone; administrative-down, testing, dormant or missing-hardware states; an interface that also shows operational-up in the window | [`incident_verdict_observations.go`](../internal/control/incident_verdict_observations.go) lines 50-106 |
| `remote_service` (`corroborated`) | overlapping verified-[TLS](glossary.md#tls) HTTPS server errors (status 500-599) on the same origin from different authorized agents | a successful probe that overlaps a failed one rules that failed probe out; a timeout, a missing response, a posture-only TLS handshake and a cross-origin redirect supply no proof; earlier healthy probes and later recoveries stay visible as citations | [`incident_verdict_observations.go`](../internal/control/incident_verdict_observations.go) lines 118-279 |
| `carrier` (`corroborated`) | an original BGP peer-down with Notification code 4, subcode 0 (Hold Timer Expired) at a transit hand-off interface, a declared provider [ASN](glossary.md#asn) bound to that interface by a complete observed on-link prefix, an enabled and healthy hand-off afterwards, healthy local backbone, and independent overlapping network loss from different agents to different external destinations | a peer-up, a monitoring withdrawal, an administrative shutdown, an unspecified close, a binding or declaration observed only after the event, or a successful external reply | [`incident_verdict_carrier.go`](../internal/control/incident_verdict_carrier.go) lines 23-89, 128-162; [`incident_verdict_network_loss.go`](../internal/control/incident_verdict_network_loss.go) lines 132-161 |
| `wider_internet` (`corroborated`) | an original provider peer-up, both Open messages naming the local and provider ASNs, a healthy hand-off and local network, and complete challenge-matched no-route ICMP errors from responders outside the router's observed on-link prefixes. Every path in the router's current selected routing table must place the prefix origin beyond the local, declared provider and customer ASNs, through that provider | missing, default, ambiguous, stale, withdrawn or later route context; any successful reply; an incomplete batch, where the challenge-matched ICMP network errors are fewer than the transmitted probes; an error whose responder is the probe target, whose outcome is conflicting, or whose code is not 0 or whose type is not 3 (IPv4) or 1 (IPv6) | [`incident_verdict_internet.go`](../internal/control/incident_verdict_internet.go) lines 24-82, 102-196 and 231-234; [`icmp_network_error.go`](../internal/entity/icmp_network_error.go) lines 50-56 |

A selected routing table is [routing context](glossary.md#routing-context), not installed-forwarding or provider-internal root-cause proof. The carrier and wider-internet results are evidence-based hand-off observations, not proof of the provider's internal cause. The label `remote_service` describes an observed service failure; it does not name a provider's internal cause.

When two or more proven domains compete, the verdict is `unknown` with the reason `competing_fault_domains`. Otherwise precedence is wider internet, then carrier, then your network, then remote service. Thin, contradictory or unresolved coverage returns `unknown` ([`incident_verdict_classifier.go`](../internal/control/incident_verdict_classifier.go) lines 95-108).

**Provider attribution.** When the corroborating HTTPS probes recorded their verified socket peers, the verdict can name the provider from the local published address-range cache. The same provider and service must be supported by the range data at the time of each observation and at evaluation. The response lists each supporting publisher, snapshot digest and freshness clock. Missing, expired or conflicting attribution leaves the verdict at the generic `remote_service` ([`incident_verdict_provider.go`](../internal/control/incident_verdict_provider.go) lines 31-96). It attributes a published network range. The response carries only the provider, the service and the supporting sources, and no peer address ([`incident_verdict_provider.go`](../internal/control/incident_verdict_provider.go) lines 99-111).

**Routing citations.** Routing context uses its own `router_bgp` citation kind with the original view and generation, an exact decimal sequence, the context digest and the origin ASN ([`verdict_citation.go`](../internal/incident/verdict_citation.go) lines 22-83; [`incident_verdict_internet.go`](../internal/control/incident_verdict_internet.go) lines 169-170). The signed export's IP masking withholds responder and prefix addresses but keeps the original identity and digest ([`incident_verdict_export.go`](../internal/control/incident_verdict_export.go) lines 43-65).

**Validity.** `valid_until`, when present, is the earliest end of any source authority the verdict used. Re-evaluate after it, and after the tenant or access context changes; the server does not re-evaluate for you. An expired source returns an unavailable error that asks you to retry ([`incident_verdict_validity.go`](../internal/control/incident_verdict_validity.go) lines 26-97).

**Control-plane traces.** When an explicitly bound test has retained path rounds, the verdict cites them as `control_plane_path`. Those traces ran on the control-plane host, so they never describe an agent's route. A measured terminal reply is limited contrary evidence for `carrier` and `wider_internet`. Unanswered hops are recorded as missing coverage and never prove a failed carrier or internet. A round outside the window, without the trusted discovery time, not after the test's current binding, or for a different target is skipped silently. A round whose completion time is missing or outside the window adds a missing-coverage entry to the `carrier` and `wider_internet` hypotheses. So does a round that fails the fidelity or terminal-reply check ([`incident_verdict_paths.go`](../internal/control/incident_verdict_paths.go) lines 138-166).

To sign a verdict, send `{"verdict":{"from":"2026-11-12T10:00:00Z","to":"2026-11-12T10:15:00Z"}}` to `POST /v1/incidents/{id}/exports` or pass it to `probectl incident export <incident-id> --body-file <file|->`. The export needs `ai.query` as well. The server recomputes the verdict, and rechecks current access and the original documents immediately before publication, so a caller cannot supply a verdict ([`incidentevidence.go`](../internal/control/incidentevidence.go) lines 103-120 and 164-173). An `impact` selection may travel in the same package. The `incident.fault_domain` attachment keeps every hypothesis, citation and missing-coverage entry, and is labelled an inference or unknown ([`package.go`](../internal/evidence/package.go) lines 232-239). Use the generated Go `ExportIncidentEvidenceBytes` or TypeScript `exportIncidentEvidenceBytes` method when you need the signed bytes, because decoding and re-encoding a package changes them.

## Report for the provider

Your line was bad, and your provider wants a proof. On the page of the incident, open **More tools**, press **Write the report**, and download it. You get one page that anybody can open and print, without an account:

- how much was lost and how long it took while the line was bad, compared with before and after, in sentences, in a table and as curves;
- the route while it was bad, with the hop where the loss begins, and the route before that.

The time is that of the incident, and you can change it. Give it the number of your circuit or ticket. Private addresses and the names of your agents are left out unless you untick that, but read the page before you send it: the title and the target of the test are in it as they are.

There does not have to be an incident. **Targets & Tests > Actions > Results > Report or spreadsheet** does the same for any test, and finds the last time within a day that the test was bad. **Download a spreadsheet** there gives you every single value of the chosen time as CSV, seven days at most, with times in UTC.

Your browser makes both files from the measurements that you may see, and nothing is uploaded. The report is a copy that does not end by itself, and it is not signed: whoever gets it can pass it on or change it. For a package that proves where it comes from, there is the next section.

## Carrier ticket pack (preview)

A carrier ticket pack is a signed export of original evidence for a carrier's support desk. Choose **Carrier ticket pack** in the incident room or use the export route with a `carrier` selection for the running window:

```sh
probectl incident export <incident-id> --body '{"carrier":{"from":"2026-11-12T10:00:00Z","to":"2026-11-12T10:15:00Z"}}' --out carrier.json
probectl incident verify carrier.json \
  --trusted-key-fingerprint 'sha256:<operator-published-fingerprint>'
```

**Permissions.** The caller needs `incident.read`, `ai.query`, `entities.read`, `metrics.read`, `events.read`, `test.read` and `change.read` ([`incident_carrier.go`](../internal/control/incident_carrier.go) lines 164-167; [`incident_verdict_snapshot.go`](../internal/control/incident_verdict_snapshot.go) lines 38-48; test: [`incident_carrier_integration_test.go`](../internal/control/incident_carrier_integration_test.go) line 67).

**What the window holds.** A complete, resource-admitted half-open window holds four kinds of original evidence ([`carrier.go`](../internal/incident/carrier.go) lines 27-106):

- selected [ICMP](glossary.md#icmp) packet counts and round-trip times, per configured test and agent;
- retained trace rounds, each with its actual vantage;
- routing changes for the affected prefixes;
- carrier hand-off interface counter polls, classified by the interface's current role.

Counter words and uptime ticks stay exact decimal strings. A gap, a reset or a missing field never becomes an observed zero or a rate, ([`carrier.go`](../internal/incident/carrier.go) lines 85-87). A missing measurement is unknown, not a successful reply ([`incident_carrier_projection.go`](../internal/control/incident_carrier_projection.go) line 35). Original rounds that cannot establish precise latency report coverage such as `unavailable_original_round_trips` or `partial_original_round_trip_coverage`, and partial execution coverage is labelled as such ([`change_effects_measurements.go`](../internal/control/change_effects_measurements.go) lines 176-190 and 225).

**Which sources.** Canonical incident membership selects the sources. A free-form target, a matching address or a display label cannot add a router or test ([`incident_carrier.go`](../internal/control/incident_carrier.go) lines 134-135 and 191-193). No fixed one-hour, 48-hour or incident-age ceiling replaces the configured query memory and time, the report output allowance and tenant fairness admission: the operation shares one captured budget and truncates no member, row or time window (lines 42-43). Every selected source must stay currently authorized and retained until publication, and the server rechecks them after packaging (lines 181-183).

**What the profile omits.** The manifest `profile` is `carrier`, and its window is the window you requested. It drops raw incident signals, customer labels and the model's answer, and `Build` replaces the incident title and target ([`package.go`](../internal/evidence/package.go) lines 168-178 and 278). Redaction clears the tenant ID, routing-event titles, summaries, actors, URLs and attributes, and path geolocation ([`incident_carrier_redaction.go`](../internal/control/incident_carrier_redaction.go) lines 36-80). The remaining addresses and source labels follow the deployment's export privacy policy. The single attachment uses the `probectl.carrier-ticket.v1` contract ([`carrier.go`](../internal/incident/carrier.go) line 16). The pack creates no public share, makes no external transmission and holds no carrier credential: the handler returns signed bytes and writes one audit event ([`incident_carrier_api.go`](../internal/control/incident_carrier_api.go) line 62).

**Trace vantages.** A trace keeps its actual origin. Separate configured tests and probe agents do not turn control-plane traces into independent vantages, and each control-plane trace records a single vantage ([`carrier.go`](../internal/incident/carrier.go) lines 60-72). Verdicts and carrier packs use stored control-plane traces that the authorized test started under its current binding: a round must be observed after the binding's start (`round.ObservedAt.After(selected.since)`, [`incident_verdict_paths.go`](../internal/control/incident_verdict_paths.go) line 147).

The audit event is again `incident.evidence_export`, with `profile: "carrier"`. The native tool `incident_carrier_pack` takes `incident_id`, `from` and `to` and returns the package base64-encoded; decode it before you run `verify` ([`incident_carrier.go`](../internal/ai/mcp/incident_carrier.go) line 97). The `carrier` selection is exclusive: combining it with `impact` or `verdict` is rejected ([`incident_impact_export.go`](../internal/control/incident_impact_export.go) line 118; [`package.go`](../internal/evidence/package.go) lines 168-173). Pinned verification checks integrity and authenticates the operator's key; the original observations support the carrier's investigation.

Qualification status, not a code fact: the actual trace vantages, original gaps, physical-lab, lifecycle, served and exact-main CI acceptance of this feature are still open, so it stays a preview *(unverified here: the product contract records the status)*.

## Signed incident drafts (preview)

In the incident room, choose **Incident drafts** and pick a carrier ticket, a postmortem or an executive summary. The same operation is `POST /v1/incidents/{id}/drafts`, `probectl incident draft <id>`, the generated software development kits (SDKs) and the native tool `incident_draft` ([`v1.go`](../internal/control/v1.go) line 78; [`surfaces.go`](../internal/cli/surfaces.go) lines 476-479; [`mcp/incident_draft.go`](../internal/ai/mcp/incident_draft.go) line 136).

The kinds are `carrier_ticket`, `postmortem` and `executive_summary` ([`draft.go`](../internal/evidence/draft.go) lines 23-25). A carrier draft needs a `carrier` window that lies in the past. A postmortem or summary may carry `impact` or `verdict` selections but not a `carrier` one ([`incident_draft.go`](../internal/control/incident_draft.go) lines 64-78). The caller needs `incident.read`, `ai.query` and the permissions of any selected source ([`incident_draft.go`](../internal/control/incident_draft.go) line 139).

```sh
probectl --json incident draft <incident-id> --body '{"kind":"postmortem"}' > draft.json
python3 -c 'import base64,json,sys; sys.stdout.buffer.write(base64.b64decode(json.load(sys.stdin)["evidence_package"],validate=True))' \
  < draft.json > draft-evidence.json
probectl incident verify draft-evidence.json \
  --trusted-key-fingerprint 'sha256:<operator-published-fingerprint>'
```

The response links the draft to its signed package through `package_id`. The audit record names the incident, kind, model and whether the draft was degraded ([`incident_draft.go`](../internal/control/incident_draft.go) line 316). Each sentence points to a signed manifest pointer or an evidence ID. The draft has no delivery operation: you control any later sharing.

## Golden intermittent-ISP contract

The acceptance test `TestGoldenIntermittentISPExportIsOneTenantScopedVerifiableIncident` models an intermittent internet service provider (ISP) fault. It uses three customer-owned independent vantages, a five-second declared cadence, a 90-second before, during and after window, and clock quality of at most two seconds of Network Time Protocol (NTP) skew. It asserts exactly one incident, keeps one contrary or unknown intermediate-ICMP record, rejects cross-tenant access and verifies the exported package offline ([`incidentevidence_integration_test.go`](../internal/control/incidentevidence_integration_test.go) lines 26-140; the competitive bake-off catalog cites it in [`catalog.json`](../internal/bakeoff/testdata/catalog.json)). A silent intermediate router is not reported as terminal loss unless end-to-end evidence supports it.

## Reference: failure modes

| You see | Why | What to do |
| --- | --- | --- |
| Fewer signals than `signal_count` | The read hit the 500-signal cap. `signals_truncated` is `true`. | Treat the evidence as partial. The signed package records the same flag. |
| `correlation_running: false` and no incidents | The correlator is off on this deployment. | Treat the empty list as unknown, not healthy. |
| `POST .../shares` returns forbidden for a user with `incident.read` | The handler also needs `ai.query`. | Grant `ai.query`, or use the signed export only if that user holds it too. |
| A snapshot returns not-found | It is missing, expired, revoked or in another tenant. The server does not say which. | Create a new snapshot. |
| A checkpoint says the citation is `unavailable` | The cited snapshot expired. | Create a new snapshot and a new checkpoint. |
| A journal append returns unavailable | The tenant's retention policy could not be read. | Retry after the tenant-lifecycle service recovers. |
| Export returns unavailable | No valid evidence signing key is configured. | Set a key as in [Key operations](#key-operations). |
| `verify` exits 3 | The package is intact but its signer is not authenticated. | Re-run with `--trusted-key-fingerprint`. |
| Export refused for output size | The complete signed output exceeds the report allowance. | Raise the allowance in [Configuration](configuration.md). |

## Reference: routes and permissions

| Route | Permission | Home section |
| --- | --- | --- |
| `GET /v1/incidents`, `GET /v1/incidents/{id}` | `incident.read` | [Caps](#caps) |
| `PATCH /v1/incidents/{id}` | `incident.write` | [Who is on it](#who-is-on-it), [Tenancy](#tenancy) |
| `GET`, `POST /v1/incidents/{id}/journal` | `incident.read`, `incident.write` | [The investigation journal](#the-investigation-journal) |
| `POST /v1/incidents/{id}/shares` | `incident.read` and `ai.query` | [Shared snapshots](#shared-snapshots) |
| `GET /v1/incident-shares/{id}` | `incident.read` | [Shared snapshots](#shared-snapshots) |
| `DELETE /v1/incident-shares/{id}` | `incident.write` | [Shared snapshots](#shared-snapshots) |
| `POST /v1/incidents/{id}/exports` | `incident.read` and `ai.query` | [Signed package contents](#signed-package-contents) |
| `POST /v1/incidents/{id}/impact` | `incident.read` and the source permissions | [Observed impact comparison](#observed-impact-comparison-preview) |
| `POST /v1/incidents/{id}/verdict` | `incident.read` and the source permissions | [Fault-domain verdict](#fault-domain-verdict-preview) |
| `POST /v1/incidents/{id}/drafts` | `incident.read` and `ai.query` | [Signed incident drafts](#signed-incident-drafts-preview) |

Routes and permissions come from [`v1.go`](../internal/control/v1.go) lines 68-82.
