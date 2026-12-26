# From alert to root cause

> - **Kind:** How-to
> - **What it is:** The on-call path (journey J2) from a firing [alert](../glossary.md#alert), through the correlated [incident](../glossary.md#incident) and its cross-plane evidence, to a cited root-cause answer and the next human action.
> - **Why it exists:** An alert says that something crossed a line. It does not say why. This page strings together the screens and calls that turn one firing alert into one incident, one cited cause, and a decision you can defend in a postmortem.
> - **Use it when:** An alert has fired for your [tenant](../glossary.md#tenant) and you need to find the cause, record that you own it, and close the loop.
> - **Read before:** [Onboarding: from zero to first data](onboarding.md) — this journey reads live data; it does not create any.
> - **Read after:** [Catch a routing or security threat](threat-response.md) — the sibling journey that starts from a detection instead of an alert.

## Who this is for

An on-call engineer or managed service provider ([MSP](../glossary.md#msp)) operator whose [tenant](../glossary.md#tenant) has data flowing and an alert firing, and who needs the cause and a recorded decision.

## How it works

Two things in probectl can wake you: an **alert** and an **incident**. They are
different objects, and the journey follows the hand-off between them.

An **alert** is one firing series of an alert rule. The evaluator recomputes
what is firing on every pass, so the list is never a stale copy. When a series
fires or resolves, the evaluator also forwards it to the correlator as a signal
([`alerteval.go`](../../internal/control/alerteval.go) line 355). The
**correlator** groups a signal with other signals for the same target or prefix
inside a time window. Signals from other [telemetry planes](../glossary.md#telemetry-plane)
(routing, flow, device, host) join the same group. The group is an
**incident**: one object with a time-ordered list of signals. The
[Alerting](../alerting.md#explainable-grouping-and-reversible-false-positive-overrides)
page owns the grouping rule, and
[Incident evidence](../incident-evidence.md#incident-timeline-and-correlation)
owns the correlator and its window.

An alert and its incident carry separate state:

| Object | States | Who changes them | Owned by |
| --- | --- | --- | --- |
| Alert (firing series) | firing, with optional *acknowledged* and *silenced until* marks | The evaluator sets firing and clears it on resolve. An operator acknowledges or silences. | [Alerting](../alerting.md#semantics-the-operator-contract) |
| Incident | `open` or `resolved` | An operator with `incident.write` resolves or reopens it. | [Incident evidence](../incident-evidence.md#incident-timeline-and-correlation) |

Acknowledging an alert does not resolve its incident, and resolving an incident
does not clear an alert. Each is a separate action with a separate audit record
([`alertsactive.go`](../../internal/control/alertsactive.go) lines 284 to 337,
[`incidents.go`](../../internal/control/incidents.go) lines 687 to 725).

The [AI assistant](../ai-rca.md) then answers *why*. It plans typed queries in
probectl code, reads evidence through the tenant-first, then
role-based access control ([RBAC](../glossary.md#rbac-and-abac)) query layer, and drops any finding whose citation
does not resolve to gathered evidence. [AI RCA](../ai-rca.md#what-it-is)
owns the pipeline.

The journey has six steps. Each leaves a state you can check.

| Step | You do | State you should see | Permission |
| --- | --- | --- | --- |
| 1. Find | List the alerts firing for your [tenant](../glossary.md#tenant). | A firing series with a `fingerprint`, and `evaluator_running: true`. | `alert.read` |
| 2. Claim | Acknowledge the alert. | The alert carries `acked_by` and `acked_at`. | `alert.write` |
| 3. Open | Open the incident for the same target. | `status: open` and a signal list that spans planes. | `incident.read` |
| 4. Ask | Ask the assistant for the root cause. | A cited answer, or an explicit insufficient-evidence answer. | `ai.query` |
| 5. Confirm | Read the changes and rewind the topology graph. | Change candidates, and a graph as it was when the incident opened. | `incident.read`, `topology.read` |
| 6. Decide | Resolve the incident, or propose a remediation for review. | `status: resolved`, or a stored proposal. | `incident.write` |

The permission names come from the route table in
[`v1.go`](../../internal/control/v1.go) (lines 68 to 82, 163, 210 and 355 to 358).
A caller needs each one to reach its step. The permission model is in
[Authentication and access](../features/identity-and-access.md).

## What you need

- A running [control plane](../glossary.md#control-plane) with data flowing: at least one [sensor](../glossary.md#sensor), one result
  and one alert rule. If you have none, finish
  [Onboarding](onboarding.md) first. This journey reads signals; it creates none.
- An alert rule that can fire. [Alerting](../alerting.md) owns rule creation
  (`POST /v1/alerts`, `probectl alert create`). An
  [SLO](../glossary.md#slo) (service-level objective) is a separate source of
  signals: [SLO engine](../slo.md) owns it, and
  [Govern cost, SLOs and sustainability](cost-and-slo-governance.md) walks it.
- An application programming interface ([API](../glossary.md#api)) token whose role holds the permissions in the
  table above. [Onboarding step 3](onboarding.md#step-3-grant-the-first-admin-and-mint-an-api-token)
  mints one.
- The command-line interface (CLI) configured through its environment, as in Onboarding. The
  [Configuration](../configuration.md#cli-environment) page lists the
  variables.

The running example uses the tenant `00000000-0000-0000-0000-000000000001`,
the API at `https://control.example:8443`, and a checkout service at
`checkout.eu.example.com`.

## Step 1: find what is firing

```sh
probectl alert active
```

The CLI calls `GET /v1/alerts/active` ([`surfaces.go`](../../internal/cli/surfaces.go)
line 179). The control plane selects your tenant's own evaluator from the
credential, never from the request, and returns every series that evaluator
holds as firing
([`alertsactive.go`](../../internal/control/alertsactive.go)).

You see an `items` list and an `evaluator_running` flag. Each item carries
`fingerprint`, `rule_name`, `severity`, `labels`, `value`, `since`,
`silenced_until`, `acked_by` and `acked_at`
([`openapi.json`](../../internal/control/openapi.json), operation `listActiveAlerts`).
The `fingerprint` is the handle for every later alert action.

Read the flag before the list. `evaluator_running: false` means no evaluator is
running for your tenant, so an empty list is *not* a quiet tenant. The
[Alerting](../alerting.md#evaluation-loop) page lists the other places that
condition shows up. If `alert.read` is missing, the call returns 403, and the
alert action calls in step 2 return 403 without `alert.write`.

In the web user interface (UI), open **Alerts** (route `/ui/alerts`, `nav.alerts` in
[`messages.ts`](../../web/src/i18n/messages.ts)). It renders the same list and
forwards your actions; it computes nothing itself
([Alerting](../alerting.md#evaluation-loop)).

## Step 2: claim the alert

```sh
probectl alert ack --body '{"fingerprint":"<fingerprint>","reason":"Investigating checkout latency"}'
```

This is `POST /v1/alerts/active/ack` with `fingerprint` (required) and an
optional `reason` ([Alerting](../alerting.md#active-alert-api) owns the reason limit and its default text). Inside, the handler:

1. Resolves your tenant's evaluator. With none running it returns 503.
2. Marks the series acknowledged by your email, or your user ID when there is
   no email. An unknown fingerprint returns 404.
3. In one tenant transaction, stores the acknowledgement and appends an
   `alert.acknowledge` audit event. A failure of either returns an error rather
   than a receipt that was not stored
   ([`alertsactive.go`](../../internal/control/alertsactive.go)).

You see the updated alert plus the actor, the reason, the start time and an
audit reference.

An acknowledgement says that you are on it, on the alert and on its
[incident](../incident-evidence.md#who-is-on-it). It sends no more reminders, and
its end is told. To hush it although nobody is on it, silence the series with
`probectl alert silence` instead. [Alerting](../alerting.md#semantics-the-operator-contract)
owns the difference, the 7-day limit, and what happens to both marks on
restart and on resolve.

## Step 3: open the incident

```sh
probectl incident list
probectl incident get <incident-id>
```

`list` calls `GET /v1/incidents` and `get` calls `GET /v1/incidents/{id}`
(permission `incident.read`). The list is ordered by `last_seen_at`, most recently active first, and is
bounded: `truncated: true` means more exist than the page holds. It also returns
`correlation_running`. When that is `false`, nothing correlates on this
deployment, so an empty list is a stopped correlator, not a calm tenant
([`incidents.go`](../../internal/control/incidents.go) lines 648 to 666).

Pick the incident that holds your alert's signal. How to match depends on the
rule ([`incidents.go`](../../internal/control/incidents.go) lines 404 to 444):

| Rule | Signal plane | Signal `target` to look for |
| --- | --- | --- |
| Metric rule (the default) | `network` | The alert's `server_address` label |
| Simple Network Management Protocol ([SNMP](../glossary.md#snmp)) trap rule | `device` | `server_address`, else the `device` label |
| Saved-query rule | `flow` | `query:<rule-id>:<query_group>` |
| Path-health rule | `device` | `path-error:<path_test_id>:<path_health_group>` |

The signal `kind` is `alert.` plus the alert state, for example `alert.firing`.
Saved-query field and traffic-pressure rules publish their own kinds
(`alert.field_change`, `alert.ddos_assessment`) on `flow` with the same
`query:` target ([`alert_field_source.go`](../../internal/control/alert_field_source.go)
line 128, [`alert_ddos_source.go`](../../internal/control/alert_ddos_source.go)
line 167). An incident has `status` (`open` or `resolved`), `severity` (`info`, `warning` or
`critical`), `started_at`, `last_seen_at`, `signal_count`, and a time-ordered
`signals` list. Each signal names its `plane`, `kind`, `severity`, `target` and
`occurred_at` ([`incident.go`](../../internal/incident/incident.go)). When `signals_truncated` is `true`, the response omits some evidence. Treat
that as a coverage gap, not as a complete list.

In the web UI, open **Incidents** (route `/ui/incidents`) and select the
incident. The incident room shows the same incident as:

- **When it happened**: one line of time with everything that was seen and changed;
- **What was seen**, grouped by where it was measured: **Tests and paths**, **Routing**
  (Border Gateway Protocol, [BGP](../glossary.md#bgp)), **Traffic**, **Devices** and
  **Servers and laptops** (which includes extended Berkeley Packet Filter,
  [eBPF](../glossary.md#ebpf), data). A last line names the groups that recorded nothing;
- **What was changed before**, the nearest first;
- **What it touches**, **Details** of what you choose, and **What to do next**. A rule about
  traffic names its router, site or network here, for people who may read flows;
- **More tools**, folded: whose fault it is, what it did to your traffic, a pack for your
  carrier, a written report.

Labels are from `incidents.room.*` in
[`messages.ts`](../../web/src/i18n/messages.ts); the layout is in
[`IncidentRoom.tsx`](../../web/src/routes/IncidentRoom.tsx).

Only a seasonal-baseline alert returns an `incident_id` on the active-alert
item. The code fills that field from the seasonal publisher alone
([`active.go`](../../internal/alert/active.go) line 66,
[`seasonal_evaluation.go`](../../internal/alert/seasonal_evaluation.go) line 284).
Incidents that a dependency router names appear inside the `dependency` block
of the workflow response below, not on the active-alert item. For every other alert, find the incident by target as above, then join the two
with the workflow receipt:

```sh
probectl alert workflow <fingerprint> --query incident_id=<incident-id>
```

This is `GET /v1/alerts/active/{fingerprint}/workflow`. The server re-authorizes
the `incident_id` through the tenant boundary before it returns the incident.
It also needs `incident.read`. An unavailable fingerprint, or an incident from
another tenant, returns an error and no incident
([`openapi.json`](../../internal/control/openapi.json), operation
`getAlertWorkflow`). You see `operations` (your acknowledgement, with its audit
reference), `deliveries` (connector and ticket receipts, see
[On-call and ITSM](../oncall-itsm.md)) and three running flags.

## Step 4: ask for the root cause

In the incident room, choose **Explain this view**. The room sends the
incident's ID, target and prefix as the subject, and renders the cited answer
inline ([`IncidentRoom.tsx`](../../web/src/routes/IncidentRoom.tsx) line 619,
[`ExplainView.tsx`](../../web/src/routes/ExplainView.tsx)). It is disabled
without `ai.query`.

From the CLI, ask the same question with the incident pinned:

```sh
probectl ai ask --body '{"question":"why is checkout slow for the EU region?","subject":{"incident_id":"<incident-id>","target":"checkout.eu.example.com"}}'
```

This is `POST /v1/ai/ask` (permission `ai.query`). Inside, the handler
([`ai.go`](../../internal/control/ai.go) line 386):

1. Validates the question and rejects subject keys that try to choose the
   tenant or the evidence. The tenant comes only from your credential.
   [AI RCA](../ai-rca.md#api) owns the limits and the rejected keys.
2. Runs the four-step pipeline in [AI RCA](../ai-rca.md#what-it-is):
   plan, gather, synthesize, check citations
   ([`rca.go`](../../internal/ai/rca.go)).
3. Writes an `ai.ask` audit record.

The default engine is deterministic and runs inside the control plane. A remote
model is an opt-in that [AI egress](../ai-egress.md) owns.

You see an answer with `root_cause`, `root_cause_citations`,
`root_cause_grounded`, `confidence` (`low`, `medium` or `high`), `findings`
(each with `statement` and `citations`), `evidence` (each with an `id`, a
`plane` and a `title`) and `investigation_plan`
([`openapi.json`](../../internal/control/openapi.json), schema `AIAnswer`). Read
it with these rules, each enforced in [`rca.go`](../../internal/ai/rca.go):

- A citation is an `evidence_id`. Match it to an entry in `evidence`. The
  citation is real only if it appears there.
- The code drops any finding whose citations do not resolve to evidence it
  gathered (`groundFindings`, line 567).
- It also drops a root-cause headline that is uncited, cites unknown evidence,
  or shares no content with the evidence it cites. The answer then falls back to
  a grounded statement and `confidence` becomes `low` (lines 314 to 340).
- `insufficient_evidence: true` means nothing grounded survived, or evidence
  exists but none of it is a fault candidate (lines 306 to 311). Treat that as
  "the data does not say", not as a failure.
- Check `investigation_plan`. Each step has a `status` of `queried`, `skipped`
  or `blocked`, with a `reason`. A `blocked` step means your role cannot read
  that domain, so the answer is weaker than the data.

Two details change what you can trust. The answer only uses evidence your role
may read, so two people can get different answers to the same question. And an
unanchored phrase such as "latest incident" selects only your most recently
active incident ([AI RCA](../ai-rca.md#what-it-is));
pin `incident_id` to avoid guessing which one that is.

The `probectl ai ask` command also takes `--handoff`, which writes a local
Markdown investigation receipt ([`ai.go`](../../internal/cli/ai.go)). The
[AI RCA](../ai-rca.md#api) page owns the request fields, limits and rate
limits. To record a verdict on an answer, use `probectl ai feedback`.

## Step 5: confirm on the change list and the topology graph

A root-cause analysis ([RCA](../glossary.md#rca)) names a cause. Check it against what changed and against the network's
shape.

```sh
probectl incident changes <incident-id>
```

This is `GET /v1/incidents/{id}/changes` (permission `incident.read`). It
returns change events that share the incident's target or prefix, ranked as
candidate causes, inside the change-correlation window
([`change.go`](../../internal/control/change.go) line 186). Owned by
[Change intelligence](../change-intel.md).

Some candidates carry device-configuration or routing evidence. When the list
holds one, the call re-checks your role for `metrics.read`, `entities.read` and
`change.read` and returns an error, not a redacted list, if you lack one
([`config_event_authority.go`](../../internal/control/config_event_authority.go)
lines 118 to 150). A list of other change kinds needs only `incident.read`.

Then rewind the topology graph to when the incident opened. Use the incident's
`started_at`:

```sh
probectl topology show
probectl topology show --query at=2026-12-05T14:00:00Z
```

The first command is the live graph and the second is the graph at that
instant (`GET /v1/topology`, permission `topology.read`). The `at` value must be
RFC 3339; anything else returns 400
([`topologyapi.go`](../../internal/control/topologyapi.go) lines 358 to 368).
The response holds `nodes`, `edges`, a `coverage` block with edge counts per
plane (`path_edges`, `flow_edges`, `routing_edges`, `device_edges`,
`physical_edges`) and `topology_running`
([`whatif.go`](../../internal/topology/whatif.go) line 71). When
`topology_running` is `false`, the graph is empty because topology is not wired
here, not because the network has no shape. Trust the picture in proportion to
the planes that reported. [Topology graph](../topology.md#versioning--temporal-designed-in-not-bolted-on)
owns the versioning model. In the web UI the page is **Topology & What-if**
(`/ui/topology`).

## Step 6: decide the next action

Probectl does not change your network. The decision is yours, and these are the
actions it records.

**Resolve the incident.** In the room, the next-step card offers **Resolve**
(and **Reopen incident** on a resolved one). Both need `incident.write`; the
room shows a notice when you lack it. From the CLI:

```sh
probectl incident update <incident-id> --body '{"status":"resolved"}'
```

This is `PATCH /v1/incidents/{id}`. The body takes only `status`, either
`resolved` or `open`; anything else returns 422. The handler updates the
incident and appends an `incident.resolve` or `incident.reopen` audit event in
one tenant transaction, then passes the change to linked on-call and ticket
connectors ([`incidents.go`](../../internal/control/incidents.go) lines 687 to
740). Resolving the incident does not clear the alert: the alert leaves the
firing list when its condition clears, and the recovery notification goes out
then ([Alerting](../alerting.md#semantics-the-operator-contract)).

**Propose a remediation.** When your edition includes it, the card also shows
**Propose remediation**. The routing-review shortcut under the evidence panel
additionally needs `remediation.propose`
([`IncidentRoom.tsx`](../../web/src/routes/IncidentRoom.tsx) line 829); the button itself shows once the remediation list loads for you. The proposal is a stored record for a person to review.
It never changes a device. [Guarded agentic remediation](../remediation.md)
owns the lifecycle, the approvals and the edition requirement. Without the
feature, the button does not appear
([`IncidentRoom.tsx`](../../web/src/routes/IncidentRoom.tsx) lines 328 and 870).

**Hand the case on.** `probectl incident export <incident-id>` writes a signed
evidence package, and `probectl incident share <incident-id>` makes an expiring
share. [Incident evidence](../incident-evidence.md#signed-package-contents) owns
the format and offline verification. To correct a wrong grouping, use
`probectl incident ungroup`
([Alerting](../alerting.md#explainable-grouping-and-reversible-false-positive-overrides)).

## Failure modes

| You see | It means | What to do |
| --- | --- | --- |
| `evaluator_running: false` and an empty alert list | No evaluator runs for your tenant. The list is unknown, not empty. | Check the evaluator setup in [Alerting](../alerting.md#evaluation-loop). |
| `correlation_running: false` and no incidents | The correlator is off on this deployment. | Read [Incident evidence](../incident-evidence.md#incident-timeline-and-correlation). |
| 404 on `alert ack` | The fingerprint is not firing now, because it resolved or you copied it wrongly. | List again with `probectl alert active`. |
| 503 on `alert ack` | No evaluator for your tenant. | As in the first row. |
| `insufficient_evidence: true` | No grounded finding survived. | Read `investigation_plan` for `blocked` or `skipped` steps, widen the `range`, or pin a different subject. |
| `topology_running: false` | Topology is not wired. | Use the other evidence; fix the wiring per [Topology graph](../topology.md). |
| 403 on any step | Your role lacks the permission in the table above. | Ask an admin for the role; see [Authentication and access](../features/identity-and-access.md). |

## You are done when

The firing alert shows `acked_by`. The incident shows a root cause whose
citations each match an entry in the answer's `evidence`, and you have
compared that cause with the incident's change candidates and the rewound
graph. The incident is `resolved`, or you hold a recorded proposal that a
person has to review, and the alert clears once the condition clears.

## Next

When the cause is hostile, a suspicious flow or a bad certificate, follow
[Catch a routing or security threat](threat-response.md). To keep the evidence,
see [Incident evidence](../incident-evidence.md).

**Journey:** J2 · **Visits:** F8, F9, F13, F39, F40
