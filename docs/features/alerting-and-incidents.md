# Alerting and incidents

> - **Kind:** Concept
> - **What it is:** The overview of two features that tell you something is wrong and group the evidence: alerting (rules that watch metrics and notify a human) and the [incident](../glossary.md#incident) timeline (one tenant-scoped incident that collects related signals from every plane).
> - **Why it exists:** One bad sample should not page anyone at 3 a.m., and one fault should not page five times. Debounced rules cut the noise, and the correlator folds related signals into one incident with evidence attached.
> - **Use it when:** You want to know what these features do, how an [alert](../glossary.md#alert) becomes part of an incident, what the incident room can and cannot show, and which page holds the detail.
> - **Read before:** [Glossary](../glossary.md), for any term below you do not know, and [Telemetry planes](telemetry-planes.md), for the five sources of evidence.
> - **Read after:** [Alerting](../alerting.md) for rules, silences and receipts, [Incident evidence](../incident-evidence.md) for the incident timeline and signed exports, and [On-call and ITSM](../oncall-itsm.md) for paging, chat and tickets.

## The two capabilities

| Capability | The question it answers | Status | Code | Detail |
| --- | --- | --- | --- | --- |
| Alerting (F8, the capability id in the [product contract](../contract/product-contract.json)) | "Is a value over a line, or odd for itself, and who has been told?" | delivered | [`internal/alert`](../../internal/alert) | [Alerting](../alerting.md) |
| Dashboards and incident timeline (F9) | "Which signals from which planes belong to one fault?" | delivered | [`internal/incident`](../../internal/incident) | [Incident evidence](../incident-evidence.md), [Dashboards and reporting](../dashboard-reporting.md) |

"Delivered" is the status the product contract gives F8 and F9. The contract marks several extensions of both as preview and lists what is still unqualified. This page labels every preview it mentions.

Other pages cover the neighbours of these two features:

| Page | What it adds |
| --- | --- |
| [On-call and ITSM](../oncall-itsm.md) (IT service management) | Incident-level paging, chat and ticket connectors. |
| [AI root-cause analysis](../ai-rca.md) | The cited [RCA](../glossary.md#rca) (root-cause analysis) that the incident room runs. |
| [Change intelligence](../change-intel.md) | The change timeline the incident reads. See [Topology and change](topology-and-change.md). |
| [SIEM export](../siem.md) | Forwarding the audit log and threat signals to a security tool. |
| [Remediation](../remediation.md) | Proposing a fix. Probectl proposes and a human decides; the code has no executor ([`remediation.go`](../../ee/remediation/remediation.go) lines 9-12). |

## How the pieces connect

```text
rules (Postgres) ─┐
metrics store ────┼─► evaluator ─► alert ──► webhook / email
SNMP traps ───────┘   (one per          │
                       tenant)          └─► signal ─┐
BGP events (bus) ─────────────────────────► signal ─┼─► correlator ─► incident + timeline ─► incident room
other planes ─────────────────────────────► signal ─┘                        │
                                                                             ├─► RCA (cited)
                                                                             ├─► changes ranking
                                                                             └─► connectors, SIEM
```

An [alert](../glossary.md#alert) is one firing series of a rule. Each change to firing or resolved goes to the correlator as a signal ([`engine.go`](../../internal/alert/engine.go) lines 237-240 and 355-356; [`incidents.go`](../../internal/control/incidents.go) line 407). A signal is a generic envelope with a plane, a kind and a target or prefix ([`incident.go`](../../internal/incident/incident.go) line 91). Alerts and other plane detectors (threat, device syslog, path change, DDoS source and more) feed the correlator, for example [`threatintel.go`](../../internal/control/threatintel.go) line 161 and [`path_changes.go`](../../internal/control/path_changes.go) line 390. [Incident evidence](../incident-evidence.md#incident-timeline-and-correlation) describes the timeline.

## Alerting

A rule is one of three kinds ([`rule.go`](../../internal/alert/rule.go) lines 31-40):

- **threshold**: a value crosses a fixed line.
- **baseline**: a value deviates from its own learned normal.
- **trap**: a device sent a matching authenticated [SNMP](../glossary.md#snmp) trap.

Each rule also carries a debounce count (`for_n`, the number of consecutive evaluations that must breach before it fires), a renotify cadence, a severity and delivery channels ([`rule.go`](../../internal/alert/rule.go) lines 185-187). The evaluator runs every `PROBECTL_ALERT_EVAL_INTERVAL`, whose default is in [Configuration](../configuration.md). The evaluator reads metrics from a time-series database ([TSDB](../glossary.md#tsdb)), a store of timestamped metric samples. When a deployment has neither an in-process TSDB nor a [Prometheus](../glossary.md#prometheus)/VictoriaMetrics instant-query backend, the evaluation loop is skipped ([`alerteval.go`](../../internal/control/alerteval.go) lines 309-312). In that case, or when the leader heartbeat is stale, the [API](../glossary.md#api) (application programming interface) says `evaluator_running: false` instead of showing an empty list that looks healthy ([`alertsshared.go`](../../internal/control/alertsshared.go) lines 271-282; [Alerting](../alerting.md#active-alert-api)).

Rules are stored in [Postgres](../glossary.md#postgres). What is firing is recomputed on every pass, so the screen shows the engine's current state and never a guess made in the browser. The evaluator runs on exactly one control-plane replica, registered as the `alert-evaluator` singleton ([`serve_runtime.go`](../../cmd/probectl-control/serve_runtime.go) line 665), so a rule is evaluated and notified once. Every replica serves the shared state ([Alerting](../alerting.md)).

Two operator actions differ on purpose:

- **Silence** stops both notifications and the incident signal for a series until a deadline, while the series stays listed as firing ([`active.go`](../../internal/alert/active.go) lines 20-22; [`engine.go`](../../internal/alert/engine.go) lines 942-949). [Alerting](../alerting.md#semantics-the-operator-contract) holds the limits and renotify behaviour.
- **Acknowledge** records who owns the alert. It changes nothing about evaluation or delivery ([`active.go`](../../internal/alert/active.go) line 23).

Operator state persists across a control-plane restart. [Alerting](../alerting.md#semantics-the-operator-contract) explains how.

Rules have two delivery channels: a signed webhook ([HTTPS](../glossary.md#tls), [HTTP](../glossary.md#http) over [TLS](../glossary.md#tls)) and email over a Simple Mail Transfer Protocol (SMTP) session secured with Transport Layer Security ([TLS](../glossary.md#tls)). With no SMTP address configured, a rule's email notification is skipped with a logged warning ([`alerteval.go`](../../internal/control/alerteval.go) line 279; [`notifier.go`](../../internal/alert/notifier.go) lines 56-60). [Alerting](../alerting.md) holds the signature and TLS details. Other built-in but unserved edges stay in the [limitations table](../limitations.md#built-not-yet-served-edges). Paging, chat and ticketing connectors (PagerDuty, Opsgenie, Slack, Teams, ServiceNow, Jira) belong to the incident, not to a rule ([On-call and ITSM](../oncall-itsm.md#connectors)).

The preview extensions of alerting have their own sections in [Alerting](../alerting.md): [trap rules](../alerting.md#trap-rules), [seasonal baselines](../alerting.md#seasonal-baselines-preview), [saved Explorer query alerts](../alerting.md#saved-explorer-query-alerts-preview) and [notification dependency configuration](../alerting.md#notification-dependency-configuration-preview).

### Path-error alerts (preview)

A path-error alert fires when an original interface error or discard counter climbs on a current owned path. You bind a rule to one owned test, one canonical interface and one counter category. An untrained, missing, stale, reset or unauthorized source holds the episode and never counts as a healthy zero. The routes are `POST /v1/alerts` with a `path_health_source` field, and `GET|PUT|DELETE /v1/alerts/rules/{id}/path-health-source` ([`v1.go`](../../internal/control/v1.go) lines 374-376; [`alerts.go`](../../internal/control/alerts.go) line 69). The command-line interface (CLI) verbs are `probectl alert path-health-source`, `path-health-source-set` and `path-health-source-clear` ([`surfaces.go`](../../internal/cli/surfaces.go) lines 159-161). The native tools are `alert_path_health_create`, `_get`, `_set` and `_clear` ([`alert_path_health.go`](../../internal/ai/mcp/alert_path_health.go) line 82). Physical-sender, native, lifecycle and exact-main qualification remain open.

## Incidents

The correlator ([`correlate.go`](../../internal/incident/correlate.go) lines 14-35) puts a signal into an open incident of the same [tenant](../glossary.md#tenant) when two checks both pass:

1. The signal is close in time to the incident's activity. `PROBECTL_INCIDENT_WINDOW` sets the window, and [Configuration](../configuration.md) holds the default.
2. The signal shares a target or prefix with the incident: the same target, an address inside the other's prefix, or overlapping prefixes ([Incident evidence](../incident-evidence.md#incident-timeline-and-correlation)).

The failure of another test, on the same service but at another address, joins only while the incident still goes on. Once everything in it is well again, that failure opens an incident of its own.

Failures with one cause join as well, although their targets differ: the pages, pings and calls of an office whose line is bad are one incident, "Connection trouble at probe-b", which says how bad the line is and who reaches the same targets without trouble ([What several failures have in common](../incident-evidence.md#what-several-failures-have-in-common)).

No match opens a new [incident](../glossary.md#incident). An incident's severity is the highest severity among its signals. An incident is `open` or `resolved` ([`incident.go`](../../internal/incident/incident.go) lines 75-78). It ends by itself ten minutes after its last alert stopped, or after a day without anything new ([How an incident ends](../incident-evidence.md#how-an-incident-ends)). A lookup that could not resolve a device identity never falls back to a reused private address ([`correlate.go`](../../internal/incident/correlate.go) lines 26-31).

The bus delivers events at least once, and the [BGP](../glossary.md#bgp) analyzer re-runs. So every signal carries a content fingerprint, and a duplicate in the same incident changes nothing ([`correlator.go`](../../internal/incident/correlator.go) lines 738-744).

### The incident room

The web **Incidents** view lists what is open and matters. Choosing one opens it on a page of its own, which starts with what happened, for how long, and a link to the traffic behind it. Below that is one workbench for the incident. It groups what was seen by where it was measured: tests and paths, routing ([BGP](../glossary.md#bgp)), traffic, devices, and servers and laptops (which includes [eBPF](../glossary.md#ebpf) host and Layer 7 ([L7](../glossary.md#l4-and-l7)) data), plus "everything else" and a changes lane ([`IncidentRoom.tsx`](../../web/src/routes/IncidentRoom.tsx) lines 78 and 245-247; [`messages.ts`](../../web/src/i18n/messages.ts) lines 1487-1492). Each finding names the agent that measured it. One line names the groups that recorded nothing: that can be a gap in what you measure, and is never shown as "zero" or "healthy" ([`incidents.test.tsx`](../../web/src/test/incidents.test.tsx) line 100). BGP is Border Gateway Protocol routing, and eBPF is the extended Berkeley Packet Filter.

One incident read is bounded, and `signal_count`, `signals_truncated` and `signals_limit` say when the evidence list was cut ([Incident evidence](../incident-evidence.md)). Compare them before you conclude that coverage is whole.

The room's **Explain this incident** action asks the AI for a cited explanation of what you are looking at ([`ExplainView.tsx`](../../web/src/routes/ExplainView.tsx) lines 82-115; [`IncidentRoom.tsx`](../../web/src/routes/IncidentRoom.tsx) line 560). It calls the AI ask route and needs the `ai.query` permission ([`v1.go`](../../internal/control/v1.go) line 212). The server-built question from the incident's target or prefix belongs to the evidence export and share creation ([`incidentevidence.go`](../../internal/control/incidentevidence.go) lines 71-71; [`incidentshare.go`](../../internal/control/incidentshare.go) line 112). [AI root-cause analysis](../ai-rca.md) describes the pipeline and its citations.

### What the RCA reads

The incident RCA and the incident's change list are two different readers of two stores, so they can disagree.

- **Topology.** The RCA reads the current topology graph, not the graph at incident time. Its question sets no `At` instant ([`incidentevidence.go`](../../internal/control/incidentevidence.go) line 71; [`query.go`](../../internal/ai/query.go) line 24). A past incident can therefore show a graph that has since changed. [Topology graph](../topology.md) explains the versioned graph.
- **Changes, in the RCA.** The RCA's changes source keeps a change only when it matches the incident subject, a yes/no test (`change.Relevant`, [`change.go`](../../internal/control/change.go) line 457). With no subject at all, every recent change is context.
- **Changes, in the API.** `GET /v1/incidents/{id}/changes` returns a scored ranking, not a yes/no filter (`CandidatesForIdentity`, [`change.go`](../../internal/control/change.go) line 206). [Change intelligence](../change-intel.md) explains the scoring.

Change events are evidence for correlation and RCA. The change ingest route never starts automatic remediation ([`openapi.json`](../../internal/control/openapi.json) line 1314). Path-change detection is separate: it does raise incident signals ([`path_changes.go`](../../internal/control/path_changes.go) line 390).

### Journal and shared snapshots

The room holds two tenant-scoped records that no other page describes in full:

- **Investigation journal.** A human note, or a checkpoint that cites one exact evidence item of a live share. `GET /v1/incidents/{id}/journal` needs `incident.read` and `POST` needs `incident.write` ([`v1.go`](../../internal/control/v1.go) lines 74-75). The text is inert plain text: a model never reads it and nothing executes it ([AI root-cause analysis](../ai-rca.md)).
- **Cited share.** `POST /v1/incidents/{id}/shares` makes one fixed, redacted evidence snapshot, `GET /v1/incident-shares/{id}` replays it for an authenticated user, and `DELETE /v1/incident-shares/{id}` revokes it for a tenant incident writer. It is not a public link.

Limits, audit events and expiry of both records are in [Data retention](../data-retention.md) and [AI root-cause analysis](../ai-rca.md). These two records are planned to move into [Incident evidence](../incident-evidence.md).

## What stays a signal

Detection is a signal, never an [IPS](../glossary.md#ips) (intrusion prevention system). Threat findings join incidents as confidence-scored signals, and [SIEM export](../siem.md) (security information and event management) forwards them with the audit log when you set `PROBECTL_SIEM_ENABLED` ([Configuration](../configuration.md)). Remediation is human-gated, and the remediation code has no executor ([`remediation.go`](../../ee/remediation/remediation.go) lines 9-12; [Remediation](../remediation.md)). Journal text can describe a runbook and cannot run one.

## Routes

| What you do | Route | Permission | Home |
| --- | --- | --- | --- |
| List firing alerts with operator state | `GET /v1/alerts/active` | `alert.read` | [Alerting](../alerting.md#active-alert-api) |
| Read state transitions of one rule | `GET /v1/alerts/{id}/evaluations` | `alert.read` | [Alerting](../alerting.md#evaluation-receipts-why-the-alert-changed-state) |
| Silence or acknowledge a firing series | `POST /v1/alerts/active/silence`, `POST /v1/alerts/active/ack` | `alert.write` | [Alerting](../alerting.md#active-alert-api) |
| Read the workflow receipt of one alert | `GET /v1/alerts/active/{fingerprint}/workflow` | `alert.read` | [Alerting](../alerting.md#active-alert-api) |
| Manage maintenance windows | `/v1/alerts/maintenance*` | `alert.read`, `alert.write` | [Alerting](../alerting.md#active-alert-api) |
| Create, edit or delete rules | `/v1/alerts` | `alert.read`, `alert.write` | [Alerting](../alerting.md) |
| List incidents, read one | `GET /v1/incidents`, `GET /v1/incidents/{id}` | `incident.read` | [Incident evidence](../incident-evidence.md) |
| Resolve or reopen an incident | `PATCH /v1/incidents/{id}` | `incident.write` | [Incident evidence](../incident-evidence.md) |
| Rank candidate changes | `GET /v1/incidents/{id}/changes` | `incident.read` | [Change intelligence](../change-intel.md) |
| Read or append the journal | `GET`, `POST /v1/incidents/{id}/journal` | `incident.read`, `incident.write` | [Incident evidence](../incident-evidence.md) (planned home; kept here for now) |
| Create, replay or revoke a cited share | `POST /v1/incidents/{id}/shares`, `GET` or `DELETE /v1/incident-shares/{id}` | `incident.read` (and `ai.query` to create); `incident.write` to revoke | [Incident evidence](../incident-evidence.md) |

Routes and permissions come from [`v1.go`](../../internal/control/v1.go) lines 68-82 and 349-385. The CLI mirrors them as `probectl alert ...` and `probectl incident ...` ([Configuration](../configuration.md)).

## A first incident drill

These commands read an incident and add one note. The page shows no sample output: the repository has no recorded response for them, so run them on your own deployment and read the fields named above.

```sh
probectl incident list
probectl incident get <id>
probectl incident changes <id>
probectl incident journal-append <id> \
  --body '{"kind":"note","body":"Route policy change is the leading hypothesis."}'
probectl --json incident journal <id>
```

- `incident get` returns the bounded evidence list. Check `signals_truncated` before you trust it as complete.
- `incident changes` returns the scored ranking from the changes route above.
- `journal-append` writes the note and records the audit event. `journal` reads it back oldest first.

The verbs come from [`incident.go`](../../internal/cli/incident.go) line 59 and [`surfaces.go`](../../internal/cli/surfaces.go) lines 459-460.

## Limits

- **Correlation pays off with more than one plane reporting.** A single-plane deployment still alerts. The page names what recorded nothing.
- **The RCA reads the current graph.** Do not read an old incident's topology evidence as a snapshot of that day.
- **A silence expires.** What happens after it lapses is in [Alerting](../alerting.md#semantics-the-operator-contract).
- **`evaluator_running: false` is information.** It means nothing is evaluating on this deployment, not that nothing is wrong.
- **A checkpoint is not permanent authority.** Its text stays through journal retention. Its source evidence shows only while the cited share is live and still authorized, and `citation.state: unavailable` is an explicit fail closed state ([`incidentjournal.go`](../../internal/control/incidentjournal.go)).
- **Everything is tenant-scoped.** [Tenant isolation](../isolation.md) explains how that is enforced, and operator actions are written to the tamper-evident [audit log](../audit.md).

**Covers:** F8, F9
