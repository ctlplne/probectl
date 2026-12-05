# Alerting

**What this is.** The part of probectl that watches metrics and tells a human when
something is wrong. It has two halves that together form one truth:

- **Alert rules** — durable config in Postgres. A rule is a **threshold**
  condition (value crosses a fixed line) or a **baseline** condition (value
  deviates from its own learned normal) over any metric in the TSDB (the
  time-series database), or a **trap** condition over the tenant's stored,
  authenticated SNMP traps (see [Trap rules](#trap-rules)), with **debounce** (`for_n` — the condition must hold
  for N consecutive evaluations before firing, so one noisy sample can't page
  anyone), a **renotify cadence** (how often a still-firing alert may repeat its
  notification), a severity, and delivery channels (HMAC-signed webhook — a
  webhook is an HTTP POST to a URL you choose; the HMAC is a signature computed
  over the body with a shared secret so the receiver can verify the sender — or
  email). Full CRUD at `/v1/alerts` (RBAC `alert.read` / `alert.write`).
- **Active alerts** — the engine's live truth: what is firing *right now*. The
  evaluator engine (`internal/alert`) is the single source of truth. The API and
  the web UI only *render* its state and *forward* operator actions; nothing about
  what is firing is computed client-side.
- **Maintenance windows** — reusable planned hush rules for known work. Think
  "we are patching the database every Thursday at 02:00, so matching alerts stay
  visible but do not page during that window." They are tenant-scoped, can match
  rule IDs and/or resource labels, support daily/weekly recurrence, have a
  preview API, survive control-plane restarts, and create audit events when
  changed.

The console shows read-only users disabled rule and maintenance controls, with
`alert.write` permission guidance. Silence and acknowledgement need the same
permission. Notification connector tests separately need `incident.write`;
read-only inspection and YAML export remain available.

Both rule-level channels are wired. The **webhook** channel is an HTTPS POST
with the body signed HMAC-SHA256 in `X-Probectl-Signature`. The **email**
channel delivers through the SMTP endpoint configured with
`PROBECTL_ALERT_SMTP_*` (address, envelope sender, optional auth — see
[`configuration.md`](configuration.md)); TLS is mandatory in both its modes
(`starttls`, the default, refuses a server that does not offer STARTTLS;
`implicit` speaks SMTPS from the first byte) — there is no plaintext mail
transport (§7 guardrail 12). With no SMTP address configured, a rule with an
email channel is skipped with a logged warning, and
`POST /v1/alerts/test-channel` reports the failure instead of pretending.
A webhook URL is tenant-supplied, so it must be `https://` on a public host:
a private, loopback, link-local or metadata destination is refused when the
rule is saved, and again at delivery against the address the name resolves to
(the SSRF guard). Webhook delivery honors the control plane's egress proxy
(`HTTPS_PROXY` / `NO_PROXY`). The configured proxy is the operator's own
infrastructure, so it may sit on a private or loopback address. Only the proxy
dial skips the SSRF guard; every other dial stays guarded, and what the proxy
lets through is its own egress policy. A receiver behind an enterprise CA, or a
TLS-inspecting proxy, is trusted with `PROBECTL_ALERT_WEBHOOK_CA_FILE`; an SMTP
relay behind one with `PROBECTL_ALERT_SMTP_CA_FILE`. Certificates are always
validated.
And per-rule channels are only half the notification story: incident-level
paging, chat, and ticketing connectors (PagerDuty, Opsgenie, Slack, Teams,
ServiceNow, Jira) ride the *incident* pipeline, not alert rules — see
[`docs/oncall-itsm.md`](oncall-itsm.md).

Why split it this way? Rules are operator intent and must survive restarts, so
they live in the database. "What is firing" is a live computation over the latest
samples — deriving it from the engine on every read means the UI can never drift
from reality or show a stale "firing" badge.

For incident response, the alert is only the starting signal. probectl pushes
that signal into the tenant-scoped incident timeline so the same view can show
the related BGP, flow, eBPF, device, change, and SLO evidence. The implemented
claim stops there: related signals are consolidated into one incident view.
Reducing MTTI or MTTR is a design intent, not a measured outcome; no customer or
proof-of-value receipt in this repository currently measures either one.

```mermaid
%%{init: {'theme':'base','themeVariables':{'background':'#0d1117','primaryColor':'#161b22','primaryTextColor':'#e6edf3','primaryBorderColor':'#3b82f6','lineColor':'#8b949e','secondaryColor':'#21262d','tertiaryColor':'#0d1117','clusterBkg':'#161b22','clusterBorder':'#30363d','fontFamily':'ui-monospace, SFMono-Regular, Menlo, monospace'},'flowchart':{'curve':'basis','nodeSpacing':55,'rankSpacing':55,'padding':12}}}%%
flowchart LR
  R[(alert rules\nPostgres)] --> E[evaluator engine\nper tenant]
  T[(TSDB)] --> E
  D[(device_traps\nstored SNMP traps · forced RLS)] -- trap rules --> E
  O[(alert_ops\nsilences/acks · RLS)] -. restore on boot .-> E
  N[(alert_notifications\nfiring-since · last-notified · RLS)] -. restore on leader acquisition .-> E
  M[(alert_maintenance_windows\nplanned work · RLS)] -. restore on boot .-> E
  E -- state transitions --> V[(alert_evaluation_receipts\nforced RLS · 7d / row caps)]
  E -- notify --> C[channels: webhook/email]
  E -- sink --> I[incident correlator]
  E -- "Active / Silence / Ack / Maintenance" --> A["/v1/alerts/active* · /v1/alerts/maintenance*"]
  V --> A
  A --> W[web: Alerts page]
```

<a id="evaluation-loop"></a>

The evaluator ticks every `PROBECTL_ALERT_EVAL_INTERVAL` (default `30s`),
syncs the active tenant set, and keeps one evaluator engine per active tenant.
Each engine re-reads that tenant's enabled rules through the row-level-security
choke point (RLS — the database itself filters every query to one tenant's rows)
on each pass. The metric read path is tenant-scoped in both supported modes:
lightweight deployments query the in-process TSDB, while
`PROBECTL_TSDB_MODE=prometheus` deployments query the Prometheus/VictoriaMetrics
instant-query backend with a forced `tenant_id` matcher. If neither metric query
backend is wired, APIs surface `evaluator_running: false` rather than showing a
falsely empty "all clear".

When evaluation is inactive, the condition is deliberately persistent and
machine-readable: `/alerts` shows a page-level warning with setup guidance,
every `probectl alert ...` command warns on stderr, `/readyz` reports
`alerting.status=degraded` with `evaluator_running=false`, and
`/v1/diagnostics` includes a degraded `alert_evaluator` check. Readiness remains
HTTP 200 because the API can still serve and preserve rule configuration; the
explicit degraded field is the automation signal.

## Seasonal baselines (preview)

Open **Seasonal baseline** on a metric baseline rule to set an IANA timezone,
an absolute minimum change in the metric's unit, and optional local holiday
dates. Choose whether an alert fires above, below, or on either side of the band.
To follow a single test result series, enter an owned test ID. The
selection is pinned to the test's current revision. Saving it again explicitly
selects the current revision after a test change, and only observations from
that revision can enter the comparison.

The learning cadence determines which original observations can enter the band.

| Cadence | Training samples |
| --- | --- |
| Weekly, the default | Same local weekday and hour. At least three original dates, looking back up to six weeks. |
| Weekly early | Same local hour among recent workdays or among recent weekend days, including at least one actual same-weekday date and two total dates. The provisional band includes the original same-weekday range. It switches to weekly training once three matching weekdays have data. |
| Daily | Same local hour across dates over the retained six weeks. Two dates can form a provisional band. |
| Hourly | Same local minute across at least three retained hours. Metric, test and saved-flow histories use up to six weeks within tenant query admission. |

One median represents each calendar period. The band uses the larger of
the configured floor or the rule's sensitivity times the robust spread. The
spread accounts for both repeated variation within periods and variation
between period medians. Repeated clock periods at the end of daylight saving time count once.
Holiday dates are excluded from observation and training. A holiday or
unavailable observation leaves a firing episode in place until another
comparable reading arrives. The evaluation receipt records the trained
periods and identifies provisional bands.

Matching full series identities are evaluated separately. The source uses the
original tenant-scoped samples in the local TSDB or configured
Prometheus-compatible service. Keep enough history in that store for the model
to find comparable dates. Selection and evaluation use the existing tenant
query admission and the configuring user's current metric read permissions.
Selected tests also require current test read permission. A firing is
committed to a tenant incident with the observation, expected band and training
citations before delivery. Configured silences and maintenance windows still
govern rule notification channels.

REST uses `GET`, `PUT` and `DELETE` on `/v1/alerts/rules/{id}/seasonal-source`.
The generated clients expose the same operations. CLI configuration takes the
same JSON. Set optional `cadence` to `weekly`, `weekly_early`, `daily` or `hourly`.
The optional `direction` accepts `above`, `below` or `both`. Clearing an active
selection disables the rule. Enable a metric rule explicitly to return to its
rolling baseline.

```bash
probectl alert seasonal-source-set "$RULE_ID" --body '{"timezone":"America/New_York","minimum_change":5,"holidays":["2026-12-25"]}'
probectl alert seasonal-source "$RULE_ID"
probectl alert seasonal-source-clear "$RULE_ID"
```

For a flow measure, choose **Create seasonal flow alert** and select an owned
Explorer view with a moving lookback. Choose one measure and calculation saved
on that view and the minimum change in its unit. The rule pins the view revision.
When the view changes, open **Seasonal baseline** and select its current revision
explicitly before resuming. Clear disables the flow rule until it has a source.

Saved flow rules support all four learning profiles. The hourly profile compares
the last completed local minute with the same minute in previous hours. The
daily and weekly profiles compare the last completed local hour with equivalent
retained windows. Every comparison uses the same lookback and source budget.
The hourly query charges original records that belong to overlapping windows
before it forms the per-window groups.
The history clock advances after a usable window finishes evaluation. When no
matching source rows have arrived, evaluation can retry the current window.
Arrivals after a window has already been evaluated enter later comparisons
through retained history. A changing Top-N remainder has no stable group
identity. A group needs its own observed periods for the selected cadence.
Missing groups or late data leave the prior episode on hold.

Flow bands preserve original decimal precision. The incident cites the owned
evaluation receipt. Viewing exact values requires current access to the same
saved view, filter revision and captured source contexts. Alerts and channels
with ordinary alert access carry the state and reason. Operator changes,
permission withdrawal or source lifecycle can withhold earlier flow details.

Create the flow rule atomically through `POST /v1/alerts` or `probectl alert
create`, with `seasonal_source.flow` containing `view_id`, `view_version` and
`measure` (for example, `bytes:total`). After a view change use the same source
update operations. The CLI prints exact decimal values in `probectl --json
alert evaluations "$RULE_ID"`.

## Trap rules

A rule of `type: "trap"` watches the SNMP traps the tenant's device agents
authenticated and the control plane stored (`GET /v1/device/traps`, see
[`device-telemetry.md`](device-telemetry.md#snmp-traps--the-read-model))
instead of a metric. Its `trap` object says what to match:

| Field | Meaning |
|-------|---------|
| `trap_oid` (required) | The trap that fires the rule, e.g. `.1.3.6.1.6.3.1.1.5.3` (linkDown). |
| `clear_trap_oid` | Optional trap that resolves the alert, e.g. `.1.3.6.1.6.3.1.1.5.4` (linkUp). It must come from the same device and carry the same varbind. |
| `device` | Optional exact device address; empty matches every device of the tenant. |
| `varbind_oid` + `varbind_value` | Optional: the trap must carry this varbind with exactly this value, e.g. `.1.3.6.1.2.1.2.2.1.1.3` = `3` to watch ifIndex 3 only. |
| `hold_seconds` | How long a matching trap keeps the alert firing without a newer match or a clear trap: 60 to 604800, default 900. |

One alert series exists per device (labels `device`, `trap_oid`,
`trap_name`). On each pass the evaluator reads, for each device, the newest
stored trap matching either OID: a firing trap inside the hold means the series
is breaching; a newer clear trap, or a hold that ran out, means it is not, and
a firing alert resolves with that reason ("clear trap linkUp from 10.0.0.1 at
…", or "… the 15m0s hold ran out"). Everything else is the ordinary engine:
`for_n` debounce, `renotify_seconds`, silences, acknowledgements, maintenance
windows, the evaluation ledger, the incident sink and the same webhook and email
channels. A trap rule's `metric` is always `probectl_device_trap` and its
condition reads as `gte 1` on the per-device active-trap indicator, in the
webhook payload (`probectl.alert.v1`) and the evaluation receipts alike; `match`
labels, `comparison` and `threshold` are not accepted from the request.

```bash
probectl alert create --body '{"name":"uplink down","type":"trap","severity":"critical",
  "trap":{"trap_oid":".1.3.6.1.6.3.1.1.5.3","clear_trap_oid":".1.3.6.1.6.3.1.1.5.4",
          "varbind_oid":".1.3.6.1.2.1.2.2.1.1.3","varbind_value":"3","hold_seconds":900},
  "channels":[{"type":"webhook","url":"https://hooks.example/alerts","secret":"…"}]}'
```

The rule form on the Alerts page offers the same fields under **Type → SNMP
trap**. Tenancy is the evaluator's own: each tenant's engine reads that
tenant's rules and that tenant's traps through its tenant-scoped transaction
under forced row security, so one tenant's trap can never fire another
tenant's rule, even when their devices share an address. The evaluator reads a
device's newest match for 24 hours past the hold, so a fired series still
resolves after its hold. An evaluator that starts fresh (a restart, or a new
singleton leader) rehydrates the episodes its predecessor notified as firing;
on each trap rule's first pass it resolves every one of them that is no longer
firing — the trap was cleared, or the hold ran out while no evaluator was
running, including past that 24-hour read window — delivers the resolution
through the rule's channels and drops the persisted state, so no trap alert
stays firing at a receiver because the evaluator was down. Trap rules evaluate on the alert interval
(`PROBECTL_ALERT_EVAL_INTERVAL`), so a trap is noticed within one interval of
its arrival, not instantly.

## Active-alert API

| Route | Perm | Meaning |
| --- | --- | --- |
| `GET /v1/alerts/active` | `alert.read` | Every firing series for the caller's tenant, with operator state. `evaluator_running=false` distinguishes "quiet" from "not evaluating". |
| `GET /v1/alerts/{rule-id}/evaluations` | `alert.read` | Bounded deterministic state transitions for one tenant-authorized rule. Optionally pass the active alert's `evaluation_fingerprint` and `limit=1..100`. |
| `GET /v1/alerts/active/{fingerprint}/workflow` | `alert.read` | Join engine truth, immutable ack/silence receipts, an optional freshly authorized `incident_id`, and persisted connector/ticket receipts. Missing or other-tenant references fail closed. |
| `POST /v1/alerts/active/silence` | `alert.write` | `{fingerprint, duration_minutes, reason}` — suppress notifications until the deadline (`0` clears; max 7 days) and return the durable audit receipt. |
| `POST /v1/alerts/active/ack` | `alert.write` | `{fingerprint, reason}` — record the caller as owning the alert and return the durable audit receipt. |
| `GET /v1/alerts/maintenance` | `alert.read` | Reusable planned windows for the caller's tenant evaluator. |
| `POST /v1/alerts/maintenance` | `alert.write` | Create/update a window: `{name, starts_at, ends_at, recurrence, match, rule_ids}`. |
| `POST /v1/alerts/maintenance/preview` | `alert.read` | Preview matching saved or draft windows over a bounded range (`<=90d`). |
| `DELETE /v1/alerts/maintenance/{id}` | `alert.write` | Remove a reusable planned window. |

Each firing series carries an opaque `fingerprint` — the `(rule, label-set)`
identity, which is the handle for actions. Both actions are:

- **tenant-scoped** — the caller's tenant selects its own evaluator engine; an
  unknown tenant fails closed (503 / not-found, never another tenant's engine);
- **audited** — `alert.silence` / `alert.acknowledge` go to the tamper-evident
  log; and
- **durable** — the operation and audit event commit together, or the request
  fails rather than claiming a receipt that was not stored; and
- they return the engine's *updated* view plus actor, reason, start/expiry, and
  immutable audit reference, so the UI can render the write receipt immediately
  while the workflow read catches up.

## Evaluation receipts: why the alert changed state

Every active alert also carries a separate `evaluation_fingerprint`. It is the
handle for its server-authored evaluation ledger; it is deliberately separate
from the action fingerprint so silence/ack restart compatibility does not depend
on an explanation API. Fetch it with:

```sh
probectl alert evaluations <rule-id> \
  --query fingerprint='<evaluation_fingerprint>' \
  --query limit=64
```

The response records state changes only: `no_data`, baseline `warming`,
`normal`, debounce `pending`, first `firing`, renotify `steady`, and
`resolved`. Each receipt includes the observed value, the fixed threshold or
learned baseline band, current/required breach counts, baseline sample progress,
rule revision, reason, and sanitized series labels. It does **not** contain SQL,
a physical query plan, global cardinality, an ambient tenant ID, or hidden data
from another series. Think of it as the smoke detector showing the exact sensor
reading and trip line, not as a general-purpose log database.

For a current test-tag rule, `tag_selection` records the snapshot actually used
by the evaluator: `target_kind`, exact decimal-string `tag_revision`, and
`as_of`. This differs from the earlier revision saved when binding the filter.
A metadata or rule revision change produces a new receipt even if the threshold
state stays the same; an `as_of` tick alone does not duplicate a transition.
Authorized empty selections carry the same evidence on `no_data`. Missing or
invalid source evidence refuses evaluation; it cannot become an empty or healthy
result. Metric labels, series fingerprints and notification behavior stay intact.

This clock is optional on legacy receipts. Migration
`0167_alert_evaluation_tag_selection.sql` adds a bounded nullable column to the
same FORCE-RLS table without inventing historical execution proof. The existing
API, `probectl --json alert evaluations RULE_ID`, active-alert details, and the
named native `alert_evaluations` tool expose it under current active-user,
credential-scope and freshly loaded role/policy checks for `tags.read`,
`test.read` and `metrics.read`. Otherwise `tag_selection_access` is `withheld`
and every clock is removed, while established `alert.read` access to ordinary
receipts remains. `available` means current disclosure is authorized, not that
every legacy row has selection evidence. No tag values or subject/owner identity
are added to this clock. Current component proofs do not replace the complete
release-image and real-sender acceptance proof.

The ledger is intentionally small:

- at most 64 receipts per series;
- at most 256 receipts per rule;
- seven-day expiry; and
- at most 100 rows in one API read.

Migration `0065_alert_evaluation_receipts.sql` creates `tenant_id` on the table
from its first version, forces PostgreSQL RLS, and indexes tenant-first reads.
Every store statement also binds `tenant_id`, so both the database boundary and
the query text must agree. Deleting a rule deletes its receipts in the same
tenant transaction; expiry remains the bounded cleanup fallback. A receipt
write failure is logged but never stops the evaluator or notification path.
`persistence_running`, `evaluator_running`, `freshness`, and `truncated` keep
missing, stale, and partial history explicit instead of presenting a false
empty timeline.

## Semantics (the operator contract)

Silence and acknowledge are the two things an operator can do to a firing
alert, and they are deliberately different: **silence is the smoke alarm's hush
button** — the detector keeps detecting and the light stays on, it just stops
sounding for a while; **acknowledge is signing the station logbook** — it says
"this one is mine" and changes nothing about the alarm itself.

- **Silence** suppresses channel notifications *and* the incident sink for one
  series until the deadline. Mechanically, a silenced series short-circuits the
  notify path in the engine (`transition()` returns "no alert"), so neither the
  webhook/email channels nor the incident correlator fire. The series keeps
  evaluating and stays visibly firing (badged as silenced). When it resolves, the
  silence clears and the recovery notification is still sent.
- **Acknowledge** is bookkeeping: who has seen / owns it. Evaluation and delivery
  are unchanged; the ack clears on resolve.
- **Maintenance window** is a calendar hush rule: it suppresses matching firing
  notifications while the window is active, but the alert still shows in the
  active list with `silenced_until` set to the occurrence end. When the window
  expires, a still-breaching series can notify immediately because the original
  firing notification was deliberately suppressed.
- A new firing episode never inherits the previous episode's silence/ack — when a
  series resolves, the engine wipes its operator state so the next episode starts
  clean.

### Explainable grouping and reversible false-positive overrides

Incident grouping is deliberately deterministic, not magic. Signals are grouped
when their time window, target, and network-prefix facts match the versioned
`time_target_prefix_v1` rule. Each signal carries a flat, machine-readable
explanation: the grouping state, parent incident, rule, reason, window,
freshness, and match confidence. `match_confidence=1.00` means only that the
declared rule matched exactly; it is **not** a claim that probectl proved the
root cause. Missing grouping metadata is shown as unknown rather than silently
invented by the UI.

An in-tenant principal with `incident.write` can mark a selected signal as a
false grouping from the incident room. A reason is mandatory. The control plane
keeps the original signal and incident evidence, creates a new incident for the
detached signal, and writes a tenant-RLS-protected correlation override plus an
immutable audit event. Future matching signals remain excluded from the named
source incident after a control-plane restart because PostgreSQL—not process
memory—is the production source of truth. Reversal also requires a reason; it
deactivates the rule and records who reversed it, but never deletes the override
history or original evidence. Reversal affects future correlation and does not
rewrite history by silently merging the detached incident.

The provider console has no ambient mutation path for these decisions. Today,
only a tenant-authorized `incident.write` caller may create or reverse one. A
future provider-side mutation would require a separately designed,
tenant-consented, time-bounded, write-scoped break-glass path and provider audit
receipt; the existing read-only break-glass path is intentionally insufficient.

Maintenance and manual correlation decisions act at different stages. An active
maintenance window prevents a matching alert from reaching the incident sink,
so an override cannot resurrect or page on a signal that maintenance suppressed.
If a visible signal already exists, its override remains durable independently
of later maintenance-window changes.

| Route | Perm | Meaning |
| --- | --- | --- |
| `POST /v1/incidents/{id}/correlation-overrides` | `incident.write` | Detach one signal with `{signal_id, reason}`; retain all evidence and return the durable override plus new incident ID. |
| `POST /v1/incidents/{id}/correlation-overrides/{override_id}/reverse` | `incident.write` | Deactivate an active override with `{reason}`; preserve its full history. |

### Operator intent survives a restart

Firing state itself is engine-derived: it re-computes on the first evaluation
after a control-plane restart, so it is never persisted. But a **silence or ack is
operator input** that cannot be re-derived from any stream — losing it on restart
would re-page someone who had deliberately quieted an alert. So silences and acks
*are* persisted, in the `alert_ops` table (migration `0043`, tenant-RLS), as the
one sanctioned exception to "alerting state is volatile" (see
`docs/adr/volatile-stores.md`).

The mechanics are restart-safe without leaking across episodes:

- On boot, the API layer loads each tenant's persisted ops and seeds the engine
  (`Engine.RestoreOps`). A restored silence/ack is **re-applied the first time its
  fingerprint fires again** (an expired silence is skipped) — so it never
  resurrects an episode that had already ended.
- When an episode resolves, a resolve hook (`Engine.SetResolveHook`) deletes the
  persisted row, so a *future* episode of the same series starts with no inherited
  state.
- **Notification bookkeeping survives a singleton-leader failover (RTO-20).** The
  alert evaluator is a cluster singleton: one leased replica evaluates, and on
  failover a *different* replica builds fresh per-tenant engines. The per-series
  firing-since and last-notified a notification is dedup'd/renotified against used
  to live only in the old leader's memory, so a still-firing `renotify_seconds=0`
  ("notify once") alert was re-sent after the lease moved. That bookkeeping is now
  persisted per series in `alert_notifications` (migration `0115`, forced tenant
  RLS): the engine persists it on every delivery (`Engine.SetNotifyHook`), and the
  newly-elected leader rehydrates it (`Engine.RestoreNotifications`) so a
  continuously-firing alert is **not** re-notified and a `renotify_seconds>0`
  cadence resumes relative to the persisted timestamp rather than resetting to the
  moment of failover. The row is deleted by the same resolve hook, so a future
  episode notifies afresh.
- Planned maintenance is also operator intent, so it is stored in
  `alert_maintenance_windows` (migration `0058`, forced tenant RLS) and restored
  into each tenant evaluator at startup. Create/update/delete changes the engine,
  tenant row, and audit trail as one logical operation; a failed database write
  rolls the engine change back.

## The web surface

`/alerts` on the app shell: the active-alert table (state + severity filters)
sits over durable rules and maintenance windows. Its detail is one compact
alert-to-postmortem workbench: engine state, the native threshold/baseline state
timeline, bounded silence/ack actions, immutable operator receipts,
connector/ticket delivery status, and the linked incident. An opened detail
stays open when its state changes even if the table's current filter would hide
the updated row. The active list polls the engine every 15s; expired silence
returns visibly to firing. The rule form edits one delivery channel and has no
label-match field; when a rule set through the API or CLI has label matchers or
more channels, the form names them and saving keeps them unchanged. The surface uses only the shared design-system
components/tokens and remains under the WCAG 2.2 AA gate.

## Testing

`TestTrapAlertRulesAreTenantIsolated` (`-tags isolation`, real Postgres, the
production `BuildAlertEvaluator` wiring) gives two tenants the same trap rule
on devices sharing an address and proves a trap stored for one tenant never
fires the other's rule, that the tenant's own trap fires its rules, that a
clear trap and an expired hold each resolve, and nothing else; the engine and
`trapSource` unit tests pin the per-device samples, reasons and bounds.
`TestTrapEpisodeResolvesAfterEvaluatorDowntime` and
`TestTrapAlertResolvesAfterEvaluatorDownPastTheReadWindow` (real Postgres,
the evaluator down for 30 hours) prove the restart resolution, that a
still-held or debouncing series is left alone, and that metric rules are
unchanged.

`go test ./internal/alert ./internal/control` covers the engine state machine
(episode start, silence suppression including renotify windows + expiry, resolve
clearing operator state, exact evaluation-transition sequence, threshold math,
baseline warmup/bands, fail-closed errors), restart restore-and-cleanup of
silences/acks, planned-window suppression/expiry/recurrence/tenant isolation,
and the handlers (RBAC perms, tenant fail-closed workflow, evaluation, and
incident references, preview, and 404/422/503 paths). Named two-tenant
integration tests prove maintenance and evaluation rows cannot cross forced RLS;
control tests prove window audit events land in the tenant trail. `cd web && npx
vitest run` covers the surface: list + filters, deterministic evaluation
timeline, the four-interaction alert-to-postmortem journey, durable receipts,
expired silence, blocked connectors, tenant scoping (no client-side tenant
selection), evaluator-off honesty, and the axe a11y pass.

`go test ./internal/incident` additionally proves the grouping explanation,
false-positive detach, explicit reversal, evidence retention, and cross-tenant
fail-closed behavior. `TestPGIncidentCorrelationOverrideLifecycle` exercises the
same lifecycle through forced PostgreSQL RLS, restarts the correlator against the
durable store, proves a second tenant cannot observe or mutate the decision, and
checks both audit receipts. The incident-room web test covers the operator
create/reverse journey and keeps the actions behind `incident.write`.


### Current test tag filters

A threshold or baseline rule can select its current owned tests by tenant tag
criteria. This read uses current annotations over retained series: changing a
tag rule changes the next selection without relabeling the original metrics.
The shipped two-tenant signed TCP proof exercises current tag selection,
re-tagging and sibling refusal through the alert evaluator.

Use `GET`, `PUT` or `DELETE /v1/alerts/rules/{id}/tag-filter`. The CLI equivalents are
`probectl --json alert tag-filter RULE_ID`, `alert tag-filter-set RULE_ID
--body-file criteria.json`, and `alert tag-filter-clear RULE_ID`. A set body is:

```json
{"target_kind":"test","filter":{"match":"all","conditions":[{"field":"tag.customer","op":"eq","values":["Acme"]}]}}
```

The existing nested include/exclude and regex grammar is supported for root
current test tag fields. Saved flow filters and other subject fields are
refused. Complete values retain the tag value reach; the existing 2 MiB request
and configured operation, memory, response and fairness budgets can refuse a
whole operation. Ordinary alert get/list replies expose `has_tag_filter` only;
full criteria are read separately so large values do not expand bulk rule reads.

Criteria and their configuring user reference participate in subject export
and verified erasure. Matching configuration is removed with its rule inside
the tenant's audited erasure transaction; unrelated and other-tenant rules
remain. Structural rule IDs, known context/view/tag/scope UUID references and
opaque saved-query group keys are not subject selectors. Personal selection
values and unknown or malformed retained fields remain subject-bearing.

The authenticated active user needs current alert write and tag/test/metric read
grants to configure this selection. The evaluator reloads that user's current
roles, attributes and policy; disabling the user or revoking source read access
stops evaluation before metric reads. A scoped credential cannot borrow the
user's wider role. A live MFA assertion is usable for its request and is never
stored as background authority; source policy requiring it refuses automation.
A full rule edit preserves and reauthorizes its current filter. An explicit
clear preserves the rule's other settings and resumes its ordinary selection.

Definitions bind by immutable ID. A renamed, deleted or replaced tag requires
review rather than silently retargeting the saved selection. Unknown, unbound,
foreign or denied test references cannot match a negative criterion. Missing
owner/policy/source, stale bindings, cancellation and cost refusal produce no
unfiltered fallback or healthy evaluation. A legitimate empty authorized
selection is `no_data`, with existing alert no-data behavior. A metric's
`test_id` nominates descriptive current metadata; it is not sender attestation.
The response's revision/time describe binding of the configuration, while each
evaluation loads current metadata again.

The native MCP tools are `alert_tag_filter_get`, `alert_tag_filter_set` and
`alert_tag_filter_clear`. Get takes `rule_id`; set takes `rule_id` and the same
complete `input` object as the API. Clear takes `rule_id` and `confirmed: true`,
requires current `alert.write`, and returns no previous criteria. Get/set also
require `tags.read`, `test.read` and `metrics.read`. All three require a current
user, use the existing query admission, egress consent/redaction and call audit,
and preserve the API's current-role checks and atomic domain mutation/audit.
The native adapter's TLS/bearer/paired-tenant proof covers configuration;
release senders and complete telemetry execution remain separate requirements.

On Alerts, a metric rule's **Test tags** action opens the current criteria editor.
Load/refresh checks current source grants; nested include/exclude and regex
criteria use current root test-tag fields. Saving explicitly binds the selected
fields under the current user. Current vocabulary revision/time and the saved
binding revision are shown separately. Old criteria disappear on a refused
refresh/save or a tenant, user or permission change. The confirmed **Clear tag
filter** action remains available to a current alert writer without reading old
metadata. Trap rules do not expose this test-metric editor.

An authorized metadata GET includes an `editor` vocabulary captured in the same
RLS read snapshot as the rule/configuration: current root field names, immutable
tag IDs, text operators, shared grammar limits and its exact revision/time.
It requires no flow-source read. Mutation/clear responses omit this vocabulary;
configured whole-operation costs still refuse the complete read atomically.

The `integration` CI job runs the paired current-tag source/evaluator/RLS proof
and the real TLS/bearer/native mutation/receipt proof against a separate,
verify-full TLS Postgres database before the broad integration suite. The runner
requires both named tests to execute and pass and refuses skipped, missing,
duplicate or failed outcomes. This database is separate from the full suite's
initial state. In-process metric fixtures remain component evidence; the full
release-image, sender and four-store receipt is still required. The existing
query ownership and original regression proofs run before the broad isolation
suite; every broad suite and coverage floor remains mandatory.


## Saved Explorer query alerts (preview)

Choose **Create query alert** in Alerts, select a saved Explorer query and its
exact revision, then choose a per-group threshold or **new group** condition.
The threshold is an exact decimal string: wide counters never round through a
floating-point value. Choose a metric from the saved query in the UI; API/CLI keys must exist in
the saved plan, for example `bytes:total`. New-group mode warms the first complete selected top set without
firing; a newly selected group stays breaching while it remains in that set.
The saved query controls its time window, dimensions, top set, filters and
matrix. Summary Other buckets may satisfy a threshold but are not new identities.

Each rule uses the normal debounce, severity, delivery, acknowledgement and
incident path. Configure delivery and other rule settings through **Edit**.
The schedule is a minimum separation in seconds (default 60); the evaluator's
`PROBECTL_ALERT_EVAL_INTERVAL` tick determines actual read opportunities.
The complete plan must pass Explorer cost admission before the rule is saved.
Every scheduled read repeats admission and the active configuring user's current
source grants, bounded by the actual credential's captured read-only ceiling.
No bearer, session, attribute grant or durable MFA assertion is stored.

A revised/deleted/private source, revoked owner, incomplete coverage, timeout or
cost refusal withholds evaluation; none resolves a firing group. Explicitly
use **Bind current revision** and save the source to resume. Saving the same source or changing only its cadence preserves the complete
baseline and anchors its next due time to the last admitted read. A changed
view, condition, owner or credential ceiling starts a new baseline. Clearing a
source also clears its opaque baseline and disables the rule, and requires only current `alert.write`.
Reading configuration requires `alert.read`, `ai.query`, `flow.read` and current
saved-view visibility. Source-specific tags, routing and context permissions are
checked wherever the saved plan needs them. Tenant-owned rules and sources use
storage-layer tenant scope and FORCE-RLS throughout.

Create through `POST /v1/alerts` with `name` and `query_source`, replacing the
metric/type/comparison/threshold/trap fields. Inspect or rebind using
`GET|PUT|DELETE /v1/alerts/rules/{id}/query-source`. CLI operations are
`probectl alert query-source`, `query-source-set` and `query-source-clear`;
`probectl alert create --body-file rule.json` creates a rule. Native MCP exposes
`alert_query_create`, `alert_query_source_get`, `alert_query_source_set` and
`alert_query_source_clear` (the clear requires `confirmed:true`). Exact saved
revisions and threshold strings are shared across every surface.

This extension remains preview until original real-flow fire/resolve/correlation,
served both-theme accessibility, current-authority and lifecycle proofs pass.
Ordinary incident metadata contains an opaque group handle. **Inspect current
group** in alert details queries the complete saved source under the actual
reader's current permissions and shows its AS/destination dimensions and exact
value, or explicit current absence. It never advances the baseline/schedule and
is labelled a fresh query, not a historical firing receipt. Read the same data
with `GET /v1/alerts/rules/{id}/query-group?group=HANDLE`, CLI
`probectl alert query-group ID --query group=HANDLE`, or native MCP
`alert_query_group_get`. Historical source-value reconstruction remains unproven.

### Scheduled field comparisons

Choose **Change across completed flow windows** in the saved-query alert editor.
Pick a grouped table with a 60, 120 or 300 second lookback, a one-hour
lookback or a seven-day lookback. The editor uses the saved primary measure and the same rank, amount,
share and destination fan-out settings as **Compare fields** in Explorer.
Set the read interval to a whole multiple of the comparison window. Seven-day
comparisons advance on complete UTC days and use a daily default interval.
One-hour views detect new top keys against every completed hour in the last
one or four weeks. Each clock must retain a complete ranking and a verifiable
cutoff. A missing source window leaves the comparison unavailable.

A qualifying field episode creates an incident signal and commits its exact
source receipt in the same transaction as the rule's next evaluation time.
Consecutive qualifying windows keep the same episode. A complete normal window
ends it. An unavailable source leaves the current episode state in place.
Notification delivery still follows the rule's configured holds and channels.

Select a field signal in the incident inspector and choose **Show exact field
evidence**. The receipt includes the original before and after clocks, the
observed values and the resulting incident link. When the ranking excludes
measured groups, the receipt also shows the exact last included and first
excluded amounts. The reader needs `alert.read`, the saved view and its current
source grants. The private evidence follows
the alert evaluation ledger's existing retention and subject erasure rules.

The `query_source.condition` uses `mode: "field_change"` and a `field` settings
object. Its `version` must equal the enclosing `view_version`. The CLI reads a
cited receipt with `probectl alert field-receipt ID --query fingerprint=HANDLE`.
The same read is available through `GET /v1/alerts/rules/{id}/field-receipt`,
the generated SDK and native MCP `alert_field_receipt_get`.

### Scheduled DDoS pressure

In the saved-query alert editor, pick a flow view with a moving lookback of
at least 60 seconds and choose **Sustained DDoS pressure**. Set **Observation
window** to **5 seconds** or **10 seconds** for fast evaluation. Views with
60-, 120- or 300-second lookbacks also offer their full window. The saved
filters and the protected prefix define the observed traffic. Enter the
byte and packet floors for one observation window. Set **Minimum seconds
between reads** to the window width for the fastest cadence, or use a whole
multiple of it.

The evaluator reads two adjacent completed windows and the same two UTC windows
from the selected reference week. For a single ingress host, you can supply the
HTTP telemetry service name and listener port to corroborate healthy demand.
A persistent qualifying vector opens one incident and
writes its original measurements and next scheduled clock in the same tenant
transaction. A single qualifying window does not open an incident. A complete
normal read ends a sustained episode. For fast evaluation, every current and
reference window needs the configured minimum number of original flow records.
Unavailable source coverage preserves the episode and its evaluation clock.
Export timing, ingestion and evaluation add to the two
observation windows. Notification delivery follows the configured alert rule.
[Synthetic benchmark and timing method](ddos-detection-benchmark.md)

Select the traffic pressure signal in its incident and choose **Show original
traffic evidence**. The receipt shows exact corrected bytes and packets,
observed input counts, the detection class and references for all four windows.
Readers need `alert.read` and current grants to the saved view and original
sources. The receipt follows the evaluation ledger's retention and subject
erasure rules.

Set `query_source.condition.mode` to `ddos_assessment` and include the `ddos`
settings object from the [Explorer assessment](explorer.md). Its `version`
matches the enclosing `view_version`. Read the cited evidence through
`GET /v1/alerts/rules/{id}/ddos-receipt`, the SDK, native MCP
`alert_ddos_receipt_get`, or `probectl alert ddos-receipt ID --query fingerprint=HANDLE`.

Open **DDoS incident report** from the incident's original traffic receipt.
The report records the two qualifying windows, vector and confidence, the
observed duration, and the peak window-average bit and packet rates. The
original counts and the window length accompany each displayed rate. The
source list ranks up to 20 observed addresses by corrected bytes across
both windows. These observations belong to the incident's tenant and the
current saved-view grants.

Recorded RTBH and FlowSpec decisions are visible to members with the current
remediation read permission. Their state comes from the proposal audit
workflow. A recorded approval is the approval record for the operator's
change process. Use `probectl incident ddos-report ID --query rule_id=RULE
--query fingerprint=HANDLE` for the typed JSON report. [DDoS response runbook](ddos-response-runbook.md)

## Notification dependency configuration (preview)

`GET|PUT|DELETE /v1/alerts/rules/{id}/dependency-policy` manages a rule's
operator-owned `context_id` and `freshness_seconds` (default 300 seconds).
An optional `graph.nodes` array names canonical device `entity_id`, assigned
`agent_id`, current ICMP `test_id` and an explicit `parents` array for each node.
An empty parents array marks an independent root. Every parent must be present;
cycles, duplicate entities/sources and connected probes from different agent
vantages are refused. A physical link cannot automatically create a dependency.
All references must match current tenant-owned entities, enabled tests and
explicit agent/source/test contexts. There is no graph population or depth cap;
the operation admits complete input against its memory and execution budget.
REST and native configuration use the existing query memory profile for complete
input admission. The CLI accepts complete bodies through `--body-file`; a memory
refusal is explicit and stores no prefix. Each tenant uses its existing query
slot and rate budget, including configuration writes.
This preview can hold a configured rule's downstream reachability notifications
when a complete current graph and sender-bound complete ICMP echo loss prove
that failed upstream elements cover every dependency path. Each cause must have
a current canonical upstream incident. Held signals remain attached to those
incidents, and undelivered notification state is committed in the same tenant
transaction. A due, source-proven root firing creates or updates its canonical
case through the normal correlator before child relationships are published.
Existing connector observers run only after the outer transaction commits.
Recovery updates that canonical case and releases a still-failing child;
an undelivered held child does not create a fictitious resolution incident.
A working alternative, independent symptom, unknown/stale/conflicting
source or unavailable authority keeps ordinary delivery. Persistent downstream
firings resume delivery after the upstream recovers; the original incident
timeline records the release. Context-only configuration does not enable holding.
Hold state survives a leader restart independently of earlier notification
delivery. Each upstream outage has its own transition, so an already-delivered
episode can be held again without losing its earlier release history. A stored
marker never replaces fresh source evidence or current authorization.
Each evaluation validates one complete graph snapshot for the whole rule
population. All series share its finite memory/work admission; exhaustion
rolls back the batch and retains ordinary delivery rather than holding a prefix.
Collection, detection, enabled state and the existing rule predicate are preserved.

Setting requires current `alert.write`, `topology.read`, `entities.read`,
`test.read` and `metrics.read` in that context. Reads require
`alert.read`, `topology.read` and `entities.read`.
`test.read` and `metrics.read` are also required when inspecting a configured
graph, with current per-node ABAC checks. Clearing requires current
`alert.write` and does not require previous source access. Tenant isolation is
enforced on the existing FORCE-RLS alert rows. Stored read ceilings carry no
token, MFA assertion or role snapshot, and source authority is checked afresh.
Holding also requires `incident.read` in the configuring credential's captured
read ceiling and in the owner's current grants for each source. Re-save after
granting a permission that the configuring credential did not carry. Explicit
incident ungrouping overrides take precedence over dependency grouping.

In Alerts, a rule's **Dependency context** action loads current settings and
pages through owned routing contexts. Set the source freshness and save
explicitly, or confirm **Clear dependency settings** to remove configuration
without changing detection.
The optional directed graph JSON editor preserves all nodes and parent edges;
changing routing context clears its graph so references cannot silently move.
Tenant, user or permission changes discard the
editor's previous values and pending requests. Notification dependency routing
remains preview; its current source is complete ICMP reachability, and existing
canonical upstream incidents provide the visible parent cases.

CLI: `probectl alert dependency-policy`, `dependency-policy-set` and
`dependency-policy-clear`. Native MCP: `alert_dependency_get`,
`alert_dependency_set` and `alert_dependency_clear`; native clear requires
`confirmed:true`. Configuration is included in subject export and erasure.

The active alert's **Notification dependency** panel and
`probectl alert workflow FINGERPRINT` read the same workflow response.
`held` means the exact episode's persisted hold and parent relationships still
match complete current evidence. `pending` is a current decision awaiting durable
publication. `recheck_required` never certifies a hold from old bookkeeping, and
`ordinary` means the current source decision does not hold delivery. The panel
links exact verified upstream incident IDs; it does not infer a parent from an
address match. Both the live reader and the policy owner's captured/current
source and incident permissions must pass. `withheld` omits source identities and
causes after permission withdrawal. These are inspection semantics; physical
sender/recovery, full population publication and both-theme qualification remain
required before the preview is promoted.

Native MCP `alert_dependency_workflow` inspects the same active-series explanation
using an exact `fingerprint`; its structured canonical references remain usable
while free text retains the normal egress redaction policy. An active series
without current dependency configuration returns an explicit `ordinary`
explanation without source details, including after configuration is cleared.

## Alerting engine

`internal/alert` evaluates **threshold** and **baseline (anomaly)** rules over the
time-series the result pipeline writes, and delivers firing/resolved
notifications to **webhook** and **email** channels. Rules are tenant-owned and
CRUD'd via `/v1/alerts`.

```mermaid
%%{init: {'theme':'base','themeVariables':{'background':'#0d1117','primaryColor':'#161b22','primaryTextColor':'#e6edf3','primaryBorderColor':'#3b82f6','lineColor':'#8b949e','secondaryColor':'#21262d','tertiaryColor':'#0d1117','clusterBkg':'#161b22','clusterBorder':'#30363d','fontFamily':'ui-monospace, SFMono-Regular, Menlo, monospace'},'flowchart':{'curve':'basis','nodeSpacing':55,'rankSpacing':55,'padding':12}}}%%
flowchart LR
    TSDB["TSDB<br/>probectl_probe_* series"] --> SRC["MetricSource<br/>(tenant-scoped, latest per series)"]
    RULES["/v1/alerts<br/>rule store (RLS)"] --> EVAL["Evaluator<br/>tick every PROBECTL_ALERT_EVAL_INTERVAL"]
    SRC --> ENG["Engine<br/>threshold | baseline · ForN debounce · dedupe/renotify"]
    EVAL --> ENG
    ENG -->|firing / resolved| NOTIF["Notifier<br/>fan-out, degrade per channel"]
    NOTIF -->|"POST signed payload<br/>(HMAC-SHA256)"| WH["webhook"]
    NOTIF -->|SMTP| EM["email"]
```

**Two rule types.** A *threshold* rule fires when an aggregated value crosses a
bound (`gt`/`lt`/…). A *baseline* (anomaly) rule fires when a value deviates from
its recent rolling mean by more than N standard deviations — and it **warms up on
cold start**, refusing to fire until the window is full, so a fresh deployment
does not alarm on its first few samples. Evaluation is **per series** (per label
set), so a single rule independently covers many targets.

**Storm avoidance.** State advances `ok → pending → firing`: a `for_n`
**debounce** requires N consecutive breaches before firing (so one blip pages
nobody), and while firing the engine
**dedupes** — it notifies once, then re-notifies only every `renotify_seconds`,
and emits a single `resolved` notification on recovery. This is what keeps a
flapping target from generating a thousand pages.

**Channels and delivery.** The `Notifier` fans an alert out to a rule's channels
and **degrades per channel** — one failing or misconfigured channel never blocks
the others. The **webhook** channel POSTs a stable JSON payload
(`probectl.alert.v1`) over TLS and, when a secret is set, signs the body with
**HMAC-SHA256** (an **HMAC** is a keyed hash — only a holder of the shared
secret can produce it; via `internal/crypto`) in an `X-Probectl-Signature` header, so
the receiver can verify the sender. The **email** channel sends via SMTP behind an
injectable sender. Webhook secrets are **redacted (`***`) from API responses**.

**Wiring and current limits.** The control plane runs an
`AlertEvaluatorSupervisor` that ticks every `PROBECTL_ALERT_EVAL_INTERVAL`,
syncs the active tenant set, and keeps one evaluator engine per active tenant
with a bounded worker pool. Each engine loads its tenant's enabled rules through
the RLS choke point and queries the TSDB *scoped to that tenant* (so it can never
read another tenant's metrics). Lightweight mode queries the in-process TSDB;
remote-write mode queries the Prometheus/VictoriaMetrics instant-query backend
with a forced `tenant_id` matcher. The loop disables itself gracefully only when
no supported metric query backend is wired. Alerts are signals — probectl
notifies, it does not act on the network.
