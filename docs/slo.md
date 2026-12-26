# SLO + business-impact engine

> - **Kind:** Concept
> - **What it is:** The part of the [control plane](glossary.md#control-plane) that holds [SLO](glossary.md#slo) definitions written in OpenSLO, counts good and total events against each one (synthetic probe results, or counters in the [tenant](glossary.md#tenant)'s own metric store), tracks the error budget, and raises a burn-rate signal into the [incident](glossary.md#incident) pipeline.
> - **Why it exists:** A reliability promise only helps if something watches it. The engine turns "checkout succeeds 99% of the time" into a status you can read (how much budget is left) and an [alert](glossary.md#alert) that fires when the budget is being spent too fast.
> - **Use it when:** You write, edit or debug an SLO definition, read an SLO status or a burn-rate alert, or export definitions to other OpenSLO tools.
> - **Read before:** [Cost, SLO and chaos](features/cost-slo-and-chaos.md), the overview of the three business-intelligence engines.
> - **Read after:** [Configuration](configuration.md#slo-engine), for the two SLO keys and their defaults.

## What this is

An SLO (service-level objective) is a promise about reliability, written as a
number: "checkout should succeed 99% of the time." The ratio you measure to
check the promise, good probe results over total probe results, is the SLI
(service-level indicator). The **error budget** is the failure the target
allows: a 99% target allows 1% of results to fail.

The engine lives in [`internal/slo`](../internal/slo/engine.go). It reads the
synthetic probe results the control plane already receives, or counters a
tenant writes to the metric store (see [Metric sources](#metric-sources-your-own-counters)),
evaluates each SLO for each [tenant](glossary.md#tenant), and raises an alert
signal when the budget burns fast. Definitions use **OpenSLO**, an open and vendor-neutral SLO
file format, so they move between probectl and other OpenSLO tools. The engine
is not in the license feature table (`tierFeatures` in
[`license.go`](../internal/license/license.go)), so it is not gated by edition.

Four pieces fit together:

| Piece | What it is | Where it lives |
| --- | --- | --- |
| Definition | An OpenSLO document: the good/total ratio, a window and a target. | [`openslo.go`](../internal/slo/openslo.go), [`loader.go`](../internal/slo/loader.go) |
| Error budget | The remaining share of allowed failure, over the SLO window. | `Statuses` in [`engine.go`](../internal/slo/engine.go) |
| Burn-rate alerts | Three long/short window pairs that raise `slo.burn_rate` signals. | `evaluateLocked` in [`engine.go`](../internal/slo/engine.go) |
| Service and team | The `spec.service` and `metadata.labels.team` fields, copied into every status and signal. | `fromDocument` in [`openslo.go`](../internal/slo/openslo.go) |

## OpenSLO conformance — conform, do not diverge

A definition is an OpenSLO v1 document (`apiVersion: openslo/v1`,
`kind: SLO`). probectl evaluates a deliberate subset and rejects the rest when
the file loads. `Parse` in [`openslo.go`](../internal/slo/openslo.go) enforces
all of the following:

| Rule | What the code requires |
| --- | --- |
| Strict fields | The YAML (YAML Ain't Markup Language) decoder runs with `KnownFields(true)`, so an unknown field in the document structure is an error. So is a key `metricSource.spec` does not take, such as a misspelled `canary_typ`: `good` takes `outcome`, `target`, `test_id` and `canary_type`, and `total` takes the last three. |
| Indicator | A `ratioMetric` with a `good` and a `total` metric source, both `type: probectl`; or a metric indicator, `counter: true` with a `good` or a `bad` source and a `total` source, all `type: prometheus` ([Metric sources](#metric-sources-your-own-counters)). Other types are rejected. |
| Budgeting method | `Occurrences` only. `Timeslices` is rejected. |
| Window | Exactly one `timeWindow`, and `isRolling` must be `true`. |
| Duration | A positive whole number (zero and negative values are rejected) followed by `s`, `m`, `h`, `d` or `w`, for example `30d`, `4w` or `12h`. |
| Objective | Exactly one objective, with a `target` strictly between 0 and 1. |
| Names | `metadata.name` and `spec.service` are required. |
| Good metric | `good` must declare `outcome: success`. The loader never reads `outcome` on `total`, so it is ignored there, not rejected. |
| Matching pair | `good` and `total` must share the same `target`, the same `test_id` and the same `canary_type`, and at least one of `target` and `test_id` must be set. |

A *rolling* window always ends now and slides forward. A fixed calendar window
is not supported. `TestOpenSLOStrictness` feeds the parser eight broken
variants of one definition and fails if any is accepted. Rejecting loudly is
deliberate: an SLO you believe probectl tracks must actually be tracked
([`loader.go`](../internal/slo/loader.go) says so in its header comment).

Export returns each definition as OpenSLO YAML. The export re-marshals the
parsed document, and `TestOpenSLORoundTrip` checks that the export parses back
to the same name, objective, window, service, team and target. The page does
not claim the bytes are identical.

### Selector fields

The `good` and `total` metric sources select which probe results feed the SLI.
Their `spec` map accepts these keys
([`Matches`](../internal/slo/openslo.go)):

| Key | Meaning |
| --- | --- |
| `target` | The probe's `server.address`. A trailing `*` is a prefix wildcard: `api.*` matches `api.acme.example`. |
| `test_id` | The id of one server test definition: the id the test receipt returns, which results carry as the `probectl.test.id` attribute ([`conventions.go`](../internal/otel/conventions.go), [OTel mapping](otel-mapping.md)). When set, only results stamped with that exact id feed the SLI. A `target`, if also given, must match too. |
| `canary_type` | The probe type, for example `http`. Empty matches any type. |
| `outcome` | `success`, on the `good` source only. |

For an [HTTP](glossary.md#http) (HyperText Transfer Protocol) probe, `server.address` is the host, not the
URL (uniform resource locator). Two HTTP definitions against one host (`/` and `/checkout`) therefore
cannot be told apart by `target`. Name the test with `test_id` instead. The
consumer reads the result's `server.address` attribute, and falls back to the
host parsed from a URL-shaped result target
([`sloapi.go`](../internal/control/sloapi.go)). Do not paste a full URL into
`target`: the OpenAPI description of `GET /v1/slos` says HTTP selectors match
the hostname, not the URL shown in result history
([`openapi.json`](../internal/control/openapi.json)).

### Metric sources: your own counters

An SLO can also measure counters the tenant writes to probectl's metric store:
request counters an application exports, for example, sent through the
authenticated [remote-write](glossary.md#remote-write) receiver
(`POST /v1/prometheus/write`) or [OTLP](glossary.md#otlp). The indicator is
OpenSLO's [Prometheus](glossary.md#prometheus) source, restricted the way the
metric alerts are ([`metric.go`](../internal/slo/metric.go),
`parseMetricRatio`):

| Rule | What the code requires |
| --- | --- |
| Counters | `ratioMetric.counter: true`. A source that is not a counter is rejected. |
| Sources | Exactly one of `good` and `bad`, and `total`, all `type: prometheus` (any letter case). `bad` counts failures: good is total minus bad. |
| Query | The one `spec` key is `query`, at most 1,024 bytes: one series selector with an exact metric name, such as `checkout_requests_total{outcome=~"error\|timeout"}`. Functions, operators, ranges and offsets are rejected, and so are `tenant_id` and `__name__` matchers: every read is forced to the SLO's tenant. |

```yaml
spec:
  service: checkout
  indicator:
    metadata:
      name: checkout-requests
    spec:
      ratioMetric:
        counter: true
        bad:
          metricSource:
            type: prometheus
            spec:
              query: 'checkout_requests_total{outcome=~"error|timeout"}'
        total:
          metricSource:
            type: prometheus
            spec:
              query: 'checkout_requests_total'
```

How a metric SLO is fed ([`slo_metric.go`](../internal/control/slo_metric.go)):

- The definition refresher reads each metric SLO once a minute, for complete
  minutes only. The read goes through the tenant-forced reader the history
  restore uses, against the in-memory store or the
  [Prometheus](glossary.md#prometheus)-compatible upstream: the store is asked
  for the metric's samples with the selector's exact matchers, and the full
  selector, regex and negative matchers included, then picks the series.
- Each counter's increase is credited to the minute of the sample that shows
  it. A drop is a counter reset and counts from zero. A `good` or `bad` count
  ahead of its total in one minute, as when two counters are scraped a moment
  apart, carries into the next minute, so the window's sums stay exact
  (`CounterMinutes`).
- The first read of an SLO, at startup or after it is created or its queries
  change, backfills the whole budget window and raises no burn-rate signal, so
  a restart does not page for a burn that is over. Each later read covers the
  minutes since the last one and ten more, and replaces those minutes, so a
  sample that reaches the store late is counted once, when it arrives. Later
  reads evaluate the burn ladder; a burn signal goes to the incident pipeline
  like a synthetic SLO's.
- A backfill reads an hour at a time, newest first, each read capped at
  16 MiB of samples; a history over five million samples keeps its newest
  hours. A query whose hour of samples is larger than the cap is refused at
  the store and logged each minute: narrow the selector. `data_since` is the
  earliest minute read, and `window_filling` stays `true` until the counters
  cover a full window.
- A synthetic result does not feed a metric SLO, and a metric SLO has no probe
  target for the [what-if integration](#what-if-integration) to match; it can
  still match by service.

Tests cover the parser (`TestMetricIndicatorParsesStrictlyAndRoundTrips`,
`TestMetricIndicatorRefusesWhatItCannotScope`), the counter arithmetic
(`TestCounterMinutesCountIncreasesResetsAndSkewExactly`), the engine
(`TestMetricMinutesBackfillQuietlyThenPageAndStayWithTheirTenant`) and the read
against two tenants' counters in the in-memory store
(`TestMetricSLOsReadTheTenantsOwnCountersThenPage`).

### Tenant binding

`metadata.labels.tenant` binds a definition to one tenant id. Only that
tenant's results feed it, and only that tenant sees it in `/v1/slos` and the
export (`ForTenant` in [`openslo.go`](../internal/slo/openslo.go)). In the
`multi-tenant` and `regulated` deployment profiles every definition must carry
the label, or startup fails ([`sloapi.go`](../internal/control/sloapi.go),
`BuildSLO`). A definition without it is deployment-wide: it feeds on every
tenant's results, which is only allowed in the other profiles.

### Loading rules

The engine loads definitions from the directory in `PROBECTL_SLO_DIR`
([`loader.go`](../internal/slo/loader.go)):

- It reads every `*.yaml` and `*.yml` file in the directory. It does not
  descend into subdirectories.
- A file may hold several documents separated by `---` lines.
- A file larger than 1 MiB is refused. The size check runs before YAML
  decoding (`TestLoadDirBoundsDefinitionFile` tests the boundary).
- A parse error, a missing directory, a missing tenant label (in the profiles
  above) or a duplicate stops startup. Two definitions are duplicates when
  they share both tenant and name.
- An empty `PROBECTL_SLO_DIR` loads zero SLOs. The engine still runs and says
  so.

### Tenant-authored definitions

A tenant can also create, edit and delete its own definitions through the
[API](glossary.md#api), the CLI or the SLOs page, without access to the deployment's directory
([`slo_authoring.go`](../internal/control/slo_authoring.go)). They use the
same OpenSLO subset, in YAML or JSON, with these rules
(`ParseAuthored` in [`openslo.go`](../internal/slo/openslo.go)):

- One document per request, at most 64 KiB.
- `metadata.name` is lowercase letters, digits and inner hyphens, at most 63
  characters. It cannot reuse the name of a deployment definition that
  applies to the tenant, and it stays fixed: rename by creating a new SLO.
- `metadata.labels.tenant` must be empty or the caller's tenant. The control
  plane sets it to the caller's tenant and stores the canonical YAML.
- A tenant holds at most 200 definitions.
- Each edit sends the revision it read. An edit of an older revision is
  refused, so two people editing at once never overwrite each other.

The definitions live in the `slo_definitions` table, scoped to the tenant by
row-level security. Each write is audited (`slo.create`, `slo.update`,
`slo.delete`) in the same transaction. The control plane that takes the write
reloads that tenant's definitions at once; every replica reloads all tenants'
definitions every 30 seconds, and drops those of a tenant that is suspended,
quarantined or gone (`SLODefinitionRefresher`). An edit that keeps the
selector ([canary](glossary.md#canary) type, target and test id, or a metric SLO's queries) keeps the SLO's events and re-arms
its burn-rate alerts; one that changes the selector starts afresh. A deleted
definition stops being evaluated and its state is dropped.

### Example definition

The running example for this page is a checkout availability SLO. It is the
fixture the tests use
([`slo_test.go`](../internal/slo/slo_test.go), `checkoutSLO`), with the
optional tenant label added.

```yaml
apiVersion: openslo/v1
kind: SLO
metadata:
  name: checkout-availability
  displayName: Checkout availability
  labels:
    team: payments
    tenant: 11111111-1111-4111-8111-111111111111
spec:
  description: HTTP probes against the checkout edge.
  service: checkout
  indicator:
    metadata:
      name: checkout-probe-success
    spec:
      ratioMetric:
        good:
          metricSource:
            type: probectl
            spec:
              canary_type: http
              target: checkout.acme.example
              outcome: success
        total:
          metricSource:
            type: probectl
            spec:
              canary_type: http
              target: checkout.acme.example
  timeWindow:
    - duration: 30d
      isRolling: true
  budgetingMethod: Occurrences
  objectives:
    - target: 0.99
```

## Error budgets + multi-window burn-rate alerts

If the target is 99%, the SLO allows 1% of results to fail. That 1% is the
error budget. **Burn rate** is how fast the engine is spending it:

```text
burn rate = errorRate(window) / (1 - target)
```

Burn rate 1 spends exactly the whole budget over the SLO window
([`engine.go`](../internal/slo/engine.go), header comment). For the 99%
example, `1 - target` is 0.01. If 14.4% of probes failed in the last hour,
the [burn rate](glossary.md#burn-rate) over that hour is `0.144 / 0.01 = 14.4`.

A single window cannot tell an outage from a blip. The engine raises a signal
only when a **long** window and a **short** window are both at or over a
threshold. The long window shows the problem is sustained. The short window
shows it is still happening now. The code comments name this the Google SRE
multi-window, multi-burn-rate method; the numbers below are the default ladder,
`defaultBurnWindows` in [`engine.go`](../internal/slo/engine.go), not an outside
source.

| Tier | Long window | Short window | Burn at or over | Severity |
| --- | --- | --- | --- | --- |
| fast | 1h | 5m | 14.4 | critical |
| medium | 6h | 30m | 6 | critical |
| slow | 3d | 6h | 1 | warning |

The code comments call fast and medium "page" and slow "ticket"; the signal
carries only the severity. The header comment in
[`engine.go`](../internal/slo/engine.go) gives the budget-spend figures: burn 14.4
uses up the budget in about 2 days, and burn 6 in about 5 days. A long window is clamped to the SLO window: for a
`12h` SLO, the slow tier's 3-day window evaluates over 12 hours (`minDur` in
[`engine.go`](../internal/slo/engine.go)).

`PROBECTL_SLO_BURN_WINDOWS` replaces the ladder for the whole deployment
([`windows.go`](../internal/slo/windows.go)): a comma-separated list of
`name:long/short@burn:severity`, such as
`page:2h/10m@10:critical,ticket:1d/2h@2:warning`. Durations use the OpenSLO
units (`s`, `m`, `h`, `d`, `w`), the long window must exceed the short one,
the severity is `critical`, `warning` or `info`, and a ladder holds at most six
windows with distinct lowercase names. A malformed value stops startup. The
statuses and signals then carry the configured names.

One SLO can carry its own ladder in the same format, in its document's
`metadata.annotations` under `probectl.io/burn-windows`. That SLO is judged by
its own windows and the others keep the deployment's. A tight objective can
then page early while the rest of the deployment keeps the default ladder:

```yaml
metadata:
  name: checkout-availability
  annotations:
    probectl.io/burn-windows: "early:1h/5m@0.4:warning"
```

A malformed annotation is refused when the document is created or edited, with
its path in the error. Changing the ladder keeps the SLO's results but clears
its firing state, as an objective change does. Its status lists the windows it
is judged by (`TestAnSLOCanCarryItsOwnBurnLadder` in
[`windows_test.go`](../internal/slo/windows_test.go)).

In the checkout example, 100 probes at one a minute, 4 of them failing, give
96% attainment against a 99% target. That is 4% errors against a 1% budget, so
the budget is spent and `error_budget_remaining` clamps to 0.
`TestSLIComputationAndBudget` runs exactly that case.

### What a signal looks like

When a tier first crosses, `evaluateLocked` returns one signal with these
fields:

| Field | Value |
| --- | --- |
| `Plane`, `Kind` | `slo`, `slo.burn_rate` |
| `Severity` | critical for fast and medium, warning for slow |
| `Target` | The SLO's `spec.service` |
| `Title` | "shop-reachable fails more often than its goal allows" |
| `Summary` | How much failed, how much may, and how long the budget lasts: "4.1% of the checks failed in the last 5 minutes, and 2% in the last 60 minutes. The goal of 99% allows 1%. At this pace, the error budget for 30 days lasts 15 days." |
| `Attributes` | `slo.name`, `slo.service`, `slo.team`, `slo.window` (`fast`, `medium` or `slow`), `slo.burn_long`, `slo.burn_short`, `slo.burn_limit`, `slo.objective`, `finding`, and `test_id` for a goal of one test |

When the tier is over, a second signal of kind `slo.over` with the same `finding` says
"shop-reachable is within its goal again". The incident ends once everything in it is
over ([How an incident ends](incident-evidence.md#how-an-incident-ends)).

The consumer passes each signal to the incident correlator, and logs
`slo burn-rate signal raised` with the tenant id, SLO name, window and burn
([`sloapi.go`](../internal/control/sloapi.go), `handleLane`).

### Latching and re-arming

The engine fires **once per tier per episode**. It records that the tier is
firing and does not raise it again. It clears the record when the burn of the short
window is below **half** of the threshold, or that of the long window below the
threshold. That is **hysteresis**: the turn-off condition differs from the turn-on
condition, so short-window noise cannot flap one episode into many signals (comment in
`evaluateLocked`). The long window alone would keep the slowest tier firing for three
days after everything works again. A window with no events is skipped, so it neither
fires nor clears. After a restart the engine does not know which tiers fired before, so
the end of such an episode is not told, and its incident ends when nothing new comes.
`TestBurnRateAlertingMultiWindow` drives a 30-minute outage and fails if any
window fires twice.

### Cold start

A new SLO has almost no data. One failure in three probes is a 33% error rate,
which would trip every threshold. The engine therefore stays silent until the
SLO has seen at least 50 events (`MinEvents`) in its full window, and reports
`cold_start: true` until then.

The gate uses the **full SLO window**, not each alert window. A probe that
runs every few minutes might never reach 50 events inside the 1-hour fast
window, so gating on the alert window would disable fast alerts for it
([`engine.go`](../internal/slo/engine.go), comment in `evaluateLocked`).
`TestBurnRateNoNoiseAndColdStart` checks both halves: 10 hard failures with no
baseline raise nothing, and one failure in 200 results raises nothing.

The `MinEvents` comment near the top of `engine.go` says "longest alert
window". The code checks the full SLO window, and this page follows the code.

### Restarts and window filling

The engine keeps its counts in memory, and a restart rebuilds them from the
metric store, following the [volatile stores](adr/volatile-stores.md) decision.
The pipeline writes one `probectl_probe_success` sample for every result, so
when the control plane starts, and when a tenant creates an SLO or changes
what it selects, the engine reads that SLO's samples back over its budget
window and counts them per minute ([`slo_restore.go`](../internal/control/slo_restore.go),
[`restore.go`](../internal/slo/restore.go)):

- The read goes through the same tenant-forced reader as the seasonal
  [alerts](glossary.md#alert), with exact `canary_type`, `test_id` and
  `server_address` labels, in one-day chunks with a byte and point budget; a
  history larger than the budget keeps its newest days. An SLO whose target
  ends in `*` has no exact label to read and keeps live counting only.
- The first read fixes a handover time, to the millisecond, and clears what
  the engine had counted live for that SLO: those results are in the store, or
  reach it through the pipeline. Results dated before the handover are counted
  from the store and later ones live, so none counts twice and none in the
  handover minute is lost. Each read replaces what the last one restored. Two
  more reads, one minute and ten minutes later, add results that reached the
  store late: the pipeline may still be writing what it had in flight when the
  first read runs at startup. A read that fails is tried again at the next
  refresh.
- A restore never raises a burn-rate signal, so a restart does not page for a
  burn that is over. The next live result evaluates the whole restored window,
  and a burn still in progress fires then.
- The rebuilt window holds exactly the results the metric store kept. A result
  whose sample the store refused, most often one written out of order when the
  store's out-of-order window is zero, counted live before the restart but not
  after it, so a restarted window can hold a few results fewer than before. The
  pipeline counts those refusals as terminal rejections; the
  [dead-letter guide](ops/dead-letter-replay.md#permanent-rejects-are-not-replayable) explains them and how to widen
  the window (`tsdb.out_of_order_time_window` on [Prometheus](glossary.md#prometheus)). The shipped test
  checks the rebuild against the store's own sample count
  (`TestSLOFromShippedHTTPRuns`).

`data_since` moves back to the earliest restored minute. `window_filling` stays
`true` until the data covers a full budget window, so a store that keeps less
history than the window, or an SLO with no stored results, is not read as a
full-window pass. It differs from `cold_start`, which flips to `false` once 50
events arrive ([`engine.go`](../internal/slo/engine.go), `Status` comments;
`TestSLORestartWindowFillingHonesty`). Tests cover the merge
(`TestRestoreRebuildsAWindowWithoutCountingAResultTwice`), the tenant boundary
against the in-memory store and a real [Prometheus](glossary.md#prometheus)
(`TestRestoreSLORebuildsFromTheTenantsOwnSamples`,
`TestRestoreSLOReadsPrometheusHistoryPerTenant`) and the schedule
(`TestSLORefresherRestoresEachSLOOnceThenOnceMore`).

## Surfaces

### How results reach the engine

```mermaid
flowchart LR
  R[synthetic results] --> C[SLOConsumer]
  C --> E[slo.Engine<br/>per-tenant minute buckets]
  D[OpenSLO YAML<br/>PROBECTL_SLO_DIR] -->|strict load| E
  E -->|statuses| API[GET /v1/slos]
  E -->|OpenSLO out| EXP[GET /v1/slos/openslo]
  E -->|"slo.burn_rate signals"| INC[incident pipeline]
  E -->|impacted SLOs| WI[what-if simulation]
  API --> UI[SLOs page]
```

`SLOConsumer` subscribes to the shared synthetic-results topic and to each
siloed tenant's namespaced lane
([`sloapi.go`](../internal/control/sloapi.go), `Run`). It takes the tenant from
the lane or the bus key, and skips a result whose payload disagrees
(`bindResultTenant`). It stamps each result with its event time, clamped when
the time is zero or in the future (`pipeline.ResultEventTime`,
[`clockskew.go`](../internal/pipeline/clockskew.go)).

Inside, the engine keeps per-tenant, per-minute `good` and `total` counters
for each SLO, and drops buckets older than the SLO window. The burn rate over
any window is the sum of the buckets in that window, so the live status and
the alert check read the same data.

### API

Reads need the `metrics.read` permission. Writes need `alert.write`, because a
definition raises burn-rate alerts ([`v1.go`](../internal/control/v1.go)).

| Route | Returns |
| --- | --- |
| `GET /v1/slos` | The caller's tenant's statuses (below). `slo_running: false` and an empty `items` list mean the engine is off. |
| `GET /v1/slos/openslo` | The definitions that apply to the caller's tenant (its own and any deployment-wide ones) as an OpenSLO v1 YAML stream (`application/yaml`), separated by `---`. When the engine is off it returns JSON `{"slo_running": false}`. |
| `GET /v1/slos/definitions` | The tenant's own definitions: `name`, the canonical `document`, `revision`, `created_at` and `updated_at`. |
| `POST /v1/slos/definitions` | Creates one from `{"document": "<OpenSLO YAML or JSON>"}`. Returns 201 with revision 1, 409 for a name in use or the engine off, 422 for a document outside the rules above. |
| `GET /v1/slos/definitions/{name}` | One of the tenant's definitions. |
| `PUT /v1/slos/definitions/{name}` | Edits one from `{"document": "...", "revision": <the revision you read>}`. Returns 409 for an older revision. |
| `DELETE /v1/slos/definitions/{name}` | Deletes one. Returns 204. |

The OpenAPI entries are
[`openapi.json`](../internal/control/openapi.json) (`listSLOs`,
`exportOpenSLO`, `listSLODefinitions`, `createSLODefinition`,
`getSLODefinition`, `updateSLODefinition`, `deleteSLODefinition`).

Each item in `items` has these fields (`Status` and `BurnRate` in
[`engine.go`](../internal/slo/engine.go)):

| Field | Meaning |
| --- | --- |
| `name`, `display_name`, `description`, `service`, `team` | From the definition. The page shows the description beneath the name, and a burn signal and the [summary of a missed goal](alerting.md) repeat it, so it is the place for what a miss costs: "Below 99.9% we owe the customer 5% of the month." |
| `source` | `deployment` for a definition from `PROBECTL_SLO_DIR`, `tenant` for one the tenant authored. Only a `tenant` definition can be edited or deleted by the tenant. |
| `objective`, `window` | The target ratio and the window string from the file, such as `30d`. |
| `attainment` | Good over total across the SLO window. It is `1` with no events. |
| `error_budget_remaining` | `1 - (1 - attainment) / (1 - objective)`, never below 0. It is `1` with no events. |
| `total_events` | Events in the SLO window. |
| `cold_start` | `true` while `total_events` is under 50. |
| `window_filling` | `true` until one full window has passed since `data_since`. |
| `data_since` | The first matching result this process saw for this SLO. |
| `burn_rates` | One entry per tier: `window`, `long`, `short`, `burn` (the observed long-window burn), `limit` and `firing`. |

The response also carries a top-level `data_since`, the earliest value across
the items, once any item has one ([`sloapi.go`](../internal/control/sloapi.go),
`handleSLOs`). An enabled engine with no definitions for the tenant returns an
empty `items` list.

### CLI

`probectl slo` (a command-line interface, CLI, command) has seven subcommands that map one to one onto the routes
([`surfaces.go`](../internal/cli/surfaces.go)). The help output at this commit:

```text
$ probectl slo -h
slo — SLO status, OpenSLO export and the tenant's own SLO definitions

Subcommands:
  create             POST /v1/slos/definitions
  definitions        GET /v1/slos/definitions
  delete <name>      DELETE /v1/slos/definitions/{name}
  export             GET /v1/slos/openslo
  get <name>         GET /v1/slos/definitions/{name}
  list               GET /v1/slos
  update <name>      PUT /v1/slos/definitions/{name}

Flags: --query k=v (repeatable), --body JSON, global --json
$ probectl slo list -h
usage: GET /v1/slos [--query k=v]
$ probectl slo create -h
usage: POST /v1/slos/definitions [--query k=v] [--body JSON | --body-file <0600-file|->]
create a tenant SLO: --body '{"document": "<OpenSLO YAML or JSON>"}' (or --body-file)
```

To create a definition from a file, wrap it in the request body:
`jq -Rs '{document: .}' checkout.yaml > body.json`, then
`probectl slo create --body-file body.json`. To edit one, read its revision
with `probectl slo get checkout-availability`, then send the new document
with that revision to `probectl slo update checkout-availability`.

### Export from the CLI

Run `probectl slo export > slos.yaml` to save the authenticated tenant's OpenSLO
YAML stream. The CLI keeps the response bytes, including the `---` separators,
and writes an empty stream when no definitions apply. `--json` does not convert
a YAML export into JSON. The CLI handles a disabled engine's JSON body and HTTP
errors like any other call, and `metrics.read` is still required. *(The export
and `--json` behaviours are the CLI's generic response handling; this page did
not run them against a live control plane. Run without one, `probectl slo list`
prints `connection refused` for the default `https://localhost:8443`.)*

### SLOs page

The web user interface (UI) route `/slos`
([`SLOsPage.tsx`](../web/src/routes/SLOsPage.tsx)) shows one row per SLO:
display name, service, team and window; the objective; attainment (a cold-start
badge replaces it while `cold_start` is true); an error-budget bar; one badge
per burn tier, marked when firing; and the event count. It shows a
not-running state when `slo_running` is false, the tenant's `data_since`, and
buttons for the evidence view and a YAML view of the SLO.

With `alert.write`, the page also offers **New SLO**: a form that builds the
OpenSLO document from one of the tenant's tests (name, service, team, test,
objective in percent and a 7, 28 or 30-day window), from the tenant's own
counters (failed or successful events over all events, each a series
selector), or takes a pasted document. A metric SLO's row says it reads the
tenant's counters, with the selectors in its hover text; **View as YAML** shows
every SLO's indicator in full. The tenant's own SLOs get **Edit**, which opens the stored OpenSLO
YAML with its revision, and **Delete**, which asks first
([`SLOEditor.tsx`](../web/src/routes/SLOEditor.tsx)). Deployment SLOs show
neither.

### What-if integration

The topology what-if simulation reports `impacted_slos`
([`whatif.go`](../internal/topology/whatif.go)). `ImpactedSLOs` in
[`engine.go`](../internal/slo/engine.go) returns the caller's SLOs whose
`spec.service` equals an impacted `service:` node, or whose probe target
matches an impacted `host:` node. `TestImpactedSLOs` and
`TestWhatIfReportsSLOImpact` cover it. The simulation itself is described in
[Topology and change](features/topology-and-change.md).

## Configuration

The two engine keys are `PROBECTL_SLO_ENABLED` and `PROBECTL_SLO_DIR`. Their
defaults and purposes are in [Configuration](configuration.md#slo-engine);
[`config.go`](../internal/config/config.go) reads them. When
`PROBECTL_SLO_ENABLED` is off, `BuildSLO` returns no engine and the [API](glossary.md#api) (application programming interface) reports
`slo_running: false` (`TestBuildSLODisabledAndFailClosed`). A missing
definitions directory stops startup (same test).

On [Kubernetes](glossary.md#kubernetes) you supply definitions as a ConfigMap
with one key per OpenSLO file. The [Helm](glossary.md#helm) chart mounts it
read-only at `control.slo.mountPath` and sets `PROBECTL_SLO_DIR` to that path
for you ([`values.yaml`](../deploy/helm/probectl/values.yaml),
[`deployment.yaml`](../deploy/helm/probectl/templates/deployment.yaml)). The
chart's own notes are in the [Helm README](../deploy/helm/README.md).

```sh
kubectl -n probectl create configmap probectl-slo --from-file=slos.yaml
helm upgrade probectl deploy/helm/probectl --reuse-values \
  --set control.slo.existingConfigMap=probectl-slo
```

Scope: the only `metricSource.type` the loader accepts is `probectl`, and the
consumer feeds the engine from synthetic probe results only
([`openslo.go`](../internal/slo/openslo.go),
[`sloapi.go`](../internal/control/sloapi.go)). Other signal planes do not feed
SLOs today.

## Running example: proving the behaviour

These are the real result lines of one run at this commit, in the order Go
printed them (subtest lines are indented). Run them with
`go test -count=1 -v -run '<names>' ./internal/slo/ ./internal/control/`.

```text
--- PASS: TestOpenSLORoundTrip (0.00s)
--- PASS: TestOpenSLOStrictness (0.00s)
--- PASS: TestSLIComputationAndBudget (0.00s)
--- PASS: TestBurnRateAlertingMultiWindow (0.00s)
--- PASS: TestBurnRateNoNoiseAndColdStart (0.00s)
--- PASS: TestSLORestartWindowFillingHonesty (0.00s)
--- PASS: TestImpactedSLOs (0.00s)
--- PASS: TestLoadDir (0.02s)
--- PASS: TestLoadDirBoundsDefinitionFile (0.01s)
    --- PASS: TestLoadDirBoundsDefinitionFile/maximum_valid (0.01s)
    --- PASS: TestLoadDirBoundsDefinitionFile/one_past (0.00s)
--- PASS: TestTenantBoundDefinitionsStayWithTheirTenant (0.00s)
ok  	github.com/ctlplne/probectl/internal/slo	0.126s
--- PASS: TestBuildSLODisabledAndFailClosed (0.00s)
--- PASS: TestSLOConsumerTracksAndAlerts (0.00s)
--- PASS: TestSLOEndpointsAndIsolation (0.00s)
--- PASS: TestSLOHonestyWhenUnwired (0.00s)
--- PASS: TestWhatIfReportsSLOImpact (0.00s)
ok  	github.com/ctlplne/probectl/internal/control	0.912s
```

`TestSLOFromShippedHTTPRuns` in
[`shipped_slo_integration_test.go`](../internal/canary/shipped_slo_integration_test.go)
is the integration test for real HTTP runs *(unverified: not run for this page; it builds only with the `integration` tag)*.

## Failure modes

| You see | Cause | What to do |
| --- | --- | --- |
| The control plane stops at start with an `slo:` error | A file in the SLO directory is outside the subset, malformed, over 1 MiB, duplicated, or lacks `metadata.labels.tenant` in a `multi-tenant` or `regulated` profile. The error names the file. | Fix the file and restart. |
| `slo_running: false` | `PROBECTL_SLO_ENABLED` is off, or the engine is not attached. | Enable the engine. |
| `items` is empty and `slo_running` is true | No definition applies to your tenant. | Check the `tenant` label and the directory. |
| `cold_start: true` for a long time | Fewer than 50 matching results in the SLO window. | Check that `target`, `test_id` and `canary_type` match your probe results. |
| `window_filling: true` | No matching result has arrived yet, or less than one SLO window has passed since the first one (after a restart, or after a new definition starts receiving results). | Read the budget as partial until the flag clears. |
