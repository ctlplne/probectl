# Govern cost, SLOs and sustainability

> - **Kind:** How-to
> - **What it is:** Journey J5: define a service level objective ([SLO](../glossary.md#slo)) with burn-rate signals, read flow-based egress cost (egress is traffic that leaves a zone, region or network, which clouds bill for), read a carbon estimate, and set per-tenant retention and a masked export, with the route, command or page that owns each step.
> - **Why it exists:** Three separate engines and one lifecycle card answer a platform owner's budget questions. Two of them, cost and SLO, the product contract marks `partial`. This page puts the steps in order and says exactly what each one does and does not give you.
> - **Use it when:** You own a platform's reliability promises or network budget and want per-tenant SLO status, cost showback (each team's share of the bill) and a carbon estimate, and you need to know where the numbers stop.
> - **Read before:** [Stand up and isolate a tenant](tenant-setup.md), which creates the [tenant](../glossary.md#tenant), and [Onboarding](onboarding.md), which gets a [sensor](../glossary.md#sensor) producing results.
> - **Read after:** [Operate in production](production-operations.md), which keeps the deployment healthy over its life.

## Who this is for

A platform owner or [FinOps](../glossary.md#finops) lead. You hold the budget and the reliability promises. You do not need to run the sensors. This journey reads three engines inside the [control plane](../glossary.md#control-plane), each scoped to one [tenant](../glossary.md#tenant).

## How it works

Three in-memory engines read streams the control plane already receives. None of them adds a sensor or a probe, and none of them acts on the network.

| Engine | Reads | You read it at | Owner page |
| --- | --- | --- | --- |
| SLO | synthetic test results | `GET /v1/slos`, `probectl slo list`, the **SLOs** page | [SLO engine](../slo.md) |
| Cost | the flow stream | `GET /v1/cost/summary`, `probectl cost summary`, the **Cost** page | [FinOps](../finops.md) |
| Carbon | the same flow stream, with the same zone and owner rules as cost | `GET /v1/carbon`, `probectl carbon summary`, a card on the **Cost** page | [Carbon](../carbon.md) |

All three keep their accumulators in memory and rebuild from the live stream after a restart ([`slo.md`](../slo.md#surfaces), [`finops.md`](../finops.md#mechanics)). Each answers with a flag that says whether the engine is running: `slo_running`, `cost_running` or `carbon_running` is `false` when it is off ([`sloapi.go`](../../internal/control/sloapi.go), [`costapi.go`](../../internal/control/costapi.go), [`carbonapi.go`](../../internal/control/carbonapi.go)). The three routes need the `metrics.read` permission ([`v1.go`](../../internal/control/v1.go) lines 164 to 177). The tenant comes from your credential, never from a query parameter.

Step 4 is different. Retention and export belong to the tenant lifecycle, not to these engines, and they do not govern the engines' memory (see [Step 4](#step-4-set-retention-take-a-redacted-export-and-know-the-erase-control)).

## What is built and what is not

The [product contract](../contract/product-contract.json) marks F34 (Advanced governance) `partial`, and F41 (FinOps/egress cost), F42 (SLO + business impact) and F48 (Carbon/power) `delivered`.

| Area | Built | Not built |
| --- | --- | --- |
| SLO definition | OpenSLO v1 files (OpenSLO is an open, vendor-neutral YAML format for SLOs), strictly validated, loaded from `PROBECTL_SLO_DIR` ([`loader.go`](../../internal/slo/loader.go)). A tenant also creates, edits and deletes its own definitions through the [API](../glossary.md#api), the CLI or the SLOs page ([SLO engine](../slo.md#tenant-authored-definitions)). | Nothing in this row. |
| SLO scope | Network synthetic results, and counters the tenant writes to the metric store, such as an application's request counters ([SLO engine](../slo.md#metric-sources-your-own-counters)); a deliberate OpenSLO subset ([SLO engine](../slo.md#openslo-conformance--conform-do-not-diverge)). | Query expressions: each count is one series selector, read tenant-forced, not a PromQL expression ([SLO engine](../slo.md#metric-sources-your-own-counters)). |
| Burn-rate signals | A ladder of long and short window pairs raises an `slo.burn_rate` signal into the [incident](../glossary.md#incident) pipeline. The default is three pairs; `PROBECTL_SLO_BURN_WINDOWS` sets the windows, thresholds and severities for the deployment, and one SLO's document can carry its own ladder ([SLO engine](../slo.md#error-budgets--multi-window-burn-rate-alerts)). | Nothing in this row. |
| SLO state | Attainment and budget per tenant. After a restart, each SLO's window is rebuilt from the stored probe results ([SLO engine](../slo.md#restarts-and-window-filling)). | History older than the metric store keeps: `window_filling` says when the window is not yet full ([`engine.go`](../../internal/slo/engine.go) lines 104 to 116). |
| Cost | Observed volume priced at list rates (the prices a provider publishes), attributed to a service and team, with budgets. | Your negotiated prices, unless you supply them. A [bill check](../finops.md#check-against-a-cloud-bill) shows how far one month's bill is from the measured traffic. |
| Cost in dollars per tenant | Each tenant sets its own zone, owner and budget maps through the [API](../glossary.md#api), the CLI or the Cost page; every deployment profile accepts them, so a managed service provider's tenants get dollar totals and budget [alerts](../glossary.md#alert) ([FinOps](../finops.md#a-tenants-own-maps)). The price table is the same for every tenant. | Totals from before the current month: after a restart, the month to date is rebuilt from the stored flows ([FinOps](../finops.md#mechanics)). |
| Carbon | A coefficient-based estimate, `measured: false` on every response. | Measured device power and per-region grid intensity ([Carbon](../carbon.md#configuration)). |
| Governance (F34) | Per-plane retention, redacted export and tenant erasure, which the contract evidence names ([`lifecycleapi.go`](../../internal/control/lifecycleapi.go)). The masking mechanism is core. | The contract does not name the missing part. The per-tenant policy is the Enterprise `governance` feature, and [Advanced data governance](../governance.md) lists what it covers. |

[Limitations](../limitations.md) is the home of what probectl does not do on purpose. It does not list F41 or F42 as built-but-unserved edges, so the table above is the one place on these pages that names what F41 and F42 leave out.

## What you need

- A running control plane with at least one [sensor](../glossary.md#sensor) producing results ([Onboarding](onboarding.md)). SLO status needs synthetic results. Cost and carbon need flow records ([Flow analytics](../flow.md)).
- An [API](../glossary.md#api) token with `metrics.read` for steps 1 to 3 and 5, `lifecycle.erase` for the retention call and `lifecycle.export` for the export ([`v1.go`](../../internal/control/v1.go) lines 179 and 182 to 183).
- Operator access to the control plane's environment and directory. SLO definitions, zone rules, budgets and grid intensity are control-plane settings, not API calls.

The running example uses tenant `00000000-0000-0000-0000-000000000001`, the API at `https://control.example:8443`, and the CLI environment from [Onboarding](onboarding.md#step-3-grant-the-first-admin-and-mint-an-api-token): `PROBECTL_API_URL`, `PROBECTL_API_TOKEN`, `PROBECTL_TENANT` and `PROBECTL_CA_FILE` ([Configuration](../configuration.md#cli-environment)). The page shows commands without sample output where this repository has no recorded output to link.

## Step 1: define an SLO and read its burn rate

An SLO turns "checkout succeeds 99% of the time" into a number the control plane watches. The measured ratio of good to total probes is the service level indicator (SLI). The error rate in a window divided by `1 - target` is the [burn rate](../glossary.md#burn-rate).

1. Write an OpenSLO document (OpenSLO is an open, vendor-neutral YAML format for SLOs). This one is the fixture the engine's own tests use ([`slo_test.go`](../../internal/slo/slo_test.go) lines 20 to 55):

   ```yaml
   apiVersion: openslo/v1
   kind: SLO
   metadata:
     name: checkout-availability
     displayName: Checkout availability
     labels:
       team: payments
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

2. Put the file in the directory named by `PROBECTL_SLO_DIR` and restart the control plane. On [Kubernetes](../glossary.md#kubernetes) the chart mounts a ConfigMap (a Kubernetes object that holds configuration files) for you ([SLO engine](../slo.md#configuration)). The key and its default are in [Configuration](../configuration.md#slo-engine). In the multi-tenant and regulated profiles every definition must also carry `metadata.labels.tenant`, the tenant's identifier, or startup stops ([`loader.go`](../../internal/slo/loader.go) lines 52 to 56).
3. Read the status:

   ```sh
   probectl slo list
   ```

   The CLI calls `GET /v1/slos`. The **SLOs** page (`/ui/slos`, under **Operate** in the left navigation) shows the same items ([`ia.ts`](../../web/src/nav/ia.ts) line 64, [`SLOsPage.tsx`](../../web/src/routes/SLOsPage.tsx)).

**What the engine does.** It sums good and total counts from per-minute buckets for each window, computes the burn rate, and raises one `slo.burn_rate` signal when a long and a short window both exceed their threshold. The window pairs, the thresholds and the latching rule are in [SLO engine](../slo.md#error-budgets--multi-window-burn-rate-alerts). The signal goes to the incident pipeline; [From alert to root cause](alert-to-root-cause.md) walks what happens to it.

**What you should see.** Each item in `items` carries `attainment`, `error_budget_remaining`, `total_events`, `cold_start`, `window_filling`, `data_since` and `burn_rates`, one entry per window with `burn`, `limit` and `firing` ([`engine.go`](../../internal/slo/engine.go) lines 71 to 111). Read two flags before you read the numbers:

- `cold_start: true` means the SLO has seen too few events to judge. The engine stays quiet instead of paging on noise.
- `window_filling: true` means the engine holds less than one full budget window of results. After a restart the window is rebuilt from the stored probe results, so the flag stays on only while the metric store keeps less history than the window. Treat a healthy-looking budget as unproven until it clears.

To save the definitions the control plane holds for your tenant, run `probectl slo export > slos.yaml` ([SLO engine](../slo.md#export-from-the-cli)).

## Step 2: read egress cost by service and team

The cost engine classifies each flow by where its two ends sit, multiplies the bytes by a per-class list price (the public price a provider publishes), and attributes the result to a service and team. [FinOps](../finops.md#how-traffic-is-classified-and-priced) holds the classes and default rates.

On the control plane, declare the rules the engine cannot guess (single-tenant deployments only, per the table above). The value formats and examples are in [Configuration](../configuration.md#finops--egress-cost):

```sh
export PROBECTL_COST_ZONES="<cidr>=<zone>,..."
export PROBECTL_COST_SERVICES="<cidr>=<service>:<team>,..."
export PROBECTL_COST_BUDGETS="team:<team>=<usd>,..."
```

Restart the control plane, then read the summary:

```sh
probectl --json cost summary
```

The CLI calls `GET /v1/cost/summary`. The **Cost** page (`/ui/cost`, under **Operate**) shows it with team showback (each team's share of the bill, shown without charging anyone) and budget status ([`CostPage.tsx`](../../web/src/routes/CostPage.tsx)).

**What you should see.** The response is `{"cost_running": true, "summary": {...}}`. The summary carries `total_bytes`, `total_usd`, `by_class`, `by_service`, `by_team`, `chatty_pairs`, `trend`, `budgets`, `priced`, `zones_mapped` and the pricing source and as-of date ([`engine.go`](../../internal/cost/engine.go) lines 118 to 139). The two flags tell you how far to trust the dollars:

| You see | It means |
| --- | --- |
| `priced: false` | Pricing is switched off (`PROBECTL_COST_PRICED`, [Configuration](../configuration.md#finops--egress-cost)). Bytes are attributed, and no dollar figure is invented. |
| `zones_mapped: false` | No zone rules. Every flow is class `unknown`, which has no price. |
| `chatty: true` on a pair | A zone pair crossed the chatty threshold, which [FinOps](../finops.md#outputs) defines. |
| `exceeded: true` on a budget | The budget's monthly spend passed its limit. One `cost.budget_exceeded` signal is raised per budget per month. |

The numbers are attribution at list rates, not your invoice; to see the two side by side, run a [bill check](../finops.md#check-against-a-cloud-bill). In a multi-tenant deployment the three maps are refused, so every flow is class `unknown` and unpriced: you get bytes per tenant and no dollars ([Configuration](../configuration.md#finops--egress-cost)).

## Step 3: read the carbon estimate

The carbon engine converts the same bytes to energy and then to carbon with two multiplications, using fixed energy coefficients and one grid intensity per deployment. The formula and coefficients are in [Carbon](../carbon.md#the-estimate-and-its-honesty).

Set your grid's intensity on the control plane. The key, its default and its accepted range are in [Configuration](../configuration.md#carbon--power-observability); `230` below is an example value, not a recommendation:

```sh
export PROBECTL_CARBON_GRID_GCO2E=230
```

Restart the control plane, then read the estimate:

```sh
probectl --json carbon summary
```

The CLI calls `GET /v1/carbon`. The **Cost** page shows it as the **Carbon / energy (estimate)** card ([`CostPage.tsx`](../../web/src/routes/CostPage.tsx) line 403).

**What you should see.** `total_kwh`, `total_gco2e` (grams of carbon dioxide equivalent, the unit that folds every greenhouse gas into one number), the same `by_class`, `by_service` and `by_team` breakdowns as cost, a 7-day `trend`, and a `methodology` block with `measured: false`, the coefficient source and the grid intensity used ([`carbon.go`](../../internal/carbon/carbon.go) lines 76 to 96). The cost page's methodology note is part of the journey gate ([`web_journey_e2e.mjs`](../../scripts/web_journey_e2e.mjs) lines 362 to 378). Say plainly to leadership: this is an estimate of transmission energy, good for comparing services and months, not an audited footprint.

## Step 4: set retention, take a redacted export and know the erase control

Retention and masking are tenant lifecycle settings, owned by [Data retention](../data-retention.md) and [Advanced data governance](../governance.md).

Set a per-plane retention clock in the web UI (**Admin & Settings**, the **Data lifecycle** card, the **Flow days** field, button **Save retention**) or with the CLI:

```sh
probectl lifecycle set-retention --body '{"flow_retention_days":30}'
```

The CLI calls `PUT /v1/lifecycle/retention` (permission `lifecycle.erase`). The handler accepts eight optional per-plane day counts and leaves an omitted one unchanged ([`lifecycleapi.go`](../../internal/control/lifecycleapi.go) lines 167 to 185). `probectl lifecycle retention` reads the policy back. The journey gate saves this field and expects **Retention saved.** ([`web_journey_e2e.mjs`](../../scripts/web_journey_e2e.mjs) lines 379 to 386).

**What this does not do.** The retention clocks govern the durable stores: [ClickHouse](../glossary.md#clickhouse) flow, [OTLP](../glossary.md#otlp), [eBPF](../glossary.md#ebpf) and path rows, derived identity caches and AI answers ([Data retention](../data-retention.md)). They do not set how long the cost and carbon engines remember. Those hold a 7-day hourly trend in memory and start again after a restart ([`engine.go`](../../internal/cost/engine.go) line 74, [`carbon.go`](../../internal/carbon/carbon.go) line 101). If finance needs a longer history, record the summaries you read in step 2 and 3 yourself.

Take a masked copy of the tenant's data with the **Redacted export** link on the same card, or:

```sh
probectl lifecycle export --redact > tenant-export.tar.gz
```

The CLI calls `GET /v1/lifecycle/export?redact=true` (permission `lifecycle.export`). The control plane masks personal data values in each plane per the tenant's governance policy, and applies the default policy when none is set ([`export.go`](../../internal/tenantlife/export.go) lines 102 to 121). The masking mechanism is core and needs no licence. The per-tenant policy that tunes it is the Enterprise `governance` feature ([Advanced data governance](../governance.md)).

**What you should see.** A gzipped archive whose `manifest.json` has `"redacted": true` ([`export.go`](../../internal/tenantlife/export.go) line 77). The archive is a portability bundle of raw tenant records: it has no cost or carbon summary, and it does not include metric series ([`export.go`](../../internal/tenantlife/export.go) lines 22 to 50). The default masking rules are in [Advanced data governance](../governance.md).

Erasure is the last lifecycle control, and it cannot be undone. The **Erase tenant data** button on the same card, or `probectl lifecycle erase --body '{"confirm":"<tenant-slug>"}'`, calls `POST /v1/lifecycle/erase` (permission `lifecycle.erase`). The control plane refuses the call unless `confirm` matches the tenant slug after trimming surrounding spaces and ignoring case, then erases the tenant's data across its stores and returns an attestation ([`lifecycleapi.go`](../../internal/control/lifecycleapi.go) lines 301 to 334). Do not run it as part of this journey unless you mean to retire the tenant. [Data retention](../data-retention.md) describes what erasure removes.

## Step 5: hand the numbers to finance

Give finance the step 2 and step 3 responses, saved as JSON:

```sh
probectl --json cost summary > cost-summary.json
probectl --json carbon summary > carbon-summary.json
```

Each file carries its own provenance: the pricing source and as-of date in the cost file, and the `methodology` block in the carbon file. State in the handoff that cost is volume at list rates and carbon is an estimate. The redacted export from step 4 answers a different question, "what personal data leaves with us", and is not the finance report.

## Failure modes

| You see | Why | What to do |
| --- | --- | --- |
| `slo_running`, `cost_running` or `carbon_running` is `false` | The engine is switched off, so the control plane has none to read. | Check the `*_ENABLED` key in [Configuration](../configuration.md#slo-engine). |
| `probectl slo list` returns no items | No definition applies to your tenant, or the directory is empty. | Check `PROBECTL_SLO_DIR` and the tenant label. |
| The control plane stops at start with an SLO error | The OpenSLO file is outside the supported subset, or is duplicated. | Fix the file; [SLO engine](../slo.md#openslo-conformance--conform-do-not-diverge) lists the subset and [its configuration section](../slo.md#configuration) the file-size limit. |
| The control plane stops at start naming `PROBECTL_COST_ZONES` | A multi-tenant or regulated profile has a deployment-wide cost map. | Unset the three maps ([Configuration](../configuration.md#finops--egress-cost)). |
| `cold_start: true` for a long time | Too few matching results. | Check that the test's target matches the SLO's `target`; [SLO engine](../slo.md#openslo-conformance--conform-do-not-diverge) has the matching rules. |
| Cost shows bytes and no dollars | Pricing is off, or no zone rules apply (always the case in a multi-tenant profile). | Read `priced` and `zones_mapped`; both are correct states, not faults. |
| Numbers drop to zero after an upgrade | Engine memory restarted. | Wait for the stream to refill; `data_since` and `window_filling` mark the new start. |

## You are done when

- `probectl slo list` shows your SLO with `attainment`, `error_budget_remaining` and a `burn_rates` list, and you have read `cold_start` and `window_filling`.
- `probectl cost summary` shows your tenant's cost with `priced` and `zones_mapped` read, and `probectl carbon summary` shows an estimate with `measured: false`.
- A retention value is saved and a redacted export has `"redacted": true`.
- You have named, to whoever relies on the numbers, the gaps in [What is built and what is not](#what-is-built-and-what-is-not).

## Next

Keep the deployment healthy through upgrades, failover and support bundles in [Operate in production](production-operations.md).

**Journey:** J5 · **Visits:** F41 (FinOps/egress cost), F42 (SLO + business impact), F48 (Carbon/power), F34 (Advanced governance)
