# Cost, SLO and capacity overview

> - **Kind:** Concept
> - **What it is:** The map of the cost, reliability, capacity, chaos and carbon features. Each one turns telemetry probectl already collects into an answer a finance, reliability or sustainability owner can use. Each has its own detail page.
> - **Why it exists:** A flow record says that bytes crossed a wire. It does not say what they cost, whether they used up a reliability promise, or what energy they used. This page explains what each feature adds and sends you to the page that holds the flags, defaults and [API](../glossary.md#api).
> - **Use it when:** You want to know which of these features answers your question before you read a detail page.
> - **Read before:** [Architecture](../architecture.md) for the [control plane](../glossary.md#control-plane) and the [tenant](../glossary.md#tenant) boundary every feature here stays inside.
> - **Read after:** [SLO and business impact](../slo.md), [FinOps](../finops.md) or [Carbon](../carbon.md), whichever matches your question, and the [cost and SLO journey](../journeys/cost-and-slo-governance.md) for the worked path.

## What these features are

Six pages make up this group. Four describe a feature: [SLO](../glossary.md#slo) (service level objective) reporting, [FinOps](../glossary.md#finops) (financial operations) cost, carbon and recorded capacity agreements. Two are planning worksheets: the capacity model and the operating cost model.

| Page | Question it answers | Code |
| --- | --- | --- |
| [SLO and business impact](../slo.md) | Are we keeping our reliability promises, and how fast are we spending the room we have left? | [`internal/slo`](../../internal/slo/engine.go) |
| [FinOps](../finops.md) | What does this traffic cost, and which service and team owns it? | [`internal/cost`](../../internal/cost/engine.go) |
| [Carbon](../carbon.md) | What energy and carbon does it take to move these bytes? | [`internal/carbon`](../../internal/carbon/carbon.go) |
| [Recorded capacity agreements](../flow-capacity-agreements.md) | What commercial terms did we record for a network link or circuit? | [`capacity_agreements.go`](../../internal/control/capacity_agreements.go), routes in [`v1.go`](../../internal/control/v1.go) |
| [Capacity model](../capacity.md) | How many tenants, agents and events can a deployment tier hold? | planning worksheet; no engine of its own |
| [Operating cost](../operating-cost.md) | What does it cost to run probectl itself? | formulas only |

Chaos testing belongs to the same family of "does the platform do its job" questions. Its page is [Network chaos](../chaos.md).

`tierFeatures` ([`license.go`](../../internal/license/license.go)) lists no cost, SLO, carbon, chaos or capacity feature, so none of them is edition-gated.

None of these features acts on the network. Cost never throttles traffic, an SLO never blocks anything, and the carbon view changes nothing. Each output is a signal or a number that a person reads ([`engine.go`](../../internal/cost/engine.go) says a budget breach never throttles or blocks traffic).

The [product contract](../contract/product-contract.json) records the delivery state of the four numbered features: [FinOps](../glossary.md#finops) (F41), SLO (F42), chaos (F47) and carbon (F48) are all `delivered`.

## How it works

### Cost: classify, price, attribute

The cost engine reads the flow stream, resolves each end of a flow to a zone or region using rules you write, gives the flow a **traffic class** (a label for how far the bytes travelled, such as same zone or across regions), prices it and attributes it to a service and team ([`cost.go`](../../internal/cost/cost.go), [`engine.go`](../../internal/cost/engine.go)).

Cloud providers bill for **egress**, which is traffic that leaves a boundary such as a zone or region, so where a byte travels matters more than how many bytes there are. The engine prices observed volume at list rates. Hand it a cost export from your provider and it shows the bill beside that volume ([bill check](../finops.md#check-against-a-cloud-bill)). [FinOps](../finops.md) holds the classes, rates, rule syntax, budgets and unpriced behavior, and [Configuration](../configuration.md) holds the defaults.

### SLO: a budget you can spend

A [service level indicator (SLI)](../glossary.md#slo) is a measured ratio, such as good probes over total probes. A service level objective (SLO) is the target for that ratio. The **error budget** is the share of failures the target still allows, which is the gap between the target and 100%. The SLO engine reads synthetic test results from the [message bus](../glossary.md#message-bus) ([`sloapi.go`](../../internal/control/sloapi.go)), keeps per-minute counts for each tenant, and reports how much budget is left ([`engine.go`](../../internal/slo/engine.go)).

A [burn rate](../glossary.md#burn-rate) says how fast the budget is being spent. The engine raises a signal only when a long window and a short window are both over a threshold. The long window shows the problem is sustained. The short window shows it is still happening. The three window pairs and their thresholds are in [`engine.go`](../../internal/slo/engine.go) and explained in [SLO and business impact](../slo.md#error-budgets--multi-window-burn-rate-alerts). A brand-new SLO with too few events stays quiet and reports `cold_start: true` ([`engine.go`](../../internal/slo/engine.go)).

You write SLO definitions as files in **OpenSLO**, an open, vendor-neutral format for describing SLOs. probectl accepts a subset and rejects anything outside it at load time; see [OpenSLO conformance](../slo.md#openslo-conformance--conform-do-not-diverge).

### Carbon: two multiplications, labelled as estimates

The carbon engine reads the same flow stream and the same zone and owner rules as the cost engine ([`carbon.go`](../../internal/carbon/carbon.go)). It turns bytes into an energy and carbon estimate, not a measurement. [Carbon](../carbon.md) holds the method and the config keys.

### Capacity and operating cost: planning pages

The [capacity model](../capacity.md) and the [operating cost](../operating-cost.md) page are planning worksheets and have no engine of their own. The capacity model lists tenant, agent and event budgets for each deployment tier. The operating cost page gives formulas for what running probectl costs, and it is separate from the tenant [FinOps](../finops.md) feature, which prices a customer's network egress. [Recorded capacity agreements](../flow-capacity-agreements.md) is a preview API that stores operator-recorded commercial terms through the routes in [`v1.go`](../../internal/control/v1.go).

### Chaos: prove the alarm works

Chaos testing breaks something on purpose, in a controlled place, to show that your detection works. probectl's injector is an in-process relay for [UDP](../glossary.md#tcp-and-udp) datagrams. It adds delay, [jitter](../glossary.md#jitter) or loss, or drops everything, and it affects only traffic addressed to its own listener ([`chaos.go`](../../internal/chaos/chaos.go)). A chaos run follows a fixed order: healthy baseline, inject, observe, heal, observe. Actions against the network are human-gated by design in probectl, and the injector is not reachable from any API, REST route, UI or [MCP](../glossary.md#mcp) tool. The canonical record of that gap is the [limitations table](../limitations.md#built-not-yet-served-edges). [Network chaos](../chaos.md) holds the fault config and the self-test.

## Where the engines run

| Engine | Role | Detail |
| --- | --- | --- |
| Cost | Reads the flow stream and prices it | [FinOps outputs](../finops.md#outputs) |
| SLO | Reads synthetic results and tracks error budgets | [SLO surfaces](../slo.md#surfaces) |
| Carbon | Reads the flow stream and estimates energy and carbon | [Carbon serving](../carbon.md#serving) |

Each engine serves a tenant-scoped REST route, a CLI command and a web page, and raises signals into the [incident](../glossary.md#incident) pipeline described in [Alerting and incidents](alerting-and-incidents.md). The what-if simulation in [Topology and change](topology-and-change.md) reports the SLOs a simulated failure would affect.

Every control-plane replica keeps its own totals, and a budget breach is still raised once; [FinOps](../finops.md#mechanics) explains how.

## Limits to know

- Cost is attribution, not your invoice. [FinOps](../finops.md) lists what it does and does not price.
- Carbon is an estimate. No supported device reports measured power ([Carbon](../carbon.md#configuration)).
- The SLO engine consumes only the synthetic network results topic ([`sloapi.go`](../../internal/control/sloapi.go)); see [SLO configuration](../slo.md#configuration).
- Chaos is a local test harness, not a service. Cluster-level chaos tooling such as pod and node kills is out of its scope ([Network chaos](../chaos.md)).

**Covers:** F41, F42, F47, F48
