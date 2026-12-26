# FinOps / egress cost observability

> - **Kind:** Concept
> - **What it is:** The cost engine in the [control plane](glossary.md#control-plane). It reads the flow stream, prices each flow at a list rate per traffic class, attributes the dollars to a service and a team, raises a signal when a monthly budget is crossed, and serves the result through one [API](glossary.md#api) (application programming interface) route, one CLI (command-line interface) command and the **Cost** page.
> - **Why it exists:** [FinOps](glossary.md#finops) asks who is spending money on the network. Clouds bill for egress, which is traffic that crosses a boundary, so where a byte travels matters more than how many bytes there are. The flow stream already holds that answer, so the engine prices it without calling any billing API.
> - **Use it when:** You want to see which service or team generates cross-zone, cross-region or internet traffic, what it roughly costs, and whether a team is about to pass its monthly budget.
> - **Read before:** [Cost, SLO and chaos](features/cost-slo-and-chaos.md), for where cost sits next to the [SLO](glossary.md#slo) (service-level objective) and carbon engines, and [Flow analytics](flow.md), for the flow records this engine reads.
> - **Read after:** [Carbon](carbon.md), which reuses the same zone and owner rules, and [Configuration](configuration.md#finops--egress-cost), for the settings.

## What the engine does

Five words recur on this page. A **flow record** is one observed network conversation: source and destination address, byte count and time ([`FlowSample`](../internal/cost/engine.go)). The **flow stream** is the sequence of flow records the control plane receives on the [message bus](glossary.md#message-bus). A **signal** is a typed event that the engine hands to the [incident](glossary.md#incident) pipeline. A **replica** is one running copy of the control plane. A **consumer group** is a named subscription on the bus: each group receives every message on the topic ([`viewgroup.go`](../internal/control/viewgroup.go) lines 17 to 24). Costs are in USD (United States dollars). Volumes are in GiB (gibibytes, 2^30 bytes) and MiB (mebibytes, 2^20 bytes). UTC is Coordinated Universal Time. JSON is JavaScript Object Notation.

Think of the engine as a taxi meter. It prices the distance it watched itself, at the published tariff. It can tell you who rode where while the ride happens. It does not read your bank statement on its own. The result is attribution and detection, not a reconciliation of your actual invoice.

The engine does three things with each flow record:

1. **Classifies** the flow by where its two ends sit: same zone, different zones in one region, different regions, or the internet.
2. **Prices** the bytes at a USD-per-GiB rate for that class.
3. **Attributes** the dollars to the service and team that own the source address.

Three ground rules shape the feature.

- **Volume times list price, not billing.** The engine calls no billing API and fetches no bill. Its only price input is a table of per-class rates (the built-in table, or the one you supply). It therefore prices what probectl observed, not what the provider billed. When you hand it a bill, it shows the two side by side ([Check against a cloud bill](#check-against-a-cloud-bill)).
- **Degrade, do not guess.** With no price table the engine runs in **volume-only mode**: bytes are still attributed, dollars stay zero, and `priced: false` is returned. With no zone rules every flow lands in class `unknown`, which has no price. Traffic without a price is counted as `unpriced_bytes` and shown as **no price**, never as $0.00 ([`engine.go`](../internal/cost/engine.go), `Summary`, and [`TestDegradationWithoutPricing`](../internal/cost/cost_test.go)).
- **Pricing freshness is visible.** Every price table carries a source, an as-of date and a license note. The summary returns the source and the as-of date, and the **Cost** page shows them ([`pricing.go`](../internal/cost/pricing.go) lines 32 to 35, [`CostPage.tsx`](../web/src/routes/CostPage.tsx)).

The cost of running probectl itself is a different subject: see [Operating cost](operating-cost.md). Carbon estimates share this engine's zone and owner rules but live on [Carbon](carbon.md).

Cost is part of the core build. No cost entry exists in the license feature table, so no license gates it ([`internal/license/license.go`](../internal/license/license.go) line 112, `tierFeatures`).

## How traffic is classified and priced

A **zone** (an availability zone) is one isolated datacenter inside a cloud **region**. The built-in rate table prices `same_zone` at 0, then `inter_az`, `inter_region` and `internet_egress` at rising rates ([`pricing.go`](../internal/cost/pricing.go) lines 28 to 29 and 41 to 49). probectl cannot guess your subnet layout, so you declare it with [CIDR](glossary.md#prefix) (Classless Inter-Domain Routing) rules. Each rule maps an address range to a zone. The engine takes the most specific matching rule (longest prefix), so a `/24` rule beats an overlapping `/16` ([`cost.go`](../internal/cost/cost.go), `NewMapper`).

The classifier looks at the source and destination addresses ([`cost.go`](../internal/cost/cost.go), `Classify`):

| Class | When it applies | Built-in rate (USD per GiB) |
| --- | --- | --- |
| `same_zone` | both ends map to the same zone | 0 |
| `inter_az` | both ends map, same region, different zones | 0.01 |
| `inter_region` | both ends map, different regions | 0.02 |
| `internet_egress` | the source maps, and the destination does not map and is not a private, loopback or link-local address | 0.09 |
| `unknown` | everything else, including every flow when no zone rule matches the source | no rate: volume is counted, no dollars are attached |

The built-in rates come from `DefaultPriceTable` ([`pricing.go`](../internal/cost/pricing.go) lines 39 to 51). They are ballpark list rates, with source "public cloud pricing pages (representative list rates)" and as-of date 2026-06-01. They are not your negotiated rate. Replace them with your own file when the difference matters.

The region of a zone is its name without the trailing letter (`us-east-1a` is in `us-east-1`). A zone that does not follow that pattern needs an explicit region: `cidr=zone/region` ([`cost.go`](../internal/cost/cost.go), `ParseZoneRules` and `regionOfZone`).

The engine counts the sampling-corrected byte count when the flow collector recorded one, and the raw byte count otherwise ([`flowscaled.go`](../internal/control/flowscaled.go) line 20). A flow is timestamped by its end time, or by its observation time when the end time is zero ([`costapi.go`](../internal/control/costapi.go), `handleLane`).

### Ownership and showback

An **owner rule** maps a CIDR to `service:team`. The engine looks up the owner of the **source** address of each flow. Traffic whose source matches no rule is booked to `(unattributed)` ([`engine.go`](../internal/cost/engine.go), `Observe`). **Showback** means showing each team its share of the network bill without charging anyone.

A **budget** caps one team's or one service's monthly spend in USD. Each budget names `team:<name>` or `service:<name>`, and the amount must be a positive, finite number ([`engine.go`](../internal/cost/engine.go), `ParseBudgets`).

### A tenant's own maps

A [tenant](glossary.md#tenant) can also set its own zone, owner and budget maps, in the same formats,
through `PUT /v1/cost/maps`, `probectl cost set-maps` or the **Cost maps for this
tenant** card on the Cost page ([`cost_maps.go`](../internal/control/cost_maps.go)).
When a tenant has any, they replace the deployment's maps for that tenant only:
its flows are priced, attributed and budgeted with them, and no other tenant's
flows are. Because they are bound to one tenant they cannot cross-attribute, so
the `multi-tenant` and `regulated` profiles, which refuse the deployment-wide
maps, accept them. That is how a tenant in a managed service provider's
deployment gets dollar totals and budget [alerts](glossary.md#alert).

- Reading them needs `metrics.read`; changing them needs `tenant.write`.
- Each change sends the revision it read (0 when the tenant has none); an
  older revision is refused, so two edits never overwrite each other. A
  malformed rule is refused.
- Setting all three empty returns the tenant to the deployment's maps.
- The maps live in the `tenant_cost_maps` table under row-level security. Each
  change is audited (`cost.maps_update`). The control plane that takes the
  change applies it at once; every replica reloads all tenants' maps every 30
  seconds (`CostMapsRefresher`).
- Totals already counted keep their earlier attribution; later flows use the
  new maps.

### Price table override

To use your own rates, point `PROBECTL_COST_PRICES_FILE` at a JSON file in the `PriceTable` shape. The loader limits the file to 1 MiB ([`pricing.go`](../internal/cost/pricing.go) lines 24 and 91 to 92) and requires at least one rate. A negative rate or malformed JSON stops the control plane at startup ([`pricing.go`](../internal/cost/pricing.go), `LoadPriceTable`). The setting is in the [configuration row for `PROBECTL_COST_PRICES_FILE`](configuration.md#finops--egress-cost). A class missing from your table is priced at zero. To run with no pricing at all, set `PROBECTL_COST_PRICED=false` instead.

```json
{
  "per_gib": { "inter_az": 0.01, "inter_region": 0.02, "internet_egress": 0.08 },
  "source": "negotiated rates, FY26 agreement",
  "as_of": "2026-06-01",
  "license": "internal"
}
```

The keys, defaults and the setting for each are in [Configuration](configuration.md#finops--egress-cost).

## What your links cost

Traffic to and from the internet is usually bought by the Mbps: a transit
provider, a peer or an exchange bills a link for what it carried in all but the
busiest 5% of the month, or for the commit, whichever is more. **Cost → What
your links cost** works that out from the rates that probectl polls anyway.

Press **Add a link**, choose the interface by name, and give the price for each
Mbps a month. A commit, a fixed fee and another currency than USD are optional.

**The speed of the line** is optional, too, and often the reason to add a link at all: a
provider hands over 20 Mbps on a port of 10 Gbps, and the router only knows the port. With
the speed, how full the interface is, the day when it is full and every alert on it go by
the line ([`line_speeds.go`](../internal/control/line_speeds.go),
[`device_lines.go`](../internal/pipeline/device_lines.go)). The days that were measured
before you gave it are worked out anew. What an alert rule compares changes within a minute.

The table then shows, for each link:

| Column | What it is |
| --- | --- |
| This month so far, Last month | The bill: the billed Mbps times the price, plus the fee. Under it, the busy rate that it comes from, in the busier direction, and what was paid for a commit that nobody used. |
| Per Mbps you used | The same bill divided by what the link really carried. It is far above the price of a link whose commit is mostly unused, and left out for a link that carried next to nothing. |

An example: a link at $0.50 for each Mbps with a commit of 1,000 Mbps and a $100
port fee costs $600 a month. At a busy rate of 300 Mbps, each Mbps that was
used cost $2, and $350 of the bill was for bandwidth that nobody used. A
smaller commit would save up to that much. A [summary by mail](alerting.md)
says so too.

How the numbers come about ([`cost_links.go`](../internal/control/cost_links.go),
[`busy_rate.go`](../internal/promapi/busy_rate.go)):

- The polled rate is averaged over five minutes, and the 95th percentile of
  those averages counts, as carriers do it. In and out are taken apart, and the
  greater one is billed.
- A month is a calendar month in UTC. A contract with another billing day needs
  the exact [recorded agreement](flow-capacity-agreements.md), which also keeps
  revisions and the evidence for a dispute.
- When less than 95% of the time has readings, the table says how much does. A
  metrics store that forgets after two weeks cannot show last month.
- It is a measurement to check a bill with, not the bill.

The API is `GET` and `POST /v1/cost/links`, and `PUT` and `DELETE
/v1/cost/links/{id}`; the command line has `probectl cost links`, `add-link`,
`set-link` and `remove-link`. Seeing prices needs `flow.agreements.read` and
changing them `flow.agreements.write`, which administrators have. The audit
stream records who changed which link, and not the price, because more people
read it.

## Check against a cloud bill

A list price is a guess about your contract, and flows cover only the traffic that something exported. A **bill check** shows how far both are from what your provider charged. You hand over one month's cost export. probectl adds up its network lines per traffic class and puts your own stored flows of the same month beside them.

1. Export one month from your provider.

   | Provider | What to export | Format |
   | --- | --- | --- |
   | AWS | the Cost and Usage Report, in either column style | CSV |
   | Azure | a Cost Management export of the cost and usage details | CSV |
   | Google Cloud | the standard usage cost table, extracted from BigQuery as `NEWLINE_DELIMITED_JSON` | one JSON object per line; CSV cannot hold its nested columns |

2. Cut a large export down to its network lines. The check reads 32 MiB, and a whole report can be far larger. For a CSV, keep its header:

   ```sh
   { head -n 1 report.csv; grep -iE 'DataTransfer|AWS-(In|Out)|Bandwidth|data transfer' report.csv; } > network.csv
   ```

   For Google Cloud, `grep -iE 'data transfer|egress' billing.jsonl > network.jsonl` does the same.

3. Compare it, here or in the **Check against a cloud bill** card on the Cost page. A `.gz` file is unpacked first.

   ```sh
   probectl cost bill-check network.csv
   ```

This is the output for the made-up AWS sample in [`internal/cost/testdata/bills`](../internal/cost/testdata/bills/aws-cur.csv), beside flows of 291, 51 and 248 GiB:

```text
AWS bill for 2026-11: 8 usage lines, 5 for network traffic
Measured from stored flows between 2026-11-01 00:00 and 2026-11-30 23:00 UTC
          TRAFFIC  BILLED GB  MEASURED GB  DIFFERENCE  BILLED USD  MEASURED USD  DIFFERENCE
  internet_egress      300.0        291.0        +9.0       27.00         26.19       +0.81
     inter_region       50.0         51.0        -1.0        5.00          1.02       +3.98
         inter_az      500.0        248.0      +252.0        5.00          2.48       +2.52
AWS bills a transfer between zones at both ends, so its GB are twice the traffic.
Not compared: AmazonCloudFront EU-DataTransfer-Out-Bytes, 40.0 GB, 3.40 USD
```

The provider is told from the column names, and the month is the one most lines belong to. Each network line is sorted by the provider's own name for it ([`bill.go`](../internal/cost/bill.go)):

| Class | AWS usage type | Azure meter | Google Cloud SKU (product code) |
| --- | --- | --- | --- |
| `internet_egress` | `<region>-DataTransfer-Out-Bytes` | ends in `Data Transfer Out` | `... to Internet ...` or `Network Internet ...` |
| `inter_region` | `<region>-<region>-AWS-Out-Bytes` | holds `Intra Continent`, `Inter Continent` or `Inter Region` | `Network Inter Region ...` |
| `inter_az` | `<region>-DataTransfer-Regional-Bytes` | holds `Inter-Availability Zone` | `Network Inter Zone ...` |

Inbound traffic is free at all three, so its lines are left out, as are taxes, credits, refunds and fees. A network line of another kind, such as a content delivery network or a private circuit, is listed below the table instead of being forced into a class.

Expect a difference, and read it with these in mind:

- **AWS bills a zone crossing at both ends.** Its gigabytes are twice the traffic. The built-in `inter_az` rate is the price of one end, so a [price table](#price-table-override) made for AWS holds twice that rate.
- **The flows may cover less than the month.** The second line of the output says from when. The month is read newest first and for a few seconds only, so a very large month can start later than its first day.
- **Traffic that no exporter saw is not in the flows,** and traffic from an address without a zone rule has no class.
- **Your contract is not the list price.** `BILLED` holds your discounts; `MEASURED` holds the price table's rate.
- **A GB is not the same everywhere.** probectl counts in units of 2^30 bytes, as Google Cloud bills. AWS and Azure do not say which they use for traffic. If it is 10^9 bytes, their gigabytes read 7 percent higher for the same traffic.
- **Another currency** compares in gigabytes only.

The export is held in memory for the comparison and then dropped. It is not stored, logged or sent anywhere ([`cost_bill.go`](../internal/control/cost_bill.go)). An export that cannot be read is refused with the line at fault, never with the line's content.

The reader is built from the column names and usage names that the three providers publish, and tested on made-up files in those formats. It has not yet read a customer's real invoice.

## Worked example: the checkout service

The engine's own unit tests use one fixture ([`cost_test.go`](../internal/cost/cost_test.go) lines 21 to 37). This page follows it from rules to dollars.

The rules, in the wire format the settings use:

```sh
PROBECTL_COST_ZONES="10.0.1.0/24=us-east-1a, 10.0.2.0/24=us-east-1b, 10.9.0.0/16=eu-west-1a"
PROBECTL_COST_SERVICES="10.0.1.0/24=checkout:payments, 10.0.2.0/24=inventory:logistics, 10.9.0.0/16=analytics:data"
PROBECTL_COST_BUDGETS="team:payments=0.15, service:analytics=100"
```

`TestCostAttribution` feeds four flows through those rules at the built-in rates ([`cost_test.go`](../internal/cost/cost_test.go) lines 40 to 80):

| Flow | Class | Volume | Rate | Dollars |
| --- | --- | --- | --- | --- |
| `10.0.1.5` to `10.0.2.7` | `inter_az` | 10 GiB | 0.01 | 0.10 |
| `10.0.1.5` to `10.9.0.9` | `inter_region` | 5 GiB | 0.02 | 0.10 |
| `10.0.1.5` to `203.0.113.50` | `internet_egress` | 2 GiB | 0.09 | 0.18 |
| `10.0.2.7` to `10.0.2.8` | `same_zone` | 100 GiB | 0 | 0 |

The test asserts that `checkout` and its team `payments` each carry 0.38 USD, and that `inventory`, which only sent same-zone traffic, carries nothing. It also asserts that a second [tenant](glossary.md#tenant) sees none of this data. The run at this commit:

```text
=== RUN   TestCostAttribution
--- PASS: TestCostAttribution (0.00s)
=== RUN   TestChattyCrossAZDetection
--- PASS: TestChattyCrossAZDetection (0.00s)
=== RUN   TestDegradationWithoutPricing
--- PASS: TestDegradationWithoutPricing (0.00s)
=== RUN   TestBudgetAlertFiresOncePerMonth
--- PASS: TestBudgetAlertFiresOncePerMonth (0.00s)
PASS
ok  	github.com/ctlplne/probectl/internal/cost	0.098s
```

`TestBudgetAlertFiresOncePerMonth` shows the budget path. It sets `team:payments=0.15`. The first 10 GiB inter-zone flow costs 0.10 USD and raises nothing. The next 10 GiB brings the month to 0.20 USD and raises one `cost.budget_exceeded` signal. A third flow in the same month raises nothing. A new month starts the spend at zero ([`engine.go`](../internal/cost/engine.go) lines 269 to 273 and 289 to 291), so the signal fires again only if spend in the new month reaches the cap. The test's July flow is 30 GiB, which costs 0.30 USD and is over the 0.15 cap, so it fires ([`cost_test.go`](../internal/cost/cost_test.go) lines 133 to 179).

To read the result from a running control plane, use the CLI. Its help is:

```text
$ probectl cost summary -h
usage: GET /v1/cost/summary [--query k=v] [--body JSON | --body-file <0600-file|->]
```

This page shows no sample response, because the repository holds no recorded response body for this route (the web tests carry only hand-written fixtures, [`fixtureApi.ts`](../web/src/test/fixtureApi.ts)). The response shape is in the [OpenAPI document](../internal/control/openapi.json) (`getCostSummary`) and in [`engine.go`](../internal/cost/engine.go) (`Summary`).

## Outputs

- `GET /v1/cost/summary` needs the permission `metrics.read` ([`v1.go`](../internal/control/v1.go) line 164). The audit log records the read as a sensitive read ([`audit_policy.go`](../internal/control/audit_policy.go) line 497). The tenant comes from the caller's credential ([`costapi.go`](../internal/control/costapi.go), `handleCostSummary`). The body is `cost_running` plus a `summary` object with:
  - the totals (`total_bytes`, `total_usd`) and the breakdowns `by_class`, `by_service` and `by_team`, each with `unpriced_bytes`, the part that `total_usd` is not about;
  - `chatty_pairs`, the 50 zone-pair conversations with the most bytes;
  - `trend`, hourly buckets for the last 168 hours;
  - `budgets`, one entry per configured budget with its month-to-date spend and `exceeded` flag;
  - the honesty flags `priced` and `zones_mapped`, the pricing source and as-of date, and `data_since`.
  When the engine is off, the route returns only `{"cost_running": false}`.
- **Chatty pairs.** A pair of zones for one service is flagged `chatty` once it has moved at least 1 GiB of paid traffic. Only `inter_az` and `inter_region` flows count. Same-zone and internet traffic never do, because the point is to find money leaking across internal boundaries ([`engine.go`](../internal/cost/engine.go), `DefaultChattyThresholdBytes` and `Observe`, and [`TestChattyCrossAZDetection`](../internal/cost/cost_test.go)).
- **Budget [alerts](glossary.md#alert).** Crossing a budget raises a `cost.budget_exceeded` signal on plane `cost`, severity warning, into the [incident](glossary.md#incident) pipeline for a person to review. probectl never throttles traffic ([`engine.go`](../internal/cost/engine.go) lines 29 to 31; [`costapi.go`](../internal/control/costapi.go) lines 12 to 13). A budget covers the current UTC calendar month and starts at zero when the month changes. A flow whose timestamp falls outside the current month still counts toward volume and the trend, but not toward the budget ([`TestBudgetUsesCurrentUTCMonthDespiteLateObservations`](../internal/cost/cost_test.go)). Each budget raises at most one signal per tenant per month. The next section explains how that holds across replicas.
- **Bill check.** `POST /v1/cost/bill-check` also needs `metrics.read`. It takes the text of a cost export and returns the billed and the measured traffic of its month ([Check against a cloud bill](#check-against-a-cloud-bill)).
- **CLI.** `probectl cost summary` calls the same route ([`internal/cli/surfaces.go`](../internal/cli/surfaces.go) line 348). Running `probectl cost` with no subcommand lists it.
- **Cost page** (`/cost`). It shows totals with the price list they come from, what each team's traffic costs (with the cost per GiB), a window selector over the retained trend, chatty conversations, budget status, how much of the traffic has no price, and notices for volume-only mode and unmapped zones ([`CostPage.tsx`](../web/src/routes/CostPage.tsx); route in [`AppRoutes.tsx`](../web/src/routes/AppRoutes.tsx) line 177). It also holds a carbon card, which [Carbon](carbon.md) describes ([`CostPage.tsx`](../web/src/routes/CostPage.tsx) imports `useCarbon`). **Dashboards** (`/dashboards`) and **Explorer** (`/explore`) give the wider cross-plane views ([`AppRoutes.tsx`](../web/src/routes/AppRoutes.tsx) lines 174 and 175).

## Mechanics

```mermaid
%%{init: {'theme':'base','themeVariables':{'background':'#0d1117','primaryColor':'#161b22','primaryTextColor':'#e6edf3','primaryBorderColor':'#3b82f6','lineColor':'#8b949e','secondaryColor':'#21262d','tertiaryColor':'#0d1117','clusterBkg':'#161b22','clusterBorder':'#30363d','fontFamily':'ui-monospace, SFMono-Regular, Menlo, monospace'},'flowchart':{'curve':'basis','nodeSpacing':55,'rankSpacing':55,'padding':12}}}%%
flowchart LR
  FL[flow stream] --> CC[CostConsumer]
  CC --> E[cost.Engine<br/>tenant-partitioned]
  Z[zone rules] -.classify.-> E
  O[owner rules] -.attribute.-> E
  P[price table<br/>public list / override] -.price.-> E
  E -->|summary| API[GET /v1/cost/summary]
  E -->|"cost.budget_exceeded signal"| G[budget gate]
  G --> INC[incident pipeline]
  API --> UI[Cost + Dashboards + Explorer]
```

**Per-tenant state.** The engine keeps one accumulator per tenant, in memory. A flow record with no tenant is dropped, and a batch whose tenant check fails is rejected and logged ([`costapi.go`](../internal/control/costapi.go), `handleLane`). Each attribution map holds at most 1024 keys per tenant. After that, new keys collapse into `(other)`, so memory cannot grow without bound ([`engine.go`](../internal/cost/engine.go) line 71, `bump`). The first accepted flow for a tenant sets `data_since` (after a restart, the hour of the oldest flow the restore read), and the summary leaves that field out until it exists ([`TestCostCoverageStartsOnObservation`](../internal/cost/cost_test.go)).

**Restarts.** The totals live in memory, so a restart empties them. The control plane then rebuilds each tenant's month to date from the flows the flow store kept, in [ClickHouse](glossary.md#clickhouse) ([`cost_restore.go`](../internal/control/cost_restore.go), `RestoreCost`). The cost-map refresher restores each active tenant once its maps are loaded, and again one minute and ten minutes later for flows that reached the store late, off the path that refreshes the maps ([`history_restore.go`](../internal/control/history_restore.go), `due`). The read is scoped to the tenant in storage and groups bytes by source, destination and hour, so each stored flow is classified and priced with the tenant's current maps, as a live flow would be ([`pairhours.go`](../internal/store/flowstore/pairhours.go); [`TestPairHoursReadOneTenantFromClickHouse`](../internal/store/flowstore/pairhours_integration_test.go)). At startup, before the cost consumer counts its first flow, the control plane fixes a handover time. Flows dated before it come from the store and later ones from the live stream, so no flow counts twice, a new tenant's flows count live from the first one, and each pass replaces the last ([`TestRestoreRebuildsTheMonthWithoutCountingAFlowTwice`](../internal/cost/restore_test.go)). A restore never raises a budget signal. The next live flow against a budget judges the whole month, and the once-only gate below keeps a breach exported before the restart from filing again ([`TestRestoreNeverRaisesABudgetSignalButTheNextFlowJudgesTheMonth`](../internal/cost/restore_test.go)). A month with more than 500,000 source, destination and hour groups, or one too slow to read at once, is read a day at a time, newest first, and keeps the days that fit; `data_since` then says where the totals start ([`TestRestoreCostKeepsTheNewestDaysOfALargeMonth`](../internal/control/cost_restore_test.go)). Totals from before the current month are not rebuilt. The **Cost** page says so ([`CostPage.tsx`](../web/src/routes/CostPage.tsx)).

**Replicas and the budget gate.** Each control-plane replica reads the flow stream in its own consumer group, so every replica holds the full cost totals and any replica answers a read the same way ([`costapi.go`](../internal/control/costapi.go), `Run`; [`viewgroup.go`](../internal/control/viewgroup.go) line 58; [`TestCostAndCarbonLanesArePerReplicaViewGroups`](../internal/control/costapi_test.go)). The carbon engine reads the same way, and [Carbon](carbon.md) covers it. Because every replica sees the same flows, every replica would notice the same budget breach. A once-only gate prevents duplicate incidents. Before a replica exports a breach, it tries to insert one row into the `cost_budget_alerted` table, keyed by tenant, budget and month. The first insert wins and exports the signal. The other replicas, and any replay after a restart or rollout, find the row and stay quiet ([`costbudgetalerted.go`](../internal/store/costbudgetalerted.go), `Claim`; [`0099_cost_budget_alerted.sql`](../migrations/0099_cost_budget_alerted.sql); [`TestCostBudgetBreachIsExportedOnceAcrossReplicas`](../internal/control/costapi_test.go)). The table is tenant-scoped by an [RLS](glossary.md#rls) policy keyed on the tenant setting, in [Postgres](glossary.md#postgres) ([`0099_cost_budget_alerted.sql`](../migrations/0099_cost_budget_alerted.sql) lines 15 to 20).

The gate has two limits.

- If the database is unreachable when a replica claims, that replica exports the breach itself. A duplicate incident is accepted over a lost one ([`costapi.go`](../internal/control/costapi.go), `handleLane`; the test's third case).
- Without a database (the single-process and lightweight shapes), no gate is installed and the replica exports every breach locally ([`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go) lines 931 to 933).

## Failure modes and limits

| Situation | What happens | Evidence |
| --- | --- | --- |
| A zone, owner or budget setting is malformed | The control plane refuses to start. | [`costapi.go`](../internal/control/costapi.go), `BuildCost`; [`TestParsersFailClosed`](../internal/cost/cost_test.go) |
| The price file is malformed, empty of rates, has a negative rate or is over 1 MiB | The control plane refuses to start. | [`pricing.go`](../internal/cost/pricing.go), `LoadPriceTable` and `readPriceTableFile` |
| The profile is `multi-tenant` or `regulated` and `PROBECTL_COST_ZONES`, `PROBECTL_COST_SERVICES` or `PROBECTL_COST_BUDGETS` is set | The control plane refuses to start. The three maps are deployment-wide, so two tenants that share a prefix would be cross-attributed. Leave them unset and let each tenant set [its own maps](#a-tenants-own-maps); a tenant with none runs with no zone rules, so every flow is class `unknown` and no dollars are attached. | [`costapi.go`](../internal/control/costapi.go), `untenantedCostMaps`; [`TestBuildCostRefusesUntenantedMapsInMultiTenant`](../internal/control/costapi_test.go) |
| No price table (`PROBECTL_COST_PRICED=false`) | Bytes are attributed, dollars stay zero, `priced` is false. | [`TestDegradationWithoutPricing`](../internal/cost/cost_test.go) |
| No zone rules | `zones_mapped` is false, every flow is `unknown`, and the page says **no price**. Chatty-pair detection finds nothing, because it counts only the two paid zone classes. | [`engine.go`](../internal/cost/engine.go), `Observe` |
| The control plane restarts | Each tenant's month to date, trend included, is rebuilt from the flow store within seconds of startup, then again one minute and ten minutes later. Totals from earlier months are not. `data_since` is the hour of the oldest restored flow. The once-only gate keeps a breach already exported this month from filing again. | [`cost_restore.go`](../internal/control/cost_restore.go); [`TestShippedCostEngineFromCollectedFlows`](../internal/flow/cost_realstack_integration_test.go); [`0099_cost_budget_alerted.sql`](../migrations/0099_cost_budget_alerted.sql) lines 2 to 7 |
| The flow store cannot be read during a restore | Nothing is replaced. Live flows keep counting, and the restore is tried again at the next refresh, 30 seconds later. | [`TestCostRefresherRestoresEachTenantOnceThenOnceMore`](../internal/control/cost_restore_test.go) |
| `PROBECTL_COST_ENABLED` is false | The route answers `cost_running: false` and the **Cost** page says the control plane started without the cost engine. | [`TestCostSummaryHonestyWhenUnwired`](../internal/control/costapi_test.go); [`CostPage.tsx`](../web/src/routes/CostPage.tsx) |

The trend keeps 168 hourly buckets and drops the oldest one beyond that ([`engine.go`](../internal/cost/engine.go) lines 74 and 319). The chatty-pair table has the same 1024-key bound as the other attribution maps.

## Configuration

Six keys control the engine. This page does not repeat their defaults. [Configuration](configuration.md#finops--egress-cost) is their home.

| Key | What it controls |
| --- | --- |
| `PROBECTL_COST_ENABLED` | whether the engine and its flow consumer run |
| `PROBECTL_COST_ZONES` | CIDR to zone rules (`cidr=zone[/region]`, comma separated) |
| `PROBECTL_COST_SERVICES` | CIDR to `service:team` rules |
| `PROBECTL_COST_BUDGETS` | monthly USD budgets (`team:name=amount` or `service:name=amount`) |
| `PROBECTL_COST_PRICES_FILE` | a JSON price table that replaces the built-in rates |
| `PROBECTL_COST_PRICED` | `false` switches to volume-only mode |

The settings are read in [`internal/config/config.go`](../internal/config/config.go) lines 1555 to 1561.
