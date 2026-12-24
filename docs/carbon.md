# Carbon / power observability (estimate)

> - **Kind:** Reference
> - **What it is:** The estimate of the electricity and carbon that your network spends moving your bytes: how the [control plane](glossary.md#control-plane) computes it, what it serves, and why every response says it is an estimate.
> - **Why it exists:** Sustainability reports (ESG, short for environmental, social and governance) ask what a service's traffic costs in energy and carbon. probectl already sees the traffic, so it can answer in relative terms without a new data source. It must also say, in every response, that the number is calculated and not measured.
> - **Use it when:** You turn the estimate on or off, set your grid's carbon figure, read `GET /v1/carbon` or the Cost page card, or need the formula to cite in a report.
> - **Read before:** [FinOps / egress cost observability](finops.md), because carbon reuses its flow stream, its zone rules and its owner rules.
> - **Read after:** [Recorded capacity agreements and carrier SLAs](flow-capacity-agreements.md), which follows this page in the cost, [SLO](glossary.md#slo) and capacity navigation group, and [Configuration](configuration.md#carbon--power-observability), for the two settings.

## What the estimate is

Moving a byte across a network costs a little electricity, and electricity
has a carbon cost that depends on how the grid makes it. The carbon engine
multiplies three things: the volume of traffic probectl has seen, a fixed
energy coefficient for the kind of path the traffic took, and a carbon
figure for your grid. The result is an **estimate** for each
[tenant](glossary.md#tenant), split by traffic class, by service and by
team.

The engine does not measure power. It reads no device and no meter. It uses
the same [NetFlow](glossary.md#netflow) records that the cost engine reads
and the same zone and owner rules, so the dollar view and the carbon view
agree on who owns which traffic
([`carbon.go`](../internal/carbon/carbon.go) lines 7 to 12 and 120 to 123).
The cost engine's rules are described in
[FinOps](finops.md#how-traffic-is-classified-and-priced) and
[ownership and showback](finops.md#ownership-and-showback); this page does
not repeat them.

Carbon is part of the core build. No carbon entry exists in the license
feature table, so no license gates it
([`license.go`](../internal/license/license.go) lines 108 to 123,
`tierFeatures`).

The estimate path calls no other host. The build as a whole does include
network packages, because the cost package imports `internal/incident`,
which pulls in more of the tree. So the claim rests on the call path, not on
the import list. `Observe` and `Summary` call only the cost mapper's
`Classify` and `Owner` and plain in-memory maps
([`carbon.go`](../internal/carbon/carbon.go) lines 148 to 191 and 221 to 255).
Those mapper methods parse an address with `net/netip` and compare it with
the configured prefixes ([`cost.go`](../internal/cost/cost.go) lines 138 to 179).
None of this dials out. The consumer reads flow records from your own
[message bus](glossary.md#message-bus) ([`carbonapi.go`](../internal/control/carbonapi.go) lines 134 to 139).
The grid figure is a setting that you provide, so nothing is fetched and
nothing leaves the network by default
([`carbonapi.go`](../internal/control/carbonapi.go) lines 9 to 12;
[guardrail G7-2](guardrails.md#g7-2--no-phone-home-ever)).

## The estimate, and its honesty

Two multiplications turn bytes into energy and carbon
([`carbon.go`](../internal/carbon/carbon.go) lines 153 and 154):

```text
kWh   = (bytes / 1,000,000,000) x kWh-per-GB(traffic class)
gCO2e = kWh x grid intensity (gCO2e per kWh)
```

**kWh** is kilowatt-hours, the unit on a power bill. **gCO2e** is grams of
carbon-dioxide equivalent, the one number that stands for all greenhouse
gases. A GB here is decimal: 1,000,000,000 bytes, matching the per-GB
coefficient. Earlier builds divided by 2^30; the corrected estimate is about
7.4% higher for the same observed bytes. These remain literature-based
estimates, not measured power.

### Energy coefficients

A coefficient is a fixed kWh-per-GB multiplier for one **traffic class**.
Traffic that crosses more network hops costs more to move, so the
coefficient grows with the distance between the two ends
([`carbon.go`](../internal/carbon/carbon.go) lines 31 to 33 and 40 to 43). The code
names the source as "fixed-network transmission coefficients (Aslan et al.
2017 band, scaled by locality)" ([`carbon.go`](../internal/carbon/carbon.go) line 57).
The repository holds no other provenance for the numbers.

| Traffic class | kWh per GB | When the cost engine assigns it |
| --- | --- | --- |
| `same_zone` | 0.004 | both ends map to the same zone |
| `inter_az` | 0.01 | both ends map, same region, different zones |
| `inter_region` | 0.03 | both ends map, different regions |
| `internet_egress` | 0.06 | the source maps and the destination is a public address |
| `unknown` | 0.01 | everything else, including every flow when no zone rules exist |

The coefficients are in
[`carbon.go`](../internal/carbon/carbon.go) lines 49 to 55 and the class rules are in
[`cost.go`](../internal/cost/cost.go) lines 166 to 179. They are compiled in. No
setting changes them; only the grid figure is configurable
([`carbonapi.go`](../internal/control/carbonapi.go) line 46).

### Grid intensity

The grid intensity is the grams of CO2e your electricity carries per kWh.
The setting is `PROBECTL_CARBON_GRID_GCO2E`. Its default and its accepted
range are in [Configuration](configuration.md#carbon--power-observability).
Set your own figure. The engine also has a built-in fallback for a value of
zero or less, which a code comment calls roughly the world average
([`carbon.go`](../internal/carbon/carbon.go) lines 44 to 47). The repository ships no
table of grid figures, so look yours up from your utility or grid
operator. One figure applies to the whole deployment; there is no
per-region split.

### What "estimated, not measured" means

Every response carries a `methodology` block. Its `measured` field is
`false` in the code, set when the summary is built and not read from any
input ([`carbon.go`](../internal/carbon/carbon.go) lines 75 to 81 and 232 to 237).
`TestMethodologyHonesty` fails if it ever becomes true
([`carbon_test.go`](../internal/carbon/carbon_test.go) lines 78 to 91).

| Field | Meaning |
| --- | --- |
| `measured` | Always `false`. The numbers are calculated from coefficients. |
| `source` | The coefficient source text quoted above, served verbatim. |
| `grid_gco2e_per_kwh` | The grid figure the engine used. |
| `note` | A fixed sentence: a coefficient-based estimate of network transmission energy, not measured device power, suitable for relative attribution and trends, to be cited with its methodology in any ESG use. |

Use the numbers to compare services, teams and months. Do not present them
as an audited absolute footprint. The `measured` field is the place where
a future measured-power source could be told apart from the estimate. No
code today reads device power, so the flag is `false` and stays `false`
([`carbon.go`](../internal/carbon/carbon.go) line 77).

## How it works

1. **Read flows.** The control plane starts one consumer on the
   [message bus](glossary.md#message-bus) flow topic when the engine is
   enabled ([`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go)
   lines 879 to 887). Each replica uses its own consumer group, so every
   replica holds the full totals
   ([`carbonapi.go`](../internal/control/carbonapi.go) lines 137 to 138;
   [`TestCostAndCarbonLanesArePerReplicaViewGroups`](../internal/control/costapi_test.go)).
2. **Verify the tenant.** Before any byte counts, the consumer checks every
   record's tenant and agent identity against the registry and the lane.
   If the check fails it drops the whole batch and counts it
   ([`carbonapi.go`](../internal/control/carbonapi.go) lines 147 to 164;
   [`TestCarbonRejectsMultiTenantForgedBatch`](../internal/control/carbon_tenant_verify_test.go)).
   A record with no tenant is dropped
   ([`carbonapi.go`](../internal/control/carbonapi.go) lines 171 to 173).
3. **Correct for sampling.** The consumer uses the sampling-corrected byte
   count when the collector set one, and the raw count otherwise, so a
   sampled exporter does not under-report
   ([`flowscaled.go`](../internal/control/flowscaled.go) lines 19 to 24).
4. **Observe.** The engine ignores a flow with an empty tenant, source,
   destination or a byte count of zero. It classifies the flow, applies the
   two multiplications, and adds the result to the tenant's class, service,
   team and hour buckets. The service and team come from the source
   address; an address with no owner rule goes to `(unattributed)`
   ([`carbon.go`](../internal/carbon/carbon.go) lines 148 to 191).
5. **Summarize.** A request for the summary copies the tenant's totals,
   sorts the trend by hour and attaches the methodology block
   ([`carbon.go`](../internal/carbon/carbon.go) lines 221 to 255).

The state is in memory, per tenant, behind a lock
([`carbon.go`](../internal/carbon/carbon.go) lines 104 to 117). Two limits keep it
bounded. Each service and team map holds at most 1024 keys. After 1023
distinct keys, new names go to a reserved `(other)` bucket, so overflow stays
inside the cap; `(unattributed)` counts toward the 1024.
The trend caps distinct hour buckets at 168 (7 x 24) and drops the oldest.
It does not cap the time span, so sparse data can cover more than 7 days. A
flow older than every kept bucket is counted in the class, service and team
totals but not in the trend, because its new bucket is the oldest and is
removed at once
([`carbon.go`](../internal/carbon/carbon.go) lines 98 to 102, 178 to 188 and 193 to 207;
[`TestBoundsAttributionKeys`](../internal/carbon/carbon_test.go)).

### Worked example: ten decimal gigabytes across zones

The unit tests build a small model and check the arithmetic. This example
follows the first one,
[`TestObserveEstimatesByClassAndAttribution`](../internal/carbon/carbon_test.go).
The grid figure is 400. The zone rules map `10.1.0.0/16` to
`us-east-1a` and `10.2.0.0/16` to `us-east-1b`, both in `us-east-1`, and
`10.9.0.0/16` to `eu-west-1a`. The owner rule gives `10.1.0.0/16` to
service `checkout`, team `payments`. The test sends:

- 10 flows of 1 GB from `10.1.0.5` to `10.2.0.9`. They are `inter_az`:
  10 GB x 0.01 = 0.1 kWh, and 0.1 x 400 = 40 g, attributed to `checkout`
  and `payments`.
- 2 flows of 1 GB from `10.9.0.7` to `203.0.113.9`. They are
  `internet_egress`: 2 GB x 0.06 = 0.12 kWh, and 0.12 x 400 = 48 g,
  attributed to `(unattributed)`.

The totals are 88 g over 12 GB. Run the engine's unit tests:

```sh
go test ./internal/carbon -run 'TestObserveEstimatesByClassAndAttribution|TestMethodologyHonesty|TestTenantIsolationAndUnscopedDrops|TestZeroGridDefaultsAndCustomCoefficients|TestBoundsAttributionKeys' -v
```

```text
=== RUN   TestObserveEstimatesByClassAndAttribution
--- PASS: TestObserveEstimatesByClassAndAttribution (0.00s)
=== RUN   TestMethodologyHonesty
--- PASS: TestMethodologyHonesty (0.00s)
=== RUN   TestTenantIsolationAndUnscopedDrops
--- PASS: TestTenantIsolationAndUnscopedDrops (0.00s)
=== RUN   TestBoundsAttributionKeys
--- PASS: TestBoundsAttributionKeys (0.00s)
=== RUN   TestZeroGridDefaultsAndCustomCoefficients
--- PASS: TestZeroGridDefaultsAndCustomCoefficients (0.00s)
PASS
ok  	github.com/ctlplne/probectl/internal/carbon	0.334s
```

The control-plane side, from the flow batch to the endpoint, has four tests:

```sh
go test ./internal/control -run 'TestBuildCarbonGatingAndFailClosed|TestCarbonEndpointNotWired|TestCarbonConsumerAndEndpointIsolation|TestCarbonRejectsMultiTenantForgedBatch' -v
```

```text
=== RUN   TestCarbonRejectsMultiTenantForgedBatch
--- PASS: TestCarbonRejectsMultiTenantForgedBatch (0.00s)
=== RUN   TestBuildCarbonGatingAndFailClosed
--- PASS: TestBuildCarbonGatingAndFailClosed (0.00s)
=== RUN   TestCarbonEndpointNotWired
--- PASS: TestCarbonEndpointNotWired (0.00s)
=== RUN   TestCarbonConsumerAndEndpointIsolation
--- PASS: TestCarbonConsumerAndEndpointIsolation (0.00s)
PASS
ok  	github.com/ctlplne/probectl/internal/control	0.765s
```

## Serving

### API

`GET /v1/carbon` returns the calling tenant's estimate. It needs the
`metrics.read` permission ([`v1.go`](../internal/control/v1.go) line 173). The
tenant comes from the caller's identity, never from the request
([`carbonapi.go`](../internal/control/carbonapi.go) lines 65 to 69). The audit
policy records the read as a sensitive read
([`audit_policy.go`](../internal/control/audit_policy.go) line 501). The route is
described in the [OpenAPI document](../internal/control/openapi.json) as
`getCarbon`.

The response has two shapes ([`carbonapi.go`](../internal/control/carbonapi.go) lines 70 to 77):

- `{"carbon_running": false}` when the engine is not wired in, which
  happens when `PROBECTL_CARBON_ENABLED` is off
  ([`TestCarbonEndpointNotWired`](../internal/control/carbonapi_test.go)). It tells
  "not running" apart from "running with no data yet".
- `{"carbon_running": true, "summary": {...}}` otherwise.

The `summary` fields are these
([`carbon.go`](../internal/carbon/carbon.go) lines 61 to 96):

| Field | Content |
| --- | --- |
| `total_bytes`, `total_kwh`, `total_gco2e` | Sums across the traffic classes. |
| `by_class` | One entry per traffic class seen, each with `bytes`, `kwh` and `gco2e`. |
| `by_service`, `by_team` | The same three numbers per service and per team, with `(unattributed)` and `(other)` buckets. |
| `trend` | Hourly points, oldest first, each with `hour`, `kwh` and `gco2e`. |
| `methodology` | The block described above. |

### CLI

The command-line tool has one carbon operation, `summary`, which calls the
same route ([`surfaces.go`](../internal/cli/surfaces.go) lines 200 to 202).
Real output at this commit:

```sh
go run ./cmd/probectl carbon -h
```

```text
carbon: unknown subcommand "-h"
carbon — carbon and energy estimates

Subcommands:
  summary            GET /v1/carbon

Flags: --query k=v (repeatable), --body JSON, global --json
exit status 2
```

```sh
go run ./cmd/probectl carbon summary -h
```

```text
usage: GET /v1/carbon [--query k=v] [--body JSON | --body-file <0600-file|->]
```

### Web interface

The **Carbon / energy (estimate)** card sits at the bottom of the **Cost**
page ([`CostPage.tsx`](../web/src/routes/CostPage.tsx) lines 338 and 344 to 434).
It shows a badge labelled `estimate`, the total gCO2e and kWh, the volume
in GiB, the grid figure and the coefficient source, and the sentence
"coefficient-based estimate, not measured power". Below that, a table
lists carbon by team, largest first. If `carbon_running` is false, the
card says the engine is not wired and that the control plane started with
`PROBECTL_CARBON_ENABLED=false`. If the engine has seen no flow, the table
says that estimates appear once flow telemetry arrives.

## Configuration

Two settings control the engine. Their defaults, accepted values and
environment syntax are in
[Configuration](configuration.md#carbon--power-observability).

| Key | Effect |
| --- | --- |
| `PROBECTL_CARBON_ENABLED` | Turns the engine, its consumer and the data behind the card on or off ([`carbonapi.go`](../internal/control/carbonapi.go)). |
| `PROBECTL_CARBON_GRID_GCO2E` | Sets the grid figure used in the second multiplication ([`carbonapi.go`](../internal/control/carbonapi.go)). |

The engine also reads `PROBECTL_COST_ZONES` and `PROBECTL_COST_SERVICES`,
which the [FinOps](glossary.md#finops) page describes
([`carbonapi.go`](../internal/control/carbonapi.go)).
In `multi-tenant` and `regulated` profiles, setting either deployment-wide map
refuses startup, even with cost disabled. Leave them unset so overlapping
private CIDRs cannot carry one tenant's labels into another tenant's summary.

## Failure modes and limits

| Situation | What happens | Evidence |
| --- | --- | --- |
| The zone or owner setting is malformed | The control plane refuses to start; the code comment gives the reason: silently mis-attributed numbers are worse than none. | [`carbonapi.go`](../internal/control/carbonapi.go); [`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go) lines 280 to 283; `TestBuildCarbonGatingAndFailClosed` |
| A multi-tenant or regulated profile sets a deployment-wide zone or service map | The control plane refuses to start. The [CIDR](glossary.md#prefix) map has no tenant binding, so overlapping addresses could disclose a service/team label or skew a carbon class. | `TestBuildCarbonRejectsSharedAttributionMapsInMultiTenant`; [`carbonapi.go`](../internal/control/carbonapi.go) |
| No zone rules are set | Every flow is class `unknown` at 0.01 kWh per GB, so the numbers are a single mid-band guess, not a locality split. | [`cost.go`](../internal/cost/cost.go) line 178; [`carbon.go`](../internal/carbon/carbon.go) line 54 |
| A flow batch fails tenant verification | The batch is dropped and counted; no tenant's totals change. | [`carbonapi.go`](../internal/control/carbonapi.go) lines 147 to 164 |
| The control plane restarts | The totals live in memory, so the engine starts empty. With a unique per-process consumer group, a restarted process is a new group, and on [Kafka](glossary.md#kafka) a new group reads the topic from its start, so it rebuilds from whatever the broker still retains. Whether a deployment sets that unique group, and what [NATS](glossary.md#nats) does, is *(unverified: not traced)*. | [`carbon.go`](../internal/carbon/carbon.go) lines 104 to 117; [`viewgroup.go`](../internal/control/viewgroup.go) lines 20 to 60; [`kafka.go`](../internal/bus/kafka.go) lines 438 to 453 |
| The grid setting is out of range | The loader reports an error; see Configuration for the range. | [`config.go`](../internal/config/config.go) lines 1564 and 2809 to 2825 |

Not built, by design of the current code:

- **Measured device power.** No code reads watts from a device, and the
  engine does not invent them.
- **Per-region grid intensity.** The engine holds one grid figure.
