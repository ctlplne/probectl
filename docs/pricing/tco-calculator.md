# Offline self-hosted TCO calculator

> - **Kind:** How-to
> - **What it is:** A command, `probectl-tco`, that reads a local JSON worksheet and prints a total-cost-of-ownership (TCO) report for running probectl yourself at 10, 100 and 1,000 [tenants](../glossary.md#tenant).
> - **Why it exists:** A buyer asks "if I run this myself, what must I pay for, and which numbers are still guesses?" The calculator answers with a formula and a named source for every number, and it prints `UNKNOWN` where no one has supplied a number.
> - **Use it when:** You are budgeting a self-hosted deployment, you want to replace the example rates with your own, or you need to know why a commercial plan's total is `UNKNOWN`.
> - **Read before:** [Operating cost model](../operating-cost.md), the by-hand formulas for each cost line, and [Capacity model](../capacity.md), the sizing tiers behind the volumes.
> - **Read after:** [Plans and metering](../pricing.md), for what each plan contains, and [Scale gate](../scale-gate.md), for which capacity rows have a recorded run.

## How it works

The calculator is a pure function. It reads one JSON file, checks every cell,
evaluates a fixed list of formulas for each scenario and sensitivity case, and
prints the result. It has no network client, reads no probectl telemetry and
needs no license file. The command's source imports no network package, and
`TestCalculatorHasNoDirectNetworkDependency` fails the test if the calculator
package ever does ([`ee/pricing`](../../ee/pricing/no_network_test.go)).

Steps inside the command ([`main.go`](../../ee/cmd/probectl-tco/main.go),
[`model.go`](../../ee/pricing/model.go)):

1. **Read.** It opens the `-input` file and reads at most 4 MiB.
2. **Decode.** It refuses any JSON field the schema does not name.
3. **Validate.** It checks every input cell (rules below).
4. **Calculate.** For each scenario and each sensitivity case it evaluates the
   formulas in the order of the [formula map](#formula-map).
5. **Print.** It writes JSON or a Markdown summary to standard output.

An input that is `null` never becomes zero. Any formula that reads a null input
gets `value: null` and lists the null input in `unknown_inputs`. A result that
is not a finite number also becomes unknown, with `non_finite_result`.

The command lives under `ee/` and carries the commercial source header. It still
needs no license file, because it never reads one.

## Run it

From the repository root:

```bash
go run ./ee/cmd/probectl-tco \
  -input docs/pricing/tco-inputs-2026-08-09.json \
  -format markdown
```

| Flag | Meaning | Default |
| --- | --- | --- |
| `-input` | Path to a `probectl-tco-input/v1` JSON file. Required. | none |
| `-format` | `json` or `markdown`. Any other value is an error. | `json` |

A missing `-input`, an unreadable file, a validation failure or an unsupported
format prints `probectl-tco: <reason>` to standard error and exits with status 2
(`go run` reports status 1 for its own wrapper). At this commit, a run without
`-input` printed `probectl-tco: -input is required`, and `-format csv` printed
`probectl-tco: unsupported -format "csv"`.

**What you should see.** The Markdown run prints a header and a 27-row table
(three scenarios, three sensitivity cases, three plans). At this commit the
output is byte-for-byte identical to the committed record
[`tco-output-2026-08-09.md`](tco-output-2026-08-09.md). A test,
`TestCommittedSummaryMatchesCalculator`, keeps the two equal. The commercial
rows of the 10-tenant baseline case read:

```text
# probectl offline TCO report

Input revision: `2026-09-20-no-published-price-2` · currency: `USD` · offline: `true`

| Scenario | Sensitivity | Plan | License / month | TCO / month | Per tenant / month | Cap |
|---|---|---|---:|---:|---:|---|
| 10-tenants | baseline | Enterprise | UNKNOWN | UNKNOWN | UNKNOWN | within_cap |
| 10-tenants | baseline | MSP | UNKNOWN | UNKNOWN | UNKNOWN | within_cap |
```

The record keeps every other row and its dollar figures. Those figures come
from the example rates in the input file and are planning hypotheses, so this
page does not repeat them.

## The input file

The committed input is [`tco-inputs-2026-08-09.json`](tco-inputs-2026-08-09.json).
Its file name keeps the date of the first worksheet. Its `revision` field,
`2026-09-20-no-published-price-2`, marks the second revision, which removed the
license fees. The output file is a frozen dated record
(`docs-manifest.json` lists it). The input file is not on that list, but the
committed summary must match its output, so treat it as a dated record and do
not edit it to change a result.

| Section | What it holds |
| --- | --- |
| `prices` | Seven rates you supply: virtual CPU (vCPU) per month, gibibyte (GiB) of random-access memory (RAM) per month, hot storage per terabyte (TB) per month, backup per TB-month, operator hour, support hour and migration hour. |
| `packages` | One entry each for Core, Enterprise and [MSP](../glossary.md#msp): a `pricing_model`, two license-fee inputs (`base_annual_usd`, `per_peak_agent_monthly_usd`), a `tenant_cap`, and feature lists. |
| `sensitivities` | The `lean`, `baseline` and `high` multipliers. |
| `scenarios` | The `10-tenants`, `100-tenants` and `1000-tenants` volumes and sizes: 21 inputs each. |

Every input cell has a `value`, a `unit` and a `provenance`. The validator
refuses a worksheet when any of these holds
([`model.go`](../../ee/pricing/model.go), `Validate` and `validateInput`):

- the schema is not `probectl-tco-input/v1`, the `revision` is empty, the
  currency is not `USD`, or the packages, scenarios or sensitivities list is
  empty;
- a cell has no unit or provenance;
- a value is negative, not finite, or has provenance `unknown`;
- a value is `null` but its provenance is not `unknown`;
- a known value other than a derived one lacks `as_of` or `source`;
- a package or scenario name is empty or repeated, a package `pricing_model` is
  not `free`, `flat`, `consumption` or `undecided`, or a `tenant_cap` is not
  positive;
- a sensitivity name is empty or a sensitivity multiplier is not positive.

The provenance labels in the committed file are `planning_hypothesis`,
`engineering_assumption`, `scenario`, `product_contract` and `unknown`. The
calculator adds `derived` to values it computes. Replace every
`planning_hypothesis` rate with your own before you use a total.

## License-fee inputs are unknown on purpose

No price list or pricing model is published ([Plans and metering](../pricing.md)).
Revision 2 of the worksheet therefore records every commercial license-fee
input as `null` with provenance `unknown`. The Enterprise and MSP totals render
as `UNKNOWN`, and only Core produces a complete total. For every plan the
calculator also computes infrastructure, operator labor, support and migration.

| Plan | Planning input | Why |
| --- | --- | --- |
| Core | license: 0 | Production use is allowed at no charge under the [Additional Use Grant](../../LICENSE), which has four conditions: no hosted or managed service for third parties (operating on a customer's own deployment as its service provider is allowed), no embedding in a competing product, no circumventing the license key, and keeping the probectl name, logos, and “Powered by probectl” attribution. |
| Enterprise | license: unknown; planning `tenant_cap` 100 | Rates are set per agreement; nothing is published. |
| MSP | license: unknown; planning `tenant_cap` 1000 | Rates are set per agreement; nothing is published. |

The worksheet's `tenant_cap` is a planning input. It is not the license file's
`tenant_band`, which caps tenant creation in the [provider plane](../glossary.md#provider-plane) and never drops
telemetry ([Editions and licensing](../editions.md#the-license-file)). The
calculator reports `cap_status` as `unlimited` (no cap), `within_cap`,
`exceeds_cap` or `unknown`. In the committed run, only Enterprise at 1000
tenants reports `exceeds_cap`.

The MSP plan can resell with customer branding and fixed **Powered by probectl**
attribution. MSP usage counters stay local. The six meters leave only through an
operator-run export, and an optional [PSA](../glossary.md#psa) billing sync writes agent and device
counts to the MSP's own PSA ([PSA billing sync](../metering.md#psa-billing-sync);
[Plans and metering](../pricing.md#metering-units)). Rates,
discounts, support commitments, reseller language and commercial license terms
are set per agreement.

## Formula map

For each scenario and sensitivity case the calculator evaluates these lines in
order ([`calculateScenario`](../../ee/pricing/model.go)):

```text
agents = tenants * sites_per_tenant * agents_per_site
tests = agents * tests_per_agent
sampled_raw_ingest = agents * raw_ingest_gb_per_agent_day * sampling_fraction * sampling_multiplier
logical_retained = sampled_raw_ingest * retention_days * retention_multiplier / compression_ratio / 1000
hot_retained = logical_retained * hot_replication * replication_multiplier
backup_retained = logical_retained * backup_replication
query_vcpu = query_rps * query_load_multiplier * cpu_seconds_per_query / target_cpu_utilization
compute = (base_vcpu + query_vcpu) * vcpu_month + ram_gib * ram_gib_month
hot_storage = hot_retained * hot_storage_tb_month
backup_storage = backup_retained * backup_tb_month
operator_labor = (operator_hours_base_month + tenants * operator_minutes_tenant_month / 60) * operator_hour
measured_operator_labor = measured_operator_hours_month * operator_hour
support_labor = tenants * support_hours_tenant_month * support_hour
migration_amortized = migration_hours * migration_hour / migration_amortization_months
infrastructure = compute + hot_storage + backup_storage
self_hosted_tco_before_license = infrastructure + operator_labor + support_labor + migration_amortized
infrastructure_per_logical_retained_tb = infrastructure / logical_retained
monthly_license = base_annual_usd / 12 + agents * per_peak_agent_monthly_usd
monthly_tco = self_hosted_tco_before_license + monthly_license
effective_tenant_month = monthly_tco / tenants
```

The last three lines run once per plan. The other lines run once per scenario
and sensitivity case.

"Retained TB" means one logical compressed copy, in decimal terabytes.
`hot_retained` accounts for replication separately, so a two-copy cluster never
claims one-copy storage cost. [Operating cost model](../operating-cost.md) gives
the by-hand version of the compute, storage and query lines. Its formulas are
close to these but not identical, so the two will not match to the dollar.

### Running example: the 10-tenant baseline

Take the `10-tenants` scenario at `baseline`. This excerpt of the input file sets 1 site per
tenant, 5 agents per site, 4 tests per agent, 0.5 GB per agent-day, 30 days of
retention, a compression ratio of 3, hot replication of 2 and backup
replication of 1. These lines come from the JSON output of the real run:

| Line | Formula applied | Value |
| --- | --- | --- |
| `agents` | 10 × 1 × 5 | 50 count |
| `tests` | 50 × 4 | 200 count |
| `sampled_raw_ingest` | 50 × 0.5 × 1 × 1 | 25 GB/day |
| `logical_retained` | 25 × 30 × 1 / 3 / 1000 | 0.25 TB |
| `hot_retained` | 0.25 × 2 × 1 | 0.5 TB |
| `backup_retained` | 0.25 × 1 | 0.25 TB |
| `measured_operator_labor` | `measured_operator_hours_month` is null | `null` |

For the Enterprise plan, `monthly_license` has the formula
`base_annual_usd / 12 + agents * per_peak_agent_monthly_usd`. Its value is
`null`, and its `unknown_inputs` are `base_annual_usd` and
`per_peak_agent_monthly_usd`. Every line that adds `monthly_license` (the
plan's `monthly_tco` and `effective_tenant_month`) is therefore `null` too.

To read the full trace for any line, run the same command with `-format json`.
Each line carries its formula, its inputs with unit and provenance, and
`unknown_inputs`.

## Sensitivity and honest unknowns

The calculator evaluates each scenario three ways. The multipliers come from the
`sensitivities` section of the input file:

| Case | Retention | Sampling | Hot replication | Query load |
| --- | ---: | ---: | ---: | ---: |
| Lean | 0.5× | 0.25× | 0.5× | 0.5× |
| Baseline | 1× | 1× | 1× | 1× |
| High | 3× | 1× | 1.5× | 2× |

The input file leaves `measured_operator_hours_month` as `null` in every
scenario. The calculator therefore shows `measured_operator_labor` as `null`,
and the planning total uses the separately labeled `operator_labor` hypothesis.
Replace the hypothesis with your own measured hours.

The ingest volume and the compression ratio carry provenance
`engineering_assumption`: no recorded L, XL or XXL run backs them yet. The
[Scale gate](../scale-gate.md#receipts) lists which rows have a run.

Do not buy a cheaper number by weakening tenant isolation, [TLS](../glossary.md#tls) (Transport Layer Security), audit, backup or
redaction. Those are product boundaries, and the sensitivity cases do not touch
them.
