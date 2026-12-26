// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import styles from './cost.module.css'
import { Page } from './RoutePage'
import { CostBillCard } from './CostBillCard'
import { CostLinksCard } from './CostLinksCard'
import { CostMapsCard } from './CostMapsCard'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ChartShell,
  EmptyState,
  ErrorState,
  LoadingState,
  Select,
  Table,
  type Column,
} from '../components'
// Direct import (not the components barrel): uplot must ride only in lazy
// route chunks so the app-shell entry stays inside its bundle budget.
import { TimeSeries } from '../components/TimeSeries'
import {
  costText,
  gib,
  pricedBytes,
  usd,
  usdPerGiB,
  useCostSummary,
  wholeCost,
  type BudgetStatus,
  type ChattyPair,
  type CostAgg,
} from '../api/cost'
import { useCarbon, type CarbonAgg } from '../api/carbon'
import { useI18n } from '../i18n/useI18n'
import { formatDecimal, formatUnit } from '../i18n/number'
import { useAuth } from '../auth/useAuth'
import { DateTime } from '../time/DateTime'

type CostWindow = 'accumulation' | '1h' | '24h' | '168h'

const COST_WINDOWS: { value: CostWindow; label: string }[] = [
  { value: 'accumulation', label: 'All that was counted' },
  { value: '1h', label: 'Last hour' },
  { value: '24h', label: 'Last 24 hours' },
  { value: '168h', label: 'Last 7 days' },
]

/** CostPage (S44): the native FinOps surface — spend by team/service
 * (showback), chatty cross-AZ conversations, budget status, and an hourly
 * trend. The first-party Dashboards and Explorer routes provide cross-plane
 * drilldown without an external dashboard runtime. S48 folds the carbon/ESG
 * estimate in below — same traffic, same owners, grams instead of dollars. */
export function CostPage() {
  const { locale, t } = useI18n()
  const { tenant } = useAuth()
  const navigate = useNavigate()
  const { data, isPending, isError } = useCostSummary()
  const [window, setWindow] = useState<CostWindow>('accumulation')
  const s = data?.summary
  const fmtGiB = (bytes: number) => gib(bytes, locale)
  const fmtUSD = (value: number) => usd(value, locale)

  const windowHours = window === 'accumulation' ? null : Number.parseInt(window, 10)
  const trendInWindow =
    windowHours == null
      ? (s?.trend ?? [])
      : (s?.trend ?? []).filter(
          (point) => Date.parse(point.hour) >= Date.now() - windowHours * 60 * 60 * 1000,
        )
  const nothing: CostAgg = { bytes: 0, usd: 0, unpriced_bytes: 0 }
  const whole = s ? wholeCost(s) : nothing
  const displayed =
    windowHours == null
      ? whole
      : trendInWindow.reduce(
          (sum, point) => ({
            bytes: sum.bytes + point.bytes,
            usd: sum.usd + point.usd,
            unpriced_bytes: (sum.unpriced_bytes ?? 0) + (point.unpriced_bytes ?? 0),
          }),
          nothing,
        )
  const inDollars = Boolean(s?.priced) && (whole.bytes === 0 || pricedBytes(whole) > 0)
  const dollars = (sum: CostAgg) => (s?.priced ? costText(sum, locale) : 'no price')

  const owners: Array<{ name: string; agg: CostAgg }> = Object.entries(s?.by_team ?? {})
    .map(([name, agg]) => ({ name, agg }))
    .sort((a, b) => b.agg.usd - a.agg.usd || b.agg.bytes - a.agg.bytes)

  // DPR-183: a team with MORE egress can cost LESS, because the engine prices
  // each flow by its zone — intra-AZ traffic is nearly free next to
  // cross-region egress. The table showed only GiB and dollars, so the honest
  // answer looked like an arithmetic error (43.9 GiB at $2.44 above 65.5 GiB at
  // $0.44). The effective rate is what makes it a fact rather than a puzzle.
  const teamColumns: Column<(typeof owners)[number]>[] = [
    { key: 'team', header: 'Team', render: (r) => <strong>{r.name}</strong> },
    { key: 'gib', header: 'Traffic (GiB)', render: (r) => fmtGiB(r.agg.bytes) },
    {
      key: 'usd',
      header: 'Cost',
      render: (r) => dollars(r.agg),
    },
    {
      key: 'rate',
      header: 'Cost per GiB',
      render: (r) => {
        const gibs = s?.priced ? pricedBytes(r.agg) / 1024 ** 3 : 0
        if (gibs <= 0) return '—'
        return `${usdPerGiB(r.agg.usd / gibs, locale)}`
      },
    },
  ]

  const pairColumns: Column<ChattyPair>[] = [
    { key: 'svc', header: 'Service', render: (p) => p.service },
    {
      key: 'pair',
      header: 'Zones',
      render: (p) => (
        <code>
          {p.src_zone} → {p.dst_zone}
        </code>
      ),
    },
    { key: 'class', header: 'Class', render: (p) => p.class },
    { key: 'gib', header: 'GiB', render: (p) => fmtGiB(p.bytes) },
    { key: 'usd', header: 'Cost', render: (p) => (s?.priced ? fmtUSD(p.usd) : '—') },
    {
      key: 'chatty',
      header: 'Chatty',
      render: (p) =>
        p.chatty ? <Badge tone="warning">chatty</Badge> : <Badge tone="neutral">ok</Badge>,
    },
  ]

  const budgetColumns: Column<BudgetStatus>[] = [
    {
      key: 'target',
      header: 'Budget',
      render: (b) => (
        <span>
          <strong>{b.name}</strong> <span className={styles.kind}>({b.kind})</span>
        </span>
      ),
    },
    { key: 'cap', header: 'Monthly', render: (b) => fmtUSD(b.monthly_usd) },
    { key: 'spent', header: 'Spent', render: (b) => fmtUSD(b.spent_usd) },
    {
      key: 'state',
      header: 'Status',
      render: (b) =>
        b.exceeded ? <Badge tone="danger">exceeded</Badge> : <Badge tone="success">within</Badge>,
    },
  ]

  return (
    <Page title="Cost" subtitle={t('cost.page')}>
      <Card>
        <CardHeader title="What your traffic costs" description={t('cost.egress.description')} />
        <CardBody>
          {isPending ? (
            <LoadingState label="Loading cost summary…" />
          ) : isError ? (
            <ErrorState description="Could not load the cost summary." />
          ) : !data?.cost_running || !s ? (
            <EmptyState
              icon="cost"
              title="Cost engine not wired"
              description="The control plane started without the cost engine."
              action={
                <Button variant="secondary" onClick={() => void navigate('/planes/flow')}>
                  {t('cost.unwired.action')}
                </Button>
              }
            />
          ) : (
            <>
              <div className={styles.filters} aria-label="Cost view controls">
                <Select
                  label="Over"
                  value={window}
                  options={COST_WINDOWS}
                  onChange={(event) => setWindow(event.target.value as CostWindow)}
                />
                <Button
                  variant="secondary"
                  onClick={() => void navigate('/explore?template=cross-az-cost')}
                >
                  Combine more fields in Explorer
                </Button>
              </div>
              {!s.priced ? (
                <div className={styles.notice} role="note" aria-label="volume-only mode">
                  No prices are loaded, so this shows traffic without dollars.
                </div>
              ) : !s.zones_mapped ? (
                <div className={styles.notice} role="note" aria-label="zones unmapped">
                  This is about traffic that a cloud charges for. No address range belongs to a zone
                  of a cloud yet, so none of your traffic has a price. Name your zones in Cost maps
                  below. What your own lines cost stands under What your links cost.
                </div>
              ) : null}
              <dl className={styles.totals}>
                <div>
                  <dt>Traffic</dt>
                  <dd>{fmtGiB(displayed.bytes)} GiB</dd>
                </div>
                <div>
                  <dt>Cost</dt>
                  <dd>{dollars(displayed)}</dd>
                </div>
              </dl>
              {inDollars &&
              pricedBytes(displayed) > 0 &&
              pricedBytes(displayed) < displayed.bytes ? (
                <p className={styles.kind}>
                  That is for {fmtGiB(pricedBytes(displayed))} GiB. The other{' '}
                  {fmtGiB(displayed.unpriced_bytes ?? 0)} GiB have no price, because one end is in
                  no zone that you named.
                </p>
              ) : null}
              {inDollars ? (
                <p className={styles.kind}>
                  Prices: {s.pricing_source}, as of {s.pricing_as_of}.
                </p>
              ) : null}
              <p className="mt-4 mb-2">
                <strong>By team</strong>, since <DateTime value={s.data_since} />
              </p>
              <Table
                caption="Spend by team (showback)"
                columns={teamColumns}
                rows={owners}
                rowKey={(r) => r.name}
                empty={
                  <EmptyState
                    icon="cost"
                    title="No attributed traffic yet"
                    description="Spend appears here once flows arrive. Name the owner of an address range in Cost maps below to see it by team."
                  />
                }
              />
              <details className="mt-4 text-caption text-muted-foreground">
                <summary>How this is counted</summary>
                <ul className="list-disc ps-5">
                  <li>
                    All traffic that was reported for {tenant.name}, by the team and the service
                    that own the addresses. Projects are not told apart here.
                  </li>
                  <li>
                    A restart rebuilds this month from the stored flows. Hours can be looked at for
                    7 days.
                  </li>
                  <li>
                    The table by team is about all that was counted. Budgets are about the month.
                  </li>
                </ul>
              </details>
            </>
          )}
        </CardBody>
      </Card>

      <CostLinksCard />
      {data?.cost_running ? <CostMapsCard /> : null}
      {data?.cost_running && s && s.trend.length >= 2 && (
        <Card>
          <CardHeader
            title={inDollars ? 'Cost by the hour' : 'Traffic by the hour'}
            description="The same traffic, hour by hour."
          />
          <CardBody>
            <ChartShell
              title={inDollars ? 'Cost per hour' : 'Traffic per hour'}
              height={220}
              legend={
                <span>
                  {fmtGiB(s.total_bytes)} GiB total · {dollars(whole)}
                </span>
              }
            >
              <TimeSeries
                label={inDollars ? 'Hourly egress cost trend' : 'Hourly traffic trend'}
                timestamps={s.trend.map((point) => point.hour)}
                series={[
                  {
                    label: inDollars ? 'USD per hour' : 'GiB per hour',
                    values: s.trend.map((point) => (inDollars ? point.usd : point.bytes / 2 ** 30)),
                  },
                ]}
                formatValue={(value) =>
                  inDollars ? fmtUSD(value) : `${formatDecimal(value, locale)} GiB`
                }
              />
            </ChartShell>
          </CardBody>
        </Card>
      )}

      {data?.cost_running && s && (
        <>
          <Card>
            <CardHeader
              title="Services that talk across zones"
              description="Traffic between zones and regions costs money. The busiest pairs could move closer together."
            />
            <CardBody>
              <Table
                caption="Chatty zone pairs"
                columns={pairColumns}
                rows={s.chatty_pairs}
                rowKey={(p) => `${p.service}|${p.src_zone}|${p.dst_zone}`}
                empty={
                  <EmptyState
                    icon="cost"
                    title="No paid cross-zone traffic observed"
                    description="Same-zone traffic is free; nothing chatty yet."
                  />
                }
              />
            </CardBody>
          </Card>

          <Card>
            <CardHeader
              title="Budgets"
              description="What a team or a service may spend in a month. Going over it opens an incident."
            />
            <CardBody>
              <Table
                caption="Budget status"
                columns={budgetColumns}
                rows={s.budgets}
                rowKey={(b) => `${b.kind}:${b.name}`}
                empty={
                  <EmptyState
                    icon="cost"
                    title="No budgets configured"
                    description="Set them in Cost maps above, for example team:payments=500."
                  />
                }
              />
            </CardBody>
          </Card>
        </>
      )}

      {data?.cost_running ? <CostBillCard /> : null}
      <CarbonCard />
    </Page>
  )
}

/** CarbonCard (S48): the ESG estimate folded into the FinOps page — same
 *  attribution as the dollars above, with the methodology stated plainly. */
function CarbonCard() {
  const { locale } = useI18n()
  const carbon = useCarbon()
  const s = carbon.data?.summary
  const fmtGiB = (bytes: number) => gib(bytes, locale)

  const rows: Array<{ name: string; agg: CarbonAgg }> = Object.entries(s?.by_team ?? {})
    .map(([name, agg]) => ({ name, agg }))
    .sort((x, y) => y.agg.gco2e - x.agg.gco2e)

  const columns: Column<{ name: string; agg: CarbonAgg }>[] = [
    { key: 'team', header: 'Team', render: (r) => r.name },
    { key: 'gb', header: 'Volume (GiB)', numeric: true, render: (r) => fmtGiB(r.agg.bytes) },
    {
      key: 'kwh',
      header: 'Energy (kWh, est.)',
      numeric: true,
      render: (r) =>
        formatDecimal(r.agg.kwh, locale, {
          minimumFractionDigits: 3,
          maximumFractionDigits: 3,
        }),
    },
    {
      key: 'g',
      header: 'Carbon (gCO2e, est.)',
      numeric: true,
      render: (r) =>
        formatDecimal(r.agg.gco2e, locale, {
          minimumFractionDigits: 1,
          maximumFractionDigits: 1,
        }),
    },
  ]

  return (
    <Card>
      <CardHeader
        title="Carbon / energy (estimate)"
        description="The ESG view of the same traffic: volume × transmission-energy coefficients × your grid intensity."
      />
      <CardBody>
        {carbon.isPending ? (
          <LoadingState label="Loading carbon estimate…" />
        ) : carbon.isError ? (
          <ErrorState description="Could not load the carbon estimate." />
        ) : !carbon.data?.carbon_running ? (
          <EmptyState
            icon="cost"
            title="Carbon engine not wired"
            description="The control plane started with PROBECTL_CARBON_ENABLED=false."
          />
        ) : (
          <>
            <p role="note" aria-label="carbon methodology" className={styles.notice}>
              <Badge tone="info">estimate</Badge>{' '}
              {formatUnit(s?.total_gco2e ?? 0, 'gCO2e', locale, {
                minimumFractionDigits: 1,
                maximumFractionDigits: 1,
              })}{' '}
              ·{' '}
              {formatUnit(s?.total_kwh ?? 0, 'kWh', locale, {
                minimumFractionDigits: 3,
                maximumFractionDigits: 3,
              })}{' '}
              over {fmtGiB(s?.total_bytes ?? 0)} GiB
              {s?.data_since ? (
                <>
                  , all that was counted since <DateTime value={s.data_since} />
                </>
              ) : null}{' '}
              — coefficient-based estimate, not measured power · grid{' '}
              {formatUnit(s?.methodology.grid_gco2e_per_kwh ?? 0, 'gCO2e/kWh', locale, {
                maximumFractionDigits: 1,
              })}{' '}
              · {s?.methodology.source}
            </p>
            <Table
              caption="Carbon by team"
              columns={columns}
              rows={rows}
              rowKey={(r) => r.name}
              empty={
                <EmptyState
                  icon="cost"
                  title="No traffic observed yet"
                  description="Estimates appear once flow telemetry arrives."
                />
              }
            />
          </>
        )}
      </CardBody>
    </Card>
  )
}
