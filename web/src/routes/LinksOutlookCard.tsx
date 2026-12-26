// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useInterfaceOutlook, type InterfaceOutlook } from '../api/interfaceOutlook'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  EmptyState,
  ErrorState,
  LoadingState,
  Select,
  Table,
} from '../components'
import { formatDecimal, formatPercentValue } from '../i18n/number'
import { useI18n } from '../i18n/useI18n'
import { useTime } from '../time/useTime'

const DAY_MS = 86_400_000
const THRESHOLDS = [70, 80, 90, 100]

const urgent = (row: InterfaceOutlook) => row.state === 'reached' || row.state === 'filling'

/** Which links run out of room, and when: the first thing a capacity plan needs. */
export function LinksOutlookCard() {
  const { locale } = useI18n()
  const { timeZone } = useTime()
  const [threshold, setThreshold] = useState(80)
  const [all, setAll] = useState(false)
  const outlook = useInterfaceOutlook(threshold)
  const rows = outlook.data?.items ?? []
  const pressing = rows.filter(urgent)
  const shown = all || pressing.length === 0 ? rows : pressing
  const day = (at: string) =>
    new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeZone }).format(new Date(at))
  const inDays = (at: string) => {
    const days = Math.max(0, Math.round((Date.parse(at) - outlook.dataUpdatedAt) / DAY_MS))
    return new Intl.RelativeTimeFormat(locale, { numeric: 'auto' }).format(days, 'day')
  }
  const forgets =
    outlook.data?.kept_hours !== undefined && outlook.data.kept_hours < outlook.data.need_days * 24

  return (
    <Card>
      <CardHeader
        title="Links that fill up"
        description={`How busy each link is in its busiest hours, and when it is full at the pace of the last ${outlook.data?.history_days ?? 28} days. Busiest hours: what a link passes for only 5% of a day.`}
        actions={
          <Select
            label="Full means"
            value={String(threshold)}
            onChange={(event) => setThreshold(Number(event.target.value))}
            options={THRESHOLDS.map((value) => ({
              value: String(value),
              label: `${value}% of its speed`,
            }))}
          />
        }
      />
      <CardBody>
        {outlook.isPending ? (
          <LoadingState label="Reading the last weeks…" />
        ) : outlook.isError ? (
          <ErrorState description="The metrics store did not answer, so no link has a date right now." />
        ) : !outlook.data.metrics_running ? (
          <EmptyState
            title="This install keeps no metrics"
            description="A trend needs the use of each link over days. Connect a metrics store first."
          />
        ) : rows.length === 0 ? (
          <EmptyState
            title="No link has reported how busy it is"
            description="Links come from the devices you monitor. Their collector reads each one's speed and traffic."
            action={<Link to="/planes/device">Add a device</Link>}
          />
        ) : (
          <div className="flex flex-col gap-4">
            <p className="text-data text-muted-foreground">
              A device knows the speed of its port, and the line behind it is often slower. Say what
              a line lets through under <Link to="/cost">What your links cost</Link>.
            </p>
            {forgets ? (
              <p role="status" className="text-data text-status-warning">
                {`This install keeps its metrics in memory for ${formatDecimal(outlook.data.kept_hours ?? 0, locale, { maximumFractionDigits: 0 })} hours, and a date takes ${outlook.data.need_days} days. Keep them in Prometheus or VictoriaMetrics to see one.`}
              </p>
            ) : pressing.length === 0 ? (
              <p role="status" className="text-data">
                {rows.every((row) => row.state === 'young')
                  ? `Too early to say: a date takes ${outlook.data.need_days} days of readings.`
                  : 'No link is full, and none gets there within a year.'}
              </p>
            ) : null}
            <Table
              caption="Links that fill up"
              rows={shown}
              rowKey={(row) => [row.agent_id, row.device, row.if_index, row.if_name].join('|')}
              columns={[
                {
                  key: 'link',
                  header: 'Link',
                  render: (row) => (
                    <span className="whitespace-nowrap">
                      <strong>{row.if_name || `Interface ${row.if_index}`}</strong>
                      <span className="block text-caption text-muted-foreground">
                        {row.device_name || row.device}
                      </span>
                    </span>
                  ),
                },
                {
                  key: 'busy',
                  header: 'Busiest hours',
                  numeric: true,
                  render: (row) => <Use percent={row.busy_percent} threshold={threshold} />,
                },
                {
                  key: 'week',
                  header: 'Each week',
                  numeric: true,
                  render: (row) =>
                    row.state === 'young' ? (
                      <span className="text-muted-foreground">not known yet</span>
                    ) : row.percent_per_week === 0 ? (
                      <span className="text-muted-foreground">steady</span>
                    ) : (
                      <span dir="ltr" className="whitespace-nowrap">
                        {`${row.percent_per_week > 0 ? '+' : ''}${formatDecimal(row.percent_per_week, locale, { maximumFractionDigits: 1 })} points`}
                      </span>
                    ),
                },
                {
                  key: 'full',
                  header: 'Full',
                  render: (row) =>
                    row.state === 'reached' ? (
                      <Badge tone="danger">Now</Badge>
                    ) : row.reaches_at ? (
                      <span className="whitespace-nowrap">
                        <strong>{inDays(row.reaches_at)}</strong>
                        <span className="block text-caption text-muted-foreground">
                          <time dateTime={row.reaches_at}>{day(row.reaches_at)}</time>
                        </span>
                      </span>
                    ) : row.state === 'young' ? (
                      <span className="text-muted-foreground">
                        {`In ${inMoreDays(outlook.data.need_days - row.days)}, when there are enough readings`}
                      </span>
                    ) : (
                      <span className="text-muted-foreground">Not within a year</span>
                    ),
                },
              ]}
            />
            {pressing.length > 0 && pressing.length < rows.length ? (
              <Button size="sm" variant="ghost" onClick={() => setAll(!all)}>
                {all ? 'Show only the ones that fill up' : `Show all ${rows.length} links`}
              </Button>
            ) : null}
          </div>
        )}
      </CardBody>
    </Card>
  )
}

const inMoreDays = (days: number) => (days <= 1 ? 'a day' : `${Math.ceil(days)} days`)

/** How full, against the line that counts as full. */
function Use({ percent, threshold }: { percent: number; threshold: number }) {
  const { locale } = useI18n()
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap">
      <span
        aria-hidden="true"
        className="relative h-1.5 w-20 overflow-hidden rounded-pill bg-muted"
      >
        <span
          className={`block h-full rounded-pill ${percent >= threshold ? 'bg-destructive' : 'bg-status-info'}`}
          style={{ width: `${Math.min(100, Math.max(0, percent))}%` }}
        />
        <span
          className="absolute inset-y-0 w-px bg-foreground"
          style={{ left: `${Math.min(99, threshold)}%` }}
        />
      </span>
      <span dir="ltr">{formatPercentValue(percent, locale)}</span>
    </span>
  )
}
