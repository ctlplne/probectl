// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMemo, useState, type ReactNode } from 'react'
import { alignSeries, type CustomDashboardWindow } from '../api/customDashboards'
import { useMonitoredDevices, useStreamDevice } from '../api/deviceDiscovery'
import { useInterfaceHistory } from '../api/interfaceHistory'
import { useDeviceMetrics } from '../api/planes'
import { useAuth } from '../auth/useAuth'
import { useI18n } from '../i18n/useI18n'
import {
  formatDuration,
  formatInteger,
  formatPercentValue,
  formatScaledBitRate,
  formatScaledBytes,
} from '../i18n/number'
import { cn } from '../lib/cn'
import { DateTime } from '../time/DateTime'
import { relativeAge } from '../time/relative'
import { useTime } from '../time/useTime'
import { Badge, type BadgeTone } from './Badge'
import { Button } from './Button'
import { Card, CardBody, CardHeader } from './Card'
import { DetailDrawer } from './DetailDrawer'
import { DeviceStreamingDialog } from './DeviceStreamingDialog'
import {
  current,
  deviceReadings,
  deviceState,
  interfaceRate,
  sortInterfaces,
  type DeviceRow,
  type DeviceState,
  type InterfaceOrder,
  type InterfaceRow,
} from './deviceReadings'
import { Field } from './Input'
import { RowActionsMenu } from './RowActionsMenu'
import { Select } from './Select'
import { EmptyState, ErrorState, LoadingState } from './States'
import { Table, type Column } from './Table'
import { TimeSeries } from './TimeSeries'
import { useToast } from './Toast'

// The two questions a network operator opens this page with: is everything up,
// and which interface is busy or taking errors. Everything else a device reports
// is below, in DeviceMetricsCard.

const STATE_TONE: Record<DeviceState, BadgeTone> = {
  up: 'success',
  down: 'danger',
  quiet: 'warning',
}

const ALL_READINGS = Number.MAX_SAFE_INTEGER

/** A share of a whole: the number says it, and a bar makes a column of them scan. */
function Share({ percent, children }: { percent: number; children?: ReactNode }) {
  const { locale } = useI18n()
  const fill =
    percent >= 90 ? 'bg-destructive' : percent >= 75 ? 'bg-status-warning' : 'bg-status-info'
  return (
    <span className="inline-flex flex-col items-end gap-1 whitespace-nowrap">
      <span className="inline-flex items-center gap-2">
        <span aria-hidden="true" className="h-1.5 w-20 overflow-hidden rounded-pill bg-muted">
          <span
            className={cn('block h-full rounded-pill', fill)}
            style={{ width: `${Math.min(100, Math.max(0, percent))}%` }}
          />
        </span>
        <span dir="ltr">{formatPercentValue(percent, locale)}</span>
      </span>
      {children ? <span className="text-caption text-muted-foreground">{children}</span> : null}
    </span>
  )
}

/** A device that streams sends something every 30 seconds. */
const STREAM_QUIET_MS = 150_000

function DeviceName({ row }: { row: DeviceRow }) {
  const { t } = useI18n()
  // A host name such as lab-edge-1 must not break at its hyphens in a wide table.
  return (
    <span className="whitespace-nowrap">
      <strong>{row.deviceName || row.device}</strong>
      <div className="text-caption text-muted-foreground">
        {row.deviceName ? `${row.device} · ` : ''}
        {row.source === 'gnmi' ? t('device.source.gnmi') : (row.source || 'snmp').toUpperCase()}
      </div>
    </span>
  )
}

/** The link speed as people say it: 10 Gbps, not 10,000 Mbps. */
const linkSpeed = (row: InterfaceRow, locale: string) =>
  row.values.if_speed_mbps === undefined
    ? undefined
    : formatScaledBitRate(row.values.if_speed_mbps * 1_000_000, locale)

const OneLine = ({ children }: { children: ReactNode }) => (
  <span className="whitespace-nowrap">{children}</span>
)

export function DevicesCard() {
  const { locale, t } = useI18n()
  const metrics = useDeviceMetrics(ALL_READINGS)
  const { devices, interfaces } = useMemo(
    () => deviceReadings(metrics.data?.items ?? []),
    [metrics.data?.items],
  )
  const { permissions } = useAuth()
  const canStream = permissions.includes('agent.write')
  // api-error-covered: monitored — the streaming switch stays away, the readings do not
  const monitored = useMonitoredDevices(permissions.includes('agent.read'))
  const added = new Map(
    (monitored.data ?? []).map((one) => [`${one.collector_id}|${one.address}`, one]),
  )
  const stream = useStreamDevice()
  const { push } = useToast()
  const time = useTime()
  const [streaming, setStreaming] = useState<DeviceRow>()
  const now = metrics.dataUpdatedAt
  const states = devices.map((row) => deviceState(row, now))
  const bounded =
    metrics.data !== undefined &&
    metrics.data.effective_limit > 0 &&
    metrics.data.items.length >= metrics.data.effective_limit
  const count = (state: DeviceState) => states.filter((s) => s === state).length
  const none = <span className="text-muted-foreground">{t('device.metrics.value.none')}</span>

  const columns: Column<DeviceRow>[] = [
    {
      key: 'device',
      header: t('device.metrics.column.device'),
      render: (r) => <DeviceName row={r} />,
    },
    {
      key: 'state',
      header: t('device.metrics.column.status'),
      render: (r) => {
        const state = deviceState(r, now)
        const streams = r.streamedAt !== undefined && now - r.streamedAt < STREAM_QUIET_MS
        return (
          <span className="flex flex-col items-start gap-1 whitespace-nowrap">
            <Badge tone={STATE_TONE[state]}>{t(`device.health.state.${state}`)}</Badge>
            {streams ? (
              <Badge tone="success">{t('device.stream.live')}</Badge>
            ) : added.get(r.key)?.stream ? (
              <Badge tone="warning">{t('device.stream.waiting')}</Badge>
            ) : null}
          </span>
        )
      },
    },
    {
      key: 'cpu',
      header: t('device.metrics.column.cpu'),
      numeric: true,
      render: (r) => {
        const cpu = current(r, 'cpu_utilization')
        return cpu === undefined ? none : <Share percent={cpu} />
      },
    },
    {
      key: 'memory',
      header: t('device.health.column.memory'),
      numeric: true,
      render: (r) => {
        const used = current(r, 'memory_used_bytes')
        const total = current(r, 'memory_total_bytes')
        if (used === undefined) return none
        return total ? (
          <Share percent={(used / total) * 100}>
            {`${formatScaledBytes(used, locale)} / ${formatScaledBytes(total, locale)}`}
          </Share>
        ) : (
          formatScaledBytes(used, locale)
        )
      },
    },
    {
      key: 'interfaces',
      header: t('device.health.column.interfaces'),
      numeric: true,
      render: (r) => {
        const own = interfaces.filter(
          (i) => i.key.startsWith(`${r.key}|`) && i.values.if_oper_status !== undefined,
        )
        const up = own.filter((i) => i.values.if_oper_status === 1).length
        // A Linux router has tunnels that nobody ever set up. They are down, and that is no news.
        const unused = own.filter(
          (i) =>
            i.values.if_oper_status !== 1 &&
            i.values.if_in_octets === 0 &&
            i.values.if_out_octets === 0,
        ).length
        return own.length === 0 ? (
          none
        ) : (
          <>
            <OneLine>
              {t('device.health.interfacesUp', {
                up: formatInteger(up, locale),
                total: formatInteger(own.length - unused, locale),
              })}
            </OneLine>
            {unused > 0 ? (
              <span className="block text-caption text-muted-foreground">
                {t('device.health.interfacesUnused', { count: formatInteger(unused, locale) })}
              </span>
            ) : null}
          </>
        )
      },
    },
    {
      key: 'uptime',
      header: t('device.metrics.column.uptime'),
      numeric: true,
      render: (r) => {
        const uptime = current(r, 'uptime_seconds')
        return uptime === undefined ? none : <OneLine>{formatDuration(uptime, locale)}</OneLine>
      },
    },
    {
      key: 'observed',
      header: t('device.metrics.column.observed'),
      render: (r) => (
        <OneLine>
          <time dateTime={r.lastSeen} title={time.format(r.lastSeen).text}>
            {relativeAge(r.lastSeen, now, locale)}
          </time>
        </OneLine>
      ),
    },
    ...(canStream && monitored.data
      ? [
          {
            key: 'actions',
            header: <span className="sr-only">{t('router.column.actions')}</span>,
            render: (r: DeviceRow) => {
              const own = added.get(r.key)
              const stop = () =>
                own &&
                stream.mutate(
                  {
                    jobID: own.job_id,
                    collectorID: own.collector_id,
                    address: own.address,
                    credential: '',
                  },
                  {
                    onSuccess: () =>
                      push({
                        tone: 'success',
                        title: t('device.stream.stopped', { name: r.deviceName || r.device }),
                      }),
                  },
                )
              return (
                <RowActionsMenu
                  label={t('router.actionsLabel', { name: r.deviceName || r.device })}
                  actions={
                    own?.stream
                      ? [
                          { label: t('device.stream.change'), onSelect: () => setStreaming(r) },
                          { label: t('device.stream.stop'), onSelect: stop },
                        ]
                      : [{ label: t('device.stream.on'), onSelect: () => setStreaming(r) }]
                  }
                />
              )
            },
          },
        ]
      : []),
  ]

  return (
    <Card>
      <CardHeader
        title={t('device.health.title')}
        description={t('device.health.description')}
        actions={
          devices.length > 0 ? (
            <span className="flex flex-wrap items-center gap-2">
              {bounded ? <Badge tone="warning">{t('device.metrics.truncated')}</Badge> : null}
              {(['up', 'down', 'quiet'] as const)
                .filter((state) => state !== 'quiet' || count(state) > 0)
                .map((state) => (
                  <Badge key={state} tone={count(state) > 0 ? STATE_TONE[state] : 'neutral'}>
                    {t(`device.health.count.${state}`, {
                      count: formatInteger(count(state), locale),
                    })}
                  </Badge>
                ))}
            </span>
          ) : null
        }
      />
      <CardBody>
        {metrics.isPending ? (
          <LoadingState label={t('device.metrics.loading')} />
        ) : metrics.isError ? (
          <ErrorState description={t('device.metrics.error')} />
        ) : metrics.data.metrics_running === false ? (
          <EmptyState
            title={t('device.metrics.unavailable.title')}
            description={t('device.metrics.unavailable.description')}
          />
        ) : metrics.data.items.length === 0 ? (
          <EmptyState
            title={t('device.metrics.empty.title')}
            description={t('device.health.empty.description')}
          />
        ) : (
          <Table
            caption={t('device.metrics.devices.caption')}
            columns={columns}
            rows={devices}
            maxRows={devices.length}
            rowKey={(r) => r.key}
            empty={t('device.metrics.devices.empty')}
          />
        )}
        {stream.isError ? (
          <p role="alert" className="text-caption text-destructive">
            {stream.error.message}
          </p>
        ) : null}
      </CardBody>
      <DeviceStreamingDialog
        device={
          streaming && {
            address: streaming.device,
            collectorID: streaming.key.split('|')[0],
            name: streaming.deviceName || streaming.device,
            own: added.get(streaming.key),
          }
        }
        onClose={() => setStreaming(undefined)}
      />
    </Card>
  )
}

type InterfaceView = 'traffic' | 'counters'

/** Interfaces that are down or carry nothing are most of a switch, and answer nothing. */
const isIdle = (row: InterfaceRow) =>
  row.values.if_oper_status === 0 ||
  (interfaceRate(row) === 0 && !current(row, 'if_errors_increase'))

export function InterfacesCard() {
  const { locale, t } = useI18n()
  const metrics = useDeviceMetrics(ALL_READINGS)
  const [view, setView] = useState<InterfaceView>('traffic')
  const [order, setOrder] = useState<InterfaceOrder>('use')
  const [find, setFind] = useState('')
  const [showIdle, setShowIdle] = useState(false)
  const [openKey, setOpenKey] = useState<string | null>(null)

  const ports = useMemo(
    () =>
      deviceReadings(metrics.data?.items ?? []).interfaces.filter(
        (r) => r.values.sensor_temperature_celsius === undefined,
      ),
    [metrics.data?.items],
  )
  const wanted = find.trim().toLocaleLowerCase()
  const found = ports.filter((r) =>
    [r.ifName, r.deviceName, r.device].some((v) => v?.toLocaleLowerCase().includes(wanted)),
  )
  // Before a second reading there are no rates, so nothing can be called idle.
  const rated = ports.some((r) => r.values.if_in_bits_per_second !== undefined)
  const hidesIdle = view === 'traffic' && rated && !showIdle && wanted === ''
  const rows = sortInterfaces(hidesIdle ? found.filter((r) => !isIdle(r)) : found, order)
  const hidden = found.length - rows.length
  const open = ports.find((r) => r.key === openKey) ?? null

  const none = <span className="text-muted-foreground">{t('device.metrics.value.none')}</span>
  const nameOf = (r: InterfaceRow) =>
    r.ifName || t('device.metrics.value.ifIndex', { index: String(r.ifIndex) })
  const count = (v: number | undefined): ReactNode =>
    v === undefined ? none : <span dir="ltr">{formatInteger(v, locale)}</span>
  const pair = (a: number | undefined, b: number | undefined): ReactNode =>
    a === undefined && b === undefined ? (
      none
    ) : (
      <span dir="ltr">
        {a === undefined ? '–' : formatInteger(a, locale)} /{' '}
        {b === undefined ? '–' : formatInteger(b, locale)}
      </span>
    )
  const rate = (v: number | undefined): ReactNode =>
    v === undefined ? (
      <span className="text-muted-foreground">–</span>
    ) : (
      <span dir="ltr" className="whitespace-nowrap">
        {formatScaledBitRate(v, locale)}
      </span>
    )

  const shared: Column<InterfaceRow>[] = [
    {
      key: 'device',
      header: t('device.metrics.column.device'),
      render: (r) => <DeviceName row={r} />,
    },
    {
      key: 'interface',
      header: t('device.metrics.column.interface'),
      render: (r) => <span className="whitespace-nowrap">{nameOf(r)}</span>,
    },
    {
      key: 'status',
      header: t('device.metrics.column.status'),
      render: (r) =>
        r.values.if_oper_status === undefined ? (
          none
        ) : r.values.if_oper_status === 1 ? (
          <Badge tone="success">{t('device.metrics.value.up')}</Badge>
        ) : (
          <Badge tone="warning">{t('device.metrics.value.down')}</Badge>
        ),
    },
    {
      key: 'speed',
      header: t('device.metrics.column.speed'),
      numeric: true,
      render: (r) => {
        const speed = linkSpeed(r, locale)
        return speed === undefined ? none : <OneLine>{speed}</OneLine>
      },
    },
  ]
  const traffic: Column<InterfaceRow>[] = [
    ...shared,
    {
      key: 'use',
      header: t('device.interfaces.column.use'),
      numeric: true,
      render: (r) => {
        const use = current(r, 'if_utilization')
        return use === undefined ? (
          <span className="text-muted-foreground">–</span>
        ) : (
          <Share percent={use} />
        )
      },
    },
    {
      key: 'in',
      header: t('device.interfaces.column.in'),
      numeric: true,
      render: (r) => rate(current(r, 'if_in_bits_per_second')),
    },
    {
      key: 'out',
      header: t('device.interfaces.column.out'),
      numeric: true,
      render: (r) => rate(current(r, 'if_out_bits_per_second')),
    },
    {
      key: 'errors',
      header: t('device.interfaces.column.errors'),
      numeric: true,
      render: (r) => {
        const fresh = current(r, 'if_errors_increase')
        if (fresh === undefined) return <span className="text-muted-foreground">–</span>
        return fresh > 0 ? (
          <Badge tone="danger">{formatInteger(fresh, locale)}</Badge>
        ) : (
          formatInteger(0, locale)
        )
      },
    },
    {
      key: 'history',
      header: t('device.interfaces.column.history'),
      align: 'end',
      render: (r) => (
        <Button
          size="sm"
          variant="secondary"
          aria-haspopup="dialog"
          aria-label={t('device.interfaces.history.label', {
            interface: nameOf(r),
            device: r.deviceName || r.device,
          })}
          onClick={() => setOpenKey(r.key)}
        >
          {t('device.interfaces.history.open')}
        </Button>
      ),
    },
  ]
  const counters: Column<InterfaceRow>[] = [
    ...shared,
    {
      key: 'in',
      header: t('device.metrics.column.inOctets'),
      numeric: true,
      render: (r) => count(r.values.if_in_octets),
    },
    {
      key: 'out',
      header: t('device.metrics.column.outOctets'),
      numeric: true,
      render: (r) => count(r.values.if_out_octets),
    },
    {
      key: 'errors',
      header: t('device.metrics.column.errors'),
      numeric: true,
      render: (r) => pair(r.values.if_in_errors, r.values.if_out_errors),
    },
    {
      key: 'discards',
      header: t('device.metrics.column.discards'),
      numeric: true,
      render: (r) => pair(r.values.if_in_discards, r.values.if_out_discards),
    },
    {
      key: 'fcs',
      header: t('device.metrics.column.fcs'),
      numeric: true,
      render: (r) => count(r.values.if_in_fcs_errors),
    },
    {
      key: 'alignment',
      header: t('device.metrics.column.alignment'),
      numeric: true,
      render: (r) => count(r.values.if_in_alignment_errors),
    },
  ]

  // Without a single reading the Devices card says so, once for both.
  if (!metrics.data?.items.length) return null

  return (
    <Card>
      <CardHeader
        title={t('device.interfaces.title')}
        description={t(
          view === 'traffic'
            ? 'device.interfaces.description.traffic'
            : 'device.interfaces.description.counters',
        )}
        actions={
          <span
            role="group"
            aria-label={t('device.interfaces.view.label')}
            className="flex flex-wrap items-center gap-2"
          >
            {(['traffic', 'counters'] as const).map((choice) => (
              <Button
                key={choice}
                size="sm"
                variant={view === choice ? 'primary' : 'secondary'}
                aria-pressed={view === choice}
                onClick={() => setView(choice)}
              >
                {t(`device.interfaces.view.${choice}`)}
              </Button>
            ))}
          </span>
        }
      />
      <CardBody>
        <div className="flex flex-col gap-4">
          <div className="flex flex-wrap items-end gap-3">
            <Field
              label={t('device.interfaces.find')}
              value={find}
              onChange={(event) => setFind(event.target.value)}
            />
            <Select
              label={t('device.interfaces.order.label')}
              value={order}
              onChange={(event) => setOrder(event.target.value as InterfaceOrder)}
              options={(['use', 'errors', 'name'] as const).map((value) => ({
                value,
                label: t(`device.interfaces.order.${value}`),
              }))}
            />
          </div>
          <Table
            caption={
              view === 'traffic'
                ? t('device.interfaces.caption')
                : t('device.metrics.interfaces.caption')
            }
            columns={view === 'traffic' ? traffic : counters}
            rows={rows}
            rowKey={(r) => r.key}
            empty={
              hidden > 0
                ? t('device.interfaces.allIdle')
                : wanted
                  ? t('device.interfaces.noMatch')
                  : t('device.metrics.interfaces.empty')
            }
          />
          {hidden > 0 || showIdle ? (
            <p className="flex flex-wrap items-center gap-2 text-caption text-muted-foreground">
              {hidden > 0
                ? t('device.interfaces.hidden', { count: formatInteger(hidden, locale) })
                : t('device.interfaces.shown')}
              <Button size="sm" variant="ghost" onClick={() => setShowIdle(!showIdle)}>
                {hidden > 0 ? t('device.interfaces.showIdle') : t('device.interfaces.hideIdle')}
              </Button>
            </p>
          ) : null}
        </div>
      </CardBody>
      {open ? <InterfaceHistoryDrawer row={open} onClose={() => setOpenKey(null)} /> : null}
    </Card>
  )
}

function InterfaceHistoryDrawer({ row, onClose }: { row: InterfaceRow; onClose: () => void }) {
  const { locale, t } = useI18n()
  const [window, setWindow] = useState<CustomDashboardWindow>('24h')
  const history = useInterfaceHistory(row, window)
  const name = row.ifName || t('device.metrics.value.ifIndex', { index: String(row.ifIndex) })
  const traffic = history.data ? alignSeries([history.data.in, history.data.out], window) : null
  const errors = history.data ? alignSeries([history.data.errors], window) : null
  const facts: [string, ReactNode][] = [
    [t('device.metrics.column.speed'), linkSpeed(row, locale) ?? t('device.metrics.value.none')],
    [t('device.metrics.column.observed'), <DateTime key="read" value={row.lastSeen} />],
  ]
  return (
    <DetailDrawer
      open
      onClose={onClose}
      title={t('device.interfaces.history.title', {
        interface: name,
        device: row.deviceName || row.device,
      })}
      subtitle={row.device}
    >
      <div className="flex flex-col gap-4">
        <Select
          label={t('device.interfaces.history.window')}
          value={window}
          onChange={(event) => setWindow(event.target.value as CustomDashboardWindow)}
          options={(['1h', '6h', '24h'] as const).map((value) => ({
            value,
            label: t(`device.interfaces.history.${value}`),
          }))}
        />
        {history.isPending ? (
          <LoadingState label={t('device.interfaces.history.loading')} />
        ) : history.isError ? (
          <ErrorState description={t('device.interfaces.history.error')} />
        ) : traffic && traffic.timestamps.length === 0 ? (
          <EmptyState
            title={t('device.interfaces.history.empty.title')}
            description={t('device.interfaces.history.empty.description')}
          />
        ) : traffic && errors ? (
          <>
            <h3 className="text-data font-semibold">{t('device.interfaces.caption')}</h3>
            <TimeSeries
              label={t('device.interfaces.history.traffic', { interface: name })}
              timestamps={traffic.timestamps}
              series={[
                { label: t('device.interfaces.column.in'), values: traffic.values[0] },
                { label: t('device.interfaces.column.out'), values: traffic.values[1] },
              ]}
              plotHeight="calc(var(--space-8) * 6)"
              formatValue={(value) => formatScaledBitRate(value, locale)}
            />
            <h3 className="text-data font-semibold">{t('device.interfaces.column.errors')}</h3>
            <TimeSeries
              label={t('device.interfaces.history.errors', { interface: name })}
              timestamps={errors.timestamps}
              series={[
                { label: t('device.interfaces.column.errors'), values: errors.values[0] ?? [] },
              ]}
              plotHeight="calc(var(--space-8) * 5)"
              formatValue={(value) => formatInteger(value, locale)}
            />
          </>
        ) : null}
        <dl className="grid grid-cols-2 gap-2 text-data">
          {facts.map(([term, detail]) => (
            <div key={term}>
              <dt className="text-caption text-muted-foreground">{term}</dt>
              <dd>{detail}</dd>
            </div>
          ))}
        </dl>
      </div>
    </DetailDrawer>
  )
}
