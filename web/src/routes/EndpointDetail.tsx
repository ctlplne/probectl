// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Badge,
  LoadingState,
  Modal,
  Select,
  Table,
  type BadgeTone,
  type Column,
} from '../components'
import { TimeSeries } from '../components/TimeSeries'
import {
  alignSeries,
  fetchMetricSeries,
  retryMetricSeries,
  type CustomDashboardWindow,
} from '../api/customDashboards'
import {
  attr,
  isSilent,
  metric,
  nearLayer,
  unmeasuredLayers,
  type DEMResult,
  type EndpointView,
} from '../api/endpoints'
import type { MessageKey } from '../i18n/messages'
import { formatDecimal, formatPercentValue, formatUnit } from '../i18n/number'
import { useI18n } from '../i18n/useI18n'
import { DateTime } from '../time/DateTime'

type State = 'good' | 'poor' | 'bad' | 'unknown'
/** A part that has no state of its own, such as Wi-Fi on a laptop that uses a cable. */
type LayerState = State | 'none'
const TONES: Record<State, BadgeTone> = {
  good: 'success',
  poor: 'warning',
  bad: 'danger',
  unknown: 'neutral',
}

interface Layer {
  key: string
  title: string
  state: LayerState
  detail: ReactNode
}

/** How strong a Wi-Fi link is, by the signal that the computer receives. */
function wifiState(wifi?: DEMResult): State {
  const rssi = metric(wifi, 'rssi_dbm')
  const signal = metric(wifi, 'signal_pct')
  if (rssi !== undefined) return rssi >= -67 ? 'good' : rssi >= -75 ? 'poor' : 'bad'
  if (signal !== undefined) return signal >= 60 ? 'good' : signal >= 40 ? 'poor' : 'bad'
  return 'unknown'
}

function lossState(loss: number | undefined, delay: number | undefined, slow: number): State {
  if (loss === undefined && delay === undefined) return 'unknown'
  if ((loss ?? 0) >= 5) return 'bad'
  return (loss ?? 0) >= 1 || (delay ?? 0) >= slow ? 'poor' : 'good'
}

type History = 'signal' | 'signalShare' | 'router' | 'provider' | 'providerLoss' | 'page' | 'vpn'

/** The measurements of a laptop that are worth a look back, and the series they are in. */
const HISTORY: Record<History, { series: string; unit: string; range?: [number, number] }> = {
  // From a link that barely holds to one next to the access point.
  signal: { series: 'probectl_probe_rssi_dbm', unit: 'dBm', range: [-90, -30] },
  signalShare: { series: 'probectl_probe_signal_pct', unit: '%', range: [0, 100] },
  router: { series: 'probectl_probe_local_rtt_ms', unit: 'ms' },
  provider: { series: 'probectl_probe_isp_rtt_ms', unit: 'ms' },
  providerLoss: { series: 'probectl_probe_isp_loss_pct', unit: '%' },
  page: { series: 'probectl_probe_total_ms', unit: 'ms' },
  vpn: { series: 'probectl_probe_vpn', unit: '', range: [0, 1] },
}

/**
 * What one person's laptop sees, from the Wi-Fi outward: where the trouble is, in words
 * and colors, then the same over time.
 */
export function EndpointDetail({ view, onClose }: { view: EndpointView; onClose: () => void }) {
  const { t, locale } = useI18n()
  const number = (value: number | undefined, unit: string, digits = 0) =>
    value === undefined
      ? '—'
      : unit === '%'
        ? formatPercentValue(value, locale, { maximumFractionDigits: 1 })
        : formatUnit(value, unit, locale, { maximumFractionDigits: digits })
  const missing = unmeasuredLayers(view.attribution)
  const why = attr(view.attribution, 'endpoint.unavailable')
  const { wifi, gateway, last_mile: way, attribution } = view
  const layers: Layer[] = []

  const channel = metric(wifi, 'channel')
  layers.push({
    key: 'wifi',
    title: t('laptop.wifi'),
    state: wifi ? wifiState(wifi) : 'none',
    detail: wifi ? (
      <>
        {t('laptop.wifi.network', { name: attr(wifi, 'wifi.ssid') || t('laptop.withheld') })}
        {'. '}
        {[
          metric(wifi, 'rssi_dbm') !== undefined
            ? number(metric(wifi, 'rssi_dbm'), 'dBm')
            : metric(wifi, 'signal_pct') !== undefined
              ? t('laptop.wifi.signal', { share: number(metric(wifi, 'signal_pct'), '%') })
              : undefined,
          attr(wifi, 'wifi.band')?.replace(/(\d)([GM]Hz)/, '$1 $2'),
          channel === undefined ? undefined : t('laptop.wifi.channel', { channel }),
          metric(wifi, 'link_rate_mbps') === undefined
            ? undefined
            : number(metric(wifi, 'link_rate_mbps'), 'Mbps'),
        ]
          .filter(Boolean)
          .join(', ')}
      </>
    ) : (
      t('laptop.wifi.none')
    ),
  })

  const routerDelay = metric(gateway, 'rtt_ms') ?? metric(way, 'local_rtt_ms')
  const routerLoss = metric(gateway, 'loss_pct')
  const reached = metric(gateway, 'reachable') !== 0
  layers.push({
    key: 'local',
    title: t('laptop.local'),
    state:
      missing.has('local') || !gateway
        ? 'unknown'
        : reached
          ? lossState(routerLoss, routerDelay, 30)
          : 'bad',
    detail:
      missing.has('local') || !gateway
        ? t('laptop.unmeasured')
        : reached
          ? t(attr(gateway, 'gateway.ip') ? 'laptop.local.detail' : 'laptop.local.unnamed', {
              router: attr(gateway, 'gateway.ip') ?? '',
              delay: number(routerDelay, 'ms', 1),
              loss: number(routerLoss ?? 0, '%'),
            })
          : t('laptop.local.silent'),
  })

  const ispDelay = metric(way, 'isp_rtt_ms')
  const ispLoss = metric(way, 'isp_loss_pct')
  // An agent before 0.7.15 sends zeros for a router that did not answer.
  const noProvider = missing.has('isp') || !way || (!ispDelay && !ispLoss)
  layers.push({
    key: 'isp',
    title: t('laptop.isp'),
    state: noProvider ? 'unknown' : lossState(ispLoss, ispDelay, 60),
    detail: noProvider
      ? t('laptop.unmeasured')
      : t('laptop.isp.detail', {
          delay: number(ispDelay, 'ms', 1),
          loss: number(ispLoss ?? 0, '%'),
        }),
  })

  const vpn = metric(attribution, 'vpn')
  const carries = attr(attribution, 'endpoint.vpn_carries') ?? ''
  layers.push({
    key: 'vpn',
    title: t('laptop.vpn'),
    state: 'none',
    detail:
      vpn === undefined
        ? t('laptop.vpn.unknown')
        : vpn === 0
          ? t('laptop.vpn.off')
          : carries === 'everything'
            ? t('laptop.vpn.all', { name: attr(attribution, 'endpoint.vpn') ?? '' })
            : t('laptop.vpn.some', {
                name: attr(attribution, 'endpoint.vpn') ?? '',
                targets: carries,
              }),
  })

  const sessions = view.sessions ?? []
  const milliseconds = (key: string, header: MessageKey): Column<DEMResult> => ({
    key,
    header: t(header),
    numeric: true,
    render: (session) => number(metric(session, key), 'ms'),
  })
  return (
    <Modal open wide onClose={onClose} title={view.agent_name || view.agent_id}>
      <div className="flex flex-col gap-4">
        <p className="text-body">
          <strong>
            {isSilent(view, Date.now())
              ? t('laptop.silent.detail')
              : view.slow
                ? t(`laptop.cause.${causeKey(view.cause)}`)
                : nearLayer(view.cause)
                  ? t(`laptop.weak.${view.cause}`)
                  : t(missing.size > 0 ? 'laptop.fine.partly' : 'laptop.fine')}
          </strong>{' '}
          <span className="text-muted-foreground">
            {t('laptop.seen')} <DateTime value={view.last_seen_at} />
          </span>
        </p>
        <Table
          caption={t('laptop.layers')}
          rows={layers}
          rowKey={(layer) => layer.key}
          columns={[
            {
              key: 'layer',
              header: t('laptop.layer'),
              render: (layer) => <strong>{layer.title}</strong>,
            },
            {
              key: 'state',
              header: t('laptop.state'),
              render: (layer) =>
                layer.state === 'none' ? (
                  '—'
                ) : (
                  <Badge tone={TONES[layer.state]} className="whitespace-nowrap">
                    {t(`laptop.state.${layer.state}`)}
                  </Badge>
                ),
            },
            { key: 'detail', header: t('laptop.measured'), render: (layer) => layer.detail },
          ]}
        />
        {sessions.length > 0 ? (
          <Table
            caption={t('laptop.sites')}
            rows={sessions}
            rowKey={(session) => session.target ?? ''}
            columns={[
              {
                key: 'target',
                header: t('laptop.site'),
                render: (session) => (
                  <>
                    <span className="block break-all">{session.target ?? '—'}</span>
                    {session.success ? null : (
                      <span className="text-caption text-destructive">
                        {session.error || t('laptop.site.failed')}
                      </span>
                    )}
                  </>
                ),
              },
              milliseconds('dns_ms', 'laptop.site.name'),
              milliseconds('ttfb_ms', 'laptop.site.first'),
              milliseconds('total_ms', 'laptop.site.total'),
            ]}
          />
        ) : null}
        <LaptopHistory agentID={view.agent_id} wifi={wifi} />
        <details>
          <summary>{t('laptop.support')}</summary>
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 pt-2 text-caption">
            <dt>{t('laptop.support.id')}</dt>
            <dd>
              <code>{view.agent_id}</code>
            </dd>
            {view.summary ? (
              <>
                <dt>{t('laptop.support.why')}</dt>
                <dd>
                  {view.summary}
                  {view.confidence
                    ? ` (${t('laptop.support.confidence', {
                        value: formatDecimal(view.confidence, locale, { maximumFractionDigits: 2 }),
                      })})`
                    : ''}
                </dd>
              </>
            ) : null}
            {why ? (
              <>
                <dt>{t('laptop.support.unavailable')}</dt>
                <dd className="break-words">{why}</dd>
              </>
            ) : null}
          </dl>
        </details>
      </div>
    </Modal>
  )
}

function causeKey(cause?: string) {
  switch (cause) {
    case 'wifi':
    case 'local':
    case 'isp':
    case 'network':
      return cause
    default:
      return 'unknown'
  }
}

function LaptopHistory({ agentID, wifi }: { agentID: string; wifi?: DEMResult }) {
  const { t, locale } = useI18n()
  const choices: History[] = [
    ...(metric(wifi, 'rssi_dbm') !== undefined
      ? (['signal'] as const)
      : metric(wifi, 'signal_pct') !== undefined
        ? (['signalShare'] as const)
        : []),
    'router',
    'provider',
    'providerLoss',
    'page',
    'vpn',
  ]
  const [what, setWhat] = useState<History>(choices[0])
  const [window, setWindow] = useState<CustomDashboardWindow>('6h')
  const { series, unit, range } = HISTORY[what]
  const history = useQuery({
    queryKey: ['endpoints', 'history', agentID, series, window],
    refetchInterval: 60_000,
    retry: retryMetricSeries,
    queryFn: ({ signal }) => fetchMetricSeries(`${series}{agent_id="${agentID}"}`, window, signal),
  })
  const lines = history.data ?? []
  const aligned = alignSeries(lines, window)
  const title = t(`laptop.history.${what}`)
  return (
    <section className="flex flex-col gap-3">
      <div className="grid grid-cols-2 gap-3">
        <Select
          label={t('laptop.history')}
          value={what}
          options={choices.map((value) => ({ value, label: t(`laptop.history.${value}`) }))}
          onChange={(event) => setWhat(event.target.value as History)}
        />
        <Select
          label={t('laptop.history.window')}
          value={window}
          options={(['1h', '6h', '24h'] as const).map((value) => ({
            value,
            label: t(`laptop.history.window.${value}`),
          }))}
          onChange={(event) => setWindow(event.target.value as CustomDashboardWindow)}
        />
      </div>
      {history.isLoading ? (
        <LoadingState />
      ) : history.isError ? (
        <p className="text-caption text-muted-foreground">{t('laptop.history.error')}</p>
      ) : lines.length === 0 ? (
        <p className="text-caption text-muted-foreground">{t('laptop.history.none')}</p>
      ) : (
        <TimeSeries
          label={title}
          plotHeight="calc(var(--space-8) * 6)"
          yRange={range}
          timestamps={aligned.timestamps}
          series={lines.map((line, i) => ({
            label: what === 'page' ? (line.labels.server_address ?? title) : title,
            values: aligned.values[i],
            colorIndex: i,
          }))}
          formatValue={(value) =>
            what === 'vpn'
              ? t(value > 0.5 ? 'laptop.history.vpn.on' : 'laptop.history.vpn.off')
              : unit === '%'
                ? formatPercentValue(value, locale)
                : formatUnit(value, unit, locale)
          }
        />
      )}
    </section>
  )
}
