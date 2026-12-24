// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent } from 'react'
import { useFlowSenders } from '../api/flowSenders'
import { useCreateTrafficRule } from '../api/trafficRules'
import type { AlertRule } from '../api/alerts'
import { Button, ErrorState, Field, Modal, Select, useToast } from '../components'
import { formatScaledBitRate } from '../i18n/number'
import { useI18n } from '../i18n/useI18n'
import { ChannelPicker } from './NotificationChannels'
import { bytesFor, filterFor, trafficView, type TrafficOf } from './trafficRule'

type Kind = TrafficOf['kind']

/** "Tell me when this carries more than so many megabits a second." */
export function TrafficRuleDialog({ onClose }: { onClose: () => void }) {
  const { locale, t } = useI18n()
  const { push } = useToast()
  const senders = useFlowSenders() // api-error-covered: senders — without the list, a router is typed in by its address
  const create = useCreateTrafficRule()
  const [kind, setKind] = useState<Kind>('network')
  const [site, setSite] = useState('')
  const [router, setRouter] = useState('')
  const [prefix, setPrefix] = useState('')
  const [direction, setDirection] = useState<'to' | 'from' | 'both'>('to')
  const [port, setPort] = useState('443')
  const [mbps, setMbps] = useState('100')
  const [minutes, setMinutes] = useState('5')
  const [severity, setSeverity] = useState<AlertRule['severity']>('warning')
  const [told, setTold] = useState<string[]>([])
  const [called, setCalled] = useState('')
  const [tried, setTried] = useState(false)

  const routers = senders.data?.items ?? []
  const sites = [...new Set(routers.map((each) => each.site ?? '').filter(Boolean))].sort()
  const what: TrafficOf =
    kind === 'site'
      ? { kind, site: site || sites[0] || '' }
      : kind === 'router'
        ? { kind, address: router || routers[0]?.address || '' }
        : kind === 'network'
          ? { kind, prefix, direction }
          : { kind, port: Number(port) }
  const filter = filterFor(what, routers)
  const rate = Number(mbps)
  const named =
    kind === 'site'
      ? site || sites[0]
      : kind === 'router'
        ? (routers.find((each) => each.address === (router || routers[0]?.address))?.name ?? router)
        : kind === 'network'
          ? prefix.trim()
          : t('traffic.rule.port', { port })

  const ownName = t('traffic.rule.name', {
    what: named || '…',
    rate: rate > 0 ? formatScaledBitRate(rate * 1_000_000, locale) : '…',
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    setTried(true)
    if (!filter || !(rate > 0)) return
    const seconds = Number(minutes) * 60
    const name = called.trim() || ownName
    create.mutate(
      {
        name,
        severity,
        channels: told,
        every: 60,
        view: trafficView(name, seconds, filter),
        condition: () => ({
          mode: 'threshold',
          metric: 'bytes:total',
          comparison: 'gt',
          threshold: bytesFor(rate, seconds),
        }),
      },
      {
        onSuccess: (rule) => {
          push({ tone: 'success', title: t('alerts.rule.created'), message: rule.name })
          onClose()
        },
      },
    )
  }

  return (
    <Modal open title={t('traffic.rule.title')} onClose={onClose}>
      <form className="flex flex-col gap-4" onSubmit={submit}>
        <Select
          label={t('traffic.rule.of')}
          value={kind}
          options={(['network', 'router', 'site', 'service'] as const).map((value) => ({
            value,
            label: t(`traffic.rule.of.${value}`),
          }))}
          onChange={(event) => setKind(event.target.value as Kind)}
        />
        {kind === 'network' ? (
          <>
            <Field
              label={t('traffic.rule.network')}
              hint={t('traffic.rule.network.hint')}
              error={tried && !filter ? t('traffic.rule.network.bad') : undefined}
              value={prefix}
              dir="ltr"
              autoComplete="off"
              onChange={(event) => setPrefix(event.target.value)}
            />
            <Select
              label={t('traffic.rule.direction')}
              value={direction}
              options={(['to', 'from', 'both'] as const).map((value) => ({
                value,
                label: t(`traffic.rule.direction.${value}`),
              }))}
              onChange={(event) => setDirection(event.target.value as typeof direction)}
            />
          </>
        ) : kind === 'service' ? (
          <Field
            label={t('traffic.rule.portLabel')}
            hint={t('traffic.rule.portLabel.hint')}
            error={tried && !filter ? t('traffic.rule.portLabel.bad') : undefined}
            value={port}
            inputMode="numeric"
            onChange={(event) => setPort(event.target.value)}
          />
        ) : routers.length === 0 || (kind === 'site' && sites.length === 0) ? (
          <p role="status">{t(`traffic.rule.none.${kind}`)}</p>
        ) : kind === 'site' ? (
          <Select
            label={t('traffic.rule.site')}
            value={site || sites[0]}
            options={sites.map((value) => ({ value, label: value }))}
            onChange={(event) => setSite(event.target.value)}
          />
        ) : (
          <Select
            label={t('traffic.rule.router')}
            value={router || routers[0].address}
            options={routers.map((each) => ({ value: each.address, label: each.name }))}
            onChange={(event) => setRouter(event.target.value)}
          />
        )}
        <Field
          label={t('traffic.rule.rate')}
          error={tried && !(rate > 0) ? t('traffic.rule.rate.bad') : undefined}
          value={mbps}
          inputMode="decimal"
          onChange={(event) => setMbps(event.target.value)}
        />
        <Select
          label={t('traffic.rule.over')}
          value={minutes}
          options={[
            { value: '1', label: t('traffic.rule.over.1') },
            { value: '5', label: t('traffic.rule.over.5') },
          ]}
          onChange={(event) => setMinutes(event.target.value)}
        />
        <Select
          label={t('alerts.rule.severity')}
          value={severity}
          options={[
            { value: 'info', label: t('alerts.rule.severityInfo') },
            { value: 'warning', label: t('alerts.rule.severityWarning') },
            { value: 'critical', label: t('alerts.rule.severityCritical') },
          ]}
          onChange={(event) => setSeverity(event.target.value as AlertRule['severity'])}
        />
        <Field
          label={t('alerts.rule.name')}
          hint={t('traffic.rule.called', { name: ownName })}
          value={called}
          onChange={(event) => setCalled(event.target.value)}
        />
        <ChannelPicker value={told} onChange={setTold} />
        {create.isError ? <ErrorState description={create.error.message} /> : null}
        <div>
          <Button type="submit" variant="primary" disabled={create.isPending}>
            {t('alerts.rule.createRule')}
          </Button>
        </div>
      </form>
    </Modal>
  )
}
