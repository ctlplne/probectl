// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect, useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  savedQueryAlertMetric,
  useActiveAlerts,
  useAlertRules,
  type AlertRule,
} from '../api/alerts'
import { useExplorerFlowQuery } from '../api/explorer'
import { useNotificationChannels } from '../api/notificationChannels'
import type { AlertQuerySourceState, FlowDDoSAssessment } from '../api/sdk.gen'
import {
  useAttackAssessments,
  useChangeTrafficRule,
  useCreateTrafficRule,
  useRemoveTrafficRule,
  useRuleSources,
} from '../api/trafficRules'
import { useAuth } from '../auth/useAuth'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Field,
  LoadingState,
  Modal,
  Select,
  Table,
  useToast,
} from '../components'
import { CommandBlock } from '../components/CommandBlock'
import { RowActionsMenu, type RowAction } from '../components/RowActionsMenu'
import { formatInteger, formatScaledBitRate } from '../i18n/number'
import { useI18n } from '../i18n/useI18n'
import { ChannelPicker } from './NotificationChannels'
import {
  ATTACK_WINDOW,
  attackCondition,
  attackLimits,
  dropCommands,
  networkMeant,
  trafficView,
  VENDORS,
  type AttackLimits,
  type Vendor,
} from './trafficRule'

interface Protected {
  rule: AlertRule
  source: AlertQuerySourceState
  limits: AttackLimits
  now?: FlowDDoSAssessment
}

/** Which networks are watched for attacks, how each looks now, and what to do about one. */
export function AttackDetectionCard() {
  const { t } = useI18n()
  const { permissions } = useAuth()
  const mayRead = ['alert.read', 'flow.read', 'ai.query'].every((p) => permissions.includes(p))
  if (!mayRead) return null
  return (
    <Card id="attack-detection">
      <Contents
        title={t('attack.title')}
        description={t('attack.description')}
        mayWrite={permissions.includes('alert.write')}
      />
    </Card>
  )
}

function Contents({
  title,
  description,
  mayWrite,
}: {
  title: string
  description: string
  mayWrite: boolean
}) {
  const { t } = useI18n()
  const rules = useAlertRules()
  const flowRules = (rules.data ?? []).filter((rule) => rule.metric === savedQueryAlertMetric)
  const sources = useRuleSources(flowRules) // api-error-covered: sources — a rule whose source is hidden from this person is not listed
  const states = sources.flatMap((each, index) =>
    each.data?.source?.condition.ddos ? [{ rule: flowRules[index], source: each.data }] : [],
  )
  const looks = useAttackAssessments(
    states.map((each) => each.source),
    true,
  ) // api-error-covered: looks — a network without a reading says so in its row
  const items: Protected[] = states.map((each, index) => ({
    ...each,
    limits: attackLimits(each.source.source!.condition.ddos!),
    now: looks[index]?.data,
  }))
  const [editing, setEditing] = useState<Protected | 'new'>()
  const loading = rules.isPending || sources.some((each) => each.isPending)
  return (
    <>
      <CardHeader
        title={title}
        description={description}
        actions={
          mayWrite ? (
            <Button onClick={() => setEditing('new')}>{t('attack.add')}</Button>
          ) : undefined
        }
      />
      <CardBody>
        {loading ? (
          <LoadingState label={t('attack.loading')} />
        ) : rules.isError ? (
          <ErrorState description={t('attack.error')} />
        ) : (
          <NetworkTable items={items} onEdit={mayWrite ? setEditing : undefined} />
        )}
      </CardBody>
      {editing ? (
        <ProtectDialog
          known={editing === 'new' ? undefined : editing}
          onClose={() => setEditing(undefined)}
        />
      ) : null}
    </>
  )
}

function useLimitText() {
  const { t, locale } = useI18n()
  return (limits: AttackLimits) =>
    limits.pps
      ? t('attack.limit.both', {
          rate: formatScaledBitRate(limits.mbps * 1_000_000, locale),
          packets: formatInteger(limits.pps, locale),
        })
      : formatScaledBitRate(limits.mbps * 1_000_000, locale)
}

/** Bits a second in the last full minute. */
function rateOf(now: FlowDDoSAssessment): number {
  const seconds = (Date.parse(now.after.to) - Date.parse(now.after.from)) / 1000
  return seconds > 0 ? (Number(now.after.bytes) * 8) / seconds : 0
}

function NetworkTable({
  items,
  onEdit,
}: {
  items: Protected[]
  onEdit?: (item: Protected) => void
}) {
  const { t, locale } = useI18n()
  const { push } = useToast()
  const navigate = useNavigate()
  const active = useActiveAlerts() // api-error-covered: active — the reading of the last minute still says how it looks
  const channels = useNotificationChannels() // api-error-covered: channels — the alerts page says that they did not load
  const change = useChangeTrafficRule()
  const remove = useRemoveTrafficRule()
  const limitText = useLimitText()
  const [blocking, setBlocking] = useState<Protected>()
  const [removing, setRemoving] = useState<Protected>()
  const names = new Map((channels.data?.items ?? []).map((each) => [each.id, each.name]))

  const actions = (item: Protected): RowAction[] => [
    { label: t('attack.block'), onSelect: () => setBlocking(item) },
    {
      label: t('attack.traffic'),
      onSelect: () =>
        void navigate(
          `/explore?native_flow=1&flow_view=${encodeURIComponent(item.source.source?.view_id ?? '')}`,
        ),
    },
    ...(onEdit
      ? [
          { label: t('attack.edit'), onSelect: () => onEdit(item) },
          {
            label: t(item.rule.enabled ? 'attack.off' : 'attack.on'),
            onSelect: () =>
              change.mutate(
                { rule: item.rule, change: { enabled: !item.rule.enabled } },
                {
                  onError: (error) =>
                    push({ tone: 'danger', title: t('attack.failed'), message: error.message }),
                },
              ),
          },
          {
            label: t('attack.remove'),
            tone: 'danger' as const,
            onSelect: () => setRemoving(item),
          },
        ]
      : []),
  ]

  return (
    <>
      <Table
        caption={t('attack.title')}
        rows={items}
        rowKey={(item) => item.rule.id}
        empty={<EmptyState title={t('attack.none.title')} description={t('attack.none.body')} />}
        columns={[
          {
            key: 'network',
            header: t('attack.column.network'),
            render: (item) => <strong dir="ltr">{item.limits.prefix}</strong>,
          },
          {
            key: 'state',
            header: t('attack.column.state'),
            render: (item) => {
              const alert = (active.data?.items ?? []).find((each) => each.rule_id === item.rule.id)
              if (!item.rule.enabled) return <Badge tone="neutral">{t('attack.state.off')}</Badge>
              if (alert) return <Badge tone="danger">{t('attack.state.attack')}</Badge>
              if (item.now?.detection)
                return <Badge tone="warning">{t('attack.state.above')}</Badge>
              return item.now ? (
                <Badge tone="success">{t('attack.state.quiet')}</Badge>
              ) : (
                <Badge tone="neutral">{t('attack.state.unknown')}</Badge>
              )
            },
          },
          {
            key: 'now',
            header: t('attack.column.now'),
            numeric: true,
            render: (item) => (item.now ? formatScaledBitRate(rateOf(item.now), locale) : '—'),
          },
          {
            key: 'limit',
            header: t('attack.column.limit'),
            render: (item) => limitText(item.limits),
          },
          {
            key: 'told',
            header: t('attack.column.told'),
            render: (item) => {
              const told = (item.rule.channels ?? []).map((channel) =>
                channel.channel_id ? (names.get(channel.channel_id) ?? '…') : channel.type,
              )
              return told.length > 0 ? (
                told.join(', ')
              ) : (
                <span className="text-muted-foreground">{t('attack.told.nobody')}</span>
              )
            },
          },
          {
            key: 'actions',
            header: '',
            render: (item) => (
              <RowActionsMenu
                label={t('attack.actions', { prefix: item.limits.prefix })}
                actions={actions(item)}
              />
            ),
          },
        ]}
      />
      {items.some((item) => item.rule.enabled && (item.rule.channels ?? []).length === 0) ? (
        <p role="status" className="pt-3 text-data text-status-warning">
          {t('attack.told.warning')}
        </p>
      ) : null}
      {blocking ? <BlockDialog item={blocking} onClose={() => setBlocking(undefined)} /> : null}
      {removing ? (
        <ConfirmDialog
          open
          title={t('attack.remove.title', { prefix: removing.limits.prefix })}
          confirmLabel={t('attack.remove')}
          pending={remove.isPending}
          onClose={() => setRemoving(undefined)}
          onConfirm={() =>
            remove.mutate(
              {
                rule: removing.rule,
                view: removing.source.source
                  ? {
                      id: removing.source.source.view_id,
                      version: removing.source.source.view_version,
                    }
                  : undefined,
              },
              { onSuccess: () => setRemoving(undefined) },
            )
          }
        >
          <p>{t('attack.remove.body')}</p>
          {remove.isError ? <ErrorState description={remove.error.message} /> : null}
        </ConfirmDialog>
      ) : null}
    </>
  )
}

/** The busiest five minutes of the last day toward a network, to choose a limit by. */
function useBusiestMinutes(prefix: string | undefined) {
  // api-error-covered: query — a limit can be chosen without the busiest minutes
  const query = useExplorerFlowQuery()
  const { mutate, reset } = query
  useEffect(() => {
    reset()
    if (!prefix) return
    const timer = setTimeout(
      () =>
        mutate({
          view: 'line',
          group_by: [],
          filter: {
            mode: 'include',
            match: 'all',
            conditions: [{ field: 'dst_addr', op: 'cidr', values: [prefix] }],
          },
          dataseries: 'auto',
          from: new Date(Date.now() - 86_400_000).toISOString(),
          to: new Date().toISOString(),
          bucket_seconds: 300,
          metrics: [{ measure: 'bytes', calculation: 'total', role: 'primary' }],
        }),
      600,
    )
    return () => clearTimeout(timer)
  }, [prefix, mutate, reset])
  const points = query.data?.flow?.total_series ?? query.data?.flow?.series ?? []
  return points.reduce((most, point) => {
    const seconds = Number(point.duration_seconds) || 300
    const total = Number(Object.values(point.metrics)[0] ?? 0)
    return Math.max(most, (total * 8) / seconds)
  }, 0)
}

function ProtectDialog({ known, onClose }: { known?: Protected; onClose: () => void }) {
  const { t, locale } = useI18n()
  const { tenant } = useAuth()
  const { push } = useToast()
  const create = useCreateTrafficRule()
  const change = useChangeTrafficRule()
  const [text, setText] = useState(known?.limits.prefix ?? '')
  const [mbps, setMbps] = useState(known ? String(known.limits.mbps) : '')
  const [pps, setPps] = useState(known?.limits.pps ? String(known.limits.pps) : '')
  const [told, setTold] = useState(
    (known?.rule.channels ?? []).flatMap((each) => each.channel_id ?? []),
  )
  const [tried, setTried] = useState(false)
  const [problem, setProblem] = useState('')
  const [busy, setBusy] = useState(false)
  const prefix = networkMeant(text)
  const busiest = useBusiestMinutes(prefix)
  const rate = Number(mbps)

  async function submit(event: FormEvent) {
    event.preventDefault()
    setTried(true)
    if (!prefix || !(rate > 0) || (pps !== '' && !(Number(pps) > 0))) return
    const limits: AttackLimits = { prefix, mbps: rate, ...(pps ? { pps: Number(pps) } : {}) }
    const name = t('attack.rule.name', { prefix })
    const channels = told.map((channel_id) => ({ type: 'saved' as const, channel_id }))
    setProblem('')
    setBusy(true)
    try {
      if (known?.source.source) {
        const source = known.source.source
        await change.mutateAsync({
          rule: known.rule,
          change: { name, channels },
          source: {
            tenant: tenant.id,
            input: {
              view_id: source.view_id,
              view_version: source.view_version,
              every_seconds: source.every_seconds,
              condition: {
                mode: 'ddos_assessment',
                ddos: attackCondition(source.view_version, limits),
              },
            },
          },
        })
      } else {
        await create.mutateAsync({
          name,
          severity: 'critical',
          channels: told,
          every: ATTACK_WINDOW,
          view: trafficView(name, ATTACK_WINDOW, undefined),
          condition: (view) => ({
            mode: 'ddos_assessment',
            ddos: attackCondition(view.version, limits),
          }),
        })
      }
      push({ tone: 'success', title: t('attack.saved'), message: prefix })
      onClose()
    } catch (refused) {
      setProblem(refused instanceof Error ? refused.message : t('attack.failed'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal
      open
      title={known ? t('attack.edit.title', { prefix: known.limits.prefix }) : t('attack.add')}
      onClose={onClose}
    >
      <form className="flex flex-col gap-4" onSubmit={(event) => void submit(event)}>
        <Field
          label={t('attack.network')}
          hint={t('attack.network.hint')}
          error={tried && !prefix ? t('attack.network.bad') : undefined}
          value={text}
          dir="ltr"
          autoComplete="off"
          onChange={(event) => setText(event.target.value)}
        />
        {busiest > 0 ? (
          <p className="text-body">
            {t('attack.rate.busiest', { rate: formatScaledBitRate(busiest, locale) })}
          </p>
        ) : null}
        <Field
          label={t('attack.rate')}
          hint={t('attack.rate.hint')}
          error={tried && !(rate > 0) ? t('traffic.rule.rate.bad') : undefined}
          value={mbps}
          inputMode="decimal"
          onChange={(event) => setMbps(event.target.value)}
        />
        <Field
          label={t('attack.packets')}
          hint={t('attack.packets.hint')}
          error={tried && pps !== '' && !(Number(pps) > 0) ? t('traffic.rule.rate.bad') : undefined}
          value={pps}
          inputMode="numeric"
          onChange={(event) => setPps(event.target.value)}
        />
        <ChannelPicker value={told} onChange={setTold} />
        <p className="text-caption text-muted-foreground">{t('attack.how')}</p>
        {problem ? <ErrorState description={problem} /> : null}
        <div>
          <Button type="submit" variant="primary" disabled={busy}>
            {t('attack.save')}
          </Button>
        </div>
      </form>
    </Modal>
  )
}

/** The addresses inside a network that receive the most right now. */
function useBusiestAddresses(prefix: string) {
  // api-error-covered: query — the address can still be typed
  const query = useExplorerFlowQuery()
  const { mutate } = query
  useEffect(() => {
    mutate({
      view: 'table',
      group_by: ['dst_addr'],
      filter: {
        mode: 'include',
        match: 'all',
        conditions: [{ field: 'dst_addr', op: 'cidr', values: [prefix] }],
      },
      dataseries: 'auto',
      from: new Date(Date.now() - 300_000).toISOString(),
      to: new Date().toISOString(),
      row_limit: 5,
      page_size: 5,
      metrics: [{ measure: 'bytes', calculation: 'total', role: 'primary' }],
    })
  }, [prefix, mutate])
  return (query.data?.flow?.rows ?? []).flatMap((row) =>
    row.other || !row.group.dst_addr
      ? []
      : [
          {
            address: row.group.dst_addr,
            rate: (Number(Object.values(row.metrics)[0] ?? 0) * 8) / 300,
          },
        ],
  )
}

/** What to paste, and what to say. probectl changes nothing itself. */
function BlockDialog({ item, onClose }: { item: Protected; onClose: () => void }) {
  const { t, locale } = useI18n()
  const busiest = useBusiestAddresses(item.limits.prefix)
  const [typed, setTyped] = useState('')
  const [vendor, setVendor] = useState<Vendor>('ios-xe')
  const text = typed || busiest[0]?.address || ''
  const target = networkMeant(text)
  const commands = target ? dropCommands(vendor, target) : undefined
  const rate = busiest.find((each) => networkMeant(each.address) === target)?.rate
  return (
    <Modal open title={t('attack.block.title')} onClose={onClose}>
      <div className="flex flex-col gap-4">
        <p>{t('attack.block.body')}</p>
        <Field
          label={t('attack.block.address')}
          hint={
            busiest.length > 0
              ? t('attack.block.busiest', {
                  list: busiest
                    .slice(0, 3)
                    .map((each) => `${each.address} (${formatScaledBitRate(each.rate, locale)})`)
                    .join(', '),
                })
              : t('attack.block.address.hint')
          }
          error={text !== '' && !target ? t('attack.network.bad') : undefined}
          value={text}
          dir="ltr"
          autoComplete="off"
          onChange={(event) => setTyped(event.target.value)}
        />
        <Select
          label={t('attack.block.vendor')}
          value={vendor}
          options={Object.entries(VENDORS).map(([value, label]) => ({ value, label }))}
          onChange={(event) => setVendor(event.target.value as Vendor)}
        />
        {commands ? (
          <>
            <Step title={t('attack.block.drop')} code={commands.drop.join('\n')} />
            <Step title={t('attack.block.undo')} code={commands.undo.join('\n')} />
            <p>{t('attack.block.provider')}</p>
            <Step
              prose
              title={t('attack.block.message')}
              code={t('attack.block.message.text', {
                target: target ?? '',
                rate: rate
                  ? t('attack.block.message.rate', { rate: formatScaledBitRate(rate, locale) })
                  : '',
              })}
            />
          </>
        ) : null}
      </div>
    </Modal>
  )
}

function Step({ title, code, prose }: { title: string; code: string; prose?: boolean }) {
  return (
    <div className="flex flex-col gap-2">
      <h3 className="font-semibold">{title}</h3>
      <CommandBlock label={title} code={code} prose={prose} />
    </div>
  )
}
