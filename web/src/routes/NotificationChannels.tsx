// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useId, useState } from 'react'
import {
  useNotificationChannels,
  useRemoveNotificationChannel,
  useSaveNotificationChannel,
  useTestNotificationChannel,
} from '../api/notificationChannels'
import type { NotificationChannel, NotificationChannelInput } from '../api/sdk.gen'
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
import { RowActionsMenu } from '../components/RowActionsMenu'
import { useI18n } from '../i18n/useI18n'
import { useTask } from '../lib/useTask'
import { DateTime } from '../time/DateTime'
import { formatHour } from '../time/format'
import { detectedTimeZone } from '../time/zone'

type Kind = NotificationChannel['type']
type Summary = NotificationChannel['summary']

/** A pager wakes somebody up. It is no place for something to read. */
const isPager = (kind: Kind) => kind === 'pagerduty' || kind === 'opsgenie'

const KINDS: Record<Kind, string> = {
  slack: 'Slack',
  teams: 'Microsoft Teams',
  email: 'Email',
  pagerduty: 'PagerDuty',
  opsgenie: 'Opsgenie',
  webhook: 'Webhook',
}

/** Where the tenant hears from probectl: set up once, then chosen by name. */
export function NotificationChannelsCard() {
  const { t } = useI18n()
  const { permissions } = useAuth()
  const channels = useNotificationChannels()
  const [editing, setEditing] = useState<NotificationChannel | 'new'>()
  const may = permissions.includes('alert.write')
  useTask('add-channel', () => may && setEditing('new'))
  const items = channels.data?.items ?? []
  return (
    <Card id="notification-channels">
      <CardHeader
        title={t('notify.title')}
        description={t('notify.description')}
        actions={
          may ? <Button onClick={() => setEditing('new')}>{t('notify.add')}</Button> : undefined
        }
      />
      <CardBody>
        {channels.isPending ? (
          <LoadingState label={t('notify.loading')} />
        ) : channels.isError ? (
          <ErrorState description={t('notify.error')} />
        ) : (
          <ChannelTable items={items} onEdit={may ? setEditing : undefined} />
        )}
      </CardBody>
      {editing ? (
        <Modal
          open
          title={
            editing === 'new' ? t('notify.add') : t('notify.edit.title', { name: editing.name })
          }
          onClose={() => setEditing(undefined)}
        >
          <ChannelEditor
            channel={editing === 'new' ? undefined : editing}
            onDone={() => setEditing(undefined)}
          />
        </Modal>
      ) : null}
    </Card>
  )
}

function ChannelTable({
  items,
  onEdit,
}: {
  items: NotificationChannel[]
  onEdit?: (channel: NotificationChannel) => void
}) {
  const { t } = useI18n()
  const remove = useRemoveNotificationChannel()
  const test = useTestNotificationChannel()
  const [removing, setRemoving] = useState<NotificationChannel>()
  return (
    <div className="flex flex-col gap-3">
      <Table
        caption={t('notify.title')}
        rows={items}
        rowKey={(item) => item.id}
        empty={<EmptyState title={t('notify.none.title')} description={t('notify.none.body')} />}
        columns={[
          {
            key: 'name',
            header: t('notify.column.name'),
            render: (item) => (
              <>
                <strong className="block">{item.name}</strong>
                <span className="text-caption text-muted-foreground">{KINDS[item.type]}</span>
              </>
            ),
          },
          {
            key: 'to',
            header: t('notify.column.to'),
            render: (item) => item.to || KINDS[item.type],
          },
          {
            key: 'hears',
            header: t('notify.column.hears'),
            render: (item) => (
              <>
                <span className="block">
                  {item.used_by.length > 0
                    ? t('notify.hears.rules', { rules: item.used_by.join(', ') })
                    : item.incidents === 'none' && item.summary === 'none'
                      ? t('notify.hears.nothing')
                      : null}
                </span>
                {item.incidents === 'none' ? null : t(`notify.incidents.${item.incidents}`)}
                {item.summary === 'none' ? null : (
                  <span className="block">{t(`notify.hears.${item.summary}`)}</span>
                )}
              </>
            ),
          },
          {
            key: 'last',
            header: t('notify.column.last'),
            render: (item) =>
              item.failed_at ? (
                <>
                  <Badge tone="danger">{t('notify.last.failed')}</Badge>
                  <span className="block text-caption text-muted-foreground">{item.problem}</span>
                </>
              ) : (
                <DateTime value={item.last_sent_at} empty={t('notify.last.none')} />
              ),
          },
          ...(onEdit
            ? [
                {
                  key: 'actions',
                  header: '',
                  render: (item: NotificationChannel) => (
                    <RowActionsMenu
                      label={t('notify.actions', { name: item.name })}
                      actions={[
                        { label: t('notify.test'), onSelect: () => test.mutate({ id: item.id }) },
                        ...(item.summary === 'none'
                          ? []
                          : [
                              {
                                label: t('notify.summary.now'),
                                onSelect: () => test.mutate({ id: item.id, message: 'summary' }),
                              },
                            ]),
                        { label: t('notify.edit'), onSelect: () => onEdit(item) },
                        {
                          label: t('notify.remove'),
                          tone: 'danger',
                          onSelect: () => setRemoving(item),
                        },
                      ]}
                    />
                  ),
                },
              ]
            : []),
        ]}
      />
      <TestAnswer test={test} />
      {removing ? (
        <ConfirmDialog
          open
          title={t('notify.remove.title', { name: removing.name })}
          confirmLabel={t('notify.remove')}
          pending={remove.isPending}
          onClose={() => {
            setRemoving(undefined)
            remove.reset()
          }}
          onConfirm={() => remove.mutate(removing.id, { onSuccess: () => setRemoving(undefined) })}
        >
          <p>{t('notify.remove.body')}</p>
          {remove.isError ? <ErrorState description={remove.error.message} /> : null}
        </ConfirmDialog>
      ) : null}
    </div>
  )
}

function TestAnswer({ test }: { test: ReturnType<typeof useTestNotificationChannel> }) {
  const { t } = useI18n()
  if (test.isPending)
    return (
      <p role="status">
        {t(test.variables?.message === 'summary' ? 'notify.summary.sending' : 'notify.testing')}
      </p>
    )
  if (test.isError)
    return (
      <p role="alert" className="text-destructive">
        {t('notify.testFailed', { reason: test.error.message })}
      </p>
    )
  if (test.isSuccess)
    return (
      <p role="status">
        {t(test.variables?.message === 'summary' ? 'notify.summary.arrived' : 'notify.tested')}
      </p>
    )
  return null
}

/**
 * One channel's fields. It is no form of its own, so that it also fits inside one. With
 * summary, a new channel starts out as a mailbox that gets a summary and nothing else.
 */
export function ChannelEditor({
  channel,
  summary: forSummary = false,
  onDone,
}: {
  channel?: NotificationChannel
  summary?: boolean
  onDone: (saved: NotificationChannel) => void
}) {
  const { t, locale } = useI18n()
  const channels = useNotificationChannels() // api-error-covered: channels — only a hint about mail depends on it
  const save = useSaveNotificationChannel()
  const test = useTestNotificationChannel()
  const [id, setID] = useState(channel?.id)
  const [kind, setKind] = useState<Kind>(channel?.type ?? (forSummary ? 'email' : 'slack'))
  const [name, setName] = useState(channel?.name ?? '')
  const [url, setURL] = useState('')
  const [secret, setSecret] = useState('')
  const [recipients, setRecipients] = useState(channel?.recipients.join(', ') ?? '')
  const [incidents, setIncidents] = useState<NotificationChannel['incidents']>(
    channel?.incidents ?? (forSummary ? 'none' : 'warning'),
  )
  const [summary, setSummary] = useState<Summary>(
    channel?.summary ?? (forSummary ? 'weekly' : 'none'),
  )
  const [hour, setHour] = useState(channel?.summary_hour ?? 8)
  const zone =
    channel && channel.summary !== 'none' ? channel.summary_time_zone : detectedTimeZone()
  const kept = channel?.type === kind
  const keyed = isPager(kind)
  const unnamed = forSummary ? t('notify.summary.name') : KINDS[kind]
  const missing =
    kind === 'email'
      ? recipients.trim() === ''
      : !kept && (keyed ? secret.trim() === '' : url.trim() === '')

  function submit(then: 'close' | 'test' | 'summary') {
    const input: NotificationChannelInput = {
      name: name.trim() || unnamed,
      type: kind,
      incidents,
      summary: isPager(kind) ? 'none' : summary,
      summary_hour: hour,
      summary_time_zone: zone,
      ...(url.trim() ? { url: url.trim() } : {}),
      ...(secret.trim() ? { secret: secret.trim() } : {}),
      ...(kind === 'email'
        ? {
            recipients: recipients
              .split(',')
              .map((each) => each.trim())
              .filter(Boolean),
          }
        : {}),
    }
    save.mutate(
      { id, input },
      {
        onSuccess: (saved) => {
          setID(saved.id)
          setName(saved.name)
          if (then === 'close') onDone(saved)
          else test.mutate({ id: saved.id, message: then })
        },
      },
    )
  }

  return (
    <div className="flex flex-col gap-4">
      <Select
        label={t('notify.kind')}
        value={kind}
        options={Object.entries(KINDS).map(([value, label]) => ({ value, label }))}
        onChange={(event) => setKind(event.target.value as Kind)}
      />
      <Field
        label={t('notify.name')}
        hint={t('notify.name.hint')}
        placeholder={unnamed}
        value={name}
        maxLength={120}
        onChange={(event) => setName(event.target.value)}
      />
      {kind === 'email' ? (
        <Field
          label={t('notify.recipients')}
          hint={
            channels.data?.email_ready === false
              ? t('notify.recipients.notReady')
              : t('notify.recipients.hint')
          }
          value={recipients}
          onChange={(event) => setRecipients(event.target.value)}
        />
      ) : null}
      {keyed || kind === 'webhook' ? (
        <Field
          label={t(keyed ? 'notify.key' : 'notify.signingKey')}
          hint={
            kept && channel?.has_secret ? t('notify.secret.kept') : t(`notify.key.hint.${kind}`)
          }
          type="password"
          autoComplete="off"
          value={secret}
          onChange={(event) => setSecret(event.target.value)}
        />
      ) : null}
      {kind === 'slack' || kind === 'teams' || kind === 'webhook' ? (
        <Field
          label={t('notify.url')}
          hint={
            kept ? t('notify.url.kept', { host: channel?.to ?? '' }) : t(`notify.url.hint.${kind}`)
          }
          placeholder="https://"
          autoComplete="off"
          value={url}
          onChange={(event) => setURL(event.target.value)}
        />
      ) : null}
      {forSummary ? null : (
        <Select
          label={t('notify.incidents')}
          hint={t('notify.incidents.hint')}
          value={incidents}
          options={(['none', 'critical', 'warning', 'info'] as const).map((value) => ({
            value,
            label: t(`notify.incidents.${value}`),
          }))}
          onChange={(event) => setIncidents(event.target.value as NotificationChannel['incidents'])}
        />
      )}
      {isPager(kind) ? null : (
        <Select
          label={t(forSummary ? 'notify.summary.often' : 'notify.summary')}
          hint={t('notify.summary.hint')}
          value={summary}
          options={(['none', 'daily', 'weekly', 'monthly'] as const).map((value) => ({
            value,
            label: t(`notify.summary.${value}`),
          }))}
          onChange={(event) => setSummary(event.target.value as Summary)}
        />
      )}
      {isPager(kind) || summary === 'none' ? null : (
        <Select
          label={t('notify.summary.at')}
          hint={t('notify.summary.at.hint', { zone })}
          value={String(hour)}
          options={Array.from({ length: 24 }, (_, value) => ({
            value: String(value),
            label: formatHour(value, locale),
          }))}
          onChange={(event) => setHour(Number(event.target.value))}
        />
      )}
      {save.isError ? <ErrorState description={save.error.message} /> : null}
      <TestAnswer test={test} />
      <div className="flex flex-wrap gap-2">
        <Button
          variant="primary"
          disabled={missing || save.isPending}
          onClick={() => submit('close')}
        >
          {t('notify.save')}
        </Button>
        <Button
          disabled={missing || save.isPending || test.isPending}
          onClick={() => submit(forSummary && summary !== 'none' ? 'summary' : 'test')}
        >
          {t(
            forSummary && summary !== 'none' ? 'notify.summary.saveAndSend' : 'notify.saveAndTest',
          )}
        </Button>
      </div>
    </div>
  )
}

/** Asks for a summary of the network by mail, from wherever somebody wants one. */
export function SummaryButton() {
  const { t } = useI18n()
  const { permissions } = useAuth()
  const { push } = useToast()
  const [open, setOpen] = useState(false)
  if (!permissions.includes('alert.write')) return null
  return (
    <>
      <Button onClick={() => setOpen(true)}>{t('notify.summary.ask')}</Button>
      {open ? (
        <Modal open title={t('notify.summary.ask')} onClose={() => setOpen(false)}>
          <ChannelEditor
            summary
            onDone={(saved) => {
              setOpen(false)
              push({
                tone: 'success',
                title: t('notify.summary.saved'),
                message: t('notify.summary.where', { name: saved.name }),
              })
            }}
          />
        </Modal>
      ) : null}
    </>
  )
}

/** Who is told: any of the tenant's channels, or a new one made on the spot. */
export function ChannelPicker({
  value,
  onChange,
}: {
  value: string[]
  onChange: (ids: string[]) => void
}) {
  const { t } = useI18n()
  const { permissions } = useAuth()
  const channels = useNotificationChannels()
  const [adding, setAdding] = useState(false)
  const items = channels.data?.items ?? []
  return (
    <fieldset className="flex flex-col gap-2">
      <legend className="pb-2 font-semibold">{t('notify.pick')}</legend>
      {channels.isError ? <ErrorState description={t('notify.error')} /> : null}
      {channels.isSuccess && items.length === 0 && !adding ? (
        <p className="text-caption text-muted-foreground">{t('notify.pick.none')}</p>
      ) : null}
      {items.map((item) => (
        <Choice
          key={item.id}
          label={item.name}
          detail={item.name === KINDS[item.type] ? undefined : KINDS[item.type]}
          on={value.includes(item.id)}
          set={(on) =>
            onChange(on ? [...value, item.id] : value.filter((known) => known !== item.id))
          }
        />
      ))}
      {adding ? (
        <div className="rounded-panel border border-border p-4">
          <ChannelEditor
            onDone={(saved) => {
              setAdding(false)
              if (!value.includes(saved.id)) onChange([...value, saved.id])
            }}
          />
        </div>
      ) : permissions.includes('alert.write') ? (
        <div>
          <Button size="sm" onClick={() => setAdding(true)}>
            {t('notify.add')}
          </Button>
        </div>
      ) : null}
    </fieldset>
  )
}

function Choice({
  label,
  detail,
  on,
  set,
}: {
  label: string
  detail?: string
  on: boolean
  set: (on: boolean) => void
}) {
  const id = useId()
  return (
    <span className="flex items-center gap-2">
      <input id={id} type="checkbox" checked={on} onChange={(event) => set(event.target.checked)} />
      <label htmlFor={id}>
        {label}{' '}
        {detail ? <span className="text-caption text-muted-foreground">{detail}</span> : null}
      </label>
    </span>
  )
}
