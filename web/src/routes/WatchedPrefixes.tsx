// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useId, useState, type FormEvent } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import {
  useRemoveWatchedPrefix,
  useSaveWatchedPrefix,
  useWatchedPrefixes,
} from '../api/watchedPrefixes'
import { useNotificationChannels } from '../api/notificationChannels'
import type { BGPWatchedPrefix } from '../api/sdk.gen'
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
  Table,
  useToast,
  type BadgeTone,
} from '../components'
import { RowActionsMenu } from '../components/RowActionsMenu'
import { useI18n } from '../i18n/useI18n'
import { PublicDataPrompt } from './PublicData'
import { RouteLookupCard } from './RouteLookupCard'
import { announcers, isWatched, parseNetworks, prefixState, type PrefixState } from './routeLookup'

const TONE: Record<PrefixState, BadgeTone> = {
  reading: 'info',
  hijack: 'danger',
  invalid: 'danger',
  gone: 'danger',
  carried: 'neutral',
  parts: 'neutral',
  few: 'warning',
  unmeasured: 'neutral',
  unheard: 'neutral',
  blind: 'danger',
  fine: 'success',
}

/** Looking up a route, and the prefixes that someone looked up or watches. */
export function WatchedPrefixes() {
  const { t } = useI18n()
  const { tenant, permissions } = useAuth()
  const list = useWatchedPrefixes(tenant.id)
  const [params] = useSearchParams()
  const [picked, setOpened] = useState('')
  const [watching, setWatching] = useState('')
  if (!permissions.includes('events.read')) return null
  // What somebody watches comes first. The rest was only looked up once.
  const items = [...(list.data?.items ?? [])].sort(
    (a, b) => Number(isWatched(b)) - Number(isWatched(a)),
  )
  const watched = items.find((item) => item.id === watching)
  // An incident leads here with the prefix that it is about.
  const open = items.find((item) =>
    picked ? item.id === picked : item.prefix === params.get('prefix'),
  )
  return (
    <>
      <RouteLookupCard open={open} onOpen={setOpened} onWatch={(item) => setWatching(item.id)} />
      <Card>
        <CardHeader title={t('route.list.title')} description={t('route.list.description')} />
        <CardBody>
          {list.isPending ? (
            <LoadingState label={t('route.lookup.loading')} />
          ) : list.isError ? (
            <ErrorState description={t('route.lookup.error')} />
          ) : (
            <PrefixTable
              items={items}
              onOpen={setOpened}
              onWatch={(item) => setWatching(item.id)}
            />
          )}
        </CardBody>
      </Card>
      {watched ? <WatchDialog item={watched} onClose={() => setWatching('')} /> : null}
    </>
  )
}

function PrefixTable({
  items,
  onOpen,
  onWatch,
}: {
  items: BGPWatchedPrefix[]
  onOpen: (id: string) => void
  onWatch: (item: BGPWatchedPrefix) => void
}) {
  const { t } = useI18n()
  const { permissions } = useAuth()
  const remove = useRemoveWatchedPrefix()
  const [removing, setRemoving] = useState<BGPWatchedPrefix>()
  return (
    <>
      <Table
        caption={t('route.list.title')}
        rows={items}
        rowKey={(item) => item.id}
        empty={
          <EmptyState
            title={t('route.list.empty.title')}
            description={t('route.list.empty.body')}
          />
        }
        columns={[
          {
            key: 'prefix',
            header: t('route.list.column.prefix'),
            render: (item) => (
              <Button
                variant="ghost"
                className="px-0"
                aria-label={t('route.list.open', { prefix: item.prefix })}
                onClick={() => onOpen(item.id)}
              >
                <strong dir="ltr">{item.prefix}</strong>
              </Button>
            ),
          },
          {
            key: 'by',
            header: t('route.announcedBy'),
            render: (item) =>
              announcers(item).length === 0
                ? '—'
                : announcers(item).map((origin) => (
                    <span key={origin.asn} className="block">
                      {origin.name ? `${origin.name} (AS${origin.asn})` : `AS${origin.asn}`}
                    </span>
                  )),
          },
          {
            key: 'seen',
            header: t('route.seenBy'),
            render: (item) =>
              item.latest?.counts || item.routers.length > 0 ? (
                <>
                  {item.latest?.counts ? (
                    <span className="block">
                      {t('route.seenBy.value', {
                        seen: item.latest.counts.visible_peers,
                        all: item.latest.counts.eligible_peers,
                      })}
                    </span>
                  ) : null}
                  {item.routers.map((router) => (
                    <span key={router.router_id} className="block">
                      {t(
                        !router.connected
                          ? 'routers.seen.silent'
                          : router.origins.length > 0
                            ? 'routers.seen.yes'
                            : router.tells_own
                              ? 'routers.seen.no'
                              : 'routers.seen.unheard',
                        { router: router.router },
                      )}
                    </span>
                  ))}
                </>
              ) : (
                '—'
              ),
          },
          {
            key: 'state',
            header: t('route.list.column.state'),
            render: (item) => {
              const state = prefixState(item)
              return (
                <span className="flex flex-wrap items-center gap-2">
                  <Badge
                    tone={
                      (state === 'gone' || state === 'blind') && !isWatched(item)
                        ? 'neutral'
                        : TONE[state]
                    }
                  >
                    {t(`route.state.${state}`)}
                  </Badge>
                  {isWatched(item) ? null : (
                    <span className="text-caption text-muted-foreground">
                      {t('route.state.notWatched')}
                    </span>
                  )}
                </span>
              )
            },
          },
          ...(permissions.includes('alert.write')
            ? [
                {
                  key: 'actions',
                  header: '',
                  render: (item: BGPWatchedPrefix) => (
                    <RowActionsMenu
                      label={t('route.list.actions', { prefix: item.prefix })}
                      actions={[
                        {
                          label: t(isWatched(item) ? 'route.watch.edit' : 'route.watch.action'),
                          onSelect: () => onWatch(item),
                        },
                        {
                          label: t('route.list.stop'),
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
      {removing ? (
        <ConfirmDialog
          open
          title={t('route.list.stop.title', { prefix: removing.prefix })}
          confirmLabel={t('route.list.stop')}
          pending={remove.isPending}
          onClose={() => setRemoving(undefined)}
          onConfirm={() => remove.mutate(removing.id, { onSuccess: () => setRemoving(undefined) })}
        >
          <p>{t('route.list.stop.body')}</p>
          {remove.isError ? <ErrorState description={remove.error.message} /> : null}
        </ConfirmDialog>
      ) : null}
    </>
  )
}

/** What to be told about a prefix. The networks that announce it today are filled in. */
function WatchDialog({ item, onClose }: { item: BGPWatchedPrefix; onClose: () => void }) {
  const { t } = useI18n()
  const save = useSaveWatchedPrefix()
  const { push } = useToast()
  // api-error-covered: channels — the prefix can be watched without knowing who hears about it
  const channels = useNotificationChannels()
  const nobodyHears =
    channels.data?.items.every((channel) => (channel.incidents ?? 'none') === 'none') ?? false
  const already = isWatched(item)
  const expected =
    item.expected_origins.length > 0 ? item.expected_origins : announcers(item).map((o) => o.asn)
  const [networks, setNetworks] = useState(expected.map((asn) => `AS${asn}`).join(', '))
  const [origin, setOrigin] = useState(already ? item.alert_on_origin : true)
  const [invalid, setInvalid] = useState(already ? item.alert_on_rpki_invalid : true)
  const [gone, setGone] = useState(already ? item.alert_on_loss : true)
  const [few, setFew] = useState(already ? item.alert_on_partial : true)
  const [way, setWay] = useState(item.alert_on_path)
  const [share, setShare] = useState(String(item.minimum_visible_basis_points / 100))
  const [tried, setTried] = useState(false)
  const parsed = parseNetworks(networks)
  const wrong = !parsed
    ? t('route.watch.networks.bad')
    : origin && parsed.length === 0
      ? t('route.watch.networks.missing')
      : undefined

  function submit(event: FormEvent) {
    event.preventDefault()
    setTried(true)
    if (wrong || !parsed) return
    save.mutate(
      {
        prefix: item.prefix,
        minimum_visible_basis_points: Math.round(Number(share) * 100),
        expected_origins: parsed,
        alert_on_origin: origin,
        alert_on_rpki_invalid: invalid,
        alert_on_loss: gone,
        alert_on_partial: few,
        alert_on_path: way,
      },
      {
        onSuccess: () => {
          push({ tone: 'success', title: t('route.watch.saved', { prefix: item.prefix }) })
          onClose()
        },
      },
    )
  }

  return (
    <Modal open onClose={onClose} title={t('route.watch.title', { prefix: item.prefix })}>
      <form className="flex flex-col gap-4" onSubmit={submit}>
        <Field
          label={t('route.watch.networks')}
          hint={t('route.watch.networks.hint')}
          error={tried ? wrong : undefined}
          value={networks}
          dir="ltr"
          onChange={(event) => setNetworks(event.target.value)}
        />
        <fieldset className="flex flex-col gap-2">
          <legend className="pb-2 font-semibold">{t('route.watch.tell')}</legend>
          <Choice label={t('route.watch.origin')} on={origin} set={setOrigin} />
          <Choice label={t('route.watch.invalid')} on={invalid} set={setInvalid} />
          <Choice label={t('route.watch.gone')} on={gone} set={setGone} />
          <Choice label={t('route.watch.few')} on={few} set={setFew} />
          <Choice label={t('route.watch.way')} on={way} set={setWay} />
        </fieldset>
        {few ? (
          <Field
            label={t('route.watch.share')}
            type="number"
            min="1"
            max="100"
            step="1"
            required
            value={share}
            onChange={(event) => setShare(event.target.value)}
          />
        ) : null}
        {invalid ? <PublicDataPrompt source="route-origins" /> : null}
        <p className="text-caption text-muted-foreground">
          {t('route.watch.speed')} <Link to="/alerts">{t('route.watch.who')}</Link>
        </p>
        {nobodyHears ? (
          <p role="status" className="text-data text-status-warning">
            {t('route.watch.nobody')}
          </p>
        ) : null}
        {save.isError ? (
          <ErrorState description={t('route.watch.failed', { reason: save.error.message })} />
        ) : null}
        <div className="flex justify-end">
          <Button type="submit" variant="primary" disabled={save.isPending}>
            {t('route.watch.save')}
          </Button>
        </div>
      </form>
    </Modal>
  )
}

function Choice({ label, on, set }: { label: string; on: boolean; set: (on: boolean) => void }) {
  const id = useId()
  return (
    <span className="flex items-center gap-2">
      <input
        id={id}
        type="checkbox"
        className="mt-1"
        checked={on}
        onChange={(event) => set(event.target.checked)}
      />
      <label htmlFor={id}>{label}</label>
    </span>
  )
}
