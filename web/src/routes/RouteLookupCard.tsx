// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent } from 'react'
import { usePublicData } from '../api/publicData'
import { useNetworkNames, useRouteChanges, useSaveWatchedPrefix } from '../api/watchedPrefixes'
import type { BGPASPathEvent, BGPWatchedPrefix } from '../api/sdk.gen'
import { useAuth } from '../auth/useAuth'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ErrorState,
  Field,
  LoadingState,
  Table,
  type BadgeTone,
} from '../components'
import { useI18n } from '../i18n/useI18n'
import { DateTime } from '../time/DateTime'
import { BGPASPathHistory } from './BGPASPathHistory'
import { BGPRPKIPosture } from './BGPRPKIPosture'
import { BGPVisibilityHistory } from './BGPVisibilityHistory'
import { RoutesOfOwnRouters } from './OwnRouters'
import { PublicDataPrompt } from './PublicData'
import { RouteChangeStrip } from './RouteChangeStrip'
import { RouteSteps } from './RouteSteps'
import {
  announcers,
  isWatched,
  momentOf,
  networksOf,
  pathsNow,
  prefixMeant,
  routeChanges,
} from './routeLookup'

const HOURS = 24

const FINDING = {
  unexpected_origin: 'route.finding.hijack',
  rpki_invalid: 'route.finding.invalid',
  no_route: 'route.finding.noRoute',
} as const

const RPKI_TONE: Record<BGPWatchedPrefix['origins'][number]['rpki'], BadgeTone> = {
  valid: 'success',
  invalid: 'danger',
  not_found: 'neutral',
  unknown: 'neutral',
}

/** Ask about any prefix: who announces it, who sees it, and what changed. */
export function RouteLookupCard({
  open,
  onOpen,
  onWatch,
}: {
  open: BGPWatchedPrefix | undefined
  onOpen: (id: string) => void
  onWatch: (item: BGPWatchedPrefix) => void
}) {
  const { t } = useI18n()
  const { permissions } = useAuth()
  const save = useSaveWatchedPrefix()
  const [text, setText] = useState('')
  const [bad, setBad] = useState(false)
  const may = permissions.includes('alert.write')

  function submit(event: FormEvent) {
    event.preventDefault()
    const prefix = prefixMeant(text)
    setBad(!prefix)
    if (prefix) lookUp(prefix)
  }

  function lookUp(prefix: string) {
    setText(prefix)
    save.mutate(
      { prefix, minimum_visible_basis_points: 9500 },
      { onSuccess: (item) => onOpen(item.id) },
    )
  }

  return (
    <Card>
      <CardHeader title={t('route.lookup.title')} description={t('route.lookup.description')} />
      <CardBody>
        <div className="flex flex-col gap-4">
          <PublicDataPrompt source="routes" />
          {may ? (
            <form className="flex flex-wrap items-start gap-3" onSubmit={submit}>
              <Field
                className="flex-1 basis-64"
                label={t('route.lookup.field')}
                hint={t('route.lookup.hint')}
                error={bad ? t('route.lookup.invalid') : undefined}
                value={text}
                dir="ltr"
                autoComplete="off"
                spellCheck={false}
                onChange={(event) => {
                  setText(event.target.value)
                  setBad(false)
                }}
              />
              <Button className="mt-6" type="submit" variant="primary" disabled={save.isPending}>
                {t('route.lookup.action')}
              </Button>
            </form>
          ) : (
            <p>{t('route.lookup.readonly')}</p>
          )}
          {save.isError ? (
            <ErrorState description={t('route.lookup.failed', { reason: save.error.message })} />
          ) : null}
          {open ? (
            <RouteAnswer
              key={open.id}
              item={open}
              onWatch={may ? onWatch : undefined}
              onLookUp={may ? lookUp : undefined}
            />
          ) : null}
        </div>
      </CardBody>
    </Card>
  )
}

function RouteAnswer({
  item,
  onWatch,
  onLookUp,
}: {
  item: BGPWatchedPrefix
  onWatch?: (item: BGPWatchedPrefix) => void
  onLookUp?: (prefix: string) => void
}) {
  const { t } = useI18n()
  const { tenant, permissions } = useAuth()
  const own = item.routers.length > 0
  const looked = item.latest?.observed_at ?? (own ? 'own' : '')
  const changes = useRouteChanges(tenant.id, item.id, HOURS, looked)
  const events = changes.data?.items ?? []
  const paths = pathsNow(events)
  const moved = routeChanges(events)
  const names = useNetworkNames([
    ...item.findings.map((finding) => finding.asn).filter((asn) => asn > 0),
    ...paths.flatMap((path) => [...path.through, ...path.from]),
    ...announcers(item).map((origin) => origin.asn),
    ...moved
      .map((event) => event.router?.neighbor_asn ?? event.public_source?.peer_asn ?? 0)
      .filter((asn) => asn > 0),
  ]) // api-error-covered: names — a network without a name shows its number
  const near = [item, ...(item.larger ? [item.larger] : []), ...item.smaller]
  const given = near.flatMap((route) => route.origins)
  const called = (asn: number) => {
    const known = names.data?.get(asn) || given.find((origin) => origin.asn === asn)?.name
    return known ? `${known} (AS${asn})` : `AS${asn}`
  }
  const counts = item.latest?.counts
  const strange = item.findings.find((finding) => finding.kind === 'unexpected_origin')

  return (
    <section aria-label={item.prefix} className="flex flex-col gap-5 border-t border-border pt-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="text-title font-semibold" dir="ltr">
          {item.prefix}
        </h3>
        {onWatch && looked ? (
          <Button variant={isWatched(item) ? 'secondary' : 'primary'} onClick={() => onWatch(item)}>
            {t(isWatched(item) ? 'route.watch.edit' : 'route.watch.action')}
          </Button>
        ) : null}
      </div>
      {item.findings.map((finding) => (
        <div
          key={`${finding.kind}|${finding.prefix}|${finding.asn}|${finding.collector}`}
          role="alert"
          className="flex flex-col gap-1 rounded-panel border border-destructive px-4 py-3"
        >
          <strong>
            {t(FINDING[finding.kind], {
              network: called(finding.asn),
              prefix: finding.prefix,
              router: finding.router ?? '',
            })}
          </strong>
          <Sentence
            text={
              finding.kind === 'no_route'
                ? 'route.finding.lost'
                : finding.router
                  ? 'route.finding.heard'
                  : 'route.finding.since'
            }
            when={finding.since}
            vars={{ seen: finding.peers, router: finding.router ?? '' }}
          />
        </div>
      ))}
      {strange ? (
        <RouteSteps
          prefix={strange.prefix}
          watched={item.prefix}
          network={called(strange.asn)}
          carriers={[]}
        />
      ) : null}
      {own ? <RoutesOfOwnRouters prefix={item.prefix} /> : null}
      {!item.latest ? (
        <Reading />
      ) : (
        <>
          {!counts ? (
            <p role="status">{t('route.unmeasured')}</p>
          ) : counts.visible_peers === 0 ? (
            <Unannounced item={item} called={called} onLookUp={onLookUp} />
          ) : (
            <dl className="grid gap-4 sm:grid-cols-3">
              <Fact label={t('route.announcedBy')}>
                {item.origins.map((origin) => (
                  <span key={origin.asn} className="block font-semibold">
                    {called(origin.asn)}
                  </span>
                ))}
              </Fact>
              <Fact label={t('route.seenBy')}>
                <span className="font-semibold">
                  {t('route.seenBy.value', {
                    seen: counts.visible_peers,
                    all: counts.eligible_peers,
                  })}
                </span>
                <span className="block text-caption text-muted-foreground">
                  {t('route.seenBy.hint')}
                </span>
              </Fact>
              <Fact label={t('route.rpki')}>
                {item.origins.map((origin) => (
                  <Signed key={origin.asn} {...origin} />
                ))}
              </Fact>
            </dl>
          )}
        </>
      )}
      {announcers(item).some((origin) => origin.rpki === 'unknown') ? (
        <PublicDataPrompt source="route-origins" />
      ) : null}
      {looked ? (
        <>
          {changes.isPending ? (
            <LoadingState label={t('route.changes.loading')} />
          ) : changes.isError ? (
            <ErrorState description={t('route.changes.error')} />
          ) : (
            <>
              {names.data?.size === 0 ? (
                <PublicDataPrompt source="networks">
                  <p>{t('route.names.off')}</p>
                </PublicDataPrompt>
              ) : null}
              {paths.length > 0 ? (
                <div className="flex flex-col gap-3">
                  <h4 className="font-semibold">{t('route.paths.title')}</h4>
                  <Table
                    caption={t('route.paths.title')}
                    rows={paths}
                    rowKey={(path) => path.through.join(' ') || 'direct'}
                    columns={[
                      {
                        key: 'path',
                        header: t('route.paths.column.path'),
                        render: (path) =>
                          path.through.length === 0 ? (
                            <strong>{t('route.paths.direct')}</strong>
                          ) : (
                            <span className="flex flex-wrap items-center gap-2">
                              {t('route.paths.through')}
                              <Path networks={path.through} called={called} />
                            </span>
                          ),
                      },
                      {
                        key: 'from',
                        header: t('route.changes.column.from'),
                        render: (path) => <Names networks={path.from} called={called} />,
                      },
                      {
                        key: 'seen',
                        header: t('route.paths.column.seen'),
                        numeric: true,
                        render: (path) => path.from.length,
                      },
                    ]}
                  />
                </div>
              ) : null}
              <Changes events={moved} until={changes.dataUpdatedAt} called={called} />
            </>
          )}
          {item.latest ? (
            <p className="text-caption text-muted-foreground">
              <Sentence
                text="route.asOf"
                when={item.latest.observed_at}
                vars={{ collector: item.latest.collector }}
              />{' '}
              {t('route.source')}
            </p>
          ) : null}
        </>
      ) : null}
      <div>
        {item.smaller_count > 0 ? <Parts item={item} called={called} /> : null}
        <Fold title={t('route.looks')}>
          <BGPVisibilityHistory tenant={tenant.id} monitorID={item.id} prefix={item.prefix} />
        </Fold>
        <Fold title={t('route.records')}>
          <BGPASPathHistory tenant={tenant.id} monitorID={item.id} prefix={item.prefix} />
        </Fold>
        {permissions.includes('entities.read') ? (
          <Fold title={t('route.owned')}>
            <BGPRPKIPosture tenant={tenant.id} monitor={item} />
          </Fold>
        ) : null}
      </div>
    </section>
  )
}

/** Why a prefix has no route: a larger block carries it, or only its parts have one. */
function Unannounced({
  item,
  called,
  onLookUp,
}: {
  item: BGPWatchedPrefix
  called: (asn: number) => string
  onLookUp?: (prefix: string) => void
}) {
  const { t } = useI18n()
  const larger = item.larger
  if (!larger) {
    const text = item.smaller_count > 0 ? 'route.parts.only' : 'route.nobody'
    return <p role="status">{t(text, { prefix: item.prefix })}</p>
  }
  return (
    <div role="status" className="flex flex-wrap items-center gap-3">
      <p>
        {t('route.larger', {
          prefix: item.prefix,
          larger: larger.prefix,
          network: larger.origins.map((origin) => called(origin.asn)).join(', '),
        })}
      </p>
      {onLookUp ? (
        <Button onClick={() => onLookUp(larger.prefix)}>
          {t('route.larger.action', { prefix: larger.prefix })}
        </Button>
      ) : null}
    </div>
  )
}

/** The routes inside a prefix. Routers prefer them, whoever announces them. */
function Parts({ item, called }: { item: BGPWatchedPrefix; called: (asn: number) => string }) {
  const { t } = useI18n()
  const count = `${item.smaller_count}${item.smaller_more ? '+' : ''}`
  const title = t('route.parts.title', { count })
  return (
    <Fold title={title} opened={item.latest?.counts?.visible_peers === 0}>
      <Table
        caption={title}
        rows={item.smaller}
        rowKey={(route) => route.prefix}
        columns={[
          {
            key: 'prefix',
            header: t('route.list.column.prefix'),
            render: (route) => <span dir="ltr">{route.prefix}</span>,
          },
          {
            key: 'by',
            header: t('route.announcedBy'),
            render: (route) => route.origins.map((origin) => called(origin.asn)).join(', '),
          },
          {
            key: 'rpki',
            header: t('route.rpki'),
            render: (route) =>
              route.origins.map((origin) => <Signed key={origin.asn} {...origin} />),
          },
        ]}
      />
      {item.smaller.length < item.smaller_count ? (
        <p className="pt-2 text-caption text-muted-foreground">
          {t('route.parts.first', { shown: item.smaller.length, count })}
        </p>
      ) : null}
    </Fold>
  )
}

function Signed({ rpki }: { rpki: BGPWatchedPrefix['origins'][number]['rpki'] }) {
  const { t } = useI18n()
  return (
    <span className="block">
      <Badge tone={RPKI_TONE[rpki]}>{t(`route.rpki.${rpki}`)}</Badge>
    </span>
  )
}

/** A detail that is loaded when someone opens it. */
function Fold({
  title,
  opened = false,
  children,
}: {
  title: string
  opened?: boolean
  children: React.ReactNode
}) {
  const [open, setOpen] = useState(opened)
  return (
    <details open={open} onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>{title}</summary>
      {open ? <div className="pt-3">{children}</div> : null}
    </details>
  )
}

/** The first look takes minutes, so it says what it does and why. */
function Reading() {
  const { t } = useI18n()
  const sources = usePublicData() // api-error-covered: sources — without the source's state, the waiting text stands alone
  const routes = sources.data?.items.find((item) => item.source === 'routes')
  if (routes && !routes.on) return null // nothing is being read: the prompt above says how to turn it on
  // It keeps a table once it has read one. Until somebody looks a prefix up there is none.
  if (routes?.status === 'ok' && routes.last_success)
    return <p role="status">{t('route.reading.quick')}</p>
  return (
    <div role="status" className="flex flex-col gap-1">
      <strong>{t('route.reading.title')}</strong>
      <p>{t('route.reading.body')}</p>
      {routes?.on && routes.detail ? (
        <p className="text-caption text-muted-foreground">{routes.detail}</p>
      ) : null}
    </div>
  )
}

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-1">
      <dt className="text-caption text-muted-foreground">{label}</dt>
      <dd>{children}</dd>
    </div>
  )
}

const NAMED = 4

/** The first few names, and the rest when someone asks. */
function Names({ networks, called }: { networks: number[]; called: (asn: number) => string }) {
  const { t } = useI18n()
  const [all, setAll] = useState(networks.length <= NAMED)
  return (
    <span className="text-caption text-muted-foreground">
      {(all ? networks : networks.slice(0, NAMED)).map(called).join(', ')}{' '}
      {all ? null : (
        <Button variant="ghost" size="sm" className="px-1" onClick={() => setAll(true)}>
          {t('route.paths.more', { count: networks.length - NAMED })}
        </Button>
      )}
    </span>
  )
}

function Path({ networks, called }: { networks: number[]; called: (asn: number) => string }) {
  return (
    <ol className="flex flex-wrap items-center gap-x-2 gap-y-1" dir="ltr">
      {networks.map((asn, index) => (
        <li key={`${index}-${asn}`} className="flex items-center gap-2">
          {index > 0 ? <span aria-hidden="true">→</span> : null}
          {called(asn)}
        </li>
      ))}
    </ol>
  )
}

const SHOWN = 20

function Changes({
  events,
  until,
  called,
}: {
  events: BGPASPathEvent[]
  until: number
  called: (asn: number) => string
}) {
  const { t } = useI18n()
  if (events.length === 0) {
    return (
      <div className="flex flex-col gap-1">
        <h4 className="font-semibold">{t('route.changes.title')}</h4>
        <p>{t('route.changes.none')}</p>
      </div>
    )
  }
  return (
    <div className="flex flex-col gap-3">
      <h4 className="font-semibold">{t('route.changes.title')}</h4>
      <RouteChangeStrip events={events} hours={HOURS} until={until} />
      <Table
        caption={t('route.changes.title')}
        rows={events.slice(0, SHOWN)}
        rowKey={(event) => event.id}
        columns={[
          {
            key: 'when',
            header: t('route.changes.column.when'),
            render: (event) => <DateTime value={new Date(momentOf(event)).toISOString()} />,
          },
          {
            key: 'what',
            header: t('route.changes.column.what'),
            render: (event) => (
              <Badge tone={event.kind === 'withdrawal' ? 'warning' : 'info'}>
                {t(`route.change.${event.kind as 'announcement' | 'withdrawal' | 'path_change'}`)}
              </Badge>
            ),
          },
          {
            key: 'from',
            header: t('route.changes.column.from'),
            render: (event) => <SeenFrom event={event} called={called} />,
          },
          {
            key: 'path',
            header: t('route.changes.column.path'),
            render: (event) => (
              <Path networks={networksOf(event.current ?? event.previous)} called={called} />
            ),
          },
        ]}
      />
    </div>
  )
}

/** Who saw a change: an own router, which says from whom it has the route, or a public network. */
function SeenFrom({ event, called }: { event: BGPASPathEvent; called: (asn: number) => string }) {
  const { t } = useI18n()
  const router = event.router
  if (!router) return called(event.public_source?.peer_asn ?? 0)
  return (
    <span>
      <bdi>{router.router}</bdi>
      <span className="block text-caption text-muted-foreground">
        {router.neighbor
          ? t('routers.seen.from', { network: called(router.neighbor_asn) })
          : t('routers.seen.choice')}
      </span>
    </span>
  )
}

/** A translated sentence with a point in time inside it. */
function Sentence({
  text,
  when,
  vars,
}: {
  text: 'route.asOf' | 'route.finding.since' | 'route.finding.heard' | 'route.finding.lost'
  when: string
  vars: Record<string, string | number>
}) {
  const { t } = useI18n()
  const [before, after] = t(text, { ...vars, when: '\u0000' }).split('\u0000')
  return (
    <span>
      {before}
      <DateTime value={when} />
      {after}
    </span>
  )
}
