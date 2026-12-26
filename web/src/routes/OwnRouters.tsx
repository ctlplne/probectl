// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState } from 'react'
import { useNetworkNames } from '../api/watchedPrefixes'
import { useInvalidRoutes, useRemoveRouter, useRouters, useRoutesTo } from '../api/routers'
import type { BGPRoute, BGPRouter, BGPRouterNeighbor } from '../api/sdk.gen'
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
  LoadingState,
  Table,
  type BadgeTone,
} from '../components'
import { RowActionsMenu } from '../components/RowActionsMenu'
import { useI18n } from '../i18n/useI18n'
import { DateTime } from '../time/DateTime'
import { ConnectBgpRouter } from './ConnectBgpRouter'
import { PublicDataPrompt } from './PublicData'

/** The tenant's own routers: who tells its routes, from whom it has them, and what is wrong with them. */
export function OwnRouters() {
  const { t } = useI18n()
  const { tenant, permissions } = useAuth()
  const [connecting, setConnecting] = useState(false)
  const routers = useRouters(tenant.id, connecting)
  if (!permissions.includes('events.read')) return null
  const connect = permissions.includes('agent.write') ? (
    <Button variant="primary" onClick={() => setConnecting(true)}>
      {t('routers.connect')}
    </Button>
  ) : undefined
  const items = routers.data?.items ?? []
  return (
    <Card>
      <CardHeader
        title={t('routers.title')}
        description={t('routers.description')}
        actions={items.length > 0 ? connect : undefined}
      />
      <CardBody>
        {routers.isPending ? (
          <LoadingState label={t('routers.loading')} />
        ) : routers.isError ? (
          <ErrorState description={t('routers.error')} />
        ) : items.length === 0 ? (
          <EmptyState
            icon="path"
            title={t('routers.empty.title')}
            description={t('routers.empty.body')}
            action={connect}
          />
        ) : (
          <div className="flex flex-col gap-4">
            <RouterTable routers={items} />
            <InvalidRoutes />
          </div>
        )}
      </CardBody>
      {connecting ? (
        <ConnectBgpRouter
          known={items}
          failed={routers.isError}
          onClose={() => setConnecting(false)}
        />
      ) : null}
    </Card>
  )
}

function RouterTable({ routers }: { routers: BGPRouter[] }) {
  const { t } = useI18n()
  const { permissions } = useAuth()
  const remove = useRemoveRouter()
  const [removing, setRemoving] = useState<BGPRouter>()
  const called = useCalled(routers.flatMap((router) => router.neighbors.map((n) => n.asn)))
  return (
    <>
      <Table
        caption={t('routers.title')}
        rows={routers}
        rowKey={(router) => router.id}
        columns={[
          {
            key: 'router',
            header: t('routers.column.router'),
            render: (router) => (
              <span>
                <strong dir="ltr">{router.name}</strong>
                <span className="block text-caption text-muted-foreground">
                  {router.description}
                </span>
              </span>
            ),
          },
          {
            key: 'state',
            header: t('routers.column.state'),
            render: (router) => (
              <span>
                <Badge tone={router.connected_at ? 'success' : 'danger'}>
                  {t(router.connected_at ? 'routers.state.connected' : 'routers.state.lost')}
                </Badge>
                <span className="block text-caption text-muted-foreground">
                  <Moment
                    text="routers.since"
                    when={router.connected_at ?? router.lost_at ?? router.heard_at}
                  />
                </span>
                {router.agent ? (
                  <span className="block text-caption text-muted-foreground">
                    {t(router.agent_online ? 'routers.beside' : 'routers.beside.offline', {
                      agent: router.agent,
                    })}
                  </span>
                ) : null}
                {router.left_out ? (
                  <span className="block text-caption text-status-warning">
                    {t('routers.leftOut', { count: router.left_out })}
                  </span>
                ) : null}
                {router.unreadable ? (
                  <span className="block text-caption text-status-warning">
                    {t('routers.unreadable', { count: router.unreadable })}
                  </span>
                ) : null}
              </span>
            ),
          },
          {
            key: 'neighbors',
            header: t('routers.column.neighbors'),
            render: (router) => (
              <ul className="flex flex-col gap-1">
                {router.neighbors
                  .filter((neighbor) => neighbor.address)
                  .map((neighbor) => (
                    <li key={neighbor.id}>
                      <Neighbor neighbor={neighbor} called={called} silent={!router.connected_at} />
                    </li>
                  ))}
              </ul>
            ),
          },
          ...(permissions.includes('agent.write') && routers.some((router) => !router.connected_at)
            ? [
                {
                  key: 'actions',
                  header: '',
                  render: (router: BGPRouter) =>
                    router.connected_at ? null : (
                      <RowActionsMenu
                        label={t('routers.actions', { router: router.name })}
                        actions={[
                          {
                            label: t('routers.remove'),
                            tone: 'danger',
                            onSelect: () => setRemoving(router),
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
          title={t('routers.remove.title', { router: removing.name })}
          confirmLabel={t('routers.remove')}
          pending={remove.isPending}
          onClose={() => setRemoving(undefined)}
          onConfirm={() => remove.mutate(removing.id, { onSuccess: () => setRemoving(undefined) })}
        >
          <p>{t('routers.remove.body')}</p>
          {remove.isError ? <ErrorState description={remove.error.message} /> : null}
        </ConfirmDialog>
      ) : null}
    </>
  )
}

function Neighbor({
  neighbor,
  called,
  silent,
}: {
  neighbor: BGPRouterNeighbor
  called: (asn: number) => string
  /** The router does not speak now, so this is what it said last. */
  silent: boolean
}) {
  const { t } = useI18n()
  const who = [
    called(neighbor.asn),
    <bdi key="address"> {neighbor.address}</bdi>,
    neighbor.table ? ` · ${neighbor.table}` : '',
  ]
  return (
    <span className="flex flex-wrap items-baseline gap-x-2">
      <span>{who}</span>
      {neighbor.up_since ? (
        <span className="text-caption text-muted-foreground">
          {t(silent ? 'routers.neighbor.then' : 'routers.neighbor.up', {
            count: neighbor.prefixes,
          })}
        </span>
      ) : (
        <span className="text-caption text-destructive">
          {neighbor.down_since ? (
            <Moment text="routers.neighbor.down" when={neighbor.down_since} />
          ) : (
            t('routers.neighbor.unknown')
          )}
        </span>
      )}
    </span>
  )
}

/** The routes that break the signed origins. A route that is used comes first. */
function InvalidRoutes() {
  const { t } = useI18n()
  const { tenant } = useAuth()
  const list = useInvalidRoutes(tenant.id)
  if (list.isPending) return <LoadingState label={t('routers.invalid.loading')} />
  if (list.isError) return <ErrorState description={t('routers.invalid.error')} />
  const { signed_origins: signed, items, invalid = 0, compared = 0 } = list.data
  return (
    <section
      aria-label={t('routers.invalid.title')}
      className="flex flex-col gap-3 border-t border-border pt-4"
    >
      <h3 className="font-semibold">{t('routers.invalid.title')}</h3>
      {signed.on && signed.as_of ? null : <PublicDataPrompt source="route-origins" />}
      {!signed.current ? (
        signed.on ? (
          <p role="status">
            {signed.as_of ? (
              <Moment text="routers.invalid.stale" when={signed.as_of} />
            ) : (
              t('routers.invalid.old')
            )}
          </p>
        ) : null
      ) : (
        <>
          <p>
            {t(invalid === 0 ? 'routers.invalid.none' : 'routers.invalid.some', {
              count: invalid,
              all: compared,
            })}
          </p>
          {items.length > 0 ? (
            <RouteTable caption={t('routers.invalid.title')} routes={items} />
          ) : null}
          {list.data.truncated ? (
            <p className="text-caption text-muted-foreground">
              {t('routers.routes.first', { shown: items.length })}
            </p>
          ) : null}
        </>
      )}
    </section>
  )
}

/** What the own routers know about a prefix that somebody looks at. */
export function RoutesOfOwnRouters({ prefix }: { prefix: string }) {
  const { t } = useI18n()
  const { tenant } = useAuth()
  const routers = useRouters(tenant.id) // api-error-covered: routers — the card of the routers says that they did not load
  const routes = useRoutesTo(tenant.id, prefix)
  if (!routers.data?.items.length) return null
  const around = routes.data?.items.find((route) => !isPart(route.prefix, prefix))
  return (
    <section aria-label={t('routers.routes.title')} className="flex flex-col gap-3">
      <h4 className="font-semibold">{t('routers.routes.title')}</h4>
      {routes.isPending ? (
        <LoadingState label={t('routers.routes.loading')} />
      ) : routes.isError ? (
        <ErrorState description={t('routers.routes.error')} />
      ) : routes.data.items.length === 0 ? (
        <p role="status">{t('routers.routes.none', { prefix })}</p>
      ) : (
        <>
          {around ? (
            <p role="status">{t('routers.routes.around', { prefix, larger: around.prefix })}</p>
          ) : null}
          <RouteTable caption={t('routers.routes.title')} routes={routes.data.items} />
          {routes.data.truncated ? (
            <p className="text-caption text-muted-foreground">
              {t('routers.routes.first', { shown: routes.data.items.length })}
            </p>
          ) : null}
        </>
      )}
    </section>
  )
}

/** Whether a route is one to the prefix that was asked for, or to a part of it. */
function isPart(route: string, asked: string): boolean {
  return Number(route.split('/')[1]) >= Number(asked.split('/')[1])
}

const RPKI_TONE: Record<BGPRoute['rpki'], BadgeTone> = {
  valid: 'success',
  invalid: 'danger',
  not_found: 'neutral',
  unknown: 'neutral',
}

function RouteTable({ caption, routes }: { caption: string; routes: BGPRoute[] }) {
  const { t } = useI18n()
  const called = useCalled(
    routes.flatMap((route) => [
      route.neighbor_asn ?? 0,
      ...route.path,
      ...(route.signed ?? []).map((signed) => signed.asn),
    ]),
  )
  return (
    <Table
      caption={caption}
      rows={routes}
      rowKey={(route) =>
        [route.router_id, route.prefix, route.neighbor, route.table, route.path.join('-')].join('|')
      }
      columns={[
        {
          key: 'network',
          header: t('route.list.column.prefix'),
          render: (route) => <strong dir="ltr">{route.prefix}</strong>,
        },
        {
          key: 'by',
          header: t('route.announcedBy'),
          render: (route) => (
            <span>
              {route.origin ? called(route.origin) : t('routers.routes.unclear')}
              <span className="block">
                <Badge tone={RPKI_TONE[route.rpki]}>{t(`route.rpki.${route.rpki}`)}</Badge>
              </span>
              {route.signed?.map((signed) => (
                <span
                  key={`${signed.asn}|${signed.prefix}|${signed.max_length}`}
                  className="block text-caption text-muted-foreground"
                >
                  {signed.asn === 0
                    ? t('route.rpki.nobody')
                    : t('route.rpki.signed', {
                        network: called(signed.asn),
                        length: `/${signed.max_length}`,
                      })}
                </span>
              ))}
            </span>
          ),
        },
        {
          key: 'router',
          header: t('routers.column.router'),
          render: (route) => (
            <span>
              <span dir="ltr">{route.router}</span>
              {route.router_connected ? null : (
                <span className="block text-caption text-status-warning">
                  <Moment text="routers.routes.stale" when={route.router_heard_at} />
                </span>
              )}
            </span>
          ),
        },
        {
          key: 'way',
          header: t('route.changes.column.path'),
          render: (route) =>
            route.path.length === 0 ? (
              t('routers.routes.own')
            ) : (
              <span dir="ltr">{route.path.map((asn) => `AS${asn}`).join(' → ')}</span>
            ),
        },
        {
          key: 'since',
          header: t('routers.routes.column.since'),
          render: (route) => <DateTime value={route.since} />,
        },
        ...(routes.some((route) => route.used !== undefined) // some routers do not say which one they use
          ? [
              {
                key: 'used',
                header: t('routers.routes.column.used'),
                render: (route: BGPRoute) =>
                  route.used === undefined
                    ? '—'
                    : t(route.used ? 'routers.routes.yes' : 'routers.routes.no'),
              },
            ]
          : []),
      ]}
    />
  )
}

/** What a network is called, with its number. */
function useCalled(asns: number[]): (asn: number) => string {
  const names = useNetworkNames(asns.filter((asn) => asn > 0)) // api-error-covered: names — a network without a name shows its number
  return (asn) => {
    const name = names.data?.get(asn)
    return name ? `${name} (AS${asn})` : `AS${asn}`
  }
}

/** A translated text with a point in time inside it. */
function Moment({
  text,
  when,
}: {
  text: 'routers.since' | 'routers.neighbor.down' | 'routers.routes.stale' | 'routers.invalid.stale'
  when: string
}) {
  const { t } = useI18n()
  const [before, after] = t(text, { when: '\u0000' }).split('\u0000')
  return (
    <span>
      {before}
      <DateTime value={when} />
      {after}
    </span>
  )
}
