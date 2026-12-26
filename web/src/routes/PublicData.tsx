// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { ReactNode } from 'react'
import { usePublicData, useSwitchPublicData, type PublicSource } from '../api/publicData'
import type { PublicDataSource } from '../api/sdk.gen'
import { useAuth } from '../auth/useAuth'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ErrorState,
  LoadingState,
  type BadgeTone,
} from '../components'
import { useI18n } from '../i18n/useI18n'
import { DateTime } from '../time/DateTime'

/** Who publishes each source, and where they say what may be done with it. */
const PUBLISHERS: Record<PublicSource, { name: string; url: string }[]> = {
  networks: [
    { name: 'Team Cymru', url: 'https://www.team-cymru.com/ip-asn-mapping' },
    { name: 'PeeringDB', url: 'https://www.peeringdb.com/aup' },
  ],
  outages: [{ name: 'IODA, Georgia Tech', url: 'https://ioda.inetintel.cc.gatech.edu/' }],
  routes: [
    { name: 'RouteViews, University of Oregon', url: 'https://www.routeviews.org/routeviews/' },
  ],
  'route-origins': [{ name: 'Cloudflare', url: 'https://rpki.cloudflare.com/' }],
  threats: [
    { name: 'abuse.ch', url: 'https://feodotracker.abuse.ch/blocklist/' },
    { name: 'Spamhaus', url: 'https://www.spamhaus.org/blocklists/drop-fair-use-policy/' },
  ],
}

const TONE: Record<NonNullable<PublicDataSource['status']>, BadgeTone> = {
  starting: 'info',
  ok: 'success',
  failed: 'danger',
}

/** Every shared public data source, with what it brings and what it costs in privacy. */
export function PublicDataCard() {
  const { t } = useI18n()
  const { permissions } = useAuth()
  const list = usePublicData()
  if (!permissions.includes('governance.read')) return null
  return (
    <Card id="public-data">
      <CardHeader title={t('publicData.title')} description={t('publicData.description')} />
      <CardBody>
        {list.isPending ? (
          <LoadingState label={t('publicData.loading')} />
        ) : list.isError ? (
          <ErrorState description={t('publicData.error')} />
        ) : (
          <div className="flex flex-col gap-4">
            {list.data.reason ? <p role="note">{list.data.reason}</p> : null}
            <ul className="flex flex-col divide-y divide-border">
              {list.data.items.map((item) => (
                <li key={item.source} className="py-4 first:pt-0 last:pb-0">
                  <SourceRow item={item} changeable={list.data.changeable} />
                </li>
              ))}
            </ul>
          </div>
        )}
      </CardBody>
    </Card>
  )
}

/**
 * The place on a page that needs a source: how to turn it on while it is off, and how it is
 * getting on while it starts or fails. Shows nothing once the source works.
 */
export function PublicDataPrompt({
  source,
  children,
}: {
  source: PublicSource
  children?: ReactNode
}) {
  const { t } = useI18n()
  const { permissions } = useAuth()
  const list = usePublicData() // api-error-covered: list — a prompt that cannot ask shows nothing; the card in Admin says why
  const item = list.data?.items.find((each) => each.source === source)
  if (!permissions.includes('governance.read')) {
    return (
      <Frame>
        {children}
        <p>
          <strong>{t(`publicData.${source}.title`)}</strong> {t('publicData.askAdmin')}
        </p>
      </Frame>
    )
  }
  if (!item || (item.on && item.status === 'ok')) return null
  return (
    <Frame>
      {children}
      {!item.on && list.data?.reason ? <p role="note">{list.data.reason}</p> : null}
      <SourceRow item={item} changeable={list.data?.changeable ?? false} />
    </Frame>
  )
}

function Frame({ children }: { children: ReactNode }) {
  return (
    <div className="flex flex-col gap-3 rounded-panel border border-border bg-muted px-4 py-3">
      {children}
    </div>
  )
}

function SourceRow({ item, changeable }: { item: PublicDataSource; changeable: boolean }) {
  const { t, locale } = useI18n()
  const { permissions } = useAuth()
  const change = useSwitchPublicData()
  const name = t(`publicData.${item.source}.title`)
  const fixed = item.decided_by === 'server'
  const may = changeable && !fixed && permissions.includes('governance.write')
  const status = item.on ? (item.status ?? 'starting') : undefined
  return (
    <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
      <div className="flex min-w-0 max-w-prose flex-1 basis-80 flex-col gap-1">
        <p className="flex flex-wrap items-center gap-2">
          <strong>{name}</strong>
          <Badge tone={status ? TONE[status] : 'neutral'}>
            {status ? t(`publicData.state.${status}`) : t('publicData.off')}
          </Badge>
        </p>
        <p>{t(`publicData.${item.source}.what`)}</p>
        {item.own_file ? (
          <p className="text-caption text-muted-foreground">{t('publicData.ownFile')}</p>
        ) : (
          <>
            <p className="text-caption text-muted-foreground">
              <strong>{t('publicData.leaves')}</strong> {t(`publicData.${item.source}.leaves`)}
            </p>
            <p className="text-caption text-muted-foreground">
              {t('publicData.terms')}{' '}
              {PUBLISHERS[item.source].map((publisher, index) => (
                <span key={publisher.name}>
                  {index > 0 ? ', ' : ''}
                  <a href={publisher.url} target="_blank" rel="noreferrer">
                    {publisher.name}
                  </a>
                </span>
              ))}
            </p>
          </>
        )}
        {status === 'ok' ? (
          <p className="text-caption" role="status">
            {t(`publicData.${item.source}.items`, {
              count: new Intl.NumberFormat(locale).format(item.items),
            })}
            {item.last_success ? (
              <>
                , <Updated at={item.last_success} />
              </>
            ) : null}
          </p>
        ) : item.on && item.detail ? (
          <p className="text-caption" role={status === 'failed' ? 'alert' : 'status'}>
            {item.detail}
          </p>
        ) : null}
        {change.isError ? (
          <p className="text-caption text-destructive" role="alert">
            {t('publicData.failed', { reason: change.error.message })}
          </p>
        ) : null}
      </div>
      {may ? (
        <Button
          variant={item.on ? 'secondary' : 'primary'}
          disabled={change.isPending}
          aria-label={`${t(item.on ? 'publicData.turnOff' : 'publicData.turnOn')}: ${name}`}
          onClick={() => change.mutate({ source: item.source, on: !item.on })}
        >
          {t(item.on ? 'publicData.turnOff' : 'publicData.turnOn')}
        </Button>
      ) : fixed ? (
        <span className="text-caption text-muted-foreground">{t('publicData.byServer')}</span>
      ) : null}
    </div>
  )
}

function Updated({ at }: { at: string }) {
  const { t } = useI18n()
  const [before, after] = t('publicData.updated', { when: '\u0000' }).split('\u0000')
  return (
    <>
      {before}
      <DateTime value={at} />
      {after}
    </>
  )
}
