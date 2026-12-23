// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useDeferredValue, useState, type ReactElement } from 'react'
import { useNavigate } from 'react-router-dom'
import { Page } from './RoutePage'
import { PublicDataPrompt } from './PublicData'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  EmptyState,
  Field,
  HonestDataState,
  LoadingState,
  Select,
  Table,
  classifySurfaceTruth,
  type BadgeTone,
} from '../components'
import {
  useOutages,
  type FeedHealth,
  type OutageEvent,
  type OutageScope,
  type OutagesResponse,
  type TestedScope,
} from '../api/outages'
import { useI18n } from '../i18n/useI18n'
import { DateTime } from '../time/DateTime'
import { safeHref } from '../lib/links'

const SOURCES: Record<OutageEvent['source'], string> = {
  ioda: 'IODA',
  cloudflare_radar: 'Cloudflare Radar',
  vantage: 'probectl',
}

const SEVERITY: Record<OutageEvent['severity'], BadgeTone> = {
  critical: 'danger',
  warning: 'warning',
  info: 'neutral',
}

/** Is it you, your provider or the internet? Your own tests beside what public observatories
 * report. probectl has no test points of its own, and the page says so. */
export function OutagesPage() {
  const { t } = useI18n()
  const [text, setText] = useState('')
  const [when, setWhen] = useState<'now' | 'all'>('now')
  const q = useDeferredValue(text.trim())
  const { data, isPending, isError, error, refetch } = useOutages({ q, ongoing: when === 'now' })
  const lastSuccess = latestTimestamp(
    data?.feeds?.flatMap((feed) => (feed.last_success ? [feed.last_success] : [])) ?? [],
  )
  const again = (label: string) => (
    <Button variant="secondary" onClick={() => void refetch()}>
      {label}
    </Button>
  )

  return (
    <Page title={t('outages.page.title')} subtitle={t('outages.page.subtitle')}>
      {isPending ? (
        <LoadingState label={t('outages.loading')} />
      ) : isError ? (
        <HonestDataState
          state={classifySurfaceTruth({ error })}
          producer="Outage correlation service"
          producerReadiness="The tenant-scoped outage response is unavailable"
          lastSuccessfulIngest={null}
          coverageLimitation="Neither public-feed nor tenant-vantage coverage can be established from a failed request."
          action={again('Retry outage status')}
        />
      ) : !data.outage_running ? (
        <HonestDataState
          state="blocked"
          icon="outage"
          title={t('outages.unwired.title')}
          producer="Outage correlation service"
          producerReadiness="Server reports outage_running=false"
          lastSuccessfulIngest={lastSuccess}
          coverageLimitation={t('outages.unwired.description')}
          action={again('Recheck outage service')}
        />
      ) : (
        <>
          <YourSide data={data} />
          <Card>
            <CardHeader
              title={t('outages.card.title')}
              description={t('outages.card.description')}
            />
            <CardBody>
              <div className="flex flex-col gap-4">
                {data.feeds_enabled ? (
                  <>
                    <div className="flex flex-wrap items-start gap-3">
                      <Field
                        className="flex-1 basis-64"
                        label={t('outages.search.label')}
                        hint={t('outages.search.hint')}
                        value={text}
                        maxLength={100}
                        autoComplete="off"
                        onChange={(event) => setText(event.target.value)}
                      />
                      <Select
                        label={t('outages.when.label')}
                        value={when}
                        options={[
                          { value: 'now', label: t('outages.when.now') },
                          { value: 'all', label: t('outages.when.all') },
                        ]}
                        onChange={(event) => setWhen(event.target.value === 'all' ? 'all' : 'now')}
                      />
                    </div>
                    <Reported data={data} searched={q !== ''} again={again} last={lastSuccess} />
                  </>
                ) : (
                  <PublicDataPrompt source="outages" />
                )}
              </div>
            </CardBody>
          </Card>
          {data.feeds_enabled && (data.feeds?.length ?? 0) > 0 ? (
            <Feeds feeds={data.feeds ?? []} />
          ) : null}
        </>
      )}
    </Page>
  )
}

/** What your tests reach, and whether trouble there is yours. */
function YourSide({ data }: { data: OutagesResponse }) {
  const { t } = useI18n()
  const navigate = useNavigate()
  const tested = data.tested ?? []
  const own = data.vantage_events ?? []
  return (
    <Card>
      <CardHeader title={t('outages.you.title')} description={t('outages.you.description')} />
      <CardBody>
        <div className="flex flex-col gap-4">
          {data.scope_resolution ? null : <PublicDataPrompt source="networks" />}
          {tested.length > 0 ? (
            <>
              {data.feeds_enabled ? <Verdict tested={tested} /> : null}
              <Table
                caption={t('outages.you.title')}
                rows={tested}
                rowKey={(row) => `${row.scope.kind}:${row.scope.code}`}
                columns={[
                  {
                    key: 'network',
                    header: t('outages.column.network'),
                    render: (row) => <Place scope={row.scope} />,
                  },
                  {
                    key: 'tests',
                    header: t('outages.column.tests'),
                    render: (row) => (
                      <Badge tone={row.failing > 0 ? 'danger' : 'success'}>
                        {row.failing > 0
                          ? t('outages.tests.failing', {
                              failing: row.failing,
                              count: row.targets,
                            })
                          : t('outages.tests.working', { count: row.targets })}
                      </Badge>
                    ),
                  },
                  ...(data.feeds_enabled
                    ? [
                        {
                          key: 'reports',
                          header: t('outages.column.reports'),
                          render: (row: TestedScope) =>
                            row.reported ? (
                              <Badge tone="warning">{t('outages.reports.some')}</Badge>
                            ) : (
                              t('outages.reports.none')
                            ),
                        },
                      ]
                    : []),
                ]}
              />
            </>
          ) : data.scope_resolution ? (
            <EmptyState
              icon="outage"
              title={t('outages.you.none.title')}
              description={t('outages.you.none.body')}
              action={
                <Button onClick={() => void navigate('/targets')}>
                  {t('outages.you.none.action')}
                </Button>
              }
            />
          ) : null}
          {own.length > 0 ? (
            <EventTable caption={t('outages.vantage.caption')} events={own} own />
          ) : null}
          {data.coverage_notes?.[0] ? (
            <p
              role="note"
              aria-label={t('outages.coverageNotes')}
              className="text-caption text-muted-foreground"
            >
              {data.coverage_notes[0]}
            </p>
          ) : null}
        </div>
      </CardBody>
    </Card>
  )
}

function Verdict({ tested }: { tested: TestedScope[] }) {
  const { t } = useI18n()
  const named = (rows: TestedScope[]) => rows.map((row) => placeName(row.scope)).join(', ')
  const reported = tested.filter((row) => row.reported)
  const failing = tested.filter((row) => row.failing > 0)
  return (
    <p role="status" className="font-semibold">
      {reported.length > 0
        ? t('outages.verdict.reported', { networks: named(reported) })
        : failing.length > 0
          ? t('outages.verdict.failing', { networks: named(failing) })
          : t('outages.verdict.fine')}
    </p>
  )
}

function Reported({
  data,
  searched,
  again,
  last,
}: {
  data: OutagesResponse
  searched: boolean
  again: (label: string) => ReactElement
  last: string | null
}) {
  const { t } = useI18n()
  const events = data.events ?? []
  const total = data.events_total ?? events.length
  if (events.length > 0) {
    return (
      <>
        <EventTable caption={t('outages.external.caption')} events={events} />
        {total > events.length ? (
          <p className="text-caption text-muted-foreground">
            {t('outages.count', { shown: events.length, count: total })}
          </p>
        ) : null}
      </>
    )
  }
  if (searched) {
    return (
      <EmptyState
        icon="outage"
        title={t('outages.search.none.title')}
        description={t('outages.search.none.body')}
      />
    )
  }
  const degraded = data.feeds?.some((feed) => feed.status === 'failed') ?? false
  return (
    <HonestDataState
      state={classifySurfaceTruth({ producerRunning: true, degraded, quiet: !degraded })}
      icon="outage"
      title={t('outages.none.title')}
      producer="Outage correlation service"
      producerReadiness={
        degraded
          ? 'Running, but at least one enabled feed reports failure'
          : 'Running; no outage events were returned for the observed window'
      }
      lastSuccessfulIngest={last}
      coverageLimitation={t('outages.none.feedsOn')}
      action={again('Refresh observed window')}
    />
  )
}

function EventTable({
  caption,
  events,
  own = false,
}: {
  caption: string
  events: OutageEvent[]
  own?: boolean
}) {
  const { t } = useI18n()
  return (
    <Table
      caption={caption}
      rows={events}
      rowKey={(event) => event.id}
      columns={[
        {
          key: 'where',
          header: t('outages.column.where'),
          render: (event) => <Place scope={event.scope} />,
        },
        {
          key: 'severity',
          header: t('outages.column.severity'),
          render: (event) => (
            <Badge tone={SEVERITY[event.severity]}>{t(`severity.${event.severity}`)}</Badge>
          ),
        },
        {
          key: 'what',
          header: t('outages.column.outage'),
          render: (event) => (
            <>
              {event.summary}{' '}
              {safeHref(event.evidence_url) ? (
                <a href={safeHref(event.evidence_url)} target="_blank" rel="noreferrer">
                  {t('outages.link.evidence', { source: SOURCES[event.source] })}
                </a>
              ) : null}
            </>
          ),
        },
        {
          key: 'since',
          header: t('outages.column.started'),
          render: (event) => (
            <>
              <DateTime value={event.start} />{' '}
              <Badge tone={event.evidence_stale || event.ongoing ? 'warning' : 'neutral'}>
                {t(
                  event.evidence_stale
                    ? 'outages.status.stale'
                    : event.ongoing
                      ? 'outages.status.ongoing'
                      : 'outages.status.ended',
                )}
              </Badge>
            </>
          ),
        },
        // Hardly any outage in the world touches a test of yours: the column is there when one does.
        ...(own || events.some((event) => event.tested || (event.affected_tests?.length ?? 0) > 0)
          ? [
              {
                key: 'impact',
                header: t('outages.column.impact'),
                render: (event: OutageEvent) =>
                  (event.affected_tests?.length ?? 0) > 0
                    ? event.affected_tests?.map((test) => (
                        <span key={test.target} className="block">
                          {test.target} ({t('outages.failures', { count: test.failures })})
                        </span>
                      ))
                    : event.tested
                      ? t('outages.impact.none')
                      : null,
              },
            ]
          : []),
      ]}
    />
  )
}

function Feeds({ feeds }: { feeds: FeedHealth[] }) {
  const { t } = useI18n()
  const status = { ok: 'success', failed: 'danger', pending: 'neutral' } as const
  return (
    <Card>
      <CardHeader
        title={t('outages.feedHealth.title')}
        description={t('outages.feedHealth.description')}
      />
      <CardBody>
        <Table
          caption={t('outages.feeds.caption')}
          rows={feeds}
          rowKey={(feed) => feed.name}
          columns={[
            {
              key: 'name',
              header: t('outages.column.feed'),
              render: (feed) => (
                <strong>{SOURCES[feed.name as OutageEvent['source']] ?? feed.name}</strong>
              ),
            },
            {
              key: 'status',
              header: t('outages.column.status'),
              render: (feed) => (
                <Badge tone={status[feed.status]}>{t(`outages.feed.${feed.status}`)}</Badge>
              ),
            },
            {
              key: 'events',
              header: t('outages.column.events'),
              numeric: true,
              render: (feed) => feed.events,
            },
            {
              key: 'refreshed',
              header: t('outages.column.refreshed'),
              render: (feed) => <DateTime value={feed.last_success} empty="" />,
            },
            {
              key: 'aup',
              header: t('outages.column.aup'),
              render: (feed) => (
                <>
                  {feed.license}
                  <span className="block text-caption text-muted-foreground">
                    {feed.attribution ? `${feed.attribution} · ` : ''}
                    {t('outages.feed.commercialUse', { value: feed.commercial_use })}
                  </span>
                </>
              ),
            },
          ]}
        />
      </CardBody>
    </Card>
  )
}

function placeName(scope: OutageScope): string {
  return scope.name || scope.code
}

function Place({ scope }: { scope: OutageScope }) {
  return (
    <>
      <strong className="block">{placeName(scope)}</strong>
      {scope.name && scope.kind === 'asn' ? (
        <span className="text-caption text-muted-foreground">{scope.code}</span>
      ) : null}
    </>
  )
}

function latestTimestamp(values: string[]): string | null {
  return values.sort((a, b) => Date.parse(b) - Date.parse(a))[0] ?? null
}
