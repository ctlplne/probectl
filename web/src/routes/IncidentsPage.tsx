// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect, useMemo } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import styles from './incidents.module.css'
import { Page } from './RoutePage'
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  Field,
  LoadingState,
  Select,
  StatusDot,
  Table,
  type Column,
} from '../components'
import { type Incident, severityTone, useIncidents, useIncidentShare } from '../api/incidents'
import { useAuth } from '../auth/useAuth'
import { SampleTourLink } from '../demo/SampleTourLink'
import { DateTime } from '../time/DateTime'
import { FilterBar, SavedViews } from './listControls'
import { filterValue, filtersForSave, setURLFilters } from './urlFilters'
import { formatDuration } from '../i18n/number'
import { useI18n } from '../i18n/useI18n'
import type { MessageKey } from '../i18n/messages'
import { parsePivotContext, replacePivotContext, type PivotContext } from './pivotContext'
import { IncidentRoom } from './IncidentRoom'
import { ChangeTimelinePage } from './ChangeTimelinePage'
import { readableTarget } from './incidentStory'

type TFn = (key: MessageKey, vars?: Record<string, string | number>) => string

function incidentSeverityLabel(severity: string, t: TFn) {
  if (severity === 'critical') return t('severity.critical')
  if (severity === 'warning') return t('severity.warning')
  if (severity === 'info') return t('severity.info')
  return severity
}

export function IncidentsPage() {
  const { t, locale } = useI18n()
  const { user } = useAuth()
  // Deep-link support (?incident=<id>): other surfaces (threat triage S-FE3,
  // alerts) pivot straight into a specific incident's timeline.
  const [params, setParams] = useSearchParams()
  const shareID = params.get('share') ?? undefined
  const timeline = params.get('view') === 'changes'
  const incidents = useIncidents(!shareID && !timeline)
  const shared = useIncidentShare(shareID)
  const defaults = { incident_q: '', incident_status: 'open', incident_severity: 'notable' }
  const query = filterValue(params, 'incident_q')
  const status = filterValue(params, 'incident_status', defaults.incident_status)
  const severity = filterValue(params, 'incident_severity', defaults.incident_severity)
  const parsedPivot = useMemo(
    () =>
      parsePivotContext(params, {
        authorize: (reference) =>
          reference.kind !== 'incident' ||
          !incidents.data ||
          incidents.data.some((incident) => incident.id === reference.id),
      }),
    [incidents.data, params],
  )
  const setFilter = (patch: Record<string, string>) =>
    setURLFilters(params, setParams, defaults, patch)
  const { filteredIncidents, over, minor } = useMemo(() => {
    const needle = query.trim().toLowerCase()
    const found = (incidents.data ?? []).filter((inc) =>
      [inc.title, inc.target ?? '', inc.prefix ?? '', inc.status, inc.severity]
        .join(' ')
        .toLowerCase()
        .includes(needle),
    )
    const wanted = found.filter((inc) => status === 'all' || inc.status === status)
    const shown = wanted.filter(
      (inc) =>
        severity === 'all' ||
        (severity === 'notable' ? inc.severity !== 'info' : inc.severity === severity),
    )
    return {
      filteredIncidents: shown,
      over: status === 'open' ? found.length - wanted.length : 0,
      minor: severity === 'notable' ? wanted.length - shown.length : 0,
    }
  }, [incidents.data, query, severity, status])
  // A link names its incident, whatever the list is narrowed to. The server decides whether
  // this person may open it, so one that is too old for the list opens too.
  const opened = parsedPivot.context.incidentId ?? params.get('incident')
  const activeFilters = filtersForSave(params, defaults)
  /** The list as it is narrowed now, or one incident with this list behind it. */
  const hrefOf = (incidentID?: string | null) => {
    const query = new URLSearchParams(activeFilters)
    if (incidentID) query.set('incident', incidentID)
    return query.size > 0 ? `/incidents?${query.toString()}` : '/incidents'
  }
  const pivotContext: PivotContext = {
    ...parsedPivot.context,
    filters: { ...parsedPivot.context.filters, ...activeFilters },
    returnTo: hrefOf(opened),
  }

  useEffect(() => {
    if (incidents.data && parsedPivot.hasContract && !parsedPivot.referencesValid) {
      setParams(replacePivotContext(params, parsedPivot.context), { replace: true })
    }
  }, [incidents.data, params, parsedPivot, setParams])

  // The palette's "Open incident RCA" means the newest one that matters.
  const newest = params.get('task') === 'incident-rca' ? filteredIncidents[0]?.id : undefined
  useEffect(() => {
    if (opened || !newest) return
    const next = new URLSearchParams(params)
    next.delete('task')
    next.set('incident', newest)
    setParams(next, { replace: true })
  }, [newest, opened, params, setParams])

  if (timeline && !shareID) return <ChangeTimelinePage />

  if (shareID) {
    if (shared.isLoading) {
      return (
        <Page title={t('incidents.share.pageTitle')} subtitle={t('incidents.share.pageSubtitle')}>
          <LoadingState label={t('incidents.share.loading')} />
        </Page>
      )
    }
    if (shared.isError || !shared.data) {
      return (
        <Page title={t('incidents.share.pageTitle')} subtitle={t('incidents.share.pageSubtitle')}>
          <ErrorState description={t('incidents.share.unavailable')} headingLevel={2} />
        </Page>
      )
    }
    const artifact = shared.data
    const sharedContext: PivotContext = {
      incidentId: artifact.incident.id,
      from: artifact.context.from,
      to: artifact.context.to,
      filters: artifact.context.filters,
      selection: artifact.context.selection,
      returnTo: `/incidents?share=${encodeURIComponent(artifact.id)}`,
      expiresAt: artifact.expires_at,
    }
    return (
      <Page title={t('incidents.share.pageTitle')} subtitle={t('incidents.share.pageSubtitle')}>
        <IncidentRoom
          incidentId={artifact.incident.id}
          pivotContext={sharedContext}
          incidentSnapshot={artifact.incident}
          sharedAnswer={artifact.answer}
          sharedArtifactID={artifact.id}
          sharedExpiresAt={artifact.expires_at}
        />
      </Page>
    )
  }

  function selectIncident(incident: Incident) {
    const next = new URLSearchParams(
      replacePivotContext(params, {
        ...pivotContext,
        incidentId: incident.id,
        from: incident.started_at,
        to: incident.last_seen_at,
        selection: undefined,
        returnTo: hrefOf(incident.id),
      }),
    )
    // The context expires after a while. The incident that is open must not.
    next.set('incident', incident.id)
    setParams(next)
  }

  const columns: Column<Incident>[] = [
    {
      key: 'severity',
      header: t('incidents.column.severity'),
      render: (r) => (
        <Badge tone={severityTone(r.severity)}>{incidentSeverityLabel(r.severity, t)}</Badge>
      ),
    },
    {
      key: 'title',
      header: t('incidents.column.what'),
      render: (r) => {
        const target = readableTarget(r)
        return (
          <span className="flex flex-col items-start">
            <Button
              variant="ghost"
              className="h-auto justify-start whitespace-normal py-1 text-start text-foreground"
              onClick={() => selectIncident(r)}
            >
              {r.title || target || r.id}
            </Button>
            {target && !r.title.includes(target) ? (
              <span
                className={`${styles.target} px-3 text-caption text-muted-foreground`}
                dir="ltr"
              >
                {target}
              </span>
            ) : null}
          </span>
        )
      },
    },
    {
      key: 'when',
      header: t('incidents.column.when'),
      render: (r) => {
        const open = r.status === 'open'
        const lasted = formatDuration(
          (new Date(
            r.recovered_at ?? (open ? Date.now() : (r.resolved_at ?? r.last_seen_at)),
          ).getTime() -
            new Date(r.started_at).getTime()) /
            1000,
          locale,
        )
        return (
          <span className="flex flex-col items-start gap-1">
            <DateTime value={r.started_at} />
            <StatusDot
              tone={open && !r.recovered_at ? 'warning' : 'success'}
              label={t(
                !open
                  ? 'incidents.when.over'
                  : r.recovered_at
                    ? 'incidents.when.recovered'
                    : 'incidents.when.open',
                { lasted },
              )}
            />
          </span>
        )
      },
    },
    {
      key: 'taken',
      header: t('incidents.taken.label'),
      render: (r) =>
        r.taken ? (
          r.taken.user_id === user.id ? (
            t('incidents.taken.you', { name: r.taken.by })
          ) : (
            r.taken.by
          )
        ) : (
          <span className="text-muted-foreground">
            {r.status === 'open' ? t('incidents.taken.nobody') : '—'}
          </span>
        ),
    },
    {
      key: 'signals',
      header: t('incidents.column.signals'),
      numeric: true,
      render: (r) => r.signal_count,
    },
  ]

  if (opened) {
    return (
      <Page title={t('incidents.page.title')} subtitle={t('incidents.page.subtitle')}>
        <p>
          <Link to={hrefOf()}>{t('incidents.back')}</Link>
        </p>
        <IncidentRoom incidentId={opened} pivotContext={pivotContext} />
      </Page>
    )
  }

  return (
    <Page
      title={t('incidents.page.title')}
      subtitle={t('incidents.page.subtitle')}
      actions={
        <Button
          onClick={() => {
            const next = new URLSearchParams(params)
            next.set('view', 'changes')
            setParams(next)
          }}
        >
          {t('changes.timeline.title')}
        </Button>
      }
    >
      <FilterBar>
        <Field
          label={t('incidents.filter.find')}
          value={query}
          onChange={(e) => setFilter({ incident_q: e.target.value })}
          placeholder={t('incidents.filter.placeholder')}
        />
        <Select
          label={t('incidents.filter.status')}
          value={status}
          onChange={(e) => setFilter({ incident_status: e.target.value })}
          options={[
            { value: 'all', label: t('incidents.filter.allStatuses') },
            { value: 'open', label: t('incidents.filter.open') },
            { value: 'resolved', label: t('incidents.filter.resolved') },
          ]}
        />
        <Select
          label={t('incidents.filter.severity')}
          value={severity}
          onChange={(e) => setFilter({ incident_severity: e.target.value })}
          options={[
            { value: 'notable', label: t('incidents.filter.notable') },
            { value: 'all', label: t('incidents.filter.allSeverities') },
            { value: 'critical', label: t('incidents.filter.critical') },
            { value: 'warning', label: t('incidents.filter.warning') },
            { value: 'info', label: t('incidents.filter.info') },
          ]}
        />
        <SavedViews
          surface="incidents"
          filters={filtersForSave(params, defaults)}
          onApply={(filters) =>
            setURLFilters(params, setParams, defaults, {
              incident_q: filters.incident_q ?? '',
              incident_status: filters.incident_status ?? defaults.incident_status,
              incident_severity: filters.incident_severity ?? defaults.incident_severity,
            })
          }
          placeholder={t('incidents.saved.placeholder')}
        />
      </FilterBar>
      {incidents.isLoading ? (
        <LoadingState label={t('incidents.loading')} />
      ) : incidents.isError ? (
        <ErrorState description={t('incidents.error')} headingLevel={2} />
      ) : !incidents.data || incidents.data.length === 0 ? (
        <EmptyState
          title={t('incidents.empty.title')}
          description={t('incidents.empty.description')}
          headingLevel={2}
          action={<SampleTourLink />}
        />
      ) : (
        <div className={styles.layout}>
          {filteredIncidents.length > 0 ? (
            <Table
              caption={t('incidents.table.caption')}
              columns={columns}
              rows={filteredIncidents}
              rowKey={(r) => r.id}
            />
          ) : !query && status === 'open' ? (
            <EmptyState title={t('incidents.quiet.title')} headingLevel={2} />
          ) : (
            <EmptyState
              title={t('incidents.empty.noMatchTitle')}
              description={t('incidents.empty.noMatchDescription')}
              headingLevel={2}
            />
          )}
          {over + minor > 0 ? (
            <p className="text-caption text-muted-foreground">
              {t('incidents.hidden', {
                list: [
                  ...(over > 0 ? [t('incidents.hidden.over', { count: over })] : []),
                  ...(minor > 0 ? [t('incidents.hidden.minor', { count: minor })] : []),
                ].join(', '),
              })}{' '}
              <Button
                size="sm"
                variant="ghost"
                onClick={() => setFilter({ incident_status: 'all', incident_severity: 'all' })}
              >
                {t('incidents.showAll')}
              </Button>
            </p>
          ) : null}
        </div>
      )}
    </Page>
  )
}
