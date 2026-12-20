// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect, useMemo } from 'react'
import { useSearchParams } from 'react-router-dom'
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
import { SampleTourLink } from '../demo/SampleTourLink'
import { DateTime } from '../time/DateTime'
import { FilterBar, SavedViews } from './listControls'
import { filterValue, filtersForSave, setURLFilters } from './urlFilters'
import { useI18n } from '../i18n/useI18n'
import type { MessageKey } from '../i18n/messages'
import { parsePivotContext, replacePivotContext, type PivotContext } from './pivotContext'
import { IncidentRoom } from './IncidentRoom'
import { ChangeTimelinePage } from './ChangeTimelinePage'

type TFn = (key: MessageKey, vars?: Record<string, string | number>) => string

function incidentStatusLabel(status: string, t: TFn) {
  if (status === 'open') return t('incidents.status.open')
  if (status === 'resolved') return t('incidents.status.resolvedLabel')
  return status
}

function incidentSeverityLabel(severity: string, t: TFn) {
  if (severity === 'critical') return t('severity.critical')
  if (severity === 'warning') return t('severity.warning')
  if (severity === 'info') return t('severity.info')
  return severity
}

export function IncidentsPage() {
  const { t } = useI18n()
  // Deep-link support (?incident=<id>): other surfaces (threat triage S-FE3,
  // alerts) pivot straight into a specific incident's timeline.
  const [params, setParams] = useSearchParams()
  const shareID = params.get('share') ?? undefined
  const timeline = params.get('view') === 'changes'
  const incidents = useIncidents(!shareID && !timeline)
  const shared = useIncidentShare(shareID)
  const defaults = { incident_q: '', incident_status: 'all', incident_severity: 'all' }
  const query = filterValue(params, 'incident_q')
  const status = filterValue(params, 'incident_status', 'all')
  const severity = filterValue(params, 'incident_severity', 'all')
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
  const filteredIncidents = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return (incidents.data ?? []).filter((inc) => {
      const haystack = [inc.title, inc.target ?? '', inc.prefix ?? '', inc.status, inc.severity]
        .join(' ')
        .toLowerCase()
      return (
        (!needle || haystack.includes(needle)) &&
        (status === 'all' || inc.status === status) &&
        (severity === 'all' || inc.severity === severity)
      )
    })
  }, [incidents.data, query, severity, status])
  const requestedIncident = parsedPivot.context.incidentId ?? params.get('incident')
  const selected =
    (requestedIncident && filteredIncidents.some((incident) => incident.id === requestedIncident)
      ? requestedIncident
      : filteredIncidents[0]?.id) ?? null
  const activeFilters = filtersForSave(params, defaults)
  const returnParams = new URLSearchParams(activeFilters)
  if (selected) returnParams.set('incident', selected)
  const pivotContext: PivotContext = {
    ...parsedPivot.context,
    filters: { ...parsedPivot.context.filters, ...activeFilters },
    returnTo: returnParams.size > 0 ? `/incidents?${returnParams.toString()}` : '/incidents',
  }

  useEffect(() => {
    if (incidents.data && parsedPivot.hasContract && !parsedPivot.referencesValid) {
      setParams(replacePivotContext(params, parsedPivot.context), { replace: true })
    }
  }, [incidents.data, params, parsedPivot, setParams])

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
      }),
    )
    next.delete('incident')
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
      header: t('incidents.column.incident'),
      render: (r) => (
        <Button variant="ghost" onClick={() => selectIncident(r)} aria-pressed={selected === r.id}>
          {r.title || r.target || r.id}
        </Button>
      ),
    },
    {
      key: 'target',
      header: t('incidents.column.target'),
      render: (r) => <span className={styles.target}>{r.target || r.prefix || '—'}</span>,
    },
    {
      key: 'status',
      header: t('incidents.column.status'),
      render: (r) => (
        <StatusDot
          tone={r.status === 'open' ? 'warning' : 'success'}
          label={incidentStatusLabel(r.status, t)}
        />
      ),
    },
    {
      key: 'signals',
      header: t('incidents.column.signals'),
      numeric: true,
      render: (r) => r.signal_count,
    },
    {
      key: 'last_seen',
      header: t('incidents.column.lastActivity'),
      render: (r) => <DateTime value={r.last_seen_at} />,
    },
  ]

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
              incident_status: filters.incident_status ?? 'all',
              incident_severity: filters.incident_severity ?? 'all',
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
      ) : filteredIncidents.length === 0 ? (
        <EmptyState
          title={t('incidents.empty.noMatchTitle')}
          description={t('incidents.empty.noMatchDescription')}
          headingLevel={2}
        />
      ) : (
        <div className={styles.layout}>
          <Table
            caption={t('incidents.table.caption')}
            columns={columns}
            rows={filteredIncidents}
            rowKey={(r) => r.id}
          />
          {selected ? <IncidentRoom incidentId={selected} pivotContext={pivotContext} /> : null}
        </div>
      )}
    </Page>
  )
}
