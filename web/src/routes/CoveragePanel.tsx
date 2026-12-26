// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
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
  StatusDot,
  Table,
  classifySurfaceTruth,
  type BadgeTone,
  type Column,
} from '../components'
import {
  useCoverageDebt,
  useCoverageMatrix,
  type CoverageDebtItem,
  type CoverageDebtPlane,
  type CoverageDebtProducer,
  type CoverageDebtState,
  type CoverageMatrixItem,
  type CoverageStatus,
  type ExecutionCadenceReason,
  type ExecutionCadenceState,
} from '../api/coverage'
import { DateTime } from '../time/DateTime'
import { formatInteger } from '../i18n/number'
import { safeInternalTo } from '../lib/links'
import { useI18n } from '../i18n/useI18n'
import type { I18nContextValue } from '../i18n/context'
import type { MessageKey } from '../i18n/messages'
import styles from './pages.module.css'
import { FilterBar } from './listControls'

const statusLabels: Record<CoverageStatus, string> = {
  unknown: 'Not known',
  uncovered: 'Nobody looks',
  stale: 'Answers are old',
  non_redundant: 'From one place only',
  covered: 'From two places or more',
}

const statusTones: Record<CoverageStatus, BadgeTone> = {
  unknown: 'neutral',
  uncovered: 'danger',
  stale: 'warning',
  non_redundant: 'warning',
  covered: 'success',
}

const cadenceLabelKeys: Record<ExecutionCadenceState, MessageKey> = {
  on_cadence: 'coverage.cadence.state.onCadence',
  gaps_observed: 'coverage.cadence.state.gapsObserved',
  never_observed: 'coverage.cadence.state.neverObserved',
  unknown: 'coverage.cadence.state.unknown',
}

const cadenceTones: Record<ExecutionCadenceState, BadgeTone> = {
  on_cadence: 'success',
  gaps_observed: 'danger',
  never_observed: 'warning',
  unknown: 'neutral',
}

const cadenceReasonKeys: Record<ExecutionCadenceReason, MessageKey> = {
  on_cadence: 'coverage.cadence.reason.onCadence',
  missed_rounds: 'coverage.cadence.reason.missedRounds',
  no_exact_test_evidence: 'coverage.cadence.reason.noExactTestEvidence',
  evidence_unwired: 'coverage.cadence.reason.evidenceUnwired',
  legacy_or_unattributed_evidence: 'coverage.cadence.reason.legacyOrUnattributedEvidence',
  legacy_schedule_metadata: 'coverage.cadence.reason.legacyScheduleMetadata',
  interval_mismatch: 'coverage.cadence.reason.intervalMismatch',
  history_truncated: 'coverage.cadence.reason.historyTruncated',
  insufficient_history: 'coverage.cadence.reason.insufficientHistory',
  future_evidence_timestamp: 'coverage.cadence.reason.futureEvidenceTimestamp',
  definition_mismatch: 'coverage.cadence.reason.definitionMismatch',
  invalid_configured_interval: 'coverage.cadence.reason.invalidConfiguredInterval',
}

function formatCadenceDuration(seconds: number, locale: string, t: I18nContextValue['t']): string {
  if (seconds < 60)
    return t('coverage.cadence.duration.seconds', { count: formatInteger(seconds, locale) })
  if (seconds < 3600 && seconds % 60 === 0)
    return t('coverage.cadence.duration.minutes', {
      count: formatInteger(seconds / 60, locale),
    })
  if (seconds < 86400 && seconds % 3600 === 0)
    return t('coverage.cadence.duration.hours', {
      count: formatInteger(seconds / 3600, locale),
    })
  return t('coverage.cadence.duration.seconds', { count: formatInteger(seconds, locale) })
}

const agentsReady = (item: CoverageMatrixItem) =>
  `${item.ready_agent_count} of ${item.agent_count} ${item.agent_count === 1 ? 'agent' : 'agents'} ready`

function CadenceReceipt({ item }: { item: CoverageMatrixItem }) {
  const navigate = useNavigate()
  const { locale, t } = useI18n()
  const cadence = item.execution_cadence
  const observed = formatInteger(cadence.observed_rounds, locale)
  const expected = formatInteger(cadence.expected_rounds, locale)
  const missed = formatInteger(cadence.missed_rounds, locale)
  const agents = formatInteger(cadence.observed_agent_count, locale)
  const operatorAction =
    cadence.state === 'on_cadence'
      ? null
      : `/targets?test_id=${encodeURIComponent(item.test_id)}#tests`

  return (
    <span className={styles.fleetCell} data-cadence-receipt data-test-id={item.test_id}>
      <StatusDot tone={cadenceTones[cadence.state]} label={t(cadenceLabelKeys[cadence.state])} />
      {cadence.state === 'on_cadence' ? null : (
        <small>{t(cadenceReasonKeys[cadence.reason])}</small>
      )}
      <small>
        {t('coverage.cadence.rounds', { observed, expected })} ·{' '}
        {t(
          cadence.missed_rounds === 1
            ? 'coverage.cadence.missed.one'
            : 'coverage.cadence.missed.other',
          { count: missed },
        )}{' '}
        ·{' '}
        {t('coverage.cadence.largestGap', {
          duration: formatCadenceDuration(cadence.max_gap_seconds, locale, t),
        })}
      </small>
      <small>
        {t('coverage.cadence.window', {
          duration: formatCadenceDuration(cadence.window_seconds, locale, t),
        })}{' '}
        ·{' '}
        {t(
          cadence.history_complete
            ? 'coverage.cadence.history.complete'
            : 'coverage.cadence.history.incomplete',
        )}{' '}
        ·{' '}
        {t(
          cadence.observed_agent_count === 1
            ? 'coverage.cadence.agent.one'
            : 'coverage.cadence.agent.other',
          { count: agents },
        )}
      </small>
      {!cadence.current_assignment_verified ? (
        <small>{t('coverage.cadence.assignmentCaveat')}</small>
      ) : null}
      {operatorAction ? (
        <Button size="sm" variant="secondary" onClick={() => void navigate(operatorAction)}>
          {t('coverage.cadence.inspectTest', { name: item.test_name, id: item.test_id })}
        </Button>
      ) : null}
    </span>
  )
}

export function CoveragePanel({
  canCreateTest,
  agentNames,
}: {
  canCreateTest: boolean
  /** An agent test's target is an agent ID; the panel shows the agent's name. */
  agentNames: ReadonlyMap<string, string>
}) {
  const navigate = useNavigate()
  const { locale, t } = useI18n()
  const { data, isPending, isError, error, refetch } = useCoverageMatrix()
  const shownTarget = (item: CoverageMatrixItem) =>
    agentNames.get(item.target) || item.target || '—'
  const [query, setQuery] = useState('')
  const [status, setStatus] = useState<CoverageStatus | 'all'>('all')
  const [region, setRegion] = useState('all')

  const regions = useMemo(
    () => [...new Set((data?.items ?? []).map((item) => item.region))].sort(),
    [data?.items],
  )
  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return (data?.items ?? []).filter((item) => {
      const haystack = [item.test_name, item.region, item.site, item.probe_family, item.target]
        .join(' ')
        .toLowerCase()
      return (
        (!needle || haystack.includes(needle)) &&
        (status === 'all' || item.status === status) &&
        (region === 'all' || item.region === region)
      )
    })
  }, [data?.items, query, region, status])

  const columns: Column<CoverageMatrixItem>[] = [
    {
      key: 'status',
      header: 'Coverage',
      render: (item) => (
        <span className={styles.fleetCell}>
          <StatusDot tone={statusTones[item.status]} label={statusLabels[item.status]} />
          {item.next_action ? (
            <Button
              size="sm"
              variant="secondary"
              onClick={() => {
                const to = safeInternalTo(item.next_action!.href)
                if (to) void navigate(to)
              }}
            >
              {item.next_action.label}
            </Button>
          ) : (
            <Badge tone="success">Nothing to do</Badge>
          )}
        </span>
      ),
    },
    {
      key: 'location',
      header: 'Place',
      render: (item) => (
        <span className={styles.fleetCell}>
          <strong>{item.site}</strong>
          <small>{item.region}</small>
          <StatusDot
            tone={
              item.agent_readiness === 'ready'
                ? 'success'
                : item.agent_readiness === 'degraded'
                  ? 'warning'
                  : 'danger'
            }
            label={agentsReady(item)}
          />
        </span>
      ),
    },
    {
      key: 'target',
      header: 'Test',
      render: (item) => (
        <span className={styles.fleetCell}>
          <strong>{item.test_name}</strong>
          <Badge tone="neutral">{item.probe_family}</Badge>
          <code>{shownTarget(item)}</code>
        </span>
      ),
    },
    {
      key: 'evidence',
      header: 'Last answer',
      render: (item) => (
        <span className={styles.fleetCell}>
          {item.last_evidence_at ? (
            <DateTime value={item.last_evidence_at} />
          ) : item.status === 'unknown' ? (
            'Not known'
          ) : (
            'Never'
          )}
          <small>
            {t(
              item.independent_vantage_count === 1
                ? 'coverage.cadence.independentVantage.one'
                : 'coverage.cadence.independentVantage.other',
              { count: formatInteger(item.independent_vantage_count, locale) },
            )}
          </small>
        </span>
      ),
    },
    {
      key: 'cadence',
      header: t('coverage.cadence.column'),
      render: (item) => <CadenceReceipt item={item} />,
    },
  ]

  const gapCount = (data?.items ?? []).filter((item) => item.status !== 'covered').length
  const cadenceGapCount = (data?.items ?? []).filter(
    (item) => item.execution_cadence.state === 'gaps_observed',
  ).length
  return (
    <>
      <Card data-targets-coverage>
        <CardHeader
          title="Where your tests look from"
          description="Each test with the places that run it, and how fresh its last answer is. A place is the region and the site that you gave an agent."
          actions={
            data ? (
              <span className={styles.fleetBadges}>
                <Badge tone={gapCount > 0 ? 'warning' : 'success'}>
                  {gapCount} {gapCount === 1 ? 'gap' : 'gaps'}
                </Badge>
                <Badge tone={cadenceGapCount > 0 ? 'danger' : 'neutral'}>
                  {t(
                    cadenceGapCount === 1
                      ? 'coverage.cadence.summary.one'
                      : 'coverage.cadence.summary.other',
                    { count: formatInteger(cadenceGapCount, locale) },
                  )}
                </Badge>
              </span>
            ) : null
          }
        />
        <CardBody>
          {isPending ? (
            <LoadingState label="Working out where your tests look from…" />
          ) : isError ? (
            <HonestDataState
              state={classifySurfaceTruth({ error })}
              producer="Where your tests look from"
              producerReadiness={`The server did not answer: ${error?.message ?? 'request failed'}`}
              lastSuccessfulIngest={null}
              coverageLimitation="Agent placement, test definitions, and evidence recency are not shown while this read is unavailable."
              action={
                <Button variant="secondary" onClick={() => void refetch()}>
                  Retry coverage query
                </Button>
              }
            />
          ) : (data?.items.length ?? 0) === 0 ? (
            <HonestDataState
              state="ready-no-data"
              producer="Where your tests look from"
              producerReadiness="Ready; no test is switched on yet"
              lastSuccessfulIngest={null}
              coverageLimitation="Coverage cannot be measured until at least one synthetic test is enabled."
              action={
                <div className={styles.permissionAction}>
                  <Button
                    variant="primary"
                    onClick={() => void navigate('/targets?create=test')}
                    disabled={!canCreateTest}
                  >
                    New test
                  </Button>
                  {!canCreateTest ? <small>Requires test.write permission.</small> : null}
                </div>
              }
            />
          ) : (
            <>
              {!data?.evidence_running ? (
                <p role="status" className={styles.fleetNotice}>
                  This server keeps no recent results, so nobody can say whether these tests answer.
                </p>
              ) : null}
              {data?.truncated ? (
                <p role="status" className={styles.fleetNotice}>
                  There are more than {data.candidate_limit} rows, and only that many are shown.
                </p>
              ) : null}
              {data?.evidence_truncated ? (
                <p role="status" className={styles.fleetNotice}>
                  There are more results than the server keeps at hand. A test without one here may
                  still answer: the next round shows it.
                </p>
              ) : null}
              <FilterBar>
                <Field
                  label="Find a place or a test"
                  value={query}
                  onChange={(event) => setQuery(event.target.value)}
                  placeholder="site, region, test, target"
                />
                <Select
                  label="Looked at"
                  value={status}
                  onChange={(event) => setStatus(event.target.value as CoverageStatus | 'all')}
                  options={[
                    { value: 'all', label: 'All' },
                    ...Object.entries(statusLabels).map(([value, label]) => ({ value, label })),
                  ]}
                />
                <Select
                  label="Region"
                  value={region}
                  onChange={(event) => setRegion(event.target.value)}
                  options={[
                    { value: 'all', label: 'All regions' },
                    ...regions.map((value) => ({ value, label: value })),
                  ]}
                />
              </FilterBar>
              <div className={styles.coverageDesktop}>
                <Table
                  caption="Places and the tests that they run"
                  columns={columns}
                  rows={filtered}
                  rowKey={(item) => `${item.test_id}:${item.region}:${item.site}`}
                  empty={
                    <EmptyState
                      title="Nothing matches these filters"
                      description="Clear or change them to see the rest."
                      action={
                        <Button
                          variant="secondary"
                          onClick={() => {
                            setQuery('')
                            setStatus('all')
                            setRegion('all')
                          }}
                        >
                          Clear filters
                        </Button>
                      }
                    />
                  }
                />
              </div>
              <ul className={styles.coverageMobile} aria-label={t('coverage.cadence.mobileList')}>
                {filtered.map((item) => (
                  <li
                    key={`${item.test_id}:${item.region}:${item.site}`}
                    className={styles.coverageRecord}
                    data-coverage-mobile-record
                    data-test-id={item.test_id}
                    data-test-name={item.test_name}
                    data-probe-family={item.probe_family}
                    data-target={item.target}
                    data-coverage-status={item.status}
                  >
                    <div className={styles.coverageRecordHeader}>
                      <strong>{item.test_name}</strong>
                      <Badge tone="neutral">{item.probe_family}</Badge>
                      <code>{shownTarget(item)}</code>
                    </div>
                    <div className={styles.coverageRecordGroup}>
                      <strong>{t('coverage.cadence.mobileCoverage')}</strong>
                      <StatusDot
                        tone={statusTones[item.status]}
                        label={statusLabels[item.status]}
                      />
                      {item.next_action ? (
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => {
                            const to = safeInternalTo(item.next_action!.href)
                            if (to) void navigate(to)
                          }}
                        >
                          {item.next_action.label}
                        </Button>
                      ) : (
                        <Badge tone="success">Nothing to do</Badge>
                      )}
                    </div>
                    <div className={styles.coverageRecordGroup}>
                      <strong>{t('coverage.cadence.mobileVantage')}</strong>
                      <span>
                        {item.site} · {item.region}
                      </span>
                      <StatusDot
                        tone={
                          item.agent_readiness === 'ready'
                            ? 'success'
                            : item.agent_readiness === 'degraded'
                              ? 'warning'
                              : 'danger'
                        }
                        label={agentsReady(item)}
                      />
                    </div>
                    <div
                      className={styles.coverageRecordGroup}
                      data-coverage-evidence={item.last_evidence_at ? 'observed' : 'never'}
                    >
                      <strong>{t('coverage.cadence.mobileEvidence')}</strong>
                      {item.last_evidence_at ? (
                        <DateTime value={item.last_evidence_at} />
                      ) : (
                        t('coverage.cadence.evidenceNever')
                      )}
                      <small>
                        {t(
                          item.independent_vantage_count === 1
                            ? 'coverage.cadence.independentVantage.one'
                            : 'coverage.cadence.independentVantage.other',
                          { count: formatInteger(item.independent_vantage_count, locale) },
                        )}
                      </small>
                    </div>
                    <div className={styles.coverageRecordGroup}>
                      <strong>{t('coverage.cadence.column')}</strong>
                      <CadenceReceipt item={item} />
                    </div>
                  </li>
                ))}
                {filtered.length === 0 ? (
                  <li>
                    <EmptyState
                      title="Nothing matches these filters"
                      description="Clear or change them to see the rest."
                      action={
                        <Button
                          variant="secondary"
                          onClick={() => {
                            setQuery('')
                            setStatus('all')
                            setRegion('all')
                          }}
                        >
                          Clear filters
                        </Button>
                      }
                    />
                  </li>
                ) : null}
              </ul>
            </>
          )}
        </CardBody>
      </Card>
      <CoverageDebtPanel canCreateTest={canCreateTest} />
    </>
  )
}

const debtStateLabels: Record<CoverageDebtState, string> = {
  uncovered: 'Nothing seen',
  stale: 'Old',
  unknown: 'Not known',
  covered: 'Seen lately',
}

const debtStateTones: Record<CoverageDebtState, BadgeTone> = {
  uncovered: 'danger',
  stale: 'warning',
  unknown: 'neutral',
  covered: 'success',
}

const debtPlaneLabels: Record<CoverageDebtPlane, string> = {
  synthetic: 'Tests',
  path: 'Paths',
  flow: 'Traffic',
  routing: 'Routes',
  device: 'Devices',
}

/** What the last sighting rests on, or why there is none. A reason without words here shows itself. */
const BASIS_WORDS: Record<string, string> = {
  latest_test_result: 'a test result',
  no_exact_entity_correlation: 'no measurement names it',
  producer_unwired: 'this server does not collect that',
  result_evidence_truncated: 'more results than are kept at hand',
  candidate_scan_truncated: 'more rows than are read',
  future_evidence_timestamp: 'a result from the future: check the clock of its agent',
}

/** Only tests are counted by what they measured. The other kinds are counted by what they put on the map: traffic that
 *  routers report is on none, however much of it there is. */
function producerWords({ plane, status, evidence_count }: CoverageDebtProducer): string {
  switch (status) {
    case 'observed':
      return plane === 'synthetic' ? `seen (${evidence_count})` : `${evidence_count} on the map`
    case 'idle':
      return plane === 'synthetic' ? 'set up, no result yet' : 'set up, nothing on the map yet'
    case 'unregistered':
      return 'not set up'
    case 'unwired':
      return 'not collected here'
  }
}

function formatEvidenceAge(seconds: number): string {
  if (seconds < 60) return `${seconds}s old`
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m old`
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h old`
  return `${Math.floor(seconds / 86400)}d old`
}

function CoverageDebtPanel({ canCreateTest }: { canCreateTest: boolean }) {
  const navigate = useNavigate()
  const { data, isPending, isError, error, refetch } = useCoverageDebt()
  const [query, setQuery] = useState('')
  const [plane, setPlane] = useState<CoverageDebtPlane | 'all'>('all')
  const [state, setState] = useState<CoverageDebtState | 'all'>('all')

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return (data?.items ?? []).filter((item) => {
      const haystack = [
        item.label,
        item.entity_id,
        item.entity_kind,
        item.region ?? '',
        item.site ?? '',
        item.evidence_basis,
      ]
        .join(' ')
        .toLowerCase()
      return (
        (!needle || haystack.includes(needle)) &&
        (plane === 'all' || item.plane === plane) &&
        (state === 'all' || item.state === state)
      )
    })
  }, [data?.items, plane, query, state])

  const columns: Column<CoverageDebtItem>[] = [
    {
      key: 'state',
      header: 'State',
      render: (item) => (
        <span className={styles.fleetCell}>
          <StatusDot tone={debtStateTones[item.state]} label={debtStateLabels[item.state]} />
          <small>{debtPlaneLabels[item.plane]}</small>
        </span>
      ),
    },
    {
      key: 'entity',
      header: 'What',
      render: (item) => (
        <span className={styles.fleetCell}>
          <strong>{item.label || item.entity_id}</strong>
          <Badge tone="neutral">{item.entity_kind}</Badge>
          {item.entity_kind === 'site' ? (
            <small>
              {item.site} · {item.region}
            </small>
          ) : (
            <code>{item.entity_id}</code>
          )}
        </span>
      ),
    },
    {
      key: 'evidence',
      header: 'Last seen',
      render: (item) => (
        <span className={styles.fleetCell}>
          {item.observed_at ? <DateTime value={item.observed_at} /> : 'Never'}
          <small>
            {[
              item.evidence_age_seconds === undefined
                ? ''
                : formatEvidenceAge(item.evidence_age_seconds),
              BASIS_WORDS[item.evidence_basis] ?? item.evidence_basis.replace(/_/g, ' '),
            ]
              .filter(Boolean)
              .join(', ')}
          </small>
        </span>
      ),
    },
    {
      key: 'pivot',
      header: <span className="sr-only">Where to look</span>,
      render: (item) => (
        <Button size="sm" variant="secondary" onClick={() => void navigate(item.next_action.href)}>
          {item.next_action.label}
        </Button>
      ),
    },
  ]

  const debtCount = (data?.items ?? []).filter(
    (item) => item.state === 'uncovered' || item.state === 'stale',
  ).length
  const unknownCount = (data?.items ?? []).filter((item) => item.state === 'unknown').length

  return (
    <Card data-targets-coverage-debt>
      <CardHeader
        title="What nothing watches yet"
        description="Your sites and what the map knows, and when each kind of measurement last saw them. Being on a list does not count: green needs a recent measurement."
        actions={
          data ? (
            <span className={styles.fleetBadges}>
              <Badge tone={debtCount > 0 ? 'warning' : 'success'}>{debtCount} not watched</Badge>
              <Badge tone="neutral">{unknownCount} not known</Badge>
            </span>
          ) : null
        }
      />
      <CardBody>
        {isPending ? (
          <LoadingState label="Working out what nothing watches…" />
        ) : isError ? (
          <HonestDataState
            state={classifySurfaceTruth({ error })}
            producer="What nothing watches yet"
            producerReadiness={`The server did not answer: ${error?.message ?? 'request failed'}`}
            lastSuccessfulIngest={null}
            coverageLimitation="Until it does, nobody can say what is not watched."
            action={
              <Button variant="secondary" onClick={() => void refetch()}>
                Try again
              </Button>
            }
          />
        ) : (data?.items.length ?? 0) === 0 && (data?.partial_reasons?.length ?? 0) > 0 ? (
          <HonestDataState
            state="degraded"
            producer="What nothing watches yet"
            producerReadiness={`Incomplete: ${(data?.partial_reasons ?? []).join('; ')}`}
            lastSuccessfulIngest={null}
            coverageLimitation="An empty list does not mean that everything is watched."
            action={
              <Button variant="secondary" onClick={() => void refetch()}>
                Try again
              </Button>
            }
          />
        ) : (data?.items.length ?? 0) === 0 ? (
          <HonestDataState
            state="ready-no-data"
            producer="What nothing watches yet"
            producerReadiness={`Ready; no site and nothing on the map is known yet. ${
              (data?.producers ?? [])
                .map((producer) => `${debtPlaneLabels[producer.plane]}: ${producerWords(producer)}`)
                .join(', ') || 'Nothing measures yet'
            }`}
            lastSuccessfulIngest={null}
            coverageLimitation="There is something to say once a test runs or something shows on the map."
            action={
              <div className={styles.permissionAction}>
                <Button
                  variant="primary"
                  onClick={() => void navigate('/targets?create=test')}
                  disabled={!canCreateTest}
                >
                  New test
                </Button>
                {!canCreateTest ? <small>Requires test.write permission.</small> : null}
              </div>
            }
          />
        ) : (
          <>
            {(data?.partial_reasons?.length ?? 0) > 0 ? (
              <p role="status" className={styles.fleetNotice}>
                Not complete: {(data?.partial_reasons ?? []).join('; ')}.
              </p>
            ) : null}
            <div className={styles.fleetBadges} aria-label="What measures">
              {(data?.producers ?? []).map((producer) => (
                <Badge
                  key={producer.plane}
                  tone={
                    producer.status === 'observed'
                      ? 'success'
                      : producer.status === 'idle'
                        ? 'warning'
                        : 'neutral'
                  }
                >
                  {debtPlaneLabels[producer.plane]}: {producerWords(producer)}
                </Badge>
              ))}
            </div>
            <FilterBar>
              <Field
                label="Find a site or a thing"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="name, address, site"
              />
              <Select
                label="Measured by"
                value={plane}
                onChange={(event) => setPlane(event.target.value as CoverageDebtPlane | 'all')}
                options={[
                  { value: 'all', label: 'Anything' },
                  ...Object.entries(debtPlaneLabels).map(([value, label]) => ({ value, label })),
                ]}
              />
              <Select
                label="Seen"
                value={state}
                onChange={(event) => setState(event.target.value as CoverageDebtState | 'all')}
                options={[
                  { value: 'all', label: 'All' },
                  ...Object.entries(debtStateLabels).map(([value, label]) => ({ value, label })),
                ]}
              />
            </FilterBar>
            <Table
              caption="What each kind of measurement last saw"
              columns={columns}
              rows={filtered}
              rowKey={(item) => `${item.entity_id}:${item.plane}`}
              empty={
                <EmptyState
                  title="Nothing matches these filters"
                  description="Clear or change them to see the rest."
                  action={
                    <Button
                      variant="secondary"
                      onClick={() => {
                        setQuery('')
                        setPlane('all')
                        setState('all')
                      }}
                    >
                      Clear filters
                    </Button>
                  }
                />
              }
            />
          </>
        )}
      </CardBody>
    </Card>
  )
}
