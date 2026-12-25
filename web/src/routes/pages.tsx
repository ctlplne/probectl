// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect, useMemo, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import styles from './pages.module.css'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  Column,
  EmptyState,
  ConfirmDialog,
  Field,
  HonestDataState,
  Icon,
  LoadingState,
  Select,
  Table,
  useToast,
} from '../components'
import { classifySurfaceTruth } from '../components'
import { useDeleteTest, useTest, useTests, type Test } from '../api/tests'
import { AuthoringPanel } from './AuthoringPanel'
import { CoveragePanel } from './CoveragePanel'
import { ResultDetail } from './ResultDetail'
import { FilterBar, SavedViews } from './listControls'
import { filterValue, filtersForSave, setURLFilters } from './urlFilters'
import { TestAsCode } from './TestAsCode'
import { TestTagBadges, TestTagsDialog } from './TestTags'
import { ownTags, tagText } from './testTagText'
import { useSetTestTags, useTagsOfTests } from '../api/tags'
import { Page } from './RoutePage'
import { useI18n } from '../i18n/useI18n'
import { useAuth } from '../auth/useAuth'
import { canRunInstantTest } from '../api/instantTests'
import { InstantTestRunDialog } from './InstantTestRunDialog'
import { RowActionsMenu } from '../components/RowActionsMenu'
import { TestLastRun, TestLatency, TestLoss, TestStatus } from './TestHealthCells'
import { agentTestSummary, useAgentList } from './agentTests'
import { AllowPrivateModal, ChangeTestModal } from './ChangeTest'
import { CreateTestModal } from './CreateTest'
import { pathHref, TEST_TYPES, typeName } from './testForm'

// --- Targets & Tests (live /v1/tests CRUD) ---

/** The steps of a browser test, or none when its script cannot be read. */
function browserActions(test: Test): string[] {
  try {
    const script = JSON.parse(test.params?.script || '{}') as { steps?: unknown }
    if (!Array.isArray(script?.steps)) return []
    return script.steps.flatMap((step: unknown) => {
      const action = step && typeof step === 'object' && 'action' in step ? step.action : undefined
      return typeof action === 'string' ? [action] : []
    })
  } catch {
    return []
  }
}

/** What a test is called in the list, in the words of the form that made it. */
function testTypeLabel(test: Test): string {
  if (test.params?.measure === 'voice') return typeName('voice')
  if (test.type !== 'browser') return typeName(test.type)
  const actions = browserActions(test)
  if (test.params?.browser_driver === 'browser')
    return actions.includes('click') || actions.includes('fill') ? 'Login or checkout' : 'Page load'
  return actions.includes('request') ? 'API transaction' : 'HTTP transaction'
}

export function TargetsPage() {
  const { data, isPending, error, hasNextPage, fetchNextPage, isFetchingNextPage, refetch } =
    useTests(true, 15_000)
  const del = useDeleteTest()
  const navigate = useNavigate()
  const { push } = useToast()
  const [creating, setCreating] = useState(false)
  const [resultsFor, setResultsFor] = useState<Test | null>(null)
  const [instantFor, setInstantFor] = useState<Test | null>(null)
  const [codeFor, setCodeFor] = useState<Test | null>(null)
  const [changing, setChanging] = useState<Test | null>(null)
  const [allowing, setAllowing] = useState<Test | null>(null)
  const [tagging, setTagging] = useState<Test | null>(null)
  const [confirmDelete, setConfirmDelete] = useState<Test | null>(null)
  const [params, setParams] = useSearchParams()
  const defaults = { q: '', type: 'all', enabled: 'all', test_id: '' }
  const q = filterValue(params, 'q')
  const type = filterValue(params, 'type', 'all')
  const enabled = filterValue(params, 'enabled', 'all')
  const requestedTestID = filterValue(params, 'test_id')
  const exactTest = useTest(requestedTestID)
  const { t } = useI18n()
  const { permissions, tenant } = useAuth()
  const canRunInstant = canRunInstantTest(permissions)
  const canCreateTest = permissions.includes('test.write')
  const canAllowPrivate = permissions.includes('test.allow_private')
  const registryPending = requestedTestID ? exactTest.isPending : isPending
  const registryError = requestedTestID ? exactTest.error : error
  // Agent tests name agents by ID; the list shows their names.
  const hasAgentTests = (data ?? []).some((t) => t.type === 'agent')
  const { agents: agentList } = useAgentList(hasAgentTests && permissions.includes('agent.read'))
  const agentNames = useMemo(() => new Map(agentList.map((a) => [a.id, a.name])), [agentList])
  const setFilter = (patch: Record<string, string>) =>
    setURLFilters(params, setParams, defaults, patch)

  useEffect(() => {
    if (params.get('create') !== 'test') return
    if (canCreateTest) setCreating(true)
    const next = new URLSearchParams(params)
    next.delete('create')
    setParams(next, { replace: true })
  }, [canCreateTest, params, setParams])

  // What a test is tagged with shows under its name, and the search finds it.
  const testIDs = useMemo(() => (data ?? []).map((test) => test.id), [data])
  const canReadTags = permissions.includes('tags.read')
  // api-error-covered: tagsOf — the list then shows no tags
  const tagsOf = useTagsOfTests(tenant.id, testIDs, canReadTags).data
  // api-error-covered: setTags — a message says that the tags could not be kept
  const setTags = useSetTestTags(tenant.id)

  const filteredTests = useMemo(() => {
    if (requestedTestID) return exactTest.data ? [exactTest.data] : []
    // A tag may be asked for the way the command line writes it: service=shop.
    const needle = q
      .trim()
      .toLowerCase()
      .replace(/^([^=\s/?:]+)=/, '$1:')
    return (data ?? []).filter((t) => {
      const haystack = [t.name, t.type, t.target ?? '', ...(tagsOf?.get(t.id) ?? []).map(tagText)]
        .join(' ')
        .toLowerCase()
      return (
        (!needle || haystack.includes(needle)) &&
        (type === 'all' || t.type === type) &&
        (enabled === 'all' || (enabled === 'enabled' ? t.enabled : !t.enabled))
      )
    })
  }, [data, enabled, exactTest.data, q, requestedTestID, tagsOf, type])

  function remove(t: Test) {
    if (!canCreateTest) return
    del.mutate(t.id, {
      onSuccess: () => push({ tone: 'success', title: 'Test deleted', message: t.name }),
      onError: (e) => push({ tone: 'danger', title: 'Delete failed', message: e.message }),
    })
  }

  const testActions = (test: Test) => (
    <RowActionsMenu
      label={`Actions for ${test.name}`}
      actions={[
        {
          label: 'Results',
          ariaLabel: `Results for ${test.name}`,
          onSelect: () => setResultsFor(test),
        },
        ...(test.type === 'noop'
          ? []
          : [
              {
                label: 'Path',
                ariaLabel: `Path of ${test.name}`,
                onSelect: () => void navigate(pathHref(test)),
              },
            ]),
        // An agent test runs only on its agents' schedule (no on-demand run).
        ...(canRunInstant && test.type !== 'agent'
          ? [
              {
                label: t('instant.run'),
                ariaLabel: t('instant.runNamedTest', { name: test.name }),
                onSelect: () => setInstantFor(test),
              },
            ]
          : []),
        {
          label: 'Change',
          ariaLabel: `Change ${test.name}`,
          onSelect: () => setChanging(test),
          disabled: !canCreateTest,
          disabledReason: 'Requires test.write permission',
        },
        ...(canReadTags
          ? [
              {
                label: t('testTags.menu'),
                ariaLabel: t('testTags.title', { name: test.name }),
                onSelect: () => setTagging(test),
                disabled: !permissions.includes('tags.write'),
                disabledReason: 'Requires tags.write permission',
              },
            ]
          : []),
        {
          label: t('testCode.copy'),
          ariaLabel: `${t('testCode.copy')}: ${test.name}`,
          onSelect: () => setCodeFor(test),
        },
        {
          label: 'Delete',
          ariaLabel: `Delete ${test.name}`,
          onSelect: () => setConfirmDelete(test),
          disabled: !canCreateTest,
          disabledReason: 'Requires test.write permission',
          tone: 'danger' as const,
        },
      ]}
    />
  )

  const columns: Column<Test>[] = [
    {
      key: 'name',
      header: 'Test',
      render: (t) => (
        <>
          <Button
            variant="ghost"
            className="h-auto justify-start whitespace-normal py-1 text-start text-foreground"
            onClick={() => setResultsFor(t)}
          >
            {t.name}
          </Button>
          <TestTagBadges tags={tagsOf?.get(t.id)} onFind={(tag) => setFilter({ q: tag })} />
        </>
      ),
    },
    {
      key: 'type',
      header: 'Type',
      render: (t) => (
        <span className={styles.testTypeCell}>
          <Badge tone="neutral">{testTypeLabel(t)}</Badge>
          <small>every {t.interval_seconds}s</small>
        </span>
      ),
    },
    {
      key: 'target',
      header: 'Target',
      render: (t) =>
        t.type === 'agent' ? (
          <span className={styles.testTarget}>{agentTestSummary(t, agentNames)}</span>
        ) : (
          <code className={styles.testTarget}>{t.target || '—'}</code>
        ),
    },
    {
      key: 'status',
      header: 'Status',
      render: (t) => (
        <TestStatus
          test={t}
          onAllowPrivate={canCreateTest && canAllowPrivate ? () => setAllowing(t) : undefined}
        />
      ),
    },
    { key: 'last_run', header: 'Last run', render: (t) => <TestLastRun test={t} /> },
    { key: 'latency', header: 'Latency', render: (t) => <TestLatency test={t} /> },
    { key: 'loss', header: 'Loss', numeric: true, render: (t) => <TestLoss test={t} /> },
    {
      key: 'actions',
      header: <span className="sr-only">Actions</span>,
      align: 'end',
      render: (t) => testActions(t),
    },
  ]

  const emptyInventory =
    (data?.length ?? 0) > 0 ? (
      <EmptyState
        title="No tests match these filters"
        description="The server returned tests, but none match the current local filter."
        action={
          <Button
            variant="secondary"
            onClick={() => setURLFilters(params, setParams, defaults, {})}
          >
            Clear filters
          </Button>
        }
      />
    ) : (
      <HonestDataState
        state="ready-no-data"
        producer="Control-plane test registry"
        producerReadiness="Ready; the tenant has no test definitions"
        lastSuccessfulIngest={null}
        coverageLimitation="No targets are configured, so no synthetic RTT, loss, DNS, HTTP, or path evidence exists yet."
        action={
          <div className={styles.permissionAction}>
            <Button variant="primary" onClick={() => setCreating(true)} disabled={!canCreateTest}>
              New test
            </Button>
            {!canCreateTest ? <small>Requires test.write permission.</small> : null}
          </div>
        }
      />
    )

  return (
    <Page
      title="Targets & Tests"
      subtitle="Active synthetic tests across your network."
      actions={
        <div className={styles.permissionAction}>
          <Button variant="primary" onClick={() => setCreating(true)} disabled={!canCreateTest}>
            <Icon name="targets" size={16} /> New test
          </Button>
          {!canCreateTest ? <small>Requires test.write permission.</small> : null}
        </div>
      }
    >
      <Card id="tests" data-targets-inventory>
        <CardHeader title="Tests" description="Choose a test to see its results." />
        <div className={styles.targetsFilterToolbar} data-targets-filter-toolbar>
          <FilterBar>
            <Field
              label="Find"
              value={q}
              onChange={(e) => setFilter({ q: e.target.value })}
              placeholder="name or tag"
            />
            <Select
              label="Type"
              value={type}
              onChange={(e) => setFilter({ type: e.target.value })}
              options={[
                { value: 'all', label: 'All types' },
                ...TEST_TYPES.map((t) => ({ value: t, label: typeName(t) })),
              ]}
            />
            <Select
              label="State"
              value={enabled}
              onChange={(e) => setFilter({ enabled: e.target.value })}
              options={[
                { value: 'all', label: 'All states' },
                { value: 'enabled', label: 'Enabled' },
                { value: 'disabled', label: 'Disabled' },
              ]}
            />
            <SavedViews
              surface="targets"
              filters={filtersForSave(params, defaults)}
              onApply={(filters) =>
                setURLFilters(params, setParams, defaults, {
                  q: filters.q ?? '',
                  type: filters.type ?? 'all',
                  enabled: filters.enabled ?? 'all',
                  test_id: filters.test_id ?? '',
                })
              }
              placeholder="DNS tests"
            />
          </FilterBar>
        </div>
        <CardBody>
          {registryPending ? (
            <LoadingState label="Loading tests…" />
          ) : registryError ? (
            <HonestDataState
              state={classifySurfaceTruth({ error: registryError })}
              producer="Control-plane test registry"
              producerReadiness={`The server did not return an authoritative tenant-scoped result: ${registryError.message}`}
              lastSuccessfulIngest={null}
              coverageLimitation="Synthetic definitions and their measurements are not shown while this request is unavailable."
              action={
                <Button
                  variant="secondary"
                  onClick={() => void (requestedTestID ? exactTest.refetch() : refetch())}
                >
                  Retry tenant-scoped request
                </Button>
              }
            />
          ) : (
            <>
              {requestedTestID ? (
                <p role="status" className={styles.exactTestFilter}>
                  <span>
                    {t('targets.exactTestID')}: <code>{requestedTestID}</code>
                  </span>
                  <Button size="sm" variant="secondary" onClick={() => setFilter({ test_id: '' })}>
                    {t('targets.clearExactTest')}
                  </Button>
                </p>
              ) : null}
              <div className={styles.testsDesktop} data-targets-desktop-list>
                <Table
                  caption="Synthetic tests"
                  columns={columns}
                  rows={filteredTests}
                  rowKey={(t) => t.id}
                  empty={emptyInventory}
                />
              </div>
              <ul
                className={styles.testsMobile}
                data-targets-mobile-list
                aria-label="Synthetic tests"
              >
                {filteredTests.map((test) => (
                  <li
                    key={test.id}
                    className={styles.testRecord}
                    data-targets-mobile-record
                    data-test-id={test.id}
                    data-test-name={test.name}
                  >
                    <div className={styles.testRecordHeader}>
                      <Button
                        variant="ghost"
                        className="h-auto justify-start whitespace-normal py-1 text-start text-foreground"
                        onClick={() => setResultsFor(test)}
                      >
                        {test.name}
                      </Button>
                      <Badge tone="neutral">{testTypeLabel(test)}</Badge>
                    </div>
                    <TestTagBadges
                      tags={tagsOf?.get(test.id)}
                      onFind={(tag) => setFilter({ q: tag })}
                    />
                    <dl className={styles.testRecordFacts}>
                      <div>
                        <dt>Target</dt>
                        <dd>
                          {test.type === 'agent' ? (
                            <span>{agentTestSummary(test, agentNames)}</span>
                          ) : (
                            <code>{test.target || '—'}</code>
                          )}
                        </dd>
                      </div>
                      <div>
                        <dt>Interval</dt>
                        <dd>{test.interval_seconds}s</dd>
                      </div>
                      <div>
                        <dt>Status</dt>
                        <dd>
                          <TestStatus test={test} />
                        </dd>
                      </div>
                      <div>
                        <dt>Last run</dt>
                        <dd>
                          <TestLastRun test={test} />
                        </dd>
                      </div>
                      <div>
                        <dt>Latency</dt>
                        <dd>
                          <TestLatency test={test} />
                        </dd>
                      </div>
                    </dl>
                    <div className={styles.testRecordActions}>{testActions(test)}</div>
                  </li>
                ))}
                {filteredTests.length === 0 ? <li>{emptyInventory}</li> : null}
              </ul>
              {!requestedTestID && hasNextPage ? (
                <div className={styles.pagination}>
                  <span>{data?.length ?? 0} tests loaded</span>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => {
                      void fetchNextPage()
                    }}
                    disabled={isFetchingNextPage}
                  >
                    {isFetchingNextPage ? 'Loading…' : 'Load more tests'}
                  </Button>
                </div>
              ) : null}
            </>
          )}
        </CardBody>
      </Card>

      <CoveragePanel canCreateTest={canCreateTest} agentNames={agentNames} />

      <AuthoringPanel />

      {changing ? (
        <ChangeTestModal
          test={changing}
          canAllowPrivate={canAllowPrivate}
          onClose={() => setChanging(null)}
          onRetargeted={() => {
            // The server takes a test with a new target out of its network, and its tags with it.
            const tags = ownTags(tagsOf?.get(changing.id))
            if (Object.keys(tags).length > 0)
              setTags.mutate(
                { testID: changing.id, input: { tags } },
                {
                  onError: (e) =>
                    push({ tone: 'danger', title: t('testTags.lost'), message: e.message }),
                },
              )
          }}
        />
      ) : null}
      {tagging ? (
        <TestTagsDialog
          test={tagging}
          tags={tagsOf?.get(tagging.id)}
          onClose={() => setTagging(null)}
        />
      ) : null}
      {allowing ? <AllowPrivateModal test={allowing} onClose={() => setAllowing(null)} /> : null}
      <CreateTestModal
        open={creating && canCreateTest}
        onClose={() => setCreating(false)}
        onCreated={setResultsFor}
        canCreate={canCreateTest}
        canAllowPrivate={canAllowPrivate}
      />
      {codeFor ? <TestAsCode test={codeFor} onClose={() => setCodeFor(null)} /> : null}
      {instantFor && canRunInstant ? (
        <InstantTestRunDialog
          key={tenant.id + instantFor.id}
          test={instantFor}
          onClose={() => setInstantFor(null)}
        />
      ) : null}
      {resultsFor ? (
        <ResultDetail
          test={data?.find((test) => test.id === resultsFor.id) ?? resultsFor}
          onClose={() => setResultsFor(null)}
        />
      ) : null}
      {/* WEB-21: deleting a test requires an explicit confirmation, not a single click. */}
      <ConfirmDialog
        open={!!confirmDelete}
        title={`Delete test ${confirmDelete?.name ?? ''}`}
        confirmLabel="Delete test"
        busyLabel="Deleting…"
        pending={del.isPending}
        onClose={() => setConfirmDelete(null)}
        onConfirm={() => {
          if (confirmDelete) remove(confirmDelete)
          setConfirmDelete(null)
        }}
      >
        <p>This removes the test and stops its scheduled runs. This cannot be undone.</p>
      </ConfirmDialog>
    </Page>
  )
}
