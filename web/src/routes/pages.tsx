// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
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
  Modal,
  Select,
  Table,
  TextArea,
  useToast,
} from '../components'
import { classifySurfaceTruth } from '../components'
import { useCreateTest, useDeleteTest, useTest, useTests, type Test } from '../api/tests'
import { AuthoringPanel } from './AuthoringPanel'
import { CoveragePanel } from './CoveragePanel'
import { ResultDetail } from './ResultDetail'
import { FilterBar, SavedViews } from './listControls'
import { filterValue, filtersForSave, setURLFilters } from './urlFilters'
import { CodeExportPanel } from './CodeExportPanel'
import { testAsCode } from './codeExport'
import { Page } from './RoutePage'
import { useI18n } from '../i18n/useI18n'
import { useAuth } from '../auth/useAuth'
import { ApiError } from '../api/client'
import { canRunInstantTest } from '../api/instantTests'
import { InstantTestRunDialog } from './InstantTestRunDialog'
import { RowActionsMenu } from '../components/RowActionsMenu'
import { TestLastRun, TestLatency, TestLoss, TestStatus } from './TestHealthCells'
import { AgentTestFields } from './AgentTestFields'
import {
  agentTestParams,
  agentTestProblem,
  agentTestSummary,
  emptyAgentTest,
  useAgentList,
  type AgentTestChoice,
} from './agentTests'

// --- Targets & Tests (live /v1/tests CRUD) ---

const TEST_TYPES = ['icmp', 'tcp', 'udp', 'dns', 'http', 'browser', 'voice', 'agent', 'a2a', 'noop']
// a2a is never created: the control plane refuses it, and brokered sessions
// replace it. agent is a scheduled test between two of the tenant's agents.
const CREATE_TEST_TYPES = [
  ...TEST_TYPES.filter((type) => type !== 'browser' && type !== 'a2a' && type !== 'agent').map(
    (type) => ({ value: type, label: type }),
  ),
  { value: 'agent', label: 'Agent to agent' },
  { value: 'browser-http', label: 'HTTP transaction (no rendering)' },
  { value: 'browser-api', label: 'API transaction' },
  { value: 'browser-rendered', label: 'Rendered browser (Playwright)' },
]

function browserDriver(selection: string): 'http' | 'browser' | null {
  if (selection === 'browser-http' || selection === 'browser-api') return 'http'
  if (selection === 'browser-rendered') return 'browser'
  return null
}

function testTypeLabel(test: Test): string {
  if (test.type !== 'browser') return test.type
  if (test.params?.browser_driver === 'browser') return 'Rendered browser'
  try {
    const script: unknown = JSON.parse(test.params?.script || '{}')
    if (script && typeof script === 'object' && 'steps' in script && Array.isArray(script.steps)) {
      if (
        script.steps.some((step: unknown) =>
          Boolean(
            step && typeof step === 'object' && 'action' in step && step.action === 'request',
          ),
        )
      )
        return 'API transaction'
    }
  } catch {
    return 'HTTP transaction'
  }
  return 'HTTP transaction'
}

function defaultBrowserScript(name: string, target: string): string {
  return JSON.stringify({
    name: name || 'browser',
    start_url: target,
    steps: [
      { name: 'open', action: 'goto' },
      { name: 'status', action: 'assert_status', status: 200 },
    ],
  })
}

const DEFAULT_API_STEPS = JSON.stringify(
  [
    { name: 'Request', action: 'request', request: { method: 'GET' } },
    { name: 'Check status', action: 'assert_status', status: 200 },
  ],
  null,
  2,
)

function CreateTestModal({
  open,
  onClose,
  canCreate,
  canAllowPrivate,
}: {
  open: boolean
  onClose: () => void
  canCreate: boolean
  canAllowPrivate: boolean
}) {
  const { push } = useToast()
  const { t } = useI18n()
  const create = useCreateTest()
  const [name, setName] = useState('')
  const [type, setType] = useState('icmp')
  const [target, setTarget] = useState('')
  const [apiSteps, setAPISteps] = useState(DEFAULT_API_STEPS)
  const [apiStepError, setAPIStepError] = useState('')
  const [interval, setInterval] = useState(60)
  // The SSRF guard refuses private, loopback and link-local targets unless the
  // test carries the audited allow_private_targets override (test.allow_private).
  // Off by default: an operator opts one test in, as in onboarding.
  const [allowPrivate, setAllowPrivate] = useState(false)
  const [agentTest, setAgentTest] = useState<AgentTestChoice>(emptyAgentTest)
  const isAgentTest = type === 'agent'

  function reset() {
    setName('')
    setType('icmp')
    setTarget('')
    setAgentTest(emptyAgentTest)
    setAPISteps(DEFAULT_API_STEPS)
    setAPIStepError('')
    setInterval(60)
    setAllowPrivate(false)
  }

  function submit() {
    if (!canCreate) return
    const driver = browserDriver(type)
    const privateParam =
      canAllowPrivate && allowPrivate ? { allow_private_targets: 'true' } : undefined
    let script = driver ? defaultBrowserScript(name, target) : undefined
    if (type === 'browser-api') {
      try {
        const steps: unknown = JSON.parse(apiSteps)
        if (!Array.isArray(steps) || steps.length === 0) {
          setAPIStepError('Enter a JSON array with at least one step.')
          return
        }
        script = `{"name":${JSON.stringify(name)},"start_url":${JSON.stringify(target)},"steps":${apiSteps.trim()}}`
      } catch {
        setAPIStepError('Enter a valid JSON array of steps.')
        return
      }
    }
    const params = isAgentTest
      ? { ...agentTestParams(agentTest), ...privateParam }
      : driver && script
        ? { script, browser_driver: driver, ...privateParam }
        : privateParam
    create.mutate(
      {
        name,
        type: driver ? 'browser' : type,
        target: isAgentTest ? agentTest.target : target,
        interval_seconds: interval,
        timeout_seconds: driver ? 60 : 3,
        params,
        enabled: true,
      },
      {
        onSuccess: () => {
          push({ tone: 'success', title: 'Test created', message: name })
          reset()
          onClose()
        },
        onError: (e) => {
          if (!isTargetError(e)) {
            push({ tone: 'danger', title: 'Create failed', message: e.message })
          }
        },
      },
    )
  }

  // The server's reason for refusing a target stays beside the field until the
  // target changes.
  const targetError =
    isTargetError(create.error) && create.variables?.target === target
      ? create.error.message
      : undefined

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Create test"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            onClick={submit}
            disabled={
              create.isPending ||
              !name ||
              !canCreate ||
              (isAgentTest && agentTestProblem(agentTest) !== '')
            }
          >
            {create.isPending ? 'Creating…' : 'Create'}
          </Button>
        </>
      }
    >
      <div className={styles.form}>
        <Field
          label="Name"
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="edge-dns"
        />
        <Select
          label="Type"
          value={type}
          onChange={(e) => setType(e.target.value)}
          options={CREATE_TEST_TYPES}
        />
        {isAgentTest ? (
          <AgentTestFields value={agentTest} onChange={setAgentTest} />
        ) : (
          <Field
            label="Target"
            value={target}
            error={targetError}
            onChange={(e) => setTarget(e.target.value)}
            placeholder={
              browserDriver(type)
                ? 'https://app.example/login'
                : type === 'tcp' || type === 'udp' || type === 'voice'
                  ? 'host:port'
                  : '1.1.1.1'
            }
            hint={
              type === 'noop'
                ? 'Not required for noop.'
                : type === 'browser-http'
                  ? 'Runs a multi-step HTTP transaction without rendering a DOM.'
                  : type === 'browser-rendered'
                    ? 'Requires a browser-configured agent and runs the transaction in Chromium.'
                    : undefined
            }
          />
        )}
        {type === 'browser-api' && (
          <TextArea
            label="API steps"
            hint="Edit the JSON array. Use agent-configured aliases for credentials."
            value={apiSteps}
            rows={8}
            error={apiStepError || undefined}
            onChange={(event) => {
              setAPISteps(event.target.value)
              setAPIStepError('')
            }}
          />
        )}
        <Field
          label="Interval (seconds)"
          type="number"
          value={interval}
          onChange={(e) => setInterval(Number(e.target.value))}
        />
        {canAllowPrivate && type !== 'noop' ? (
          <div>
            <label className={styles.checkboxLabel}>
              <input
                type="checkbox"
                checked={allowPrivate}
                onChange={(e) => setAllowPrivate(e.target.checked)}
              />
              <span>{t('onboarding.test.allowPrivate')}</span>
            </label>
            <p className={styles.fieldHint}>{t('targets.create.allowPrivateHint')}</p>
          </div>
        ) : null}
      </div>
    </Modal>
  )
}

function isTargetError(error: unknown): error is ApiError {
  return error instanceof ApiError && error.status === 422 && /\btarget\b/i.test(error.message)
}

export function TargetsPage() {
  const { data, isPending, error, hasNextPage, fetchNextPage, isFetchingNextPage, refetch } =
    useTests()
  const del = useDeleteTest()
  const { push } = useToast()
  const [creating, setCreating] = useState(false)
  const [resultsFor, setResultsFor] = useState<Test | null>(null)
  const [instantFor, setInstantFor] = useState<Test | null>(null)
  const [codeFor, setCodeFor] = useState<Test | null>(null)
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

  const filteredTests = useMemo(() => {
    if (requestedTestID) return exactTest.data ? [exactTest.data] : []
    const needle = q.trim().toLowerCase()
    return (data ?? []).filter((t) => {
      const haystack = [t.name, t.type, t.target ?? ''].join(' ').toLowerCase()
      return (
        (!needle || haystack.includes(needle)) &&
        (type === 'all' || t.type === type) &&
        (enabled === 'all' || (enabled === 'enabled' ? t.enabled : !t.enabled))
      )
    })
  }, [data, enabled, exactTest.data, q, requestedTestID, type])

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
          label: 'View as YAML',
          ariaLabel: `View YAML for ${test.name}`,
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
    { key: 'name', header: 'Test', render: (t) => <strong>{t.name}</strong> },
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
    { key: 'status', header: 'Status', render: (t) => <TestStatus test={t} /> },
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
        <CardHeader
          title="Tests"
          description="Open Results on any test for its per-type latest result detail."
        />
        <div className={styles.targetsFilterToolbar} data-targets-filter-toolbar>
          <FilterBar>
            <Field
              label="Find"
              value={q}
              onChange={(e) => setFilter({ q: e.target.value })}
              placeholder="dns, edge, 1.1.1.1"
            />
            <Select
              label="Type"
              value={type}
              onChange={(e) => setFilter({ type: e.target.value })}
              options={[
                { value: 'all', label: 'All types' },
                ...TEST_TYPES.map((t) => ({ value: t, label: t })),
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
                      <strong>{test.name}</strong>
                      <Badge tone="neutral">{testTypeLabel(test)}</Badge>
                    </div>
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

      <CreateTestModal
        open={creating && canCreateTest}
        onClose={() => setCreating(false)}
        canCreate={canCreateTest}
        canAllowPrivate={permissions.includes('test.allow_private')}
      />
      {codeFor ? (
        <Modal open onClose={() => setCodeFor(null)} title={`Export as code: ${codeFor.name}`}>
          <CodeExportPanel title="Test YAML" code={testAsCode(codeFor)} />
        </Modal>
      ) : null}
      {instantFor && canRunInstant ? (
        <InstantTestRunDialog
          key={tenant.id + instantFor.id}
          test={instantFor}
          onClose={() => setInstantFor(null)}
        />
      ) : null}
      {resultsFor ? <ResultDetail test={resultsFor} onClose={() => setResultsFor(null)} /> : null}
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
