// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMemo, useState, type FormEvent } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import styles from './customDashboards.module.css'
import {
  Button,
  Card,
  CardBody,
  CardHeader,
  ErrorState,
  Field,
  LoadingState,
  Select,
  useToast,
} from '../../components'
import { Page } from '../RoutePage'
import { useI18n } from '../../i18n/useI18n'
import { isApiStatus } from '../../api/client'
import {
  useCustomDashboard,
  useSaveCustomDashboard,
  type CustomDashboard,
  type CustomDashboardPanel,
  type CustomDashboardWindow,
  type CustomPanelKind,
  type CustomStatMetric,
  type CustomTestMetric,
  type CustomTrafficBy,
} from '../../api/customDashboards'
import { useAllTests } from './useAllTests'
import { CUSTOM_WINDOWS, WINDOW_LABEL_KEYS } from './windows'

const KINDS: CustomPanelKind[] = [
  'verdict',
  'test_state',
  'test_metric',
  'test_grid',
  'stat',
  'alerts',
  'flow_chart',
  'flow_top',
]
const TRAFFIC_BY: CustomTrafficBy[] = ['port', 'site', 'as_name', 'src', 'dst', 'pair']
/** Panels that measure tests, and panels that split traffic. */
const ofTests = (kind: CustomPanelKind) => kind === 'test_metric' || kind === 'test_grid'
/** Panels that take tests, and show all of them if none is chosen. */
const mayHaveTests = (kind: CustomPanelKind) => kind === 'alerts' || kind === 'test_state'
const ofTraffic = (kind: CustomPanelKind) => kind === 'flow_top' || kind === 'flow_chart'
const TEST_METRICS: CustomTestMetric[] = ['latency', 'availability', 'loss', 'rtt']
const STAT_METRICS: CustomStatMetric[] = [
  'open_incidents',
  'firing_alerts',
  'failing_tests',
  'agents_online',
]
const MAX_PANELS = 24
const MAX_TESTS = 10

/** CustomDashboardBuilder creates or edits a board (blind test G4). */
export function CustomDashboardBuilder() {
  const { id } = useParams()
  const { t } = useI18n()
  const existing = useCustomDashboard(id)
  if (id && existing.isLoading) return <LoadingState />
  if (id && (existing.isError || !existing.data)) {
    return (
      <Page title={t('customDashboards.title')}>
        <ErrorState
          headingLevel={2}
          title={
            isApiStatus(existing.error, 404)
              ? t('customDashboards.notFound')
              : t('customDashboards.loadError')
          }
          action={<Link to="/dashboards">{t('customDashboards.back')}</Link>}
        />
      </Page>
    )
  }
  return <BuilderForm key={id ?? 'new'} initial={id ? existing.data : undefined} />
}

let panelSeq = 0
function newPanelID(): string {
  panelSeq += 1
  return `p${Date.now().toString(36)}${panelSeq}`
}

function BuilderForm({ initial }: { initial?: CustomDashboard }) {
  const { t } = useI18n()
  const navigate = useNavigate()
  const { push } = useToast()
  const save = useSaveCustomDashboard()
  const tests = useAllTests()
  const testItems = useMemo(() => tests.data ?? [], [tests.data])
  const testName = (id: string) =>
    testItems.find((test) => test.id === id)?.name ?? t('customDashboards.panel.deletedTest')

  const [name, setName] = useState(initial?.name ?? '')
  const [window, setWindow] = useState<CustomDashboardWindow>(initial?.layout.window ?? '1h')
  const [shared, setShared] = useState(initial?.shared ?? false)
  const [panels, setPanels] = useState<CustomDashboardPanel[]>(initial?.layout.panels ?? [])
  const [error, setError] = useState('')

  const [kind, setKind] = useState<CustomPanelKind>('test_metric')
  const [testMetric, setTestMetric] = useState<CustomTestMetric>('latency')
  const [statMetric, setStatMetric] = useState<CustomStatMetric>('open_incidents')
  const [trafficBy, setTrafficBy] = useState<CustomTrafficBy>('port')
  const [chosen, setChosen] = useState<string[]>([])
  const [title, setTitle] = useState('')
  const [titleTouched, setTitleTouched] = useState(false)
  const [width, setWidth] = useState<'half' | 'full'>('half')
  const [draftError, setDraftError] = useState('')

  const suggestedTitle = (() => {
    switch (kind) {
      case 'test_metric': {
        const metric = t(`customDashboards.metric.${testMetric}`)
        return chosen.length === 1 ? `${testName(chosen[0])}: ${metric}` : metric
      }
      case 'test_grid':
        return t('customDashboards.kind.test_grid')
      case 'stat':
        return t(`customDashboards.stat.${statMetric}`)
      case 'verdict':
      case 'test_state':
      case 'alerts':
        return t(`customDashboards.kind.${kind}`)
      default:
        return t(`customDashboards.traffic.${trafficBy}`)
    }
  })()
  const draftTitle = titleTouched ? title : suggestedTitle

  const toggleTest = (id: string, on: boolean) =>
    setChosen((current) => (on ? [...current, id] : current.filter((c) => c !== id)))

  const addPanel = (event: FormEvent) => {
    event.preventDefault()
    if (panels.length >= MAX_PANELS)
      return setDraftError(t('customDashboards.builder.tooManyPanels'))
    if (ofTests(kind) && chosen.length === 0)
      return setDraftError(t('customDashboards.builder.needTest'))
    if (chosen.length > MAX_TESTS) return setDraftError(t('customDashboards.builder.tooManyTests'))
    const panel: CustomDashboardPanel = { id: newPanelID(), kind, title: draftTitle.trim(), width }
    if (ofTests(kind)) panel.metric = testMetric
    if (ofTraffic(kind)) panel.metric = trafficBy
    if (kind === 'stat') panel.metric = statMetric
    if ((ofTests(kind) || mayHaveTests(kind)) && chosen.length > 0) panel.test_ids = chosen
    setPanels((current) => [...current, panel])
    setChosen([])
    setTitle('')
    setTitleTouched(false)
    setWidth('half')
    setDraftError('')
    setError('')
  }

  const move = (index: number, by: number) =>
    setPanels((current) => {
      const next = [...current]
      const [panel] = next.splice(index, 1)
      next.splice(index + by, 0, panel)
      return next
    })

  const submit = (event: FormEvent) => {
    event.preventDefault()
    if (!name.trim()) return setError(t('customDashboards.builder.needName'))
    if (panels.length === 0) return setError(t('customDashboards.builder.needPanel'))
    setError('')
    save.mutate(
      { id: initial?.id, request: { name: name.trim(), shared, layout: { window, panels } } },
      {
        onSuccess: (saved) => {
          push({ tone: 'success', title: t('customDashboards.saved'), message: saved.name })
          void navigate(`/dashboards/custom/${saved.id}`)
        },
        onError: (err) =>
          setError(err instanceof Error ? err.message : t('customDashboards.saveFailed')),
      },
    )
  }

  const kindDescription = (panel: CustomDashboardPanel) => {
    const parts = [t(`customDashboards.kind.${panel.kind}`)]
    if (ofTests(panel.kind) && panel.metric)
      parts.push(t(`customDashboards.metric.${panel.metric as CustomTestMetric}`))
    if (ofTraffic(panel.kind) && panel.metric)
      parts.push(t(`customDashboards.by.${panel.metric as CustomTrafficBy}`))
    if (panel.test_ids?.length) parts.push(panel.test_ids.map(testName).join(', '))
    parts.push(
      panel.width === 'full'
        ? t('customDashboards.builder.full')
        : t('customDashboards.builder.half'),
    )
    return parts.join(' · ')
  }

  return (
    <Page
      title={
        initial
          ? t('customDashboards.builder.editTitle', { name: initial.name })
          : t('customDashboards.builder.newTitle')
      }
      subtitle={t('customDashboards.builder.subtitle')}
    >
      <div className={styles.stack}>
        <form
          onSubmit={submit}
          className={styles.stack}
          aria-labelledby="custom-dashboard-settings"
        >
          <Card>
            <CardHeader
              title={<span id="custom-dashboard-settings">{t('customDashboards.title')}</span>}
            />
            <CardBody className={styles.formGrid}>
              <Field
                label={t('customDashboards.builder.name')}
                value={name}
                maxLength={120}
                onChange={(e) => setName(e.target.value)}
              />
              <Select
                label={t('customDashboards.builder.window')}
                value={window}
                onChange={(e) => setWindow(e.target.value as CustomDashboardWindow)}
                options={CUSTOM_WINDOWS.map((w) => ({ value: w, label: t(WINDOW_LABEL_KEYS[w]) }))}
              />
              <label className={styles.check}>
                <input
                  type="checkbox"
                  checked={shared}
                  onChange={(e) => setShared(e.target.checked)}
                />
                {t('customDashboards.builder.share')}
              </label>
            </CardBody>
          </Card>
          <Card>
            <CardHeader title={t('customDashboards.builder.panels')} />
            <CardBody>
              {panels.length === 0 ? (
                <p className={styles.note}>{t('customDashboards.builder.noPanels')}</p>
              ) : (
                <ol className={styles.panelRows} aria-label={t('customDashboards.builder.panels')}>
                  {panels.map((panel, index) => (
                    <li key={panel.id} className={styles.panelRow}>
                      <span>
                        <strong>{panel.title}</strong>
                        <br />
                        <span className={styles.note}>{kindDescription(panel)}</span>
                      </span>
                      <span className={styles.toolbar}>
                        <Button
                          size="sm"
                          variant="ghost"
                          disabled={index === 0}
                          aria-label={t('customDashboards.builder.moveUp', { title: panel.title })}
                          onClick={() => move(index, -1)}
                        >
                          ↑
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          disabled={index === panels.length - 1}
                          aria-label={t('customDashboards.builder.moveDown', {
                            title: panel.title,
                          })}
                          onClick={() => move(index, 1)}
                        >
                          ↓
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          aria-label={t('customDashboards.builder.remove', { title: panel.title })}
                          onClick={() =>
                            setPanels((current) => current.filter((p) => p.id !== panel.id))
                          }
                        >
                          {t('customDashboards.builder.removeButton')}
                        </Button>
                      </span>
                    </li>
                  ))}
                </ol>
              )}
            </CardBody>
          </Card>
          {error ? (
            <p className={styles.error} role="alert">
              {error}
            </p>
          ) : null}
          <div className={styles.toolbar}>
            <Button type="submit" variant="primary" disabled={save.isPending}>
              {save.isPending
                ? t('customDashboards.builder.saving')
                : t('customDashboards.builder.save')}
            </Button>
            <Link to={initial ? `/dashboards/custom/${initial.id}` : '/dashboards'}>
              {t('customDashboards.builder.cancel')}
            </Link>
          </div>
        </form>

        <form onSubmit={addPanel} aria-labelledby="custom-dashboard-add">
          <Card>
            <CardHeader
              title={
                <span id="custom-dashboard-add">{t('customDashboards.builder.addTitle')}</span>
              }
            />
            <CardBody className={styles.stack}>
              <div className={styles.formGrid}>
                <Select
                  label={t('customDashboards.builder.what')}
                  value={kind}
                  onChange={(e) => {
                    setKind(e.target.value as CustomPanelKind)
                    setDraftError('')
                  }}
                  options={KINDS.map((k) => ({ value: k, label: t(`customDashboards.kind.${k}`) }))}
                />
                {ofTests(kind) ? (
                  <Select
                    label={t('customDashboards.builder.measurement')}
                    value={testMetric}
                    onChange={(e) => setTestMetric(e.target.value as CustomTestMetric)}
                    options={TEST_METRICS.map((m) => ({
                      value: m,
                      label: t(`customDashboards.metric.${m}`),
                    }))}
                  />
                ) : null}
                {kind === 'stat' ? (
                  <Select
                    label={t('customDashboards.builder.count')}
                    value={statMetric}
                    onChange={(e) => setStatMetric(e.target.value as CustomStatMetric)}
                    options={STAT_METRICS.map((m) => ({
                      value: m,
                      label: t(`customDashboards.stat.${m}`),
                    }))}
                  />
                ) : null}
                {ofTraffic(kind) ? (
                  <Select
                    label={t('customDashboards.builder.trafficBy')}
                    value={trafficBy}
                    onChange={(e) => setTrafficBy(e.target.value as CustomTrafficBy)}
                    options={TRAFFIC_BY.map((by) => ({
                      value: by,
                      label: t(`customDashboards.by.${by}`),
                    }))}
                  />
                ) : null}
                <Field
                  label={t('customDashboards.builder.panelTitle')}
                  value={draftTitle}
                  maxLength={80}
                  onChange={(e) => {
                    setTitleTouched(true)
                    setTitle(e.target.value)
                  }}
                />
              </div>
              {ofTests(kind) || mayHaveTests(kind) ? (
                <fieldset className={styles.fieldset}>
                  <legend className={styles.legend}>
                    {ofTests(kind)
                      ? t('customDashboards.builder.tests')
                      : t('customDashboards.builder.testsOptional')}
                  </legend>
                  {tests.isLoading ? (
                    <LoadingState />
                  ) : tests.isError ? (
                    <p className={styles.error}>{t('customDashboards.builder.testsError')}</p>
                  ) : testItems.length === 0 ? (
                    <p className={styles.note}>{t('customDashboards.builder.noTests')}</p>
                  ) : (
                    <div className={styles.checks}>
                      {testItems.map((test) => (
                        <label key={test.id} className={styles.check}>
                          <input
                            type="checkbox"
                            checked={chosen.includes(test.id)}
                            disabled={!chosen.includes(test.id) && chosen.length >= MAX_TESTS}
                            onChange={(e) => toggleTest(test.id, e.target.checked)}
                          />
                          {test.name}
                        </label>
                      ))}
                    </div>
                  )}
                </fieldset>
              ) : null}
              <fieldset className={styles.fieldset}>
                <legend className={styles.legend}>{t('customDashboards.builder.width')}</legend>
                <div className={styles.radios}>
                  {(['half', 'full'] as const).map((w) => (
                    <label key={w} className={styles.check}>
                      <input
                        type="radio"
                        name="custom-panel-width"
                        checked={width === w}
                        onChange={() => setWidth(w)}
                      />
                      {t(`customDashboards.builder.${w}`)}
                    </label>
                  ))}
                </div>
              </fieldset>
              {draftError ? (
                <p className={styles.error} role="alert">
                  {draftError}
                </p>
              ) : null}
              <div className={styles.toolbar}>
                <Button type="submit" disabled={!draftTitle.trim()}>
                  {t('customDashboards.builder.add')}
                </Button>
              </div>
            </CardBody>
          </Card>
        </form>
      </div>
    </Page>
  )
}
