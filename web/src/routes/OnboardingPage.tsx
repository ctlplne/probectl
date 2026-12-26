// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMemo, useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ErrorState,
  Field,
  Icon,
  LoadingState,
  Select,
  StatusDot,
} from '../components'
import { useOnboardingProgress, type CollectorPlane, type OnboardingReadiness } from '../api/agents'
import { useCreateTest, type Test } from '../api/tests'
import { Page } from './RoutePage'
import { AddTestAgent } from './AddTestAgent'
import { agentTestSyncYAML, handoutAllowsPrivateTargets } from './agentTestSync'
import { InsideQuestion } from './InsideQuestion'
import { looksPrivate } from './privateTarget'
import { waitOf } from './testForm'
import styles from './onboarding.module.css'
import { NowCard } from '../now/Now'
import { useI18n } from '../i18n/useI18n'
import type { MessageKey } from '../i18n/messages'
import type { BadgeTone } from '../components'
import { useTime } from '../time/useTime'
import { useAuth } from '../auth/useAuth'

const FIRST_TEST_TYPES = ['http', 'dns', 'icmp', 'tcp'] as const

type ProducerPlane = {
  id: 'synthetic' | CollectorPlane
  titleKey: MessageKey
  producerKey: MessageKey
  prerequisitesKey: MessageKey
  firstSignalKey: MessageKey
  actionKey: MessageKey
}

const PRODUCER_PLANES: ProducerPlane[] = [
  {
    id: 'synthetic',
    titleKey: 'onboarding.producer.synthetic.title',
    producerKey: 'onboarding.producer.synthetic.producer',
    prerequisitesKey: 'onboarding.producer.synthetic.prerequisites',
    firstSignalKey: 'onboarding.producer.synthetic.firstSignal',
    actionKey: 'onboarding.producer.synthetic.action',
  },
  {
    id: 'flow',
    titleKey: 'onboarding.producer.flow.title',
    producerKey: 'onboarding.producer.flow.producer',
    prerequisitesKey: 'onboarding.producer.flow.prerequisites',
    firstSignalKey: 'onboarding.producer.flow.firstSignal',
    actionKey: 'router.connect',
  },
  {
    id: 'bgp',
    titleKey: 'onboarding.producer.bgp.title',
    producerKey: 'onboarding.producer.bgp.producer',
    prerequisitesKey: 'onboarding.producer.bgp.prerequisites',
    firstSignalKey: 'onboarding.producer.bgp.firstSignal',
    actionKey: 'onboarding.producer.bgp.action',
  },
  {
    id: 'device',
    titleKey: 'onboarding.producer.device.title',
    producerKey: 'onboarding.producer.device.producer',
    prerequisitesKey: 'onboarding.producer.device.prerequisites',
    firstSignalKey: 'onboarding.producer.device.firstSignal',
    actionKey: 'onboarding.producer.device.action',
  },
  {
    id: 'ebpf',
    titleKey: 'onboarding.producer.ebpf.title',
    producerKey: 'onboarding.producer.ebpf.producer',
    prerequisitesKey: 'onboarding.producer.ebpf.prerequisites',
    firstSignalKey: 'onboarding.producer.ebpf.firstSignal',
    actionKey: 'onboarding.producer.ebpf.action',
  },
  {
    id: 'endpoint',
    titleKey: 'onboarding.producer.endpoint.title',
    producerKey: 'onboarding.producer.endpoint.producer',
    prerequisitesKey: 'onboarding.producer.endpoint.prerequisites',
    firstSignalKey: 'onboarding.producer.endpoint.firstSignal',
    actionKey: 'onboarding.producer.endpoint.action',
  },
]

/** Something on the internet that answers, for each kind of first test. */
const EXAMPLE_TARGETS: Record<string, string> = {
  http: 'https://example.com/',
  dns: 'example.com',
  icmp: '1.1.1.1',
  tcp: 'example.com:443',
}

const exampleName = (type: string) => (type === 'icmp' ? '1.1.1.1' : 'example.com')

type ReadinessStepID = 'credential' | 'connected' | 'healthy' | 'result' | 'finding'

interface ReadinessStep {
  id: ReadinessStepID
  label: string
  detail: string
  done: boolean
}

function ProgressItem({
  id,
  label,
  detail,
  done,
  active,
  readyLabel,
}: {
  id: ReadinessStepID
  label: string
  detail: string
  done: boolean
  /** The first not-done step — "you are here". */
  active: boolean
  readyLabel: string
}) {
  return (
    <li
      className={`${styles.progressItem} ${active ? styles.progressActive : ''}`}
      data-readiness-step={id}
    >
      <StatusDot
        tone={done ? 'success' : active ? 'warning' : 'neutral'}
        label={done ? readyLabel : label}
      />
      <span>{detail}</span>
    </li>
  )
}

function readinessTone(state: OnboardingReadiness['state']): BadgeTone {
  if (state === 'ready') return 'success'
  if (state === 'quiet') return 'info'
  return 'warning'
}

export function OnboardingPage() {
  const navigate = useNavigate()
  const { t } = useI18n()
  const time = useTime()
  const { permissions } = useAuth()
  const canReadProgress = permissions.includes('agent.read')
  const onboardingProgress = useOnboardingProgress({ enabled: canReadProgress })
  const createTest = useCreateTest()

  const [testName, setTestName] = useState(exampleName('http'))
  const [testType, setTestType] = useState('http')
  const [testTarget, setTestTarget] = useState(EXAMPLE_TARGETS.http)
  const [testInterval, setTestInterval] = useState('60')
  // An address inside the network is an exception that somebody chooses. Changing the type
  // takes the choice back, for the new example is an address on the internet again.
  const [allowPrivateTargets, setAllowPrivateTargets] = useState(false)
  // What the first test would ask inside a network, while the person is asked about it.
  const [inside, setInside] = useState('')
  const [createdTest, setCreatedTest] = useState<Test | null>(null)

  const canCreateTest = permissions.includes('test.write')
  const canInvite = permissions.includes('directory.write')

  const persistedProgress = onboardingProgress.data
  // D-57: the agent test_sync block opts in to private targets only for a
  // single-tenant install; multi-tenant, regulated and unknown keep false.
  const deploymentProfile = persistedProgress?.deployment_profile
  const handoutAllowsPrivate = handoutAllowsPrivateTargets(deploymentProfile)
  const testSyncYAML = agentTestSyncYAML(
    deploymentProfile,
    t(
      handoutAllowsPrivate
        ? 'onboarding.test.yamlReason.single'
        : 'onboarding.test.yamlReason.hosted',
    ),
  )
  const privateTargetsNote: MessageKey = handoutAllowsPrivate
    ? 'onboarding.test.privateTargets.single'
    : deploymentProfile
      ? 'onboarding.test.privateTargets.hosted'
      : 'onboarding.test.privateTargets.unknown'

  const progress = useMemo<ReadinessStep[]>(() => {
    const tokenCreated = Boolean(persistedProgress?.agent_enroll_token_created)
    return [
      {
        id: 'credential',
        label: t('onboarding.progress.credential'),
        done: tokenCreated,
        detail: tokenCreated
          ? t('onboarding.progress.credential.created')
          : t('onboarding.progress.credential.waiting'),
      },
      {
        id: 'connected',
        label: t('onboarding.progress.connected'),
        done: Boolean(persistedProgress?.agent_connected),
        detail: persistedProgress?.agent_connected
          ? t('onboarding.progress.connected.ready')
          : t('onboarding.progress.connected.waiting'),
      },
      {
        id: 'healthy',
        label: t('onboarding.progress.healthy'),
        done: Boolean(persistedProgress?.producer_healthy),
        detail: persistedProgress?.producer_healthy
          ? t('onboarding.progress.healthy.ready')
          : t('onboarding.progress.healthy.waiting'),
      },
      {
        id: 'result',
        label: t('onboarding.progress.result'),
        done: Boolean(persistedProgress?.first_result_received),
        detail: persistedProgress?.first_result_received
          ? t('onboarding.progress.result.ready')
          : t('onboarding.progress.result.waiting'),
      },
      {
        id: 'finding',
        label: t('onboarding.progress.finding'),
        done: Boolean(persistedProgress?.first_finding_visible),
        detail: persistedProgress?.first_finding_visible
          ? t('onboarding.progress.finding.ready')
          : t('onboarding.progress.finding.waiting'),
      },
    ]
  }, [
    persistedProgress?.agent_enroll_token_created,
    persistedProgress?.agent_connected,
    persistedProgress?.first_finding_visible,
    persistedProgress?.first_result_received,
    persistedProgress?.producer_healthy,
    t,
  ])

  // The enrollment token is intentionally setup-only. Keep it visible in the
  // checklist, but use the server's operational milestone count so minting a
  // credential can never inflate readiness before a producer connects.
  const setupProgress = progress.filter((item) => item.id === 'credential')
  const operationalProgress = progress.filter((item) => item.id !== 'credential')
  const progressTotal = persistedProgress?.readiness_steps_total ?? operationalProgress.length
  const progressComplete =
    persistedProgress?.readiness_steps_complete ??
    operationalProgress.filter((item) => item.done).length
  const activeProgressId = progress.find((item) => !item.done)?.id
  // The first answer is on its way; a failed read shows the steps, uncounted.
  const checking = onboardingProgress.isLoading && onboardingProgress.failureCount === 0

  function submitTest(e: FormEvent) {
    e.preventDefault()
    if (!canCreateTest) return
    // A DNS test only looks its target up.
    if (!allowPrivateTargets && testType !== 'dns' && looksPrivate(testTarget))
      setInside(testTarget.trim())
    else startTest(allowPrivateTargets)
  }

  function startTest(allowPrivate: boolean) {
    setInside('')
    const interval = Number(testInterval)
    createTest.mutate(
      {
        name: testName.trim(),
        type: testType,
        target: testTarget.trim(),
        interval_seconds: Number.isFinite(interval) && interval > 0 ? Math.round(interval) : 60,
        timeout_seconds: waitOf(testType),
        params: allowPrivate ? { allow_private_targets: 'true' } : {},
        enabled: true,
      },
      {
        onSuccess: (test) => {
          setCreatedTest(test)
          void onboardingProgress.refetch()
        },
      },
    )
  }

  const stateOf = (id: ProducerPlane['id']): OnboardingReadiness['state'] =>
    persistedProgress?.producers.find((item) => item.id === id)?.state ?? 'blocked'

  function choosePlane(plane: ProducerPlane) {
    const nextAction = persistedProgress?.producers.find(
      (item) => item.id === plane.id,
    )?.next_action
    if (nextAction === '/onboarding') return
    if (plane.id === 'flow') {
      // Says what to do without a collector, and otherwise adds a router to one that is there.
      void navigate('/planes/flow?connect=router')
      return
    }
    if (plane.id === 'endpoint' && nextAction?.startsWith('/admin')) {
      // One command for each laptop. A collector on the message bus is for a whole fleet.
      void navigate('/endpoints?add=laptop')
      return
    }
    if (nextAction && nextAction !== '/onboarding#first-run-agent') {
      void navigate(nextAction)
      return
    }
    if (plane.id === 'synthetic' || nextAction === '/onboarding#first-run-agent') {
      const target = document.getElementById('first-run-agent')
      target?.scrollIntoView({ block: 'start', behavior: 'smooth' })
      target?.querySelector<HTMLButtonElement | HTMLInputElement>('input, button')?.focus()
      return
    }
    void navigate(`/admin?register_collector=${plane.id}`)
  }

  return (
    <Page
      title={t('onboarding.page.title')}
      subtitle={t('onboarding.page.subtitle')}
      actions={
        <Button variant="secondary" onClick={() => void navigate('/admin')}>
          <Icon name="admin" /> {t('onboarding.action.admin')}
        </Button>
      }
    >
      {/* Once something is measured, whoever comes in the morning wants to know how it is, and not
          how the setup went. */}
      <NowCard />
      <section className={styles.progress} aria-label={t('onboarding.progress.aria')}>
        <div className={styles.progressHeader}>
          <h2>{t('onboarding.progress.title')}</h2>
          {/* The API excludes setup artifacts from operational readiness. Until
              it answers there is nothing to count, so nothing says "0 of 4". */}
          {persistedProgress ? (
            <Badge tone={progressComplete === progressTotal ? 'success' : 'info'}>
              {t('onboarding.progress.count', {
                complete: progressComplete,
                total: progressTotal,
              })}
            </Badge>
          ) : null}
        </div>
        {checking ? <LoadingState label={t('onboarding.progress.loading')} /> : null}
        {/* The setup token is shown apart from the readiness steps it is not
            counted in, so the badge's total matches the cards under it. */}
        {(checking
          ? []
          : [
              {
                key: 'setup',
                label: t('onboarding.progress.group.setup'),
                items: setupProgress,
              },
              {
                key: 'readiness',
                label: t('onboarding.progress.group.readiness'),
                items: operationalProgress,
              },
            ]
        ).map((group) =>
          group.items.length === 0 ? null : (
            <div key={group.key} className={styles.progressGroup}>
              <h3 className={styles.progressGroupLabel}>{group.label}</h3>
              <ul className={styles.progressList} role="list">
                {group.items.map((item) => (
                  <ProgressItem
                    key={item.id}
                    {...item}
                    active={item.id === activeProgressId}
                    readyLabel={t('onboarding.progress.ready', { label: item.label })}
                  />
                ))}
              </ul>
            </div>
          ),
        )}
      </section>

      {onboardingProgress.isError ? (
        <ErrorState
          title="Onboarding progress unavailable"
          description="Could not load tenant producer readiness. Setup actions remain available below."
        />
      ) : null}

      {persistedProgress?.first_finding ? (
        <Card className={styles.findingReceipt}>
          <CardHeader
            title={t('onboarding.finding.title')}
            description={t('onboarding.finding.description')}
            actions={
              <Badge tone={persistedProgress.first_finding.success ? 'success' : 'danger'}>
                {persistedProgress.first_finding.success
                  ? t('onboarding.finding.healthy')
                  : t('onboarding.finding.failed')}
              </Badge>
            }
          />
          <CardBody className={styles.findingBody}>
            <strong>{persistedProgress.first_finding.title}</strong>
            <code>{persistedProgress.first_finding.target}</code>
            <time dateTime={persistedProgress.first_finding.observed_at}>
              {time.format(persistedProgress.first_finding.observed_at).text}
            </time>
            <Button
              variant="primary"
              onClick={() => void navigate(persistedProgress.first_finding!.href)}
            >
              <Icon name="targets" /> {t('onboarding.finding.open')}
            </Button>
          </CardBody>
        </Card>
      ) : null}

      <div className={styles.grid}>
        <Card id="first-run-agent">
          <CardHeader
            title={t('onboarding.agent.title')}
            description={t('onboarding.agent.description')}
          />
          <CardBody>
            <AddTestAgent />
          </CardBody>
        </Card>

        <Card>
          <CardHeader
            title={t(
              persistedProgress?.first_test_created
                ? 'onboarding.test.another'
                : 'onboarding.test.title',
            )}
            description={t('onboarding.test.description')}
            actions={
              createdTest ? <Badge tone="success">{t('onboarding.test.createdBadge')}</Badge> : null
            }
          />
          <CardBody>
            <form className={styles.form} onSubmit={submitTest}>
              <Field
                label={t('onboarding.test.name')}
                value={testName}
                onChange={(e) => setTestName(e.target.value)}
              />
              <Select
                label={t('onboarding.test.type')}
                value={testType}
                onChange={(e) => {
                  const next = e.target.value
                  setTestType(next)
                  setTestTarget(EXAMPLE_TARGETS[next])
                  if (testName === exampleName(testType)) setTestName(exampleName(next))
                  setAllowPrivateTargets(false)
                }}
                options={FIRST_TEST_TYPES.map((type) => ({
                  value: type,
                  label: t(`onboarding.test.type.${type}`),
                }))}
              />
              <Field
                label={t('onboarding.test.target')}
                value={testTarget}
                onChange={(e) => setTestTarget(e.target.value)}
                placeholder={EXAMPLE_TARGETS[testType]}
              />
              <Field
                label={t('onboarding.test.interval')}
                type="number"
                min={10}
                value={testInterval}
                onChange={(e) => setTestInterval(e.target.value)}
                hint={t('onboarding.test.intervalHint')}
              />
              <label className={styles.checkboxLabel}>
                <input
                  type="checkbox"
                  checked={allowPrivateTargets}
                  onChange={(e) => setAllowPrivateTargets(e.target.checked)}
                />
                <span>{t('onboarding.test.allowPrivate')}</span>
              </label>
              <p className={styles.fieldHint}>{t('onboarding.test.allowPrivateHint')}</p>
              {inside ? (
                <InsideQuestion
                  address={inside}
                  mayAllow={permissions.includes('test.allow_private')}
                  onAnswer={(yes) => (yes ? startTest(true) : setInside(''))}
                />
              ) : (
                <Button
                  type="submit"
                  variant="primary"
                  disabled={
                    createTest.isPending || !canCreateTest || !testName.trim() || !testTarget.trim()
                  }
                >
                  <Icon name="targets" />{' '}
                  {createTest.isPending
                    ? t('onboarding.test.creating')
                    : t(
                        persistedProgress?.first_test_created
                          ? 'onboarding.test.another'
                          : 'onboarding.test.create',
                      )}
                </Button>
              )}
              {!canCreateTest ? (
                <p className={styles.fieldHint}>
                  {t('onboarding.permission.required', { permission: 'test.write' })}
                </p>
              ) : null}
              {createTest.isError ? (
                <p className={styles.error} role="alert">
                  {createTest.error.message}
                </p>
              ) : null}
            </form>
            {createdTest ? (
              <div className={styles.receipt}>
                <StatusDot
                  tone="success"
                  label={t('onboarding.test.enabled', { name: createdTest.name })}
                />
                <code>{createdTest.target}</code>
                <p className={styles.configIntro}>{t('onboarding.test.configHint')}</p>
                <Button variant="secondary" onClick={() => void navigate('/targets')}>
                  <Icon name="targets" /> {t('onboarding.test.openTests')}
                </Button>
                <details>
                  <summary>{t('onboarding.test.byHand')}</summary>
                  <div className={styles.receipt}>
                    <p
                      className={styles.fieldHint}
                      data-private-targets-handout={handoutAllowsPrivate}
                    >
                      {t(privateTargetsNote)}
                    </p>
                    <pre className={styles.configSnippet}>
                      <code>{testSyncYAML}</code>
                    </pre>
                    <Button
                      variant="secondary"
                      onClick={() => void navigator.clipboard?.writeText(testSyncYAML)}
                    >
                      <Icon name="check" /> {t('onboarding.test.copyConfig')}
                    </Button>
                    <code>probectl-agent -config /etc/probectl/agent.yml</code>
                  </div>
                </details>
              </div>
            ) : null}
          </CardBody>
        </Card>

        <Card>
          <CardHeader
            title={t('onboarding.invite.title')}
            description={t('onboarding.invite.description')}
          />
          <CardBody className={styles.form}>
            <Button disabled={!canInvite} onClick={() => void navigate('/admin?section=identity')}>
              <Icon name="admin" /> {t('onboarding.invite.action')}
            </Button>
            {canInvite ? null : (
              <p className={styles.fieldHint}>
                {t('onboarding.permission.required', { permission: 'directory.write' })}
              </p>
            )}
          </CardBody>
        </Card>
      </div>

      <section className={styles.planeChooser} aria-labelledby="plane-chooser-title">
        <div className={styles.sectionIntro}>
          <h2 id="plane-chooser-title">{t('onboarding.planeChooser.title')}</h2>
          <p>{t('onboarding.planeChooser.description')}</p>
        </div>
        <div className={styles.planeGrid}>
          {PRODUCER_PLANES.map((plane) => (
            <Card key={plane.id} className={styles.planeCard}>
              <CardHeader
                title={t(plane.titleKey)}
                description={t(plane.producerKey)}
                actions={
                  <Badge
                    tone={
                      stateOf(plane.id) === 'blocked' ? 'neutral' : readinessTone(stateOf(plane.id))
                    }
                  >
                    {t(`onboarding.state.${stateOf(plane.id)}`)}
                  </Badge>
                }
              />
              <CardBody className={styles.planeBody}>
                {persistedProgress?.producers.find((item) => item.id === plane.id) ? (
                  <StatusDot
                    tone={
                      stateOf(plane.id) === 'blocked' ? 'neutral' : readinessTone(stateOf(plane.id))
                    }
                    label={persistedProgress.producers.find((item) => item.id === plane.id)!.detail}
                  />
                ) : null}
                <dl className={styles.planeFacts}>
                  <dt>{t('onboarding.field.prerequisites')}</dt>
                  <dd>{t(plane.prerequisitesKey)}</dd>
                  <dt>{t('onboarding.field.firstSignal')}</dt>
                  <dd>{t(plane.firstSignalKey)}</dd>
                </dl>
                <Button
                  variant={plane.id === 'synthetic' ? 'primary' : 'secondary'}
                  onClick={() => choosePlane(plane)}
                  disabled={
                    persistedProgress?.producers.find((item) => item.id === plane.id)
                      ?.next_action === '/onboarding'
                  }
                >
                  <Icon name={plane.id === 'synthetic' ? 'targets' : 'admin'} />{' '}
                  {plane.id !== 'flow' &&
                  persistedProgress?.producers.find((item) => item.id === plane.id)?.state ===
                    'ready'
                    ? t('onboarding.producer.open')
                    : t(plane.actionKey)}
                </Button>
              </CardBody>
            </Card>
          ))}
        </div>
      </section>

      <details className={styles.engineReadiness}>
        <summary>{t('onboarding.engines.title')}</summary>
        <p>{t('onboarding.engines.description')}</p>
        <ul className={styles.engineList} role="list">
          {(persistedProgress?.engines ?? []).map((engine) => (
            <li key={engine.id} className={styles.engineItem}>
              <div>
                <strong>{engine.id}</strong>
                <span>{engine.detail}</span>
              </div>
              <Badge tone={engine.state === 'blocked' ? 'neutral' : readinessTone(engine.state)}>
                {t(
                  engine.state === 'blocked'
                    ? 'onboarding.state.off'
                    : `onboarding.state.${engine.state}`,
                )}
              </Badge>
              <Button variant="secondary" onClick={() => void navigate(engine.next_action)}>
                {t('onboarding.engines.nextAction')}
              </Button>
            </li>
          ))}
        </ul>
      </details>
    </Page>
  )
}
