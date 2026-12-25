// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { ApiError } from '../api/client'
import { useCreateTest, type Test } from '../api/tests'
import { useAuth } from '../auth/useAuth'
import { Button, Field, Modal, Select, TextArea, useToast } from '../components'
import { CommandBlock } from '../components/CommandBlock'
import { useI18n } from '../i18n/useI18n'
import { AgentTestFields } from './AgentTestFields'
import { agentTestProblem, useAgentList } from './agentTests'
import { parseChromeRecording, RecordingError, typesASecret } from './chromeRecording'
import { InsideQuestion } from './InsideQuestion'
import styles from './pages.module.css'
import { insideOf } from './privateTarget'
import {
  callsAgent,
  draftProblem,
  emptyDraft,
  kindInfo,
  nameServersOf,
  needsBrowser,
  RECORD_TYPES,
  suggestedName,
  TEST_KINDS,
  testRequests,
  type TestDraft,
  type TestKind,
} from './testForm'

const isTargetError = (error: unknown): error is ApiError =>
  error instanceof ApiError && error.status === 422 && /\btarget\b/i.test(error.message)

/**
 * Creating a test: what to look at, from which agents, how often. Options that
 * belong to one type show for that type alone, and the ones few people need are
 * folded away. It ends by handing over the new test, so that its first result
 * can be watched as it comes in.
 */
export function CreateTestModal({
  open,
  onClose,
  onCreated,
  canCreate,
  canAllowPrivate,
}: {
  open: boolean
  onClose: () => void
  onCreated?: (test: Test) => void
  canCreate: boolean
  canAllowPrivate: boolean
}) {
  const { push } = useToast()
  const { t } = useI18n()
  const create = useCreateTest()
  const [draft, setDraft] = useState<TestDraft>(emptyDraft)
  const [stepError, setStepError] = useState('')
  const [refused, setRefused] = useState<{ target: string; reason: string } | null>(null)
  // What this test would ask inside a network, while the person is asked about it.
  const [inside, setInside] = useState<string | null>(null)
  const { permissions } = useAuth()
  const { agents } = useAgentList(open && permissions.includes('agent.read'))
  const names = new Map(agents.map((agent) => [agent.id, agent.name || agent.hostname]))
  const { kind } = draft
  const info = kindInfo(kind)
  const servers = nameServersOf(draft)
  const toAgent = kind === 'agent' || callsAgent(draft)
  const problem = (toAgent && agentTestProblem(draft.agents)) || draftProblem(draft, names)
  const change = (patch: Partial<TestDraft>) => setDraft((old) => ({ ...old, ...patch }))

  const insideAddress = insideOf(draft, agents)
  const asked = draft.allowPrivate ? undefined : insideAddress
  // Whoever picks one of their own agents has said that the test goes there. The form says it too.
  const ownInside = toAgent && canAllowPrivate ? asked : undefined

  /** Creates it, or first asks about a target inside a network, which agents would refuse. */
  function start() {
    if (ownInside) void submit(true)
    else if (asked) setInside(asked)
    else void submit(draft.allowPrivate)
  }

  async function submit(allowPrivate: boolean) {
    setInside(null)
    if (!canCreate) return
    let requests
    try {
      requests = testRequests({ ...draft, allowPrivate: canAllowPrivate && allowPrivate }, names)
    } catch (error) {
      setStepError(
        error instanceof SyntaxError
          ? 'Enter a valid JSON array of steps.'
          : (error as Error).message,
      )
      return
    }
    let first: Test | undefined
    for (const request of requests) {
      try {
        const made = await create.mutateAsync(request)
        first ??= made
      } catch (error) {
        if (isTargetError(error)) setRefused({ target: draft.target, reason: error.message })
        else
          push({
            tone: 'danger',
            title: requests.length > 1 ? `Create failed: ${request.name}` : 'Create failed',
            message: (error as Error).message,
          })
        if (!first) return
        break // the ones before it exist, and show in the list
      }
    }
    push({
      tone: 'success',
      title: requests.length > 1 ? 'Tests created' : 'Test created',
      message: requests.map((request) => request.name).join(', '),
    })
    setDraft(emptyDraft)
    setRefused(null)
    onClose()
    if (first) onCreated?.(first)
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Create test"
      footer={
        inside ? (
          <InsideQuestion
            address={inside}
            mayAllow={canAllowPrivate}
            onAnswer={(yes) => (yes ? void submit(true) : setInside(null))}
          />
        ) : (
          <>
            <Button variant="ghost" onClick={onClose}>
              Cancel
            </Button>
            <Button
              variant="primary"
              onClick={start}
              disabled={create.isPending || !canCreate || problem !== ''}
            >
              {create.isPending
                ? 'Creating…'
                : servers.length > 1
                  ? `Create ${servers.length} tests`
                  : 'Create'}
            </Button>
          </>
        )
      }
    >
      <div className={styles.form}>
        <Select
          label="Type"
          value={kind}
          onChange={(event) => change({ kind: event.target.value as TestKind, recording: null })}
          options={TEST_KINDS.map(({ kind: value, label }) => ({ value, label }))}
        />
        {kind === 'voice' ? (
          <Select
            label="The far end of the call"
            value={draft.voice.far}
            onChange={(event) =>
              change({ voice: { ...draft.voice, far: event.target.value as 'agent' | 'echo' } })
            }
            options={[
              { value: 'agent', label: 'Another of your agents' },
              { value: 'echo', label: 'An address that sends every packet back' },
            ]}
          />
        ) : null}
        {toAgent ? (
          <>
            <AgentTestFields
              value={draft.agents}
              call={kind === 'voice'}
              onChange={(chosen) => change({ agents: chosen })}
            />
            {ownInside ? (
              <p className={styles.fieldHint}>{t('targets.inside.own', { address: ownInside })}</p>
            ) : null}
          </>
        ) : kind === 'browser-recorded' ? (
          <RecordingFields draft={draft} onChange={change} />
        ) : (
          <Field
            label="Target"
            value={draft.target}
            error={refused?.target === draft.target ? refused.reason : undefined}
            onChange={(event) => change({ target: event.target.value })}
            placeholder={info.example}
            hint={info.hint ?? `${info.target}, such as ${info.example}`}
          />
        )}
        {info.setup && !toAgent ? (
          <details>
            <summary>How to set one up</summary>
            <div className="flex flex-col gap-2 pt-2">
              <p className={styles.fieldHint}>{info.setup.text}</p>
              <CommandBlock label="Echo at the far end" code={info.setup.code} />
              <p className={styles.fieldHint}>{info.setup.note}</p>
            </div>
          </details>
        ) : null}
        {needsBrowser(kind) ? <BrowserNote /> : null}
        {kind === 'dns' ? <DNSFields draft={draft} onChange={change} /> : null}
        {kind === 'browser-api' ? (
          <TextArea
            label="API steps"
            hint="Edit the JSON array. Use agent-configured aliases for credentials."
            value={draft.apiSteps}
            rows={8}
            error={stepError || undefined}
            onChange={(event) => {
              change({ apiSteps: event.target.value })
              setStepError('')
            }}
          />
        ) : null}
        {canAllowPrivate && kind !== 'noop' && !ownInside ? (
          <div>
            <label className={styles.checkboxLabel}>
              <input
                type="checkbox"
                checked={draft.allowPrivate}
                onChange={(event) => change({ allowPrivate: event.target.checked })}
              />
              <span>{t('onboarding.test.allowPrivate')}</span>
            </label>
            <p className={styles.fieldHint}>
              {insideAddress
                ? t('targets.inside.tick', { address: insideAddress })
                : t('onboarding.test.allowPrivateHint')}
            </p>
          </div>
        ) : null}
        <Field
          label="Name"
          value={draft.name}
          onChange={(event) => change({ name: event.target.value })}
          placeholder={suggestedName(draft, names) || 'edge-dns'}
          hint={
            suggestedName(draft, names) && !draft.name
              ? 'Leave it empty to use the gray name.'
              : undefined
          }
        />
        {toAgent ? null : <RunOnFields draft={draft} onChange={change} />}
        <Field
          label="Interval (seconds)"
          type="number"
          min={10}
          value={draft.interval}
          onChange={(event) => change({ interval: Number(event.target.value) })}
        />
        <MoreOptions draft={draft} onChange={change} />
      </div>
    </Modal>
  )
}

interface PartProps {
  draft: TestDraft
  onChange: (patch: Partial<TestDraft>) => void
}

/** Which agents run it: all of them, or the ones ticked. */
function RunOnFields({ draft, onChange }: PartProps) {
  const { permissions } = useAuth()
  const { agents, more, loading, failed } = useAgentList(permissions.includes('agent.read'))
  const [chosen, setChosen] = useState(false)
  if (failed || loading || agents.length === 0) return null
  return (
    <fieldset className={styles.agentSources}>
      <legend className={styles.agentSourcesLegend}>Run it on</legend>
      <label className={styles.checkboxLabel}>
        <input
          type="radio"
          name="run-on"
          checked={!chosen}
          onChange={() => {
            setChosen(false)
            onChange({ runOn: [] })
          }}
        />
        <span>
          {agents.length === 1 && !more
            ? `Every agent: ${agents[0].name} now, and those you add later`
            : `Every agent: ${agents.length}${more ? '+' : ''} now, and those you add later`}
        </span>
      </label>
      <label className={styles.checkboxLabel}>
        <input type="radio" name="run-on" checked={chosen} onChange={() => setChosen(true)} />
        <span>Only these</span>
      </label>
      {chosen
        ? agents.map((agent) => (
            <label key={agent.id} className={styles.checkboxLabel}>
              <input
                type="checkbox"
                checked={draft.runOn.includes(agent.id)}
                onChange={(event) =>
                  onChange({
                    runOn: event.target.checked
                      ? [...draft.runOn, agent.id]
                      : draft.runOn.filter((id) => id !== agent.id),
                  })
                }
              />
              <span>{agent.name || agent.hostname}</span>
            </label>
          ))
        : null}
      {chosen && draft.runOn.length === 0 ? (
        <p className={styles.fieldHint} role="status">
          Tick at least one, or every agent runs it.
        </p>
      ) : null}
    </fieldset>
  )
}

function DNSFields({ draft, onChange }: PartProps) {
  const { dns } = draft
  const encrypted = dns.transport === 'dot' || dns.transport === 'doh'
  return (
    <>
      <Select
        label="Record type"
        value={dns.record}
        onChange={(event) => onChange({ dns: { ...dns, record: event.target.value } })}
        options={RECORD_TYPES.map((value) => ({ value, label: value }))}
      />
      <TextArea
        label="Name servers to ask"
        rows={2}
        value={dns.servers}
        placeholder={encrypted ? 'https://dns.example.com/dns-query' : '8.8.8.8\n1.1.1.1'}
        hint={
          encrypted
            ? 'One per line. Encrypted DNS needs the server named.'
            : 'One per line; each gets its own test. Empty asks the name server that each agent uses itself.'
        }
        onChange={(event) => onChange({ dns: { ...dns, servers: event.target.value } })}
      />
    </>
  )
}

/** A page test needs an agent with a browser; without one it would never run. */
function BrowserNote() {
  const navigate = useNavigate()
  const { permissions } = useAuth()
  const { agents, loading, failed } = useAgentList(permissions.includes('agent.read'))
  if (loading || failed || agents.some((agent) => agent.capabilities.includes('browser')))
    return null
  return (
    <div role="status" className={styles.agentSources}>
      <p className={styles.fieldHint}>
        None of your agents has a browser yet, so this test would wait for one. An agent with a
        browser is one more command, on a computer with Docker and 4 GB to spare.
      </p>
      <Button
        size="sm"
        variant="secondary"
        onClick={() => void navigate('/admin?section=fleet&add_agent=browser')}
      >
        Add an agent with a browser
      </Button>
    </div>
  )
}

function RecordingFields({ draft, onChange }: PartProps) {
  const [error, setError] = useState('')
  const { recording } = draft

  function read(text: string) {
    try {
      onChange({ recording: parseChromeRecording(text) })
      setError('')
    } catch (problem) {
      onChange({ recording: null })
      setError(problem instanceof RecordingError ? problem.message : 'This file cannot be read.')
    }
  }

  return (
    <>
      <Field
        label="Recording"
        type="file"
        accept=".json,application/json"
        error={error || undefined}
        hint="In Chrome, open the developer tools, choose Recorder, click through your page, then export the recording as a JSON file."
        onChange={(event) => {
          const file = event.target.files?.[0]
          if (file) void file.text().then(read)
        }}
      />
      {recording ? (
        <fieldset className={styles.agentSources}>
          <legend className={styles.agentSourcesLegend}>
            {recording.steps.length === 1 ? '1 step' : `${recording.steps.length} steps`}
          </legend>
          <ol className={styles.recordedSteps}>
            {recording.steps.map((step, index) => (
              <li key={index}>
                {step.action === 'fill' ? (
                  <Field
                    label={step.name}
                    type={typesASecret(step) ? 'password' : 'text'}
                    autoComplete="off"
                    value={step.value ?? ''}
                    onChange={(event) =>
                      onChange({
                        recording: {
                          ...recording,
                          steps: recording.steps.map((old, i) =>
                            i === index ? { ...old, value: event.target.value } : old,
                          ),
                        },
                      })
                    }
                  />
                ) : (
                  step.name
                )}
              </li>
            ))}
          </ol>
          {recording.steps.some((step) => step.action === 'fill') ? (
            <p className={styles.fieldHint}>
              What it types is stored with the test, and everyone who may read tests can read it.
              Use an account made for testing, never your own.
            </p>
          ) : null}
          {recording.skipped.length > 0 ? (
            <p className={styles.fieldHint} role="status">
              Left out, because a test cannot repeat it: {recording.skipped.join(', ')}.
            </p>
          ) : null}
          {recording.waitedFor.length > 0 ? (
            <p className={styles.fieldHint} role="status">
              Chrome also waited for {recording.waitedFor.join(', ')}. A test waits by itself, and
              checks words: write what the last page should say below.
            </p>
          ) : null}
        </fieldset>
      ) : null}
      <Field
        label="Words on the last page"
        value={draft.ending}
        onChange={(event) => onChange({ ending: event.target.value })}
        placeholder="Welcome back"
        hint="The test fails if they do not show up. Without them it only checks that every step worked."
      />
    </>
  )
}

/** The options of one type that most people never open. */
function MoreOptions({ draft, onChange }: PartProps) {
  const { kind, http, voice, sip, dns } = draft
  if (kind !== 'http' && kind !== 'voice' && kind !== 'sip' && kind !== 'dns') return null
  return (
    <details>
      <summary className={styles.moreOptions}>More options</summary>
      <div className={styles.form}>
        {kind === 'http' ? (
          <>
            <Field
              label="The page must say"
              value={http.text}
              onChange={(event) => onChange({ http: { ...http, text: event.target.value } })}
              placeholder="Welcome"
              hint="Checked exactly as you write it, capitals included. Empty checks the status alone."
            />
            <Field
              label="Statuses that count as working"
              value={http.status}
              onChange={(event) => onChange({ http: { ...http, status: event.target.value } })}
              placeholder="2xx,3xx"
              hint="Such as 200, or 200-204,301."
            />
            <Field
              label="What the test calls itself (User-Agent)"
              value={http.userAgent}
              onChange={(event) => onChange({ http: { ...http, userAgent: event.target.value } })}
              placeholder="probectl-synthetic"
              hint="Some sites refuse programs, or let in only the ones they know."
            />
            <Select
              label="Method"
              value={http.method}
              onChange={(event) => onChange({ http: { ...http, method: event.target.value } })}
              options={['GET', 'HEAD', 'POST', 'PUT', 'OPTIONS'].map((value) => ({
                value,
                label: value,
              }))}
            />
            {http.method === 'POST' || http.method === 'PUT' ? (
              <TextArea
                label="What to send"
                rows={3}
                value={http.body}
                onChange={(event) => onChange({ http: { ...http, body: event.target.value } })}
              />
            ) : null}
            <label className={styles.checkboxLabel}>
              <input
                type="checkbox"
                checked={http.follow}
                onChange={(event) => onChange({ http: { ...http, follow: event.target.checked } })}
              />
              <span>Follow redirects</span>
            </label>
          </>
        ) : kind === 'sip' ? (
          <Select
            label="How it is reached"
            hint="A phone company often asks for the encrypted one."
            value={sip.transport}
            onChange={(event) => onChange({ sip: { transport: event.target.value } })}
            options={[
              { value: 'udp', label: 'UDP, port 5060' },
              { value: 'tcp', label: 'TCP, port 5060' },
              { value: 'tls', label: 'Encrypted (TLS), port 5061' },
            ]}
          />
        ) : kind === 'voice' ? (
          <>
            <Select
              label="Codec"
              value={voice.codec}
              onChange={(event) => onChange({ voice: { ...voice, codec: event.target.value } })}
              options={[
                { value: 'g711', label: 'G.711, as on an office line' },
                { value: 'g729', label: 'G.729, compressed' },
              ]}
            />
            <Field
              label="Length of the call (seconds)"
              type="number"
              min={1}
              max={10}
              value={voice.seconds}
              onChange={(event) =>
                onChange({ voice: { ...voice, seconds: Number(event.target.value) } })
              }
            />
          </>
        ) : (
          <>
            <Select
              label="How to ask"
              value={dns.transport}
              onChange={(event) => onChange({ dns: { ...dns, transport: event.target.value } })}
              options={[
                { value: 'udp', label: 'Plain DNS over UDP' },
                { value: 'tcp', label: 'Plain DNS over TCP' },
                { value: 'dot', label: 'Encrypted, DNS over TLS' },
                { value: 'doh', label: 'Encrypted, DNS over HTTPS' },
              ]}
            />
            <label className={styles.checkboxLabel}>
              <input
                type="checkbox"
                checked={dns.dnssec}
                onChange={(event) => onChange({ dns: { ...dns, dnssec: event.target.checked } })}
              />
              <span>Check the DNSSEC signatures</span>
            </label>
          </>
        )}
      </div>
    </details>
  )
}
