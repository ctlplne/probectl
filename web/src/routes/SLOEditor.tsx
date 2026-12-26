// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent } from 'react'
import styles from './slos.module.css'
import { Button, ErrorState, Field, LoadingState, Modal, Select, TextArea } from '../components'
import {
  metricSLODocument,
  openSLODocument,
  useCreateSLO,
  useSLODefinition,
  useUpdateSLO,
  type MetricSLOFormInput,
  type SLOFormInput,
} from '../api/slos'
import { useTests } from '../api/tests'
import { typeName } from './testForm'

const WINDOWS = [
  { value: '7d', label: '7 days' },
  { value: '28d', label: '28 days' },
  { value: '30d', label: '30 days' },
]

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : 'The SLO was not saved.'
}

/** SLOEditor creates a tenant SLO from one of the tenant's tests, from its
 *  own counters, or from a pasted OpenSLO document, and edits one as its
 *  stored OpenSLO YAML (FX-48). */
export function SLOEditor({ editing, onClose }: { editing: string | null; onClose: () => void }) {
  return editing === null ? (
    <CreateSLO onClose={onClose} />
  ) : (
    <EditSLO name={editing} onClose={onClose} />
  )
}

type Source = 'test' | 'metric' | 'paste'

const SOURCES: { value: Source; label: string }[] = [
  { value: 'test', label: 'One of your tests' },
  { value: 'metric', label: 'Your own counters' },
  { value: 'paste', label: 'An OpenSLO document' },
]

type Counters = Pick<MetricSLOFormInput, 'count' | 'part' | 'total'>

function CreateSLO({ onClose }: { onClose: () => void }) {
  const tests = useTests()
  const create = useCreateSLO()
  const [source, setSource] = useState<Source>('test')
  const [document, setDocument] = useState('')
  // The objective stays text while typing: a number would drop "99." to "99".
  const [objective, setObjective] = useState('99.9')
  const objectivePercent = Number(objective)
  const [form, setForm] = useState<Omit<SLOFormInput, 'objectivePercent'>>({
    name: '',
    displayName: '',
    service: '',
    team: '',
    description: '',
    testId: '',
    canaryType: '',
    window: '30d',
  })
  const [counters, setCounters] = useState<Counters>({ count: 'bad', part: '', total: '' })
  const set = (patch: Partial<SLOFormInput>) => setForm((current) => ({ ...current, ...patch }))
  const objectiveValid =
    objective.trim() !== '' &&
    Number.isFinite(objectivePercent) &&
    objectivePercent > 0 &&
    objectivePercent < 100
  const named = form.name.trim() !== '' && form.service.trim() !== '' && objectiveValid
  const ready =
    source === 'paste'
      ? document.trim() !== ''
      : source === 'metric'
        ? named && counters.part.trim() !== '' && counters.total.trim() !== ''
        : named && form.testId !== ''
  function submit(event: FormEvent) {
    event.preventDefault()
    if (!ready || create.isPending) return
    const body =
      source === 'paste'
        ? document
        : source === 'metric'
          ? metricSLODocument({ ...form, ...counters, objectivePercent })
          : openSLODocument({ ...form, objectivePercent })
    create.mutate(body, { onSuccess: onClose })
  }
  return (
    <Modal
      open
      onClose={onClose}
      title="New SLO"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            type="submit"
            form="slo-create"
            disabled={!ready || create.isPending}
          >
            {create.isPending ? 'Creating…' : 'Create SLO'}
          </Button>
        </>
      }
    >
      <form id="slo-create" className={styles.editor} onSubmit={submit}>
        <p className={styles.hint}>
          An SLO is the share of good events over a rolling window: the results of one of this
          tenant's tests, or counters your own senders write to the metric store. Burn-rate alerts
          open incidents when the error budget burns fast.
        </p>
        <Select
          id="slo-source"
          label="Source"
          value={source}
          options={SOURCES}
          onChange={(event) => setSource(event.target.value as Source)}
        />
        {source === 'paste' ? (
          <TextArea
            label="OpenSLO v1 document (YAML or JSON)"
            hint="The same subset the definitions directory accepts. Leave metadata.labels.tenant empty."
            value={document}
            rows={16}
            spellCheck={false}
            className={styles.code}
            onChange={(event) => setDocument(event.target.value)}
          />
        ) : (
          <>
            <Field
              label="Name"
              hint="Lowercase letters, digits and hyphens, for example checkout-availability."
              value={form.name}
              onChange={(event) => set({ name: event.target.value })}
            />
            <Field
              label="Display name (optional)"
              value={form.displayName}
              onChange={(event) => set({ displayName: event.target.value })}
            />
            <Field
              label="Service"
              value={form.service}
              onChange={(event) => set({ service: event.target.value })}
            />
            <Field
              label="Team (optional)"
              value={form.team}
              onChange={(event) => set({ team: event.target.value })}
            />
            {source === 'metric' ? (
              <CounterFields
                value={counters}
                onChange={(patch) => setCounters((current) => ({ ...current, ...patch }))}
              />
            ) : (
              <TestField tests={tests} value={form.testId} onChange={set} />
            )}
            <Field
              label="Objective (%)"
              inputMode="decimal"
              hint="Above 0 and below 100, for example 99.9."
              error={
                objective.trim() !== '' && !objectiveValid
                  ? 'Enter a number above 0 and below 100.'
                  : undefined
              }
              value={objective}
              onChange={(event) => setObjective(event.target.value)}
            />
            <Select
              label="Window"
              value={form.window}
              options={WINDOWS}
              onChange={(event) => set({ window: event.target.value })}
            />
            <Field
              label="What a miss costs (optional)"
              hint="In your own words, for example: below 99.9% we owe the customer 5% of the month. It stands beside the SLO and in its alerts."
              maxLength={300}
              value={form.description}
              onChange={(event) => set({ description: event.target.value })}
            />
          </>
        )}
        {create.isError ? <ErrorState description={errorText(create.error)} /> : null}
      </form>
    </Modal>
  )
}

/** TestField picks the test whose results the SLO measures. */
function TestField({
  tests,
  value,
  onChange,
}: {
  tests: ReturnType<typeof useTests>
  value: string
  onChange: (patch: Partial<SLOFormInput>) => void
}) {
  const items = tests.data ?? []
  if (tests.isPending) return <LoadingState label="Loading tests" />
  if (tests.isError) {
    return (
      <ErrorState
        title="Tests could not be loaded"
        description={`${errorText(tests.error)} Choose another source, or try again.`}
      />
    )
  }
  return (
    <Select
      label="Test"
      value={value}
      options={[
        { value: '', label: items.length ? 'Choose a test' : 'No tests yet' },
        ...items.map((test) => ({
          value: test.id,
          label: `${test.name} (${typeName(test.type)})`,
        })),
      ]}
      onChange={(event) => {
        const test = items.find((item) => item.id === event.target.value)
        onChange({ testId: test?.id ?? '', canaryType: test?.type ?? '' })
      }}
    />
  )
}

/** CounterFields names the counters a metric SLO reads (FX-48, F42). */
function CounterFields({
  value,
  onChange,
}: {
  value: Counters
  onChange: (patch: Partial<Counters>) => void
}) {
  const part = value.count === 'bad' ? 'Failed events counter' : 'Successful events counter'
  return (
    <>
      <Select
        label="Count"
        value={value.count}
        options={[
          { value: 'bad', label: 'Failed events over all events' },
          { value: 'good', label: 'Successful events over all events' },
        ]}
        onChange={(event) => onChange({ count: event.target.value === 'good' ? 'good' : 'bad' })}
      />
      <Field
        id="slo-counter-part"
        label={part}
        hint='A series selector, for example checkout_requests_total{outcome="error"}.'
        value={value.part}
        spellCheck={false}
        className={styles.code}
        onChange={(event) => onChange({ part: event.target.value })}
      />
      <Field
        id="slo-counter-total"
        label="All events counter"
        hint="A series selector, for example checkout_requests_total. Every read is this tenant's own."
        value={value.total}
        spellCheck={false}
        className={styles.code}
        onChange={(event) => onChange({ total: event.target.value })}
      />
    </>
  )
}

function EditSLO({ name, onClose }: { name: string; onClose: () => void }) {
  const definition = useSLODefinition(name)
  const update = useUpdateSLO()
  const [document, setDocument] = useState<string | null>(null)
  const text = document ?? definition.data?.document ?? ''
  function submit(event: FormEvent) {
    event.preventDefault()
    if (!definition.data || update.isPending) return
    update.mutate(
      { name, document: text, revision: definition.data.revision },
      { onSuccess: onClose },
    )
  }
  return (
    <Modal
      open
      onClose={onClose}
      title={`Edit SLO: ${name}`}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            type="submit"
            form="slo-edit"
            disabled={!definition.data || text.trim() === '' || update.isPending}
          >
            {update.isPending ? 'Saving…' : 'Save'}
          </Button>
        </>
      }
    >
      {definition.isPending ? (
        <LoadingState label="Loading the SLO" />
      ) : definition.isError ? (
        <ErrorState description={errorText(definition.error)} />
      ) : (
        <form id="slo-edit" className={styles.editor} onSubmit={submit}>
          <p className={styles.hint}>
            Revision {definition.data.revision}. Keep metadata.name; to rename an SLO, create a new
            one. An edit that keeps the test or counters keeps its events; one that changes them
            starts afresh.
          </p>
          <TextArea
            label="OpenSLO v1 document"
            value={text}
            rows={20}
            spellCheck={false}
            className={styles.code}
            onChange={(event) => setDocument(event.target.value)}
          />
          {update.isError ? <ErrorState description={errorText(update.error)} /> : null}
        </form>
      )}
    </Modal>
  )
}
