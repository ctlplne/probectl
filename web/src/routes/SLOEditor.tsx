// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent } from 'react'
import styles from './slos.module.css'
import { Button, ErrorState, Field, LoadingState, Modal, Select, TextArea } from '../components'
import {
  openSLODocument,
  useCreateSLO,
  useSLODefinition,
  useUpdateSLO,
  type SLOFormInput,
} from '../api/slos'
import { useTests } from '../api/tests'

const WINDOWS = [
  { value: '7d', label: '7 days' },
  { value: '28d', label: '28 days' },
  { value: '30d', label: '30 days' },
]

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : 'The SLO was not saved.'
}

/** SLOEditor creates a tenant SLO from one of the tenant's tests, or from a
 *  pasted OpenSLO document, and edits one as its stored OpenSLO YAML (FX-48). */
export function SLOEditor({ editing, onClose }: { editing: string | null; onClose: () => void }) {
  return editing === null ? (
    <CreateSLO onClose={onClose} />
  ) : (
    <EditSLO name={editing} onClose={onClose} />
  )
}

function CreateSLO({ onClose }: { onClose: () => void }) {
  const tests = useTests()
  const create = useCreateSLO()
  const [paste, setPaste] = useState(false)
  const [document, setDocument] = useState('')
  // The objective stays text while typing: a number would drop "99." to "99".
  const [objective, setObjective] = useState('99.9')
  const objectivePercent = Number(objective)
  const [form, setForm] = useState<Omit<SLOFormInput, 'objectivePercent'>>({
    name: '',
    displayName: '',
    service: '',
    team: '',
    testId: '',
    canaryType: '',
    window: '30d',
  })
  const items = tests.data ?? []
  const set = (patch: Partial<SLOFormInput>) => setForm((current) => ({ ...current, ...patch }))
  const objectiveValid =
    objective.trim() !== '' &&
    Number.isFinite(objectivePercent) &&
    objectivePercent > 0 &&
    objectivePercent < 100
  const ready = paste
    ? document.trim() !== ''
    : form.name.trim() !== '' && form.service.trim() !== '' && form.testId !== '' && objectiveValid
  function submit(event: FormEvent) {
    event.preventDefault()
    if (!ready || create.isPending) return
    create.mutate(paste ? document : openSLODocument({ ...form, objectivePercent }), {
      onSuccess: onClose,
    })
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
          An SLO measures one of this tenant's tests: the share of its results that succeed over a
          rolling window. Burn-rate alerts open incidents when the error budget burns fast.
        </p>
        <Button variant="ghost" size="sm" onClick={() => setPaste((value) => !value)}>
          {paste ? 'Use the form instead' : 'Paste an OpenSLO document instead'}
        </Button>
        {paste ? (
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
            {tests.isPending ? (
              <LoadingState label="Loading tests" />
            ) : tests.isError ? (
              <ErrorState
                title="Tests could not be loaded"
                description={`${errorText(tests.error)} Paste an OpenSLO document instead, or try again.`}
              />
            ) : (
              <Select
                label="Test"
                value={form.testId}
                options={[
                  { value: '', label: items.length ? 'Choose a test' : 'No tests yet' },
                  ...items.map((test) => ({
                    value: test.id,
                    label: `${test.name} (${test.type})`,
                  })),
                ]}
                onChange={(event) => {
                  const test = items.find((item) => item.id === event.target.value)
                  set({ testId: test?.id ?? '', canaryType: test?.type ?? '' })
                }}
              />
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
          </>
        )}
        {create.isError ? <ErrorState description={errorText(create.error)} /> : null}
      </form>
    </Modal>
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
            one. An edit that keeps the test keeps its events; one that changes it starts afresh.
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
