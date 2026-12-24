// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useId, useState } from 'react'
import { Button, Field, Modal, Select } from '../components'
import { useAgents } from '../api/agents'
import { useTests } from '../api/tests'
import { WATCH_OPTIONS, type WatchKind, type WatchOption, type WatchSubject } from './alertWatch'
import { roundTripOf, typeName } from './testForm'
import styles from './WatchChooser.module.css'

/**
 * The single way to start an alert rule: pick what to watch, then which one
 * (or every one), and the rule form opens filled in. No metric name needed.
 */
export function WatchChooser({
  onClose,
  onChoose,
  allowSeasonal,
}: {
  onClose: () => void
  onChoose: (kind: WatchKind, subject: WatchSubject) => void
  allowSeasonal: boolean
}) {
  const [picked, setPicked] = useState<WatchOption | null>(null)
  const [subjectStep, setSubjectStep] = useState(false)
  const options = WATCH_OPTIONS.filter((o) => allowSeasonal || o.kind !== 'seasonal-flow')
  const groupName = useId()
  const formID = `${groupName}-form`

  if (picked?.subject && subjectStep) {
    return (
      <SubjectStep
        option={picked}
        onBack={() => setSubjectStep(false)}
        onClose={onClose}
        onChoose={(subject) => onChoose(picked.kind, subject)}
      />
    )
  }
  return (
    <Modal
      open
      onClose={onClose}
      title="What do you want to watch?"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" form={formID} variant="primary" disabled={!picked}>
            Continue
          </Button>
        </>
      }
    >
      <form
        id={formID}
        onSubmit={(e) => {
          e.preventDefault()
          if (!picked) return
          if (picked.subject) return setSubjectStep(true)
          onChoose(picked.kind, {})
        }}
        className={styles.stack}
      >
        <fieldset className={styles.options}>
          <legend className="sr-only">What to watch</legend>
          {options.map((option) => (
            <label
              key={option.kind}
              className={styles.option}
              data-selected={picked?.kind === option.kind}
            >
              <input
                type="radio"
                name={groupName}
                value={option.kind}
                checked={picked?.kind === option.kind}
                onChange={() => setPicked(option)}
                aria-label={option.title}
                aria-describedby={`${groupName}-${option.kind}`}
              />
              <span>
                <strong>{option.title}</strong>
                <small id={`${groupName}-${option.kind}`}>{option.description}</small>
              </span>
            </label>
          ))}
        </fieldset>
      </form>
    </Modal>
  )
}

function SubjectStep({
  option,
  onBack,
  onClose,
  onChoose,
}: {
  option: WatchOption
  onBack: () => void
  onClose: () => void
  onChoose: (subject: WatchSubject) => void
}) {
  const tests = useTests()
  const agents = useAgents()
  const [value, setValue] = useState('')
  const agentItems = agents.data?.pages.flatMap((page) => page.items) ?? []

  const submit = () => {
    if (!value.trim()) return onChoose({})
    switch (option.subject) {
      case 'test': {
        const test = (tests.data ?? []).find((t) => t.id === value)
        return onChoose({
          key: 'test_id',
          value,
          name: test?.name ?? value,
          roundTrip: test && roundTripOf(test),
        })
      }
      case 'agent': {
        const agent = agentItems.find((a) => a.id === value)
        return onChoose({ key: 'agent_id', value, name: agent?.name ?? value })
      }
      default:
        return onChoose({ key: 'device_name', value: value.trim(), name: value.trim() })
    }
  }

  return (
    <Modal open onClose={onClose} title={option.title}>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          submit()
        }}
        className={styles.stack}
      >
        {(option.subject === 'test' && tests.isError) ||
        (option.subject === 'agent' && agents.isError) ? (
          <p role="alert" className={styles.error}>
            Could not load the {option.subject === 'test' ? 'tests' : 'agents'} to choose from.
            Continue to watch every {option.subject}, or retry later.
          </p>
        ) : null}
        {option.subject === 'test' ? (
          <Select
            label="Which test"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            options={[
              { value: '', label: 'Every test' },
              ...(tests.data ?? []).map((t) => ({
                value: t.id,
                // The target of a test between agents is an ID.
                label: `${t.name} (${typeName(t.type)}${t.type === 'agent' || !t.target ? '' : `, ${t.target}`})`,
              })),
            ]}
          />
        ) : option.subject === 'agent' ? (
          <Select
            label="Which agent"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            options={[
              { value: '', label: 'Every agent' },
              ...agentItems.map((a) => ({ value: a.id, label: a.name })),
            ]}
          />
        ) : (
          <Field
            label="Device name"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            hint="The device's sysName as the inventory shows it. Leave it empty for every device."
          />
        )}
        <div className={styles.actions}>
          <Button type="submit">Continue</Button>
          <Button type="button" variant="ghost" onClick={onBack}>
            Back
          </Button>
        </div>
      </form>
    </Modal>
  )
}
