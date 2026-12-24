// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent } from 'react'
import { ApiError } from '../api/client'
import { useUpdateTest, type Test } from '../api/tests'
import { Button, Field, Modal, useToast } from '../components'
import { useI18n } from '../i18n/useI18n'
import { PRIVATE_PARAM, privateAddressOf } from './privateTarget'
import styles from './pages.module.css'

/** Whether a person may point the test elsewhere: an agent test names an agent, and the steps of a
 * recorded visit carry their own addresses. */
const hasTarget = (test: Test) =>
  test.type !== 'agent' && test.type !== 'noop' && !test.params?.script

/**
 * Changing a test: its name, what it looks at, how often, and whether it runs. What belongs to its
 * type, such as the status it expects, stays as it is.
 */
export function ChangeTestModal({
  test,
  canAllowPrivate,
  onClose,
  onRetargeted,
}: {
  test: Test
  canAllowPrivate: boolean
  onClose: () => void
  /** The test looks at something else now. */
  onRetargeted?: () => void
}) {
  const { t } = useI18n()
  const { push } = useToast()
  const update = useUpdateTest()
  const [name, setName] = useState(test.name)
  const [target, setTarget] = useState(test.target ?? '')
  const [interval, setEvery] = useState(String(test.interval_seconds ?? 60))
  const [timeout, setPatience] = useState(String(test.timeout_seconds ?? 3))
  const [enabled, setEnabled] = useState(test.enabled !== false)
  const [asksPrivate, setAsksPrivate] = useState(test.params?.[PRIVATE_PARAM] === 'true')
  const refused =
    update.error instanceof ApiError && /\btarget\b/i.test(update.error.message)
      ? update.error.message
      : undefined

  function save(event: FormEvent) {
    event.preventDefault()
    const params = { ...test.params }
    delete params[PRIVATE_PARAM]
    if (asksPrivate) params[PRIVATE_PARAM] = 'true'
    update.mutate(
      {
        id: test.id,
        input: {
          name: name.trim(),
          type: test.type,
          target: target.trim(),
          interval_seconds: Number(interval),
          timeout_seconds: Number(timeout),
          enabled,
          params,
        },
      },
      {
        onSuccess: () => {
          push({
            tone: 'success',
            title: 'Test changed',
            message: 'Its agents take the change over within a minute.',
          })
          if (target.trim() !== (test.target ?? '')) onRetargeted?.()
          onClose()
        },
      },
    )
  }

  return (
    <Modal
      open
      onClose={onClose}
      title={`Change ${test.name}`}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            type="submit"
            form="change-test"
            disabled={update.isPending || !name.trim() || (hasTarget(test) && !target.trim())}
          >
            {update.isPending ? 'Saving…' : 'Save'}
          </Button>
        </>
      }
    >
      <form id="change-test" className={styles.form} onSubmit={save}>
        <Field label="Name" value={name} onChange={(event) => setName(event.target.value)} />
        {hasTarget(test) ? (
          <Field
            label="Target"
            value={target}
            error={refused}
            onChange={(event) => setTarget(event.target.value)}
          />
        ) : null}
        <Field
          label="Interval (seconds)"
          type="number"
          min={10}
          value={interval}
          onChange={(event) => setEvery(event.target.value)}
        />
        <Field
          label="Wait for an answer (seconds)"
          type="number"
          min={1}
          max={300}
          value={timeout}
          onChange={(event) => setPatience(event.target.value)}
        />
        <label className={styles.checkboxLabel}>
          <input
            type="checkbox"
            checked={enabled}
            onChange={(event) => setEnabled(event.target.checked)}
          />
          <span>Run this test</span>
        </label>
        {canAllowPrivate && test.type !== 'noop' ? (
          <div>
            <label className={styles.checkboxLabel}>
              <input
                type="checkbox"
                checked={asksPrivate}
                onChange={(event) => setAsksPrivate(event.target.checked)}
              />
              <span>{t('onboarding.test.allowPrivate')}</span>
            </label>
            <p className={styles.fieldHint}>{t('onboarding.test.allowPrivateHint')}</p>
          </div>
        ) : null}
        {update.isError && !refused ? (
          <p role="alert" className="text-caption text-destructive">
            {update.error.message}
          </p>
        ) : null}
      </form>
    </Modal>
  )
}

/** One question, for a test that stopped at an address inside a network. */
export function AllowPrivateModal({ test, onClose }: { test: Test; onClose: () => void }) {
  const { t } = useI18n()
  const { push } = useToast()
  const update = useUpdateTest()
  const address = privateAddressOf(test) || test.target || test.name

  function allow() {
    update.mutate(
      {
        id: test.id,
        input: {
          name: test.name,
          type: test.type,
          target: test.target ?? '',
          interval_seconds: test.interval_seconds ?? 60,
          timeout_seconds: test.timeout_seconds ?? 3,
          enabled: test.enabled !== false,
          params: { ...test.params, [PRIVATE_PARAM]: 'true' },
        },
      },
      {
        onSuccess: () => {
          push({
            tone: 'success',
            title: t('targets.inside.allowed', { name: test.name }),
            message: t('targets.inside.soon'),
          })
          onClose()
        },
      },
    )
  }

  return (
    <Modal
      open
      onClose={onClose}
      title={t('targets.inside.title', { name: test.name })}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('targets.inside.no')}
          </Button>
          <Button variant="primary" onClick={allow} disabled={update.isPending}>
            {t('targets.inside.allow')}
          </Button>
        </>
      }
    >
      <p>{t('targets.inside.why', { address })}</p>
      {update.isError ? (
        <p role="alert" className="text-caption text-destructive">
          {update.error.message}
        </p>
      ) : null}
    </Modal>
  )
}
