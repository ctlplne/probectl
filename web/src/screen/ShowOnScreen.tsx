// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent } from 'react'
import { useCreateScreen } from '../api/customDashboards'
import { Button, Field, Modal, Select } from '../components'
import { useI18n } from '../i18n/useI18n'
import styles from './Screen.module.css'

const LASTS = [30, 90, 365]

/** Gives out the code with which a screen in a hallway shows this board and stays signed in. */
export function ShowOnScreen({ boardID, onClose }: { boardID: string; onClose: () => void }) {
  const { t } = useI18n()
  const create = useCreateScreen(boardID)
  const [name, setName] = useState('')
  const [days, setDays] = useState(String(LASTS[2]))
  const address = `${window.location.origin}/ui/screen`

  function submit(event: FormEvent) {
    event.preventDefault()
    create.mutate({ name: name.trim(), expires_in_days: Number(days) })
  }
  return (
    <Modal
      open
      onClose={onClose}
      title={t('screen.show.title')}
      footer={
        create.data ? (
          <Button variant="primary" onClick={onClose}>
            {t('screen.show.done')}
          </Button>
        ) : (
          <>
            <Button onClick={onClose}>{t('screen.show.cancel')}</Button>
            <Button
              type="submit"
              form="show-on-screen"
              variant="primary"
              disabled={create.isPending || name.trim() === ''}
            >
              {t('screen.show.code')}
            </Button>
          </>
        )
      }
    >
      {create.data ? (
        <ol className={styles.steps}>
          <li>
            {t('screen.show.open')}
            <br />
            <strong>{address}</strong>
          </li>
          <li>
            {t('screen.show.type')}
            <p className={styles.code} data-screen-code>
              {create.data.code}
            </p>
            {t('screen.show.once')}
          </li>
          <li>{t('screen.show.end', { name: `Screen: ${name.trim()}` })}</li>
        </ol>
      ) : (
        <form id="show-on-screen" className="flex flex-col gap-3" onSubmit={submit}>
          <p>{t('screen.show.why')}</p>
          <Field
            label={t('screen.show.name')}
            value={name}
            maxLength={100}
            placeholder={t('screen.show.name.example')}
            error={create.error?.message}
            onChange={(event) => setName(event.target.value)}
          />
          <Select
            label={t('screen.show.lasts')}
            value={days}
            onChange={(event) => setDays(event.target.value)}
            options={LASTS.map((n) => ({ value: String(n), label: t('screen.show.days', { n }) }))}
          />
        </form>
      )}
    </Modal>
  )
}
