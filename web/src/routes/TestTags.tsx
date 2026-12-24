// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useId, useState, type FormEvent } from 'react'
import { useEntityContexts } from '../api/entities'
import type { Test } from '../api/tests'
import { useSetTestTags, useTagDefinitions, type TagResolutionItem } from '../api/tags'
import { useAuth } from '../auth/useAuth'
import { Badge, Button, Field, Icon, Modal, Select, useToast } from '../components'
import { useI18n } from '../i18n/useI18n'
import styles from './pages.module.css'
import { ownTags, shortTagText, tagText } from './testTagText'

export function TestTagBadges({
  tags,
  onFind,
}: {
  tags?: TagResolutionItem[]
  onFind: (text: string) => void
}) {
  const { t } = useI18n()
  if (!tags?.length) return null
  return (
    <span className={styles.testTags}>
      {tags.map((tag) => (
        <button
          key={tag.tag_id}
          type="button"
          className={styles.testTag}
          aria-label={t('testTags.find', { tag: shortTagText(tag) })}
          onClick={() => onFind(tagText(tag))}
        >
          <Badge tone="neutral">{shortTagText(tag)}</Badge>
        </button>
      ))}
    </span>
  )
}

interface Row {
  key: string
  value: string
}

/** A key as the server takes it: "Cost center" becomes cost_center. */
const asKey = (typed: string) =>
  typed
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, '_')
    .replace(/^[^a-z]+/, '')
    .slice(0, 64)

/** Gives a test its tags. The first one needs nothing prepared: the server makes what is missing. */
export function TestTagsDialog({
  test,
  tags,
  onClose,
}: {
  test: Test
  /** Missing when the test is in no network yet. */
  tags?: TagResolutionItem[]
  onClose: () => void
}) {
  const { t } = useI18n()
  const { tenant, permissions } = useAuth()
  const { push } = useToast()
  const save = useSetTestTags(tenant.id)
  const known = useTagDefinitions(tenant.id) // api-error-covered: known — a key can still be typed
  const keysID = useId()
  // Only a tenant with several networks is asked which one a new test is in.
  const contexts = useEntityContexts(
    tenant.id,
    tags === undefined && permissions.includes('entities.read'),
  ) // api-error-covered: contexts — the server then says that it needs to know
  const networks = contexts.data?.pages.flatMap((page) => page.items) ?? []
  const [network, setNetwork] = useState('')
  const [rows, setRows] = useState<Row[]>(() => [
    ...Object.entries(ownTags(tags)).map(([key, value]) => ({ key, value })),
    { key: '', value: '' },
  ])
  const change = (at: number, patch: Partial<Row>) =>
    setRows((all) => all.map((row, i) => (i === at ? { ...row, ...patch } : row)))
  const filled = rows.filter((row) => row.key && row.value.trim())
  const twice = filled.find((row, i) => filled.findIndex((other) => other.key === row.key) !== i)
  const half = rows.some((row) => Boolean(row.key) !== Boolean(row.value.trim()))
  const others = (tags ?? []).filter((tag) => tag.source !== 'manual')

  function submit(event: FormEvent) {
    event.preventDefault()
    save.mutate(
      {
        testID: test.id,
        input: {
          tags: Object.fromEntries(filled.map((row) => [row.key, row.value.trim()])),
          ...(network ? { context_id: network } : {}),
        },
      },
      {
        onSuccess: () => {
          push({ tone: 'success', title: t('testTags.saved'), message: test.name })
          onClose()
        },
      },
    )
  }

  return (
    <Modal
      open
      onClose={onClose}
      title={t('testTags.title', { name: test.name })}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('testTags.cancel')}
          </Button>
          <Button
            variant="primary"
            type="submit"
            form="test-tags"
            disabled={save.isPending || half || Boolean(twice)}
          >
            {t(save.isPending ? 'testTags.saving' : 'testTags.save')}
          </Button>
        </>
      }
    >
      <form id="test-tags" className={styles.form} onSubmit={submit}>
        <p>{t('testTags.what')}</p>
        <datalist id={keysID}>
          {known.data?.items.map((definition) => (
            <option key={definition.id} value={definition.key} />
          ))}
        </datalist>
        {rows.map((row, i) => (
          <div key={i} className={styles.testTagRow}>
            <Field
              label={t('testTags.key')}
              value={row.key}
              list={keysID}
              placeholder="service"
              onChange={(event) => change(i, { key: asKey(event.target.value) })}
            />
            <Field
              label={t('testTags.value')}
              value={row.value}
              placeholder="shop"
              onChange={(event) => change(i, { value: event.target.value })}
            />
            <Button
              variant="ghost"
              iconOnly
              aria-label={t('testTags.remove', { tag: row.key || t('testTags.empty') })}
              onClick={() => setRows((all) => all.filter((_, at) => at !== i))}
            >
              <Icon name="close" />
            </Button>
          </div>
        ))}
        <span>
          <Button size="sm" onClick={() => setRows((all) => [...all, { key: '', value: '' }])}>
            {t('testTags.add')}
          </Button>
        </span>
        {networks.length > 1 ? (
          <Select
            label={t('testTags.network')}
            hint={t('testTags.networkHint')}
            value={network}
            onChange={(event) => setNetwork(event.target.value)}
            options={[
              { value: '', label: t('testTags.networkChoose') },
              ...networks.map((one) => ({
                value: one.context_id,
                label: `${one.site_label} / ${one.vrf_label}`,
              })),
            ]}
          />
        ) : null}
        {others.length > 0 ? (
          <p>{t('testTags.others', { tags: others.map(shortTagText).join(', ') })}</p>
        ) : null}
        {twice ? <p role="alert">{t('testTags.twice', { key: twice.key })}</p> : null}
        {save.isError ? <p role="alert">{save.error.message}</p> : null}
      </form>
    </Modal>
  )
}
