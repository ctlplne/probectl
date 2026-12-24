// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect, useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { useAuth } from '../auth/useAuth'
import {
  clearAlertTagFilter,
  getAlertTagFilter,
  putAlertTagFilter,
  type AlertRule,
  type AlertTagFilterState,
} from '../api/alerts'
import type { FlowQueryFilterGroup } from '../api/flowExplorer'
import {
  Button,
  ConfirmDialog,
  ErrorState,
  Field,
  Icon,
  LoadingState,
  Modal,
  Select,
  useToast,
} from '../components'
import { useI18n } from '../i18n/useI18n'
import { DateTime } from '../time/DateTime'
import { FlowFilterGroupEditor } from './FlowPlanBuilder'
import styles from './alerts.module.css'

type State =
  | { kind: 'loading' | 'error' | 'refused' }
  | { kind: 'ready'; value: AlertTagFilterState; filter: FlowQueryFilterGroup }

interface PlainRow {
  field: string
  value: string
}

/** The filter as a list of "this tag is that", all of which must hold; undefined for anything more. */
function plainRows(filter: FlowQueryFilterGroup): PlainRow[] | undefined {
  const { match = 'all', mode = 'include', conditions = [], groups = [], saved = [] } = filter
  if (mode !== 'include' || groups.length > 0 || saved.length > 0) return undefined
  if (conditions.length > 1 && match !== 'all' && match !== 'and') return undefined
  const rows = conditions.map(({ field, op, values }) =>
    op === 'eq' && values?.length === 1 ? { field, value: String(values[0]) } : undefined,
  )
  return rows.every((row) => row !== undefined) ? rows : undefined
}

const plainFilter = (rows: PlainRow[]): FlowQueryFilterGroup => ({
  match: 'all',
  mode: 'include',
  conditions: rows.map(({ field, value }) => ({ field, op: 'eq', values: [value] })),
})

export function AlertTagFilterDialog({ rule, onClose }: { rule: AlertRule; onClose: () => void }) {
  const { tenant, user, permissions } = useAuth()
  if (rule.tenant_id !== tenant.id) return null
  const identity = JSON.stringify([tenant.id, user.id, permissions.slice().sort(), rule.id])
  return (
    <AlertTagContents
      key={identity}
      rule={rule}
      tenantID={tenant.id}
      canRead={['alert.read', 'tags.read', 'test.read', 'metrics.read'].every((key) =>
        permissions.includes(key),
      )}
      canWrite={permissions.includes('alert.write')}
      onClose={onClose}
    />
  )
}

function AlertTagContents({
  rule,
  tenantID,
  canRead,
  canWrite,
  onClose,
}: {
  rule: AlertRule
  tenantID: string
  canRead: boolean
  canWrite: boolean
  onClose: () => void
}) {
  const { t } = useI18n()
  const { push } = useToast()
  const [state, setState] = useState<State>({ kind: canRead ? 'loading' : 'refused' })
  // A filter that the short form cannot show opens in the full editor.
  const [full, setFull] = useState(false)
  const [confirmClear, setConfirmClear] = useState(false)
  const request = useRef<AbortController | undefined>(undefined)
  const client = useQueryClient()

  const perform = async (method: 'GET' | 'PUT' | 'DELETE') => {
    if ((method !== 'GET' && !canWrite) || (method !== 'DELETE' && !canRead)) return
    if (method === 'PUT' && state.kind !== 'ready') return
    const filter = state.kind === 'ready' ? state.filter : undefined
    request.current?.abort()
    const controller = new AbortController()
    request.current = controller
    setState({ kind: 'loading' })
    try {
      if (method === 'GET') {
        const value = await getAlertTagFilter(tenantID, rule.id, controller.signal)
        if (controller.signal.aborted) return
        if (!value.editor || value.rule_id !== rule.id)
          throw new Error('current schema unavailable')
        setState({
          kind: 'ready',
          value,
          filter: value.tag_filter?.filter ?? {
            ...plainFilter([]),
            conditions: value.editor.fields.length
              ? [{ field: value.editor.fields[0].name, op: 'eq', values: [''] }]
              : [],
          },
        })
        return
      }
      if (method === 'PUT' && filter)
        await putAlertTagFilter(tenantID, rule.id, filter, controller.signal)
      if (method === 'DELETE') await clearAlertTagFilter(tenantID, rule.id, controller.signal)
      if (controller.signal.aborted) return
      void client.invalidateQueries({ queryKey: ['alerts', 'rules'] })
      push({
        tone: 'success',
        title: t(method === 'PUT' ? 'alertTags.saved' : 'alertTags.cleared'),
        message: rule.name,
      })
      onClose()
    } catch {
      if (!controller.signal.aborted) {
        setState({ kind: 'error' })
        setConfirmClear(false)
      }
    }
  }
  // Another tenant, person or set of rights makes a new dialog, so this reads once for each.
  useEffect(() => {
    void perform('GET')
    return () => request.current?.abort()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const ready = state.kind === 'ready' ? state : undefined
  const fields = ready?.value.editor?.fields ?? []
  const rows = ready && !full ? plainRows(ready.filter) : undefined
  const setRows = (next: PlainRow[]) => ready && setState({ ...ready, filter: plainFilter(next) })
  const change = (at: number, patch: Partial<PlainRow>) =>
    rows && setRows(rows.map((row, i) => (i === at ? { ...row, ...patch } : row)))
  const complete = !rows || (rows.length > 0 && rows.every((row) => row.value !== ''))

  return (
    <>
      <Modal
        open
        title={t('alertTags.title', { rule: rule.name })}
        onClose={onClose}
        footer={
          <>
            {rule.has_tag_filter ? (
              <Button
                variant="ghost"
                disabled={!canWrite || state.kind === 'loading'}
                onClick={() => setConfirmClear(true)}
              >
                {t('alertTags.clear')}
              </Button>
            ) : null}
            <Button variant="ghost" onClick={onClose}>
              {t('testTags.cancel')}
            </Button>
            <Button
              variant="primary"
              disabled={!canWrite || !ready || fields.length === 0 || !complete}
              onClick={() => void perform('PUT')}
            >
              {t('testTags.save')}
            </Button>
          </>
        }
      >
        <div className={styles.formGrid}>
          <p>{t('alertTags.what')}</p>
          {state.kind === 'refused' ? <p>{t('alertTags.refused')}</p> : null}
          {state.kind === 'loading' ? <LoadingState label={t('alertTags.loading')} /> : null}
          {state.kind === 'error' ? (
            <>
              <ErrorState description={t('alertTags.error')} />
              {canRead ? (
                <Button onClick={() => void perform('GET')}>{t('alertTags.again')}</Button>
              ) : null}
            </>
          ) : null}
          {ready && fields.length === 0 ? (
            <p>
              {t('alertTags.none')} <Link to="/targets">{t('alertTags.noneLink')}</Link>
            </p>
          ) : null}
          {ready?.value.editor && fields.length > 0 ? (
            <fieldset
              className={`${styles.metadataEditor} ${styles.formGrid}`}
              disabled={!canWrite}
            >
              <legend className="sr-only">{t('alertTags.title', { rule: rule.name })}</legend>
              {rows ? (
                <>
                  {rows.map((row, i) => (
                    <div key={i} className={styles.tagRow}>
                      <Select
                        label={t('testTags.key')}
                        value={row.field}
                        onChange={(event) => change(i, { field: event.target.value })}
                        options={fields.map(({ name }) => ({
                          value: name,
                          label: name.replace(/^tag\./, ''),
                        }))}
                      />
                      <Field
                        label={t('alertTags.is')}
                        value={row.value}
                        onChange={(event) => change(i, { value: event.target.value })}
                      />
                      <Button
                        variant="ghost"
                        iconOnly
                        disabled={rows.length === 1}
                        aria-label={t('testTags.remove', { tag: row.field.replace(/^tag\./, '') })}
                        onClick={() => setRows(rows.filter((_, at) => at !== i))}
                      >
                        <Icon name="close" />
                      </Button>
                    </div>
                  ))}
                  <span className={styles.actionsRow}>
                    <Button
                      size="sm"
                      onClick={() => setRows([...rows, { field: fields[0].name, value: '' }])}
                    >
                      {t('testTags.add')}
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => setFull(true)}>
                      {t('alertTags.full')}
                    </Button>
                  </span>
                </>
              ) : (
                <FlowFilterGroupEditor
                  value={ready.filter}
                  schema={{ fields, limits: { ...ready.value.editor.limits } }}
                  filters={[]}
                  allowSaved={false}
                  onChange={(filter) => {
                    setFull(true)
                    setState({ ...ready, filter })
                  }}
                />
              )}
            </fieldset>
          ) : null}
          {ready?.value.editor ? (
            <details>
              <summary>{t('alertTags.details')}</summary>
              <p>{t('alertTags.rights')}</p>
              <dl className={styles.kv}>
                <dt>{t('alertTags.revision')}</dt>
                <dd>{ready.value.editor.tag_revision}</dd>
                <dt>{t('alertTags.readAt')}</dt>
                <dd>
                  <DateTime value={ready.value.editor.as_of} />
                </dd>
                {ready.value.tag_filter ? (
                  <>
                    <dt>{t('alertTags.savedRevision')}</dt>
                    <dd>{ready.value.tag_filter.tag_revision}</dd>
                    <dt>{t('alertTags.savedBy')}</dt>
                    <dd>{ready.value.tag_filter.owner_user_id}</dd>
                  </>
                ) : null}
              </dl>
            </details>
          ) : null}
        </div>
      </Modal>
      <ConfirmDialog
        open={confirmClear}
        title={t('alertTags.clear')}
        confirmLabel={t('alertTags.clear')}
        pending={state.kind === 'loading'}
        onClose={() => setConfirmClear(false)}
        onConfirm={() => void perform('DELETE')}
      >
        {t('alertTags.clearText')}
      </ConfirmDialog>
    </>
  )
}
