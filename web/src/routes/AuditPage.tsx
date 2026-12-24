// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { Fragment, useMemo, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import styles from './audit.module.css'
import { Page } from './RoutePage'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  DetailDrawer,
  EmptyState,
  ErrorState,
  Field,
  Icon,
  LoadingState,
  Select,
  Table,
  useToast,
  type Column,
} from '../components'
import { auditExportHref, useAuditEvents, useVerifyAudit, type AuditEvent } from '../api/audit'
import { useAuth } from '../auth/useAuth'
import type { I18nContextValue } from '../i18n/context'
import type { MessageKey } from '../i18n/messages'
import { useI18n } from '../i18n/useI18n'
import { DateTime } from '../time/DateTime'
import { useAuditNames } from './auditNames'

interface AuditDraft {
  actor: string
  action: string
  target: string
  limit: string
}

const NO_EVENTS: readonly AuditEvent[] = []
const NO_FILTER: AuditDraft = { actor: '', action: '', target: '', limit: '100' }

/** What a record says about the request itself. The row leaves it to the details. */
const ABOUT_THE_REQUEST = new Set(['ip', 'user_agent', 'request_id', 'outcome', 'facet', 'method'])

function said(value: unknown): string {
  if (value === null || value === undefined) return ''
  return typeof value === 'string' ? value : JSON.stringify(value)
}

/** The first things that the record says about the event, and how many more there are. */
function preview(ev: AuditEvent, t: I18nContextValue['t']): string {
  const facts = Object.entries(ev.data ?? {}).filter(
    ([key, value]) =>
      !ABOUT_THE_REQUEST.has(key) &&
      !key.startsWith('_') &&
      // The login service's own ID of a person tells nobody who that is. The row names them.
      !(ev.action === 'auth.login' && key === 'subject') &&
      said(value) !== '',
  )
  if (facts.length === 0) return '—'
  const first = facts.slice(0, 3).map(([key, value]) => `${key}: ${said(value)}`)
  const more = facts.length - first.length
  return first.join(' · ') + (more > 0 ? ` · ${t('audit.preview.more', { count: more })}` : '')
}

interface AuditTargetPivot {
  href: string
  labelKey: Extract<MessageKey, 'audit.target.openTest' | 'audit.target.openIncident'>
}

function auditTargetPivot(ev: AuditEvent): AuditTargetPivot | null {
  const target = ev.target ?? ''
  if (
    target === '' ||
    target !== target.trim() ||
    target === '[erased-subject]' ||
    target === '[worm-redacted]'
  ) {
    return null
  }

  switch (ev.action) {
    case 'test.create':
    case 'test.update':
    case 'test.delete':
      return {
        href: `/targets?test_id=${encodeURIComponent(target)}#tests`,
        labelKey: 'audit.target.openTest',
      }
    case 'incident.resolve':
      return {
        href: `/incidents?incident=${encodeURIComponent(target)}`,
        labelKey: 'audit.target.openIncident',
      }
    default:
      return null
  }
}

function auditTarget(ev: AuditEvent, names: ReadonlyMap<string, string>, t: I18nContextValue['t']) {
  const pivot = auditTargetPivot(ev)
  if (!ev.target) return '—'
  const name = names.get(ev.target)
  return (
    <span className={styles.auditTarget}>
      {name ? <strong>{name}</strong> : null}
      <span className={name ? 'text-caption text-muted-foreground' : undefined}>{ev.target}</span>
      {pivot ? (
        <Link
          className={styles.auditTargetLink}
          to={pivot.href}
          aria-label={t(pivot.labelKey, { target: name ?? ev.target })}
        >
          {t('audit.target.open')}
        </Link>
      ) : null}
    </span>
  )
}

/** One record in full: everything it says, and the seal that ties it to the one before. */
function AuditRecord({ record, onClose }: { record: AuditEvent | null; onClose: () => void }) {
  const { t } = useI18n()
  if (!record) return null
  const facts = Object.entries(record.data ?? {})
  return (
    <DetailDrawer
      open
      onClose={onClose}
      title={record.action}
      subtitle={t('audit.record.number', { seq: record.seq })}
    >
      <dl className={styles.record}>
        <dt>{t('audit.column.when')}</dt>
        <dd>{record.created_at ? <DateTime value={record.created_at} /> : '—'}</dd>
        <dt>{t('audit.column.who')}</dt>
        <dd>{record.actor}</dd>
        <dt>{t('audit.column.target')}</dt>
        <dd>{record.target || '—'}</dd>
        {facts.map(([key, value]) => (
          <Fragment key={key}>
            <dt>
              <code>{key}</code>
            </dt>
            <dd>{said(value) || '—'}</dd>
          </Fragment>
        ))}
        <dt>{t('audit.record.seal')}</dt>
        <dd>
          <code>{record.hash}</code>
        </dd>
        {record.prev_hash ? (
          <>
            <dt>{t('audit.record.sealBefore')}</dt>
            <dd>
              <code>{record.prev_hash}</code>
            </dd>
          </>
        ) : null}
      </dl>
    </DetailDrawer>
  )
}

export function AuditPage() {
  const { permissions } = useAuth()
  const { t } = useI18n()
  const { push } = useToast()
  const [draft, setDraft] = useState<AuditDraft>(NO_FILTER)
  const [submitted, setSubmitted] = useState<AuditDraft>(NO_FILTER)
  const [reads, setReads] = useState(false)
  const [before, setBefore] = useState<number | undefined>(undefined)
  const [record, setRecord] = useState<AuditEvent | null>(null)
  const limit = Number(submitted.limit) || 100
  const filters = useMemo(
    () => ({
      actor: submitted.actor,
      action: submitted.action,
      target: submitted.target,
      limit,
      reads,
      before,
    }),
    [submitted, limit, reads, before],
  )
  const page = useAuditEvents(filters)
  const names = useAuditNames(page.data?.items ?? NO_EVENTS)
  const verify = useVerifyAudit()
  const readOnlyAuditor =
    permissions.length === 0 || (permissions.includes('audit.read') && permissions.length === 1)

  const submit = (e: FormEvent) => {
    e.preventDefault()
    setBefore(undefined)
    setSubmitted(draft)
  }

  const runVerify = () => {
    verify.mutate(undefined, {
      onSuccess: (res) =>
        push({
          tone: res.ok ? 'success' : 'danger',
          title: t(res.ok ? 'audit.verify.ok' : 'audit.verify.broken'),
          message: res.detail ?? t('audit.verify.okDetail'),
        }),
      onError: (err) =>
        push({ tone: 'danger', title: t('audit.verify.failed'), message: err.message }),
    })
  }

  const columns: Column<AuditEvent>[] = [
    {
      key: 'created',
      header: t('audit.column.when'),
      render: (ev) => (ev.created_at ? <DateTime value={ev.created_at} /> : '—'),
    },
    {
      key: 'actor',
      header: t('audit.column.who'),
      render: (ev) => <span className={styles.wrap}>{ev.actor}</span>,
    },
    {
      key: 'action',
      header: t('audit.column.action'),
      render: (ev) => (
        <span className={styles.wrap}>
          <code>{ev.action}</code>{' '}
          {ev.data?.outcome === 'failure' ? (
            <Badge tone="danger">{t('audit.outcome.failed')}</Badge>
          ) : null}
        </span>
      ),
    },
    { key: 'target', header: t('audit.column.target'), render: (ev) => auditTarget(ev, names, t) },
    {
      key: 'data',
      header: t('audit.column.details'),
      render: (ev) => <span className={styles.preview}>{preview(ev, t)}</span>,
    },
    {
      key: 'open',
      header: <span className="sr-only">{t('audit.column.actions')}</span>,
      align: 'end',
      render: (ev) => (
        <Button
          size="sm"
          variant="ghost"
          aria-label={t('audit.record.open', { seq: ev.seq })}
          onClick={() => setRecord(ev)}
        >
          {t('audit.column.details')}
        </Button>
      ),
    },
  ]

  const events = page.data?.items ?? []
  const next = page.data?.next ?? 0

  return (
    <Page title={t('audit.title')} subtitle={t('audit.subtitle')}>
      <div className={styles.stack}>
        <div className={styles.toolbar}>
          <Badge tone={readOnlyAuditor ? 'info' : 'neutral'}>
            {t(readOnlyAuditor ? 'audit.badge.auditor' : 'audit.badge.readOnly')}
          </Badge>
          {verify.data ? (
            <Badge tone={verify.data.ok ? 'success' : 'danger'}>
              {t(verify.data.ok ? 'audit.verify.ok' : 'audit.verify.broken')}
            </Badge>
          ) : null}
          <span className={styles.spacer} />
          <Button variant="secondary" onClick={runVerify} disabled={verify.isPending}>
            <Icon name="check" />{' '}
            {t(verify.isPending ? 'audit.verify.running' : 'audit.verify.action')}
          </Button>
          <a className={styles.linkButton} href={auditExportHref(filters)} download>
            {t('audit.export')}
          </a>
        </div>

        {verify.data && !verify.data.ok ? (
          <Card>
            <CardBody>
              <ErrorState description={verify.data.detail ?? t('audit.verify.broken')} />
            </CardBody>
          </Card>
        ) : null}

        <Card>
          <CardHeader title={t('audit.events.title')} description={t('audit.events.description')} />
          <CardBody>
            <form className={styles.filters} onSubmit={submit}>
              <Field
                label={t('audit.column.who')}
                value={draft.actor}
                onChange={(e) => setDraft((d) => ({ ...d, actor: e.target.value }))}
                placeholder="alice@example.com"
              />
              <Field
                label={t('audit.column.action')}
                value={draft.action}
                onChange={(e) => setDraft((d) => ({ ...d, action: e.target.value }))}
                placeholder="test.delete"
              />
              <Field
                label={t('audit.column.target')}
                value={draft.target}
                onChange={(e) => setDraft((d) => ({ ...d, target: e.target.value }))}
                placeholder={t('audit.filter.targetHint')}
              />
              <Select
                label={t('audit.filter.rows')}
                value={draft.limit}
                onChange={(e) => setDraft((d) => ({ ...d, limit: e.target.value }))}
                options={['50', '100', '250', '500'].map((n) => ({ value: n, label: n }))}
              />
              <div className={styles.filterActions}>
                <Button type="submit" variant="primary">
                  <Icon name="search" /> {t('audit.filter.apply')}
                </Button>
                <Button
                  variant="ghost"
                  onClick={() => {
                    setDraft(NO_FILTER)
                    setSubmitted(NO_FILTER)
                    setBefore(undefined)
                  }}
                >
                  {t('audit.filter.clear')}
                </Button>
              </div>
            </form>
            <label className={styles.reads}>
              <input
                type="checkbox"
                checked={reads}
                onChange={(e) => {
                  setReads(e.target.checked)
                  setBefore(undefined)
                }}
              />
              {t('audit.filter.reads')}
            </label>
            {page.isLoading ? (
              <LoadingState label={t('audit.loading')} />
            ) : page.isError ? (
              <ErrorState description={page.error.message} />
            ) : (
              <>
                <Table
                  caption={t('audit.table')}
                  columns={columns}
                  rows={events}
                  rowKey={(ev) => String(ev.seq)}
                  empty={
                    <EmptyState
                      title={t('audit.empty.title')}
                      description={t('audit.empty.text')}
                    />
                  }
                />
                <div className={styles.pager}>
                  <Button variant="ghost" disabled={!before} onClick={() => setBefore(undefined)}>
                    {t('audit.page.newest')}
                  </Button>
                  <Button
                    variant="secondary"
                    disabled={next <= 1 || events.length < limit}
                    onClick={() => setBefore(next)}
                  >
                    {t('audit.page.older')}
                  </Button>
                </div>
              </>
            )}
          </CardBody>
        </Card>
      </div>
      <AuditRecord record={record} onClose={() => setRecord(null)} />
    </Page>
  )
}
