// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import styles from './slos.module.css'
import { Page } from './RoutePage'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  LoadingState,
  Modal,
  Table,
  type Column,
} from '../components'
import { MIN_EVENTS, pct, useDeleteSLO, useSLOs, type SLOStatus } from '../api/slos'
import { useAuth } from '../auth/useAuth'
import { useI18n } from '../i18n/useI18n'
import { formatInteger, formatMultiplier } from '../i18n/number'
import { CodeExportPanel } from './CodeExportPanel'
import { sloAsCode } from './codeExport'
import { DateTime } from '../time/DateTime'
import { SLOEditor } from './SLOEditor'

/** CounterIndicator marks an SLO read from the tenant's own counters (FX-48,
 *  F42). The column stays narrow: the full selectors are in the hover text and
 *  in View as YAML. */
function CounterIndicator({ status }: { status: SLOStatus }) {
  const indicator = status.indicator
  if (indicator?.kind !== 'metric') return null
  const part = indicator.bad ? `Failed: ${indicator.bad}` : `Successful: ${indicator.good ?? ''}`
  return (
    <div className={styles.indicator} title={`${part} · All: ${indicator.total ?? ''}`}>
      From your counters
    </div>
  )
}

function sloEvidenceHref(name: string) {
  const params = new URLSearchParams({ template: 'slo-budget-burn' })
  params.append('filter', `slo:${name}`)
  return `/explore?${params.toString()}`
}

/** SLOsPage (S45): the exec-grade reliability view — attainment vs objective,
 * error budgets, and multi-window burn rates per service/team. Definitions
 * are OpenSLO YAML (import/export via the API). */
export function SLOsPage() {
  const { locale, t } = useI18n()
  const navigate = useNavigate()
  const { data, isPending, isError } = useSLOs()
  const { permissions } = useAuth()
  const canWrite = permissions.includes('alert.write')
  const [codeExport, setCodeExport] = useState<{ title: string; code: string } | null>(null)
  // FX-48: undefined = closed, null = a new SLO, a name = that tenant SLO.
  const [editing, setEditing] = useState<string | null | undefined>(undefined)
  const [deleting, setDeleting] = useState<string | null>(null)
  const remove = useDeleteSLO()

  const columns: Column<SLOStatus>[] = [
    {
      key: 'name',
      header: t('slo.column.slo'),
      render: (s) => (
        <div className={styles.goal}>
          <strong>{s.display_name || s.name}</strong>
          <div className={styles.meta}>
            {s.service}
            {s.team ? ` · ${s.team}` : ''} · {s.window}
          </div>
          {s.description ? <div className={styles.meta}>{s.description}</div> : null}
          <CounterIndicator status={s} />
        </div>
      ),
    },
    {
      key: 'objective',
      header: t('slo.column.objective'),
      render: (s) => pct(s.objective, locale),
    },
    {
      key: 'attainment',
      header: t('slo.column.attainment'),
      render: (s) =>
        s.cold_start ? (
          <Badge tone="neutral">
            {t('slo.coldStart', {
              count: formatInteger(s.total_events, locale),
              needed: MIN_EVENTS,
            })}
          </Badge>
        ) : (
          pct(s.attainment, locale)
        ),
    },
    {
      key: 'budget',
      header: t('slo.column.errorBudget'),
      render: (s) => {
        if (s.cold_start) return '—'
        const remaining = Math.max(0, Math.min(1, s.error_budget_remaining))
        const remainingText = pct(remaining, locale)
        const cls = remaining <= 0 ? styles.budgetGone : remaining < 0.25 ? styles.budgetLow : ''
        return (
          <div className={`${styles.budgetCell} ${cls}`}>
            {t('slo.budget.left', { value: remainingText })}
            <div
              className={styles.budgetBar}
              role="img"
              aria-label={t('slo.budget.aria', { value: remainingText })}
            >
              <div className={styles.budgetFill} style={{ width: `${remaining * 100}%` }} />
            </div>
          </div>
        )
      },
    },
    {
      key: 'burn',
      header: t('slo.column.burnRates'),
      render: (s) => (
        <div className={styles.burns}>
          {s.burn_rates.map((b) => (
            <Badge key={b.window} tone={b.firing ? 'danger' : 'neutral'}>
              {b.window} {formatMultiplier(b.burn, locale)}
            </Badge>
          ))}
        </div>
      ),
    },
    {
      key: 'events',
      header: t('slo.column.events'),
      render: (s) => formatInteger(s.total_events, locale),
    },
    {
      key: 'actions',
      header: <span className="sr-only">Actions</span>,
      align: 'end',
      render: (s) => (
        <div className={styles.actions}>
          <Button variant="ghost" size="sm" onClick={() => void navigate(sloEvidenceHref(s.name))}>
            Inspect evidence
          </Button>
          <Button
            variant="ghost"
            size="sm"
            onClick={() =>
              setCodeExport({ title: `Export as code: ${s.name}`, code: sloAsCode(s) })
            }
          >
            View as YAML
          </Button>
          {canWrite && s.source === 'tenant' ? (
            <>
              <Button variant="ghost" size="sm" onClick={() => setEditing(s.name)}>
                Edit
              </Button>
              <Button variant="ghost" size="sm" onClick={() => setDeleting(s.name)}>
                Delete
              </Button>
            </>
          ) : null}
        </div>
      ),
    },
  ]

  return (
    <Page title={t('slo.page.title')} subtitle={t('slo.page.subtitle')}>
      <Card>
        <CardHeader
          title={t('slo.card.title')}
          description={t('slo.card.description')}
          actions={
            canWrite && data?.slo_running ? (
              <Button onClick={() => setEditing(null)}>New SLO</Button>
            ) : null
          }
        />
        <CardBody>
          {isPending ? (
            <LoadingState label={t('slo.loading')} />
          ) : isError ? (
            <ErrorState description={t('slo.error')} />
          ) : !data?.slo_running ? (
            <EmptyState
              icon="slo"
              title={t('slo.unwired.title')}
              description={t('slo.unwired.description')}
              action={
                <Button variant="secondary" onClick={() => void navigate('/docs/api?filter=slos')}>
                  {t('slo.setup.action')}
                </Button>
              }
            />
          ) : (
            <>
              {data.data_since ? (
                <div className={styles.window} role="note" aria-label="SLO evaluation window">
                  <strong>{t('slo.since.title')}</strong> <DateTime value={data.data_since} />.{' '}
                  {t('slo.since.body')}
                </div>
              ) : null}
              <Table
                caption={t('slo.table.caption')}
                columns={columns}
                rows={data.items}
                rowKey={(s) => s.name}
                empty={
                  <EmptyState
                    icon="slo"
                    title={t('slo.empty.title')}
                    description={t('slo.empty.description')}
                    action={
                      <Button
                        variant="secondary"
                        onClick={() => void navigate('/docs/api?filter=slos')}
                      >
                        {t('slo.setup.action')}
                      </Button>
                    }
                  />
                }
              />
            </>
          )}
        </CardBody>
      </Card>
      {editing !== undefined ? (
        <SLOEditor editing={editing} onClose={() => setEditing(undefined)} />
      ) : null}
      <ConfirmDialog
        open={deleting !== null}
        title={`Delete SLO ${deleting ?? ''}`}
        confirmLabel="Delete SLO"
        busyLabel="Deleting…"
        confirmVariant="danger"
        pending={remove.isPending}
        onConfirm={() =>
          deleting && remove.mutate(deleting, { onSuccess: () => setDeleting(null) })
        }
        onClose={() => {
          remove.reset()
          setDeleting(null)
        }}
      >
        The engine stops evaluating it and drops its attainment and error budget. Its burn-rate
        alerts stop. The audit log keeps the change.
        {remove.isError ? (
          <ErrorState
            title="The SLO was not deleted"
            description={remove.error instanceof Error ? remove.error.message : 'Try again.'}
          />
        ) : null}
      </ConfirmDialog>
      {codeExport ? (
        <Modal open onClose={() => setCodeExport(null)} title={codeExport.title}>
          <CodeExportPanel title="OpenSLO YAML" code={codeExport.code} />
        </Modal>
      ) : null}
    </Page>
  )
}
