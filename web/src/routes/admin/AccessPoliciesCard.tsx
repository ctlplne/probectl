// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent } from 'react'
import styles from '../pages.module.css'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  Column,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Field,
  LoadingState,
  Select,
  StatusDot,
  Table,
} from '../../components'
import {
  useABACPolicies,
  useCreateABACPolicy,
  useDeleteABACPolicy,
  type ABACPolicy,
} from '../../api/identity'
import { useAuth } from '../../auth/useAuth'
import { useI18n } from '../../i18n/useI18n'

function parseAttrs(raw: string): Record<string, string> | undefined {
  const attrs: Record<string, string> = {}
  for (const part of raw.split(',')) {
    const trimmed = part.trim()
    if (!trimmed) continue
    const eq = trimmed.indexOf('=')
    if (eq <= 0) continue
    const key = trimmed.slice(0, eq).trim()
    const value = trimmed.slice(eq + 1).trim()
    if (key && value) attrs[key] = value
  }
  return Object.keys(attrs).length ? attrs : undefined
}

function formatAttrs(attrs?: Record<string, string>) {
  if (!attrs || Object.keys(attrs).length === 0) return 'any'
  return Object.entries(attrs)
    .map(([k, v]) => `${k}=${v}`)
    .join(', ')
}

/** Rules that take something away from a role, by attributes of the person or the thing. */
export function AccessPoliciesCard() {
  const { t } = useI18n()
  const { permissions } = useAuth()
  const canWrite = permissions.includes('directory.write')
  const policies = useABACPolicies()
  const createPolicy = useCreateABACPolicy()
  const deletePolicy = useDeleteABACPolicy()
  const [policyName, setPolicyName] = useState('')
  const [effect, setEffect] = useState<'allow' | 'deny'>('deny')
  // Examples stand in the fields as hints only: a rule that is filled in would be one click from in force.
  const [permission, setPermission] = useState('')
  const [subject, setSubject] = useState('')
  const [resource, setResource] = useState('')
  const [priority, setPriority] = useState('10')
  const [enabled, setEnabled] = useState(true)
  const [policyError, setPolicyError] = useState('')
  // Deleting cannot be undone: it asks first.
  const [deleting, setDeleting] = useState<ABACPolicy | null>(null)

  const policyColumns: Column<ABACPolicy>[] = [
    { key: 'name', header: 'Policy', wrap: true, render: (p) => <strong>{p.name || p.id}</strong> },
    {
      key: 'effect',
      header: 'Effect',
      render: (p) => <Badge tone={p.effect === 'deny' ? 'danger' : 'success'}>{p.effect}</Badge>,
    },
    {
      key: 'permission',
      header: 'Permission',
      wrap: true,
      render: (p) => <code>{p.permission}</code>,
    },
    {
      key: 'subject',
      header: 'Subject',
      wrap: true,
      render: (p) => <code>{formatAttrs(p.subject)}</code>,
    },
    {
      key: 'resource',
      header: 'Resource',
      wrap: true,
      render: (p) => <code>{formatAttrs(p.resource)}</code>,
    },
    {
      key: 'state',
      header: 'State',
      render: (p) =>
        p.enabled === false ? (
          <StatusDot tone="neutral" label="Disabled" />
        ) : (
          <StatusDot tone="success" label="Enabled" />
        ),
    },
    {
      key: 'action',
      header: 'Action',
      render: (p) =>
        p.id ? (
          <Button type="button" variant="ghost" disabled={!canWrite} onClick={() => setDeleting(p)}>
            Delete
          </Button>
        ) : (
          '—'
        ),
    },
  ]

  const submitPolicy = async (e: FormEvent) => {
    e.preventDefault()
    if (!canWrite) return
    setPolicyError('')
    try {
      await createPolicy.mutateAsync({
        name: policyName,
        effect,
        permission,
        subject: parseAttrs(subject),
        resource: parseAttrs(resource),
        priority: priority === '' ? 0 : Number(priority),
        enabled,
      })
      setPolicyName('')
      setPermission('')
      setSubject('')
      setResource('')
    } catch (err) {
      setPolicyError((err as Error).message)
    }
  }

  return (
    <Card>
      <CardHeader title={t('policies.title')} description={t('policies.description')} />
      <CardBody className="flex flex-col gap-4">
        <form
          className={styles.actions}
          onSubmit={(e) => {
            void submitPolicy(e)
          }}
        >
          <Field
            label="Policy name"
            value={policyName}
            onChange={(e) => setPolicyName(e.target.value)}
            placeholder={t('policies.nameHint')}
          />
          <Select
            label="Effect"
            value={effect}
            onChange={(e) => setEffect(e.target.value as 'allow' | 'deny')}
            options={[
              { value: 'deny', label: t('policies.deny') },
              { value: 'allow', label: t('policies.allow') },
            ]}
          />
          <Field
            label="Permission"
            value={permission}
            onChange={(e) => setPermission(e.target.value)}
            placeholder="test.write"
            required
          />
          <Field
            label="Subject attributes"
            value={subject}
            onChange={(e) => setSubject(e.target.value)}
            placeholder="department=contractor"
            hint={t('policies.everyone')}
          />
          <Field
            label="Resource attributes"
            value={resource}
            onChange={(e) => setResource(e.target.value)}
            placeholder="org=payments"
            hint={t('policies.everything')}
          />
          <Field
            label="Priority"
            inputMode="numeric"
            value={priority}
            onChange={(e) => setPriority(e.target.value)}
          />
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
            />
            Enabled
          </label>
          <Button
            type="submit"
            variant="primary"
            disabled={!canWrite || createPolicy.isPending || !permission.trim()}
          >
            Create ABAC policy
          </Button>
        </form>
        {policyError || deletePolicy.isError ? (
          <p role="alert" className={styles.editionsLede}>
            {policyError || deletePolicy.error?.message}
          </p>
        ) : null}

        {policies.isPending ? (
          <LoadingState label="Loading ABAC policies…" />
        ) : policies.isError ? (
          <ErrorState description="Could not load ABAC policies." />
        ) : (
          <Table
            caption="ABAC policies"
            columns={policyColumns}
            rows={policies.data ?? []}
            rowKey={(p) => p.id ?? `${p.permission}:${p.effect}:${p.name ?? ''}`}
            empty={
              <EmptyState icon="admin" title="No ABAC policies" description={t('policies.empty')} />
            }
          />
        )}
        <ConfirmDialog
          open={deleting !== null}
          title={deleting ? `Delete ABAC policy ${deleting.name || deleting.id}` : ''}
          confirmLabel="Delete policy"
          pending={deletePolicy.isPending}
          onClose={() => setDeleting(null)}
          onConfirm={() => {
            if (!deleting?.id || !canWrite) return
            deletePolicy.mutate(deleting.id)
            setDeleting(null)
          }}
        >
          {deleting ? (
            <>
              This deletes ABAC policy <strong>{deleting.name || deleting.id}</strong>. The role
              alone then decides what it was about. This cannot be undone.
            </>
          ) : null}
        </ConfirmDialog>
      </CardBody>
    </Card>
  )
}
