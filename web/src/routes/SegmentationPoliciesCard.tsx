// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent } from 'react'
import styles from './compliance.module.css'
import {
  Button,
  Card,
  CardBody,
  CardHeader,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Field,
  LoadingState,
  Modal,
  Select,
  Table,
  type Column,
} from '../components'
import {
  useDeleteSegmentationPolicy,
  useSaveSegmentationPolicy,
  useSegmentationPolicies,
  type SegmentationPolicyRecord,
} from '../api/compliance'
import { useAuth } from '../auth/useAuth'
import { DateTime } from '../time/DateTime'
import {
  draftOf,
  newDraft,
  policyOf,
  withoutZone,
  type PolicyDraft,
  type RuleDraft,
} from './segmentationDraft'

function errorText(error: unknown, fallback: string): string {
  return error instanceof Error ? error.message : fallback
}

/** SegmentationPoliciesCard lets a tenant declare which parts of its network must
 *  not talk to each other. probectl checks; it never blocks. */
export function SegmentationPoliciesCard({
  creating,
  onCreate,
  onDone,
}: {
  creating: boolean
  onCreate: () => void
  onDone: () => void
}) {
  const canWrite = useAuth().permissions.includes('alert.write')
  const policies = useSegmentationPolicies()
  const remove = useDeleteSegmentationPolicy()
  const [editing, setEditing] = useState<SegmentationPolicyRecord | null>(null)
  const [deleting, setDeleting] = useState<string | null>(null)
  const columns: Column<SegmentationPolicyRecord>[] = [
    { key: 'name', header: 'Policy', render: (row) => <strong>{row.name}</strong> },
    {
      key: 'zones',
      header: 'Zones',
      render: (row) => row.policy.zones.map((zone) => zone.name).join(', '),
    },
    { key: 'rules', header: 'Rules', numeric: true, render: (row) => row.policy.rules.length },
    { key: 'updated', header: 'Changed', render: (row) => <DateTime value={row.updated_at} /> },
    ...(canWrite
      ? [
          {
            key: 'actions',
            header: 'Actions',
            render: (row: SegmentationPolicyRecord) => (
              <span className={styles.actions}>
                <Button
                  size="sm"
                  variant="ghost"
                  aria-label={`Edit ${row.name}`}
                  onClick={() => setEditing(row)}
                >
                  Edit
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  aria-label={`Delete ${row.name}`}
                  onClick={() => setDeleting(row.name)}
                >
                  Delete
                </Button>
              </span>
            ),
          },
        ]
      : []),
  ]
  return (
    <Card>
      <CardHeader
        title="Your segmentation policies"
        description="Name the parts of your network by address range and say which must not talk to each other. Each policy judges only this tenant's traffic."
        actions={
          canWrite ? (
            <Button variant="primary" onClick={onCreate}>
              Declare a policy
            </Button>
          ) : undefined
        }
      />
      <CardBody>
        {policies.isPending ? (
          <LoadingState label="Loading policies" />
        ) : policies.isError ? (
          <ErrorState description="The policies could not be read." />
        ) : (
          <Table
            caption="Segmentation policies"
            columns={columns}
            rows={policies.data.items}
            rowKey={(row) => row.name}
            empty={
              <EmptyState
                icon="compliance"
                title="No policy of your own yet"
                description={
                  canWrite
                    ? 'Declare one to see at once whether traffic crosses a line it should not.'
                    : 'Declaring one needs the alert.write permission.'
                }
              />
            }
          />
        )}
      </CardBody>
      {creating || editing ? (
        <PolicyEditor
          key={editing?.name ?? ''}
          editing={editing}
          onClose={() => {
            setEditing(null)
            onDone()
          }}
        />
      ) : null}
      <ConfirmDialog
        open={deleting !== null}
        title={`Delete policy ${deleting ?? ''}`}
        confirmLabel="Delete policy"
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
        Its verdicts go with it, and its traffic is no longer checked. Incidents it raised stay.
        {remove.isError ? (
          <ErrorState description={errorText(remove.error, 'The policy was not deleted.')} />
        ) : null}
      </ConfirmDialog>
    </Card>
  )
}

function PolicyEditor({
  editing,
  onClose,
}: {
  editing: SegmentationPolicyRecord | null
  onClose: () => void
}) {
  const save = useSaveSegmentationPolicy()
  const [draft, setDraft] = useState<PolicyDraft>(() =>
    editing ? draftOf(editing.policy) : newDraft(),
  )
  const [problem, setProblem] = useState('')
  const setZone = (index: number, patch: Partial<PolicyDraft['zones'][number]>) =>
    setDraft((current) => ({
      ...current,
      zones: current.zones.map((zone, at) => (at === index ? { ...zone, ...patch } : zone)),
    }))
  const setRule = (index: number, patch: Partial<RuleDraft>) =>
    setDraft((current) => ({
      ...current,
      rules: current.rules.map((rule, at) => (at === index ? { ...rule, ...patch } : rule)),
    }))
  function submit(event: FormEvent) {
    event.preventDefault()
    if (save.isPending) return
    const result = policyOf(draft)
    if ('problem' in result) {
      setProblem(result.problem)
      return
    }
    setProblem('')
    save.mutate(
      { policy: result.policy, revision: editing?.revision },
      { onSuccess: () => onClose() },
    )
  }
  const zoneOptions = (chosen: number) => [
    ...(chosen < 0 ? [{ value: '-1', label: 'Choose a zone' }] : []),
    ...draft.zones.map((zone, at) => ({
      value: String(at),
      label: zone.name.trim() || `Zone ${at + 1}`,
    })),
  ]
  return (
    <Modal
      open
      onClose={onClose}
      title={editing ? `Edit policy ${editing.name}` : 'Declare a segmentation policy'}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            type="submit"
            form="segmentation-policy"
            disabled={save.isPending}
          >
            {save.isPending ? 'Saving…' : 'Save policy'}
          </Button>
        </>
      }
    >
      <form id="segmentation-policy" className={styles.editor} onSubmit={submit}>
        <Field
          label="Policy name"
          hint="For example payment-systems. Spaces become dashes."
          value={draft.name}
          disabled={editing !== null}
          onChange={(event) =>
            setDraft({ ...draft, name: event.target.value.toLowerCase().replace(/[\s_]+/g, '-') })
          }
        />
        <fieldset className={styles.group}>
          <legend>Zones</legend>
          {draft.zones.map((zone, index) => (
            <div key={index} className={styles.zoneRow}>
              <Field
                label={`Zone ${index + 1}`}
                placeholder={index === 0 ? 'office' : 'vault'}
                value={zone.name}
                onChange={(event) => setZone(index, { name: event.target.value })}
              />
              <Field
                label={`Address ranges of zone ${index + 1}`}
                placeholder={index === 0 ? '10.20.0.0/16' : '10.10.0.0/16, 10.11.0.0/16'}
                value={zone.cidrs}
                onChange={(event) => setZone(index, { cidrs: event.target.value })}
              />
              {draft.zones.length > 2 ? (
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => setDraft(withoutZone(draft, index))}
                >
                  Remove zone {index + 1}
                </Button>
              ) : null}
            </div>
          ))}
          <div>
            <Button
              size="sm"
              variant="secondary"
              onClick={() =>
                setDraft({ ...draft, zones: [...draft.zones, { name: '', cidrs: '' }] })
              }
            >
              Add zone
            </Button>
          </div>
        </fieldset>
        <fieldset className={styles.group}>
          <legend>Forbidden traffic</legend>
          {draft.rules.map((rule, index) => (
            <div key={index} className={styles.ruleRow}>
              <Select
                label={`From (rule ${index + 1})`}
                value={String(rule.from)}
                options={zoneOptions(rule.from)}
                onChange={(event) => setRule(index, { from: Number(event.target.value) })}
              />
              <Select
                label={`To (rule ${index + 1})`}
                value={String(rule.to)}
                options={zoneOptions(rule.to)}
                onChange={(event) => setRule(index, { to: Number(event.target.value) })}
              />
              <Field
                label={`Ports (rule ${index + 1})`}
                hint="Such as 443, 5432. Empty means every port."
                value={rule.ports}
                onChange={(event) => setRule(index, { ports: event.target.value })}
              />
              <Field
                label={`Reason (rule ${index + 1}, optional)`}
                value={rule.description}
                onChange={(event) => setRule(index, { description: event.target.value })}
              />
              <label className={styles.both}>
                <input
                  type="checkbox"
                  checked={rule.bidirectional}
                  onChange={(event) => setRule(index, { bidirectional: event.target.checked })}
                />{' '}
                Both directions (rule {index + 1})
              </label>
              {draft.rules.length > 1 ? (
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() =>
                    setDraft({ ...draft, rules: draft.rules.filter((_, at) => at !== index) })
                  }
                >
                  Remove rule {index + 1}
                </Button>
              ) : null}
            </div>
          ))}
          <div>
            <Button
              size="sm"
              variant="secondary"
              onClick={() =>
                setDraft({
                  ...draft,
                  rules: [...draft.rules, { ...newDraft().rules[0] }],
                })
              }
            >
              Add rule
            </Button>
          </div>
        </fieldset>
        <p className={styles.meta}>
          Live traffic is checked at once, and up to 30 days of stored flows within a minute. A
          violation raises a signal; probectl never blocks traffic.
        </p>
        {problem || save.isError ? (
          <ErrorState description={problem || errorText(save.error, 'The policy was not saved.')} />
        ) : null}
      </form>
    </Modal>
  )
}
