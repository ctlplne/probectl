// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent } from 'react'
import styles from './EgressAllowlistCard.module.css'
import {
  Button,
  Card,
  CardBody,
  CardHeader,
  ConfirmDialog,
  EmptyState,
  Field,
  LoadingState,
  Table,
  type Column,
} from '../../components'
import { useAuth } from '../../auth/useAuth'
import { DateTime } from '../../time/DateTime'
import {
  useAddEgressAllowEntry,
  useEgressAllowlist,
  useRemoveEgressAllowEntry,
  type EgressAllowEntry,
} from '../../api/egress'
import { AdminQueryError } from './AdminQueryError'

/**
 * Internal destinations (blind test F5): alert webhooks and Slack, Teams,
 * PagerDuty and Opsgenie endpoints are refused when they point at a private
 * address, because the URL is tenant-supplied (SSRF guard, G7-12). A tenant
 * admin can approve an exact internal hostname or a narrow private range here.
 * HTTPS stays mandatory; loopback, link-local and cloud-metadata addresses are
 * refused whatever this list holds, and each change is audited.
 */
export function EgressAllowlistCard() {
  const { permissions } = useAuth()
  const canRead = permissions.includes('alert.read')
  const canWrite = permissions.includes('test.allow_private')
  const list = useEgressAllowlist(canRead)
  const add = useAddEgressAllowEntry()
  const remove = useRemoveEgressAllowEntry()
  const [entry, setEntry] = useState('')
  const [note, setNote] = useState('')
  const [pending, setPending] = useState<EgressAllowEntry>()
  if (!canRead) return null

  const submit = (event: FormEvent) => {
    event.preventDefault()
    add.mutate(
      { entry: entry.trim(), note: note.trim() || undefined },
      {
        onSuccess: () => {
          setEntry('')
          setNote('')
        },
      },
    )
  }

  const columns: Column<EgressAllowEntry>[] = [
    { key: 'entry', header: 'Destination', render: (e) => <code>{e.entry}</code> },
    { key: 'note', header: 'Note', render: (e) => e.note || '—' },
    { key: 'created', header: 'Approved', render: (e) => <DateTime value={e.created_at} /> },
  ]
  if (canWrite) {
    columns.push({
      key: 'actions',
      header: <span className="sr-only">Actions</span>,
      align: 'end',
      render: (e) => (
        <Button
          size="sm"
          variant="ghost"
          aria-label={`Remove ${e.entry}`}
          onClick={() => setPending(e)}
        >
          Remove
        </Button>
      ),
    })
  }

  return (
    <Card>
      <CardHeader
        title="Internal destinations"
        description="Approve an internal receiver for alert webhooks and Slack, Teams, PagerDuty or Opsgenie endpoints. Use an exact hostname or a private range no wider than /16. HTTPS is required, and loopback, link-local and cloud-metadata addresses are never allowed."
      />
      <CardBody>
        <div className={styles.stack}>
          {list.isLoading ? (
            <LoadingState label="Loading internal destinations…" />
          ) : list.isError ? (
            <AdminQueryError
              error={list.error}
              description="Internal destinations could not be loaded."
            />
          ) : (list.data ?? []).length === 0 ? (
            <EmptyState
              title="No internal destinations approved"
              description="Alert deliveries reach public HTTPS endpoints only."
            />
          ) : (
            <Table
              caption="Approved internal destinations"
              columns={columns}
              rows={list.data ?? []}
              rowKey={(e) => e.id}
            />
          )}
          {canWrite ? (
            <form
              onSubmit={submit}
              className={styles.stack}
              aria-label="Approve an internal destination"
            >
              <div className={styles.formGrid}>
                <Field
                  label="Hostname, address or range"
                  placeholder="alerts.corp.example or 10.20.30.0/24"
                  required
                  value={entry}
                  onChange={(e) => {
                    add.reset()
                    setEntry(e.target.value)
                  }}
                  error={add.isError ? add.error.message : undefined}
                />
                <Field
                  label="Note (optional)"
                  maxLength={200}
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                />
              </div>
              <div>
                <Button type="submit" disabled={add.isPending || entry.trim() === ''}>
                  {add.isPending ? 'Approving…' : 'Approve destination'}
                </Button>
              </div>
            </form>
          ) : null}
        </div>
      </CardBody>
      <ConfirmDialog
        open={pending !== undefined}
        title="Remove internal destination"
        confirmLabel="Remove"
        confirmVariant="danger"
        pending={remove.isPending}
        onClose={() => {
          remove.reset()
          setPending(undefined)
        }}
        onConfirm={() =>
          pending && remove.mutate(pending.id, { onSuccess: () => setPending(undefined) })
        }
      >
        Alert deliveries to <code>{pending?.entry}</code> will be refused from the next attempt.
        {remove.isError ? (
          <p role="alert" className="text-destructive">
            {remove.error.message}
          </p>
        ) : null}
      </ConfirmDialog>
    </Card>
  )
}
