// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState } from 'react'
import { type ReportingItemKind, useDeleteReportingItem } from '../api/dashboardReporting'
import { Button, ConfirmDialog, useToast } from '../components'

const effect: Record<ReportingItemKind, string> = {
  dashboard:
    'Its schedules and generated reports are deleted too, including schedules other people made on it.',
  schedule:
    'Reports it already made stay in the inbox. One still waiting to be mailed is not sent.',
  report: 'Its file is deleted for everyone who can see this inbox.',
}

// DeleteReportingItem is the Delete button of a saved dashboard, a schedule or a
// report, with the one confirmation all three need.
export function DeleteReportingItem({
  kind,
  id,
  name,
  onDeleted,
}: {
  kind: ReportingItemKind
  id: string
  name: string
  onDeleted?: () => void
}) {
  const { push } = useToast()
  const remove = useDeleteReportingItem()
  const [open, setOpen] = useState(false)
  async function confirm() {
    try {
      await remove.mutateAsync({ kind, id })
      push({ tone: 'success', title: `Deleted ${name}` })
      onDeleted?.()
    } catch (error) {
      push({ tone: 'danger', title: `Could not delete ${name}`, message: String(error) })
    }
    setOpen(false)
  }
  return (
    <>
      <Button variant="ghost" aria-label={`Delete ${name}`} onClick={() => setOpen(true)}>
        Delete
      </Button>
      <ConfirmDialog
        open={open}
        title={`Delete ${kind}`}
        confirmLabel="Delete"
        busyLabel="Deleting…"
        pending={remove.isPending}
        onConfirm={() => void confirm()}
        onClose={() => setOpen(false)}
      >
        <p>
          Delete <strong>{name}</strong>? {effect[kind]} This cannot be undone.
        </p>
      </ConfirmDialog>
    </>
  )
}
