// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState } from 'react'
import {
  Button,
  Card,
  CardBody,
  CardHeader,
  ErrorState,
  Field,
  Modal,
  Select,
  Table,
  useToast,
  type Column,
} from '../components'
import {
  useDetectionMutes,
  useMuteDetections,
  useUnmuteDetections,
  type DetectionMute,
} from '../api/detectionMutes'
import type { Detection } from '../api/threat'
import { useAuth } from '../auth/useAuth'
import { DateTime } from '../time/DateTime'
import styles from './security.module.css'

type Scope = 'kind-on-target' | 'target' | 'kind'

const day = 24 * 60 * 60 * 1000
const lengths = [
  { value: '1', label: '1 day' },
  { value: '7', label: '7 days' },
  { value: '30', label: '30 days' },
  { value: '', label: 'Until someone ends it' },
]

function what({ kind, target }: { kind?: string; target?: string }): string {
  if (kind && target) return `${kind} on ${target}`
  return target ? `Everything about ${target}` : `Every ${kind ?? 'detection'}`
}

/** MuteDetectionDialog mutes what one detection is about. */
export function MuteDetectionDialog({
  detection,
  onClose,
}: {
  detection: Detection
  onClose: () => void
}) {
  const mute = useMuteDetections()
  const { push } = useToast()
  const [scope, setScope] = useState<Scope>('kind-on-target')
  const [days, setDays] = useState('7')
  const [reason, setReason] = useState('')
  const choices: Record<Scope, { kind?: string; target?: string }> = {
    'kind-on-target': { kind: detection.kind, target: detection.entity },
    target: { target: detection.entity },
    kind: { kind: detection.kind },
  }
  const confirm = () =>
    mute.mutate(
      {
        ...choices[scope],
        reason: reason.trim(),
        expires_at: days ? new Date(Date.now() + Number(days) * day).toISOString() : undefined,
      },
      {
        onSuccess: (saved) => {
          push({ tone: 'success', title: `Muted: ${what(saved)}` })
          onClose()
        },
        onError: (error) =>
          push({ tone: 'danger', title: 'Could not mute', message: String(error) }),
      },
    )
  return (
    <Modal
      open
      onClose={onClose}
      title="Mute detection"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" disabled={mute.isPending || !reason.trim()} onClick={confirm}>
            Mute
          </Button>
        </>
      }
    >
      <p>
        A muted detection raises no incident and is not sent to your SIEM. Incidents that are
        already open stay open.
      </p>
      <Select
        label="What to mute"
        value={scope}
        onChange={(event) => setScope(event.target.value as Scope)}
        options={(Object.keys(choices) as Scope[]).map((value) => ({
          value,
          label: what(choices[value]),
        }))}
      />
      <Select
        label="For how long"
        value={days}
        onChange={(event) => setDays(event.target.value)}
        options={lengths}
      />
      <Field
        label="Reason"
        required
        maxLength={300}
        value={reason}
        onChange={(event) => setReason(event.target.value)}
        placeholder="our own backup server"
        hint="Needed: it tells the next person why this is quiet."
      />
    </Modal>
  )
}

/** DetectionMutesCard lists what is muted, so that quiet is never a mystery. */
export function DetectionMutesCard() {
  const mutes = useDetectionMutes()
  const unmute = useUnmuteDetections()
  const { push } = useToast()
  const canWrite = useAuth().permissions.includes('alert.write')
  const items = mutes.data?.items ?? []
  if (!mutes.isError && items.length === 0) return null
  const columns: Column<DetectionMute>[] = [
    { key: 'what', header: 'Muted', render: (m) => what(m) },
    { key: 'reason', header: 'Reason', render: (m) => m.reason },
    {
      key: 'until',
      header: 'Until',
      render: (m) => (m.expires_at ? <DateTime value={m.expires_at} /> : 'someone ends it'),
    },
    {
      key: 'actions',
      header: <span className="sr-only">Actions</span>,
      align: 'end',
      render: (m) =>
        canWrite ? (
          <span className={styles.actionsRow}>
            <Button
              size="sm"
              variant="secondary"
              aria-label={`End mute: ${what(m)}`}
              disabled={unmute.isPending}
              onClick={() =>
                unmute.mutate(m.id, {
                  onSuccess: () => push({ tone: 'success', title: `No longer muted: ${what(m)}` }),
                  onError: (error) =>
                    push({
                      tone: 'danger',
                      title: 'Could not end the mute',
                      message: String(error),
                    }),
                })
              }
            >
              End mute
            </Button>
          </span>
        ) : null,
    },
  ]
  return (
    <Card>
      <CardHeader title={`Muted detections (${items.length})`} />
      <CardBody>
        {mutes.isError ? (
          <ErrorState description="Could not load the muted detections." />
        ) : (
          <Table caption="Muted detections" columns={columns} rows={items} rowKey={(m) => m.id} />
        )}
      </CardBody>
    </Card>
  )
}
