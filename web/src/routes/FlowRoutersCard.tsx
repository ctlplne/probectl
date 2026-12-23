// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useFlowSenders, useRemoveFlowSender } from '../api/flowSenders'
import { useFlowIngestQuality } from '../api/planes'
import { useAuth } from '../auth/useAuth'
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
  type BadgeTone,
} from '../components'
import { RowActionsMenu } from '../components/RowActionsMenu'
import { useI18n } from '../i18n/useI18n'
import { DateTime } from '../time/DateTime'
import { ConnectRouter, RouterForm } from './ConnectRouter'
import { routerRows, type RouterRow, type RouterState } from './flowRouters'

const TONE: Record<RouterState, BadgeTone> = {
  refused: 'danger',
  waiting: 'neutral',
  problem: 'warning',
  sending: 'success',
  quiet: 'warning',
}

/** Every router that sends flow or should: what it is called, and whether it arrives. */
export function FlowRoutersCard() {
  const { t } = useI18n()
  const { permissions } = useAuth()
  const canWrite = permissions.includes('agent.write')
  const senders = useFlowSenders()
  const quality = useFlowIngestQuality(100)
  const remove = useRemoveFlowSender()
  // Get started leads here with ?connect=router, which means the same as the button.
  const [params, setParams] = useSearchParams()
  const asked = params.get('connect') === 'router'
  const [clicked, setConnecting] = useState(false)
  const connecting = clicked || asked
  const close = () => {
    setConnecting(false)
    if (!asked) return
    const next = new URLSearchParams(params)
    next.delete('connect')
    setParams(next, { replace: true })
  }
  const [editing, setEditing] = useState<RouterRow>()
  const [removing, setRemoving] = useState<RouterRow>()
  const rows = routerRows(senders.data?.items ?? [], quality.data?.items ?? [])
  const connect = (
    <Button variant="primary" onClick={() => setConnecting(true)}>
      {t('router.connect')}
    </Button>
  )
  return (
    <Card>
      <CardHeader
        title={t('router.card.title')}
        description={t('router.card.description')}
        actions={rows.length > 0 ? connect : null}
      />
      <CardBody>
        {senders.isPending || quality.isPending ? (
          <LoadingState label={t('router.loading')} />
        ) : senders.isError || quality.isError ? (
          <ErrorState description={t('router.error')} />
        ) : (
          <Table
            caption={t('router.card.title')}
            rows={rows}
            rowKey={(row) => row.address}
            empty={
              <EmptyState
                icon="path"
                title={t('router.empty.title')}
                description={t('router.empty.body')}
                action={connect}
              />
            }
            columns={[
              {
                key: 'router',
                header: t('router.column.router'),
                render: (row) => (
                  <span className="whitespace-nowrap">
                    <strong>{row.name || row.address}</strong>
                    {row.name && row.name !== row.address ? (
                      <div className="text-caption text-muted-foreground" dir="ltr">
                        {row.address}
                      </div>
                    ) : null}
                  </span>
                ),
              },
              { key: 'site', header: t('router.site'), render: (row) => row.site || '—' },
              {
                key: 'state',
                header: t('router.column.state'),
                render: (row) => (
                  <Badge tone={TONE[row.state]}>{t(`router.state.${row.state}`)}</Badge>
                ),
              },
              {
                key: 'format',
                header: t('router.column.format'),
                render: (row) => row.formats.join(', ') || '—',
              },
              {
                key: 'last',
                header: t('router.column.last'),
                render: (row) => (row.lastRecordAt ? <DateTime value={row.lastRecordAt} /> : '—'),
              },
              {
                key: 'actions',
                header: t('router.column.actions'),
                render: (row) => {
                  if (!canWrite) return null
                  const name = row.name || row.address
                  if (!row.listed)
                    return (
                      <Button
                        size="sm"
                        variant={row.state === 'refused' ? 'primary' : 'secondary'}
                        aria-label={t(
                          row.state === 'refused' ? 'router.allowLabel' : 'router.nameItLabel',
                          { name },
                        )}
                        onClick={() => setEditing(row)}
                      >
                        {t(row.state === 'refused' ? 'router.allow' : 'router.nameIt')}
                      </Button>
                    )
                  return (
                    <RowActionsMenu
                      label={t('router.actionsLabel', { name })}
                      actions={[
                        { label: t('router.rename'), onSelect: () => setEditing(row) },
                        {
                          label: t('router.remove'),
                          tone: 'danger',
                          onSelect: () => setRemoving(row),
                        },
                      ]}
                    />
                  )
                },
              },
            ]}
          />
        )}
      </CardBody>
      <ConnectRouter open={connecting} onClose={close} />
      <Modal
        open={editing !== undefined}
        onClose={() => setEditing(undefined)}
        title={t(editing?.state === 'refused' ? 'router.allowTitle' : 'router.nameTitle')}
      >
        {editing ? (
          <RouterForm
            draft={editing}
            submitLabel={t(editing.state === 'refused' ? 'router.allow' : 'router.save')}
            onSaved={() => setEditing(undefined)}
          />
        ) : null}
      </Modal>
      <ConfirmDialog
        open={removing !== undefined}
        title={t('router.removeTitle')}
        confirmLabel={t('router.remove')}
        confirmVariant="danger"
        pending={remove.isPending}
        onConfirm={() =>
          removing && remove.mutate(removing.address, { onSuccess: () => setRemoving(undefined) })
        }
        onClose={() => setRemoving(undefined)}
      >
        <p>{t('router.removeBody', { name: removing?.name || (removing?.address ?? '') })}</p>
        {remove.isError ? (
          <p role="alert" className="text-caption text-destructive">
            {remove.error.message}
          </p>
        ) : null}
      </ConfirmDialog>
    </Card>
  )
}
