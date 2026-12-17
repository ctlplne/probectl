// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMemo, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import styles from './customDashboards.module.css'
import { Badge, Button, ConfirmDialog, ErrorState, LoadingState } from '../../components'
import { Page } from '../RoutePage'
import { useAuth } from '../../auth/useAuth'
import { useI18n } from '../../i18n/useI18n'
import { isApiStatus } from '../../api/client'
import { useCustomDashboard, useDeleteCustomDashboard } from '../../api/customDashboards'
import { CustomPanel } from './panels'
import { useAllTests } from './useAllTests'
import { WINDOW_LABEL_KEYS } from './windows'

/** CustomDashboardView shows one user-built board (blind test G4); every
 * panel refreshes on its own every 30 seconds. */
export function CustomDashboardView() {
  const { id } = useParams()
  const navigate = useNavigate()
  const { t } = useI18n()
  const { user, permissions } = useAuth()
  const board = useCustomDashboard(id)
  const tests = useAllTests()
  const remove = useDeleteCustomDashboard()
  const [confirming, setConfirming] = useState(false)
  const [deleteError, setDeleteError] = useState('')
  const testsByID = useMemo(
    () => new Map((tests.data ?? []).map((test) => [test.id, test])),
    [tests.data],
  )

  if (board.isLoading) return <LoadingState />
  if (board.isError || !board.data) {
    return (
      <Page title={t('customDashboards.title')}>
        <ErrorState
          headingLevel={2}
          title={
            isApiStatus(board.error, 404)
              ? t('customDashboards.notFound')
              : t('customDashboards.loadError')
          }
          action={<Link to="/dashboards">{t('customDashboards.back')}</Link>}
        />
      </Page>
    )
  }
  const d = board.data
  const owned = d.owner_id === user.id || d.owner_id === user.email
  const canWrite = owned && permissions.includes('metrics.write')
  return (
    <Page
      title={d.name}
      subtitle={t('customDashboards.refreshNote', {
        window: t(WINDOW_LABEL_KEYS[d.layout.window]),
      })}
      actions={
        <div className={styles.toolbar}>
          <Badge tone={d.shared ? 'info' : 'neutral'}>
            {d.shared ? t('customDashboards.shared') : t('customDashboards.private')}
          </Badge>
          <Link to="/dashboards">{t('customDashboards.back')}</Link>
          {canWrite ? (
            <>
              <Button size="sm" onClick={() => void navigate(`/dashboards/custom/${d.id}/edit`)}>
                {t('customDashboards.edit')}
              </Button>
              <Button size="sm" variant="danger" onClick={() => setConfirming(true)}>
                {t('customDashboards.delete')}
              </Button>
            </>
          ) : null}
        </div>
      }
    >
      <div className={styles.grid} data-custom-dashboard={d.id}>
        {d.layout.panels.map((panel) => (
          <CustomPanel
            key={panel.id}
            panel={panel}
            window={d.layout.window}
            testsByID={testsByID}
          />
        ))}
      </div>
      <ConfirmDialog
        open={confirming}
        title={t('customDashboards.deleteTitle')}
        confirmLabel={t('customDashboards.delete')}
        busyLabel={t('customDashboards.deleting')}
        confirmVariant="danger"
        pending={remove.isPending}
        onConfirm={() =>
          remove.mutate(d.id, {
            onSuccess: () => void navigate('/dashboards'),
            onError: (err) =>
              setDeleteError(err instanceof Error ? err.message : t('customDashboards.loadError')),
          })
        }
        onClose={() => {
          setConfirming(false)
          setDeleteError('')
        }}
      >
        <p>{t('customDashboards.deleteBody', { name: d.name })}</p>
        {deleteError ? (
          <p className={styles.error} role="alert">
            {deleteError}
          </p>
        ) : null}
      </ConfirmDialog>
    </Page>
  )
}
