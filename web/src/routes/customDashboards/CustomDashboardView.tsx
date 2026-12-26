// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMemo, useRef, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import styles from './customDashboards.module.css'
import { Badge, Button, ConfirmDialog, ErrorState, LoadingState, useToast } from '../../components'
import { Page } from '../RoutePage'
import { useAuth } from '../../auth/useAuth'
import { useI18n } from '../../i18n/useI18n'
import { isApiStatus } from '../../api/client'
import { useCustomDashboard, useDeleteCustomDashboard } from '../../api/customDashboards'
import { downloadFile, safeFileName } from '../../viz/pathCsv'
import { utcTime } from '../../viz/pathSnapshotFile'
import { boardSnapshot } from './boardSnapshot'
import { ShowOnScreen } from '../../screen/ShowOnScreen'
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
  const tests = useAllTests(true, 30_000)
  const remove = useDeleteCustomDashboard()
  const [confirming, setConfirming] = useState(false)
  const [deleteError, setDeleteError] = useState('')
  const [showing, setShowing] = useState(false)
  const { push } = useToast()
  const panels = useRef<HTMLDivElement>(null)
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
  const saveSnapshot = () => {
    if (!panels.current) return
    const now = utcTime(new Date())
    downloadFile(
      safeFileName('html', d.name, now),
      'text/html;charset=utf-8',
      boardSnapshot(
        panels.current,
        d.name,
        t('customDashboards.snapshot.note', {
          time: now,
          window: t(WINDOW_LABEL_KEYS[d.layout.window]),
        }),
      ),
    )
    push({
      tone: 'success',
      title: t('customDashboards.snapshot.saved'),
      message: t('customDashboards.snapshot.look'),
    })
  }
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
          <Button size="sm" onClick={saveSnapshot}>
            {t('customDashboards.snapshot')}
          </Button>
          <Button
            size="sm"
            onClick={() => {
              // Only a click may ask the browser for this. Where it does not want to, the page is large enough.
              document.documentElement.requestFullscreen?.().catch(() => undefined)
              void navigate(`/dashboards/custom/${d.id}/full`)
            }}
          >
            {t('screen.full')}
          </Button>
          {permissions.includes('security.keys') ? (
            <Button size="sm" onClick={() => setShowing(true)}>
              {t('screen.show.title')}
            </Button>
          ) : null}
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
      <div ref={panels} className={styles.grid} data-custom-dashboard={d.id}>
        {d.layout.panels.map((panel) => (
          <CustomPanel
            key={panel.id}
            panel={panel}
            window={d.layout.window}
            testsByID={testsByID}
          />
        ))}
      </div>
      {showing ? <ShowOnScreen boardID={d.id} onClose={() => setShowing(false)} /> : null}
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
