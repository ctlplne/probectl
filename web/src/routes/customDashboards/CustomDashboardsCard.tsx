// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { Link } from 'react-router-dom'
import styles from './customDashboards.module.css'
import { Badge, Card, CardBody, CardHeader, EmptyState, LoadingState } from '../../components'
import { useAuth } from '../../auth/useAuth'
import { useI18n } from '../../i18n/useI18n'
import { DateTime } from '../../time/DateTime'
import { useCustomDashboards } from '../../api/customDashboards'

/** CustomDashboardsCard lists the boards a user built or that were shared
 * with them, and starts a new one (blind test G4). */
export function CustomDashboardsCard() {
  const { t } = useI18n()
  const { permissions } = useAuth()
  const boards = useCustomDashboards()
  const canWrite = permissions.includes('metrics.write')
  const build = canWrite ? (
    <Link to="/dashboards/custom/new" data-custom-dashboard-build>
      {t('customDashboards.build')}
    </Link>
  ) : null
  return (
    <Card>
      <CardHeader
        title={t('customDashboards.title')}
        description={t('customDashboards.subtitle')}
        actions={boards.data?.length ? build : null}
      />
      <CardBody>
        {boards.isLoading ? (
          <LoadingState label={t('customDashboards.loading')} />
        ) : boards.isError ? (
          <p className={styles.error}>{t('customDashboards.loadError')}</p>
        ) : (boards.data ?? []).length === 0 ? (
          <EmptyState
            headingLevel={3}
            icon="dashboards"
            title={t('customDashboards.empty.title')}
            description={t('customDashboards.empty.body')}
            action={build}
          />
        ) : (
          <ul className={styles.list}>
            {(boards.data ?? []).map((board) => (
              <li key={board.id} className={styles.listItem}>
                <Link to={`/dashboards/custom/${board.id}`}>{board.name}</Link>
                <span className={styles.listMeta}>
                  <Badge tone={board.shared ? 'info' : 'neutral'}>
                    {board.shared ? t('customDashboards.shared') : t('customDashboards.private')}
                  </Badge>
                  <span>
                    {t('customDashboards.panelCount', { count: board.layout.panels.length })}
                  </span>
                  <DateTime value={board.updated_at} />
                </span>
              </li>
            ))}
          </ul>
        )}
      </CardBody>
    </Card>
  )
}
