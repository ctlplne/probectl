// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { Link } from 'react-router-dom'
import { Card, CardBody, Icon, LoadingState, type IconName } from '../components'
import { useI18n } from '../i18n/useI18n'
import { DateTime } from '../time/DateTime'
import type { Now } from './judge'
import styles from './Now.module.css'
import { useNow } from './useNow'

/** More than this nobody reads at a glance; the pages have them all. */
const MOST_LINES = 5

const ICONS: Record<Now['state'], IconName> = {
  well: 'check',
  poor: 'alert',
  trouble: 'alert',
  unknown: 'info',
  empty: 'info',
}

/** The verdict and what it rests on. */
export function NowVerdict({ now }: { now: Now }) {
  const { t } = useI18n()
  const shown = now.lines.slice(0, MOST_LINES)
  const count = (one: 'now.ended.one', many: 'now.ended.many') =>
    t(now.ended === 1 ? one : many, { count: now.ended })
  return (
    <div className={styles.now} data-now={now.state}>
      <p className={styles.verdict} role="status">
        <Icon name={ICONS[now.state]} />
        {t(`now.${now.state}`)}
      </p>
      {shown.length > 0 ? (
        <ul className={styles.lines}>
          {shown.map((line) => (
            <li key={line.key} data-tone={line.tone}>
              <span className={styles.kind}>{t(`now.kind.${line.kind}`)}</span>
              <span className={styles.what}>
                <Link to={line.href}>{line.text}</Link>
                {line.since ? (
                  <span className={styles.note}>
                    {t('now.since')} <DateTime value={line.since} />
                  </span>
                ) : null}
                {line.by ? (
                  <span className={styles.note}>{t('now.by', { name: line.by })}</span>
                ) : null}
              </span>
            </li>
          ))}
        </ul>
      ) : now.state === 'unknown' ? (
        <p className={styles.note}>{t('now.unknown.why')}</p>
      ) : (
        <p className={styles.note}>{t('now.well.why', { tests: now.working })}</p>
      )}
      <p className={styles.note}>
        {now.lines.length > shown.length
          ? `${t('now.more', { count: now.lines.length - shown.length })} `
          : ''}
        {now.ended > 0 ? (
          <Link to="/incidents?incident_status=resolved">
            {count('now.ended.one', 'now.ended.many')}
          </Link>
        ) : (
          t('now.ended.none')
        )}
      </p>
    </div>
  )
}

/** "Is all well?", at the top of a page. It keeps quiet until something is measured. */
export function NowCard() {
  const { loading, now } = useNow()
  if (loading || !now || now.state === 'empty') return null
  return (
    <Card>
      <CardBody>
        <NowVerdict now={now} />
      </CardBody>
    </Card>
  )
}

/** The same on a board, where an empty place would be a riddle. */
export function NowPanel() {
  const { t } = useI18n()
  const { allowed, loading, now } = useNow()
  if (!allowed) return <p className={styles.note}>{t('now.forbidden')}</p>
  if (loading || !now) return <LoadingState />
  return <NowVerdict now={now} />
}
