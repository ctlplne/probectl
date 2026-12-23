// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { Fragment, useEffect, useRef, useState } from 'react'
import { useAuth } from '../auth/useAuth'
import { getAlertQueryGroup, type ActiveAlert, type AlertQueryGroupInspection } from '../api/alerts'
import { Button, ErrorState, LoadingState } from '../components'
import { DateTime } from '../time/DateTime'
import { COMPARED, flowLimit } from './alertWords'
import styles from './alerts.module.css'

type State =
  { kind: 'idle' | 'loading' | 'error' } | { kind: 'ready'; value: AlertQueryGroupInspection }
export function AlertQueryGroupPanel({ alert }: { alert: ActiveAlert }) {
  const { tenant, user, permissions } = useAuth()
  const key = JSON.stringify([
    tenant.id,
    user.id,
    permissions.slice().sort(),
    alert.rule_id,
    alert.labels?.query_group,
  ])
  return (
    <GroupContents
      key={key}
      alert={alert}
      tenantID={tenant.id}
      canRead={['alert.read', 'ai.query', 'flow.read'].every((key) => permissions.includes(key))}
    />
  )
}
function GroupContents({
  alert,
  tenantID,
  canRead,
}: {
  alert: ActiveAlert
  tenantID: string
  canRead: boolean
}) {
  const [state, setState] = useState<State>({ kind: 'idle' })
  const request = useRef<AbortController | undefined>(undefined)
  useEffect(() => () => request.current?.abort(), [])
  const load = async () => {
    const group = alert.labels?.query_group
    if (!canRead || !group) return
    request.current?.abort()
    const controller = new AbortController()
    request.current = controller
    setState({ kind: 'loading' })
    try {
      const value = await getAlertQueryGroup(tenantID, alert.rule_id, group, controller.signal)
      if (controller.signal.aborted) return
      if (
        value.kind !== 'current_query_group' ||
        value.rule_id !== alert.rule_id ||
        value.group_key !== group
      )
        throw new Error('current group unavailable')
      setState({ kind: 'ready', value })
    } catch {
      if (!controller.signal.aborted) setState({ kind: 'error' })
    }
  }
  // A total over the window reads as the rate that the rule was written with.
  const limit = (value = '') => {
    if (state.kind !== 'ready') return value
    const { condition, from, to } = state.value
    return flowLimit(
      condition.metric ?? '',
      Number(value),
      (Date.parse(to) - Date.parse(from)) / 1000,
    )
  }
  return (
    <section aria-label="How it looks now" className={styles.evaluations}>
      <h3>How it looks now</h3>
      <p>
        This asks the same question of the traffic again, now. It is not what was seen when the
        alert fired, and it changes nothing about the rule.
      </p>
      {canRead ? (
        <Button disabled={state.kind === 'loading'} onClick={() => void load()}>
          Ask now
        </Button>
      ) : (
        <p>
          That takes the permissions alert.read, ai.query and flow.read, and those of the saved
          query.
        </p>
      )}
      {state.kind === 'loading' ? <LoadingState label="Asking…" /> : null}
      {state.kind === 'error' ? (
        <ErrorState description="No answer now. The saved query may have changed, you may no longer be allowed to read it, or a part of the traffic could not be read." />
      ) : null}
      {state.kind === 'ready' ? (
        <>
          <dl className={styles.kv}>
            <dt>Asked at</dt>
            <dd>
              <DateTime value={state.value.at} />
            </dd>
            <dt>Traffic from</dt>
            <dd>
              <DateTime value={state.value.from} /> to <DateTime value={state.value.to} />
            </dd>
            <dt>Version of the query</dt>
            <dd>{state.value.view_version}</dd>
            <dt>Still in the answer</dt>
            <dd>{state.value.present ? 'Yes' : 'No'}</dd>
            {Object.entries(state.value.dimensions ?? {}).map(([key, value]) => (
              <Fragment key={key}>
                <dt>{key}</dt>
                <dd>{value}</dd>
              </Fragment>
            ))}
            {state.value.exact_value !== undefined ? (
              <>
                <dt>Now</dt>
                <dd>{limit(state.value.exact_value)}</dd>
                <dt>Exact value</dt>
                <dd>{state.value.exact_value}</dd>
              </>
            ) : null}
            <dt>The rule</dt>
            <dd>
              {state.value.condition.mode === 'threshold'
                ? `${COMPARED[state.value.condition.comparison ?? 'gt']} ${limit(state.value.condition.threshold)}`
                : 'Something new among the largest'}
            </dd>
            <dt>Past it now</dt>
            <dd>
              {state.value.condition_met ? 'Yes' : 'No'}
              {!state.value.baseline_initialized && state.value.condition.mode === 'new_group'
                ? ' (still learning what is usual)'
                : ''}
            </dd>
          </dl>
        </>
      ) : null}
    </section>
  )
}
