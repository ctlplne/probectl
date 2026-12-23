// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { Fragment, useCallback, useEffect, useRef, useState } from 'react'
import { useAuth } from '../auth/useAuth'
import { getAlertQueryGroup, type ActiveAlert, type AlertQueryGroupInspection } from '../api/alerts'
import { Button, ErrorState, LoadingState } from '../components'
import { DateTime } from '../time/DateTime'
import { COMPARED, flowAmount, flowLimit } from './alertWords'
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
  const group = alert.labels?.query_group
  const ruleID = alert.rule_id
  const load = useCallback(async () => {
    if (!canRead || !group) return
    request.current?.abort()
    const controller = new AbortController()
    request.current = controller
    setState({ kind: 'loading' })
    try {
      const value = await getAlertQueryGroup(tenantID, ruleID, group, controller.signal)
      if (controller.signal.aborted) return
      if (
        value.kind !== 'current_query_group' ||
        value.rule_id !== ruleID ||
        value.group_key !== group
      )
        throw new Error('current group unavailable')
      setState({ kind: 'ready', value })
    } catch {
      if (!controller.signal.aborted) setState({ kind: 'error' })
    }
  }, [canRead, group, ruleID, tenantID])
  // The alert itself says only that the rule is broken: its numbers need the right to read
  // flows. Who has it sees them at once.
  useEffect(() => {
    void load()
    return () => request.current?.abort()
  }, [load])
  if (!canRead) return null
  const value = state.kind === 'ready' ? state.value : undefined
  const condition = value?.condition
  const metric = condition?.metric ?? ''
  const seconds = value && (Date.parse(value.to) - Date.parse(value.from)) / 1000
  return (
    <section aria-label="How it looks now" className="flex flex-col gap-2">
      {state.kind === 'loading' ? <LoadingState label="Asking how it looks now…" /> : null}
      {state.kind === 'error' ? (
        <ErrorState description="How it looks now cannot be said. The saved query may have changed, you may no longer be allowed to read it, or a part of the traffic could not be read." />
      ) : null}
      {value && condition ? (
        <>
          <p>
            {!value.present
              ? 'There is none of this traffic now.'
              : condition.mode !== 'threshold'
                ? 'It is still among the largest.'
                : // A total over the window reads as the rate that the rule was written with.
                  `Right now it is ${flowLimit(metric, Number(value.exact_value), seconds)}. The rule fires ${COMPARED[condition.comparison ?? 'gt']} ${flowAmount(metric, Number(condition.threshold), seconds)}.`}
          </p>
          <details>
            <summary>The numbers</summary>
            <p>This was asked now. It is not what was seen when the alert fired.</p>
            <dl className={styles.kv}>
              <dt>Asked at</dt>
              <dd>
                <DateTime value={value.at} />
              </dd>
              <dt>Traffic from</dt>
              <dd>
                <DateTime value={value.from} /> to <DateTime value={value.to} />
              </dd>
              <dt>Version of the query</dt>
              <dd>{value.view_version}</dd>
              {Object.entries(value.dimensions ?? {}).map(([key, dimension]) => (
                <Fragment key={key}>
                  <dt>{key}</dt>
                  <dd>{dimension}</dd>
                </Fragment>
              ))}
              {value.exact_value !== undefined ? (
                <>
                  <dt>Exact value</dt>
                  <dd>{value.exact_value}</dd>
                </>
              ) : null}
              <dt>Past the limit now</dt>
              <dd>
                {value.condition_met ? 'Yes' : 'No'}
                {!value.baseline_initialized && condition.mode === 'new_group'
                  ? ' (still learning what is usual)'
                  : ''}
              </dd>
            </dl>
            <Button size="sm" onClick={() => void load()}>
              Ask again
            </Button>
          </details>
        </>
      ) : null}
    </section>
  )
}
