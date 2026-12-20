// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent } from 'react'
import styles from './cost.module.css'
import {
  Button,
  Card,
  CardBody,
  CardHeader,
  ErrorState,
  LoadingState,
  TextArea,
} from '../components'
import { useCostMaps, useSaveCostMaps, type TenantCostMaps } from '../api/cost'
import { useAuth } from '../auth/useAuth'
import { DateTime } from '../time/DateTime'

type Draft = Pick<TenantCostMaps, 'zones' | 'services' | 'budgets'>

/** CostMapsCard edits the tenant's own zone, owner and budget maps (FX-48).
 *  They price and attribute only this tenant's flows, so they work in every
 *  deployment profile, including the multi-tenant one that refuses the
 *  deployment-wide maps. */
export function CostMapsCard() {
  const { permissions } = useAuth()
  const canWrite = permissions.includes('tenant.write')
  const maps = useCostMaps()
  const save = useSaveCostMaps()
  const [draft, setDraft] = useState<Draft | null>(null)
  const current: Draft = draft ?? {
    zones: maps.data?.zones ?? '',
    services: maps.data?.services ?? '',
    budgets: maps.data?.budgets ?? '',
  }
  const set = (patch: Partial<Draft>) => setDraft({ ...current, ...patch })
  function submit(event: FormEvent) {
    event.preventDefault()
    if (!maps.data || save.isPending) return
    save.mutate({ ...current, revision: maps.data.revision }, { onSuccess: () => setDraft(null) })
  }
  return (
    <Card>
      <CardHeader
        title="Cost maps for this tenant"
        description="Zone, owner and budget rules for this tenant's flows. They replace the deployment's maps for this tenant and work in every deployment profile."
      />
      <CardBody>
        {maps.isPending ? (
          <LoadingState label="Loading cost maps" />
        ) : maps.isError ? (
          <ErrorState description="The cost maps could not be read." />
        ) : (
          <form className={styles.mapsForm} onSubmit={submit}>
            <TextArea
              label="Zones"
              hint="cidr=zone or cidr=zone/region, separated by commas, for example 10.1.0.0/16=use1-az1/us-east-1"
              value={current.zones}
              rows={3}
              spellCheck={false}
              disabled={!canWrite}
              className={styles.code}
              onChange={(event) => set({ zones: event.target.value })}
            />
            <TextArea
              label="Services"
              hint="cidr=service:team, separated by commas, for example 10.1.0.0/16=checkout:payments"
              value={current.services}
              rows={3}
              spellCheck={false}
              disabled={!canWrite}
              className={styles.code}
              onChange={(event) => set({ services: event.target.value })}
            />
            <TextArea
              label="Monthly budgets (USD)"
              hint="team:name=amount or service:name=amount, separated by commas, for example team:payments=500"
              value={current.budgets}
              rows={2}
              spellCheck={false}
              disabled={!canWrite}
              className={styles.code}
              onChange={(event) => set({ budgets: event.target.value })}
            />
            <p className={styles.mapsMeta}>
              {maps.data.revision === 0 ? (
                'No maps of its own yet: the deployment’s maps apply.'
              ) : (
                <>
                  Revision {maps.data.revision}
                  {maps.data.updated_at ? (
                    <>
                      {' '}
                      · saved <DateTime value={maps.data.updated_at} />
                    </>
                  ) : null}
                  . Totals already counted keep their earlier attribution.
                </>
              )}
            </p>
            {save.isError ? (
              <ErrorState
                description={save.error instanceof Error ? save.error.message : 'Not saved.'}
              />
            ) : null}
            {canWrite ? (
              <div>
                <Button variant="primary" type="submit" disabled={draft === null || save.isPending}>
                  {save.isPending ? 'Saving…' : 'Save cost maps'}
                </Button>
              </div>
            ) : (
              <p className={styles.mapsMeta}>Changing them needs tenant.write.</p>
            )}
          </form>
        )}
      </CardBody>
    </Card>
  )
}
