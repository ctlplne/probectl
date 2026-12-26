// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type ReactNode } from 'react'
import type { BGPRouter } from '../api/sdk.gen'
import { Badge, Button, Modal, Select } from '../components'
import { CommandBlock } from '../components/CommandBlock'
import { useI18n } from '../i18n/useI18n'
import { AddTestAgent } from './AddTestAgent'
import { FRR_CHOICES, FRR_CONNECT, ROUTES_LISTEN } from './bgpRouterCommands'

type Agent = 'package' | 'docker' | 'none'

/** Connecting a router from start to finish: the agent beside it, the router itself, and its first word here. */
export function ConnectBgpRouter({
  known,
  failed,
  onClose,
}: {
  known: BGPRouter[]
  failed: boolean
  onClose: () => void
}) {
  const { t } = useI18n()
  const [opened] = useState(
    () => new Set(known.map((router) => `${router.id} ${router.connected_at}`)),
  )
  const [agent, setAgent] = useState<Agent>('none')
  const [software, setSoftware] = useState<'frr' | 'other'>('frr')
  const arrived = known.filter(
    (router) => router.connected_at && !opened.has(`${router.id} ${router.connected_at}`),
  )
  return (
    <Modal open onClose={onClose} title={t('routers.connect')}>
      <div className="flex flex-col gap-5">
        <p>{t('routers.connect.intro')}</p>
        <Step n={1} title={t('routers.connect.agent')}>
          <Select
            label={t('routers.connect.has')}
            value={agent}
            onChange={(event) => setAgent(event.target.value as Agent)}
            options={(['none', 'package', 'docker'] as const).map((value) => ({
              value,
              label: t(`routers.connect.has.${value}`),
            }))}
          />
          {agent === 'none' ? (
            <AddTestAgent initialHost="deb" router />
          ) : agent === 'package' ? (
            <>
              <p>{t('routers.connect.on')}</p>
              <CommandBlock label={t('addAgent.command')} code="sudo probectl-agent routes on" />
            </>
          ) : (
            <>
              <p>{t('routers.connect.docker')}</p>
              <CommandBlock
                label={t('addAgent.command')}
                code={`-e PROBECTL_AGENT_ROUTES_LISTEN=${ROUTES_LISTEN}`}
              />
            </>
          )}
        </Step>
        <Step n={2} title={t('routers.connect.tell')}>
          <Select
            label={t('routers.connect.software')}
            value={software}
            onChange={(event) => setSoftware(event.target.value as 'frr' | 'other')}
            options={[
              { value: 'frr', label: 'FRRouting' },
              { value: 'other', label: t('routers.connect.other') },
            ]}
          />
          {software === 'other' ? (
            <p>{t('routers.connect.other.hint', { address: ROUTES_LISTEN })}</p>
          ) : (
            <>
              <CommandBlock heading label={t('routers.connect.frr.first')} code={FRR_CHOICES} />
              <CommandBlock heading label={t('routers.connect.frr.second')} code={FRR_CONNECT} />
              <p className="text-caption text-muted-foreground">{t('routers.connect.frr.hint')}</p>
            </>
          )}
          <p className="text-caption text-muted-foreground">{t('routers.connect.device')}</p>
        </Step>
        <Step n={3} title={t('routers.connect.wait')}>
          <div role="status" className="flex flex-col gap-2">
            {arrived.length > 0 ? (
              <>
                {arrived.map((router) => (
                  <p key={router.id} className="flex flex-wrap items-center gap-2">
                    <Badge tone="success">{t('routers.state.connected')}</Badge>
                    <strong dir="ltr">{router.name}</strong>
                    {t('routers.connect.arrived', {
                      neighbors: router.neighbors.filter((neighbor) => neighbor.address).length,
                    })}
                  </p>
                ))}
                <p>{t('routers.connect.next')}</p>
              </>
            ) : (
              <p className="flex flex-wrap items-center gap-2">
                <Badge tone="neutral">{t('addAgent.waiting')}</Badge>
                {t(failed ? 'routers.error' : 'routers.connect.waiting')}
              </p>
            )}
          </div>
        </Step>
        <div className="flex justify-end">
          <Button variant={arrived.length > 0 ? 'primary' : 'secondary'} onClick={onClose}>
            {t('admin.agentDialog.done')}
          </Button>
        </div>
      </div>
    </Modal>
  )
}

function Step({ n, title, children }: { n: number; title: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-3">
      <h3 className="text-data font-semibold">
        {n}. {title}
      </h3>
      {children}
    </section>
  )
}
