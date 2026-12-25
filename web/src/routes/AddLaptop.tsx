// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent } from 'react'
import {
  useAgentArrival,
  useAgentGateway,
  useMintAgentEnrollToken,
  type AgentEnrollToken,
} from '../api/agents'
import { useAuth } from '../auth/useAuth'
import { Badge, Button, Field, Select } from '../components'
import { CommandBlock } from '../components/CommandBlock'
import { useI18n } from '../i18n/useI18n'
import { DateTime } from '../time/DateTime'
import {
  AGENT_PORT,
  agentsReach,
  defaultControlPlaneURL,
  isThisComputer,
  laptopInstallCommand,
  type LaptopSystem,
} from './enrollment'

const SYSTEMS: LaptopSystem[] = ['windows', 'macos', 'linux']
const KEY_LIFE_SECONDS = 3600

/** The addresses in what somebody typed. A name alone means its https address, as in a browser. */
const sitesOf = (typed: string): string[] =>
  typed
    .split(/[\s,]+/)
    .filter(Boolean)
    .map((site) => (site.includes('://') ? site : `https://${site}`))

/**
 * Adding a laptop from start to finish: name it, choose its system, paste one command
 * there, and see it report here. The key in the command works once, so it is forgotten as
 * soon as this is closed.
 */
export function AddLaptop({ onDone }: { onDone: () => void }) {
  const { t } = useI18n()
  const { permissions } = useAuth()
  const canEnroll = permissions.includes('agent.write')
  // api-error-covered: gateway — the command then installs the newest release
  const gateway = useAgentGateway()
  const mint = useMintAgentEnrollToken()
  const [name, setName] = useState('')
  const [system, setSystem] = useState<LaptopSystem>('windows')
  const [server, setServer] = useState(defaultControlPlaneURL)
  const [sites, setSites] = useState('')
  const [refused, setRefused] = useState<string>()
  const [made, setMade] = useState<{ token: AgentEnrollToken; agentID: string }>()
  // api-error-covered: arrival — the wait goes on, and the next look asks again
  const arrival = useAgentArrival(made?.agentID)

  function submit(event: FormEvent) {
    event.preventDefault()
    if (!canEnroll) return
    const other = sitesOf(sites).find((site) => !site.startsWith('https://'))
    setRefused(other)
    if (other) return
    const agentID = crypto.randomUUID()
    mint.mutate(
      {
        agent_id: agentID,
        ...(name.trim() ? { name: name.trim() } : {}),
        ttl_seconds: KEY_LIFE_SECONDS,
      },
      { onSuccess: (token) => setMade({ token, agentID }) },
    )
  }

  if (!made)
    return (
      <form className="flex flex-col gap-4" onSubmit={submit}>
        <Field
          label={t('laptop.add.name')}
          hint={t('laptop.add.name.hint')}
          value={name}
          maxLength={120}
          onChange={(event) => setName(event.target.value)}
        />
        <Select
          label={t('laptop.add.system')}
          value={system}
          options={SYSTEMS.map((value) => ({ value, label: t(`laptop.add.system.${value}`) }))}
          onChange={(event) => setSystem(event.target.value as LaptopSystem)}
        />
        <Field
          label={t('laptop.add.sites')}
          hint={t('laptop.add.sites.hint')}
          placeholder="https://portal.example.com"
          value={sites}
          error={refused && t('laptop.add.sites.refused', { site: refused })}
          onChange={(event) => {
            setSites(event.target.value)
            setRefused(undefined)
          }}
        />
        <Field
          label={t('addAgent.server')}
          type="url"
          required
          pattern="https://.+"
          value={server}
          onChange={(event) => setServer(event.target.value)}
          hint={t(isThisComputer(server) ? 'addAgent.serverLocal' : 'addAgent.serverHint', {
            port: gateway.port ?? AGENT_PORT,
          })}
        />
        {gateway.listening ? null : (
          <p role="alert" className="text-data text-status-warning">
            {t('addAgent.notListening')}
          </p>
        )}
        {mint.isError ? (
          <p role="alert" className="text-caption text-destructive">
            {mint.error.message}
          </p>
        ) : null}
        <div>
          <Button type="submit" variant="primary" disabled={!canEnroll || mint.isPending}>
            {t(mint.isPending ? 'addAgent.making' : 'addAgent.make')}
          </Button>
        </div>
        {canEnroll ? null : (
          <p className="text-caption text-muted-foreground">
            {t('onboarding.permission.required', { permission: 'agent.write' })}
          </p>
        )}
      </form>
    )
  const agent = arrival.data
  const online = agent?.status === 'online'
  return (
    <div className="flex flex-col gap-4">
      <p>{t(`laptop.add.run.${system}`)}</p>
      <CommandBlock
        label={t('addAgent.command')}
        code={laptopInstallCommand(system, {
          token: made.token,
          server: server.trim().replace(/\/+$/, ''),
          name: name.trim(),
          sites: sitesOf(sites),
          controlVersion: gateway.version,
          agentPort: gateway.port,
        })}
      />
      <p className="text-caption text-muted-foreground">
        {t('addAgent.once')} <DateTime value={made.token.expires_at} />
      </p>
      <p role="status" className="flex flex-wrap items-center gap-2">
        <Badge tone={online ? 'success' : 'neutral'}>
          {t(online ? 'laptop.add.joined' : agent ? 'addAgent.joined' : 'addAgent.waiting')}
        </Badge>
        {agent ? <strong>{agent.name || agent.hostname}</strong> : t('laptop.add.waiting')}
        {agent && !online
          ? t('addAgent.joinedDetail', { address: agentsReach(server, gateway.port) })
          : null}
      </p>
      <p className="text-caption text-muted-foreground">{t('laptop.add.privacy')}</p>
      <div>
        <Button variant={online ? 'primary' : 'secondary'} onClick={onDone}>
          {t('admin.agentDialog.done')}
        </Button>
      </div>
    </div>
  )
}
