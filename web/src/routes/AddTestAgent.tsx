// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent, type ReactNode } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  useAgentArrival,
  useAgentGateway,
  useMintAgentEnrollToken,
  useOnboardingProgress,
  type AgentEnrollToken,
} from '../api/agents'
import { useAuth } from '../auth/useAuth'
import { Badge, Button, Field, Icon, Select } from '../components'
import { CommandBlock } from '../components/CommandBlock'
import { useI18n } from '../i18n/useI18n'
import { DateTime } from '../time/DateTime'
import {
  AGENT_PORT,
  agentInstallCommand,
  agentsReach,
  defaultControlPlaneURL,
  isThisComputer,
  type AgentHost,
} from './enrollment'

const HOSTS: AgentHost[] = ['docker', 'deb', 'rpm', 'browser', 'installed']
const KEY_LIFE_SECONDS = 3600

/**
 * Adding a test agent from start to finish: name it, say where it runs, paste one
 * command there, and see it come online here. The key in the command works once,
 * so it is forgotten as soon as this is closed.
 */
export function AddTestAgent({
  initialHost = 'docker',
  router = false,
  onDone,
}: {
  initialHost?: AgentHost
  /** A BGP router runs on that computer, and the agent takes its routes. */
  router?: boolean
  /** Shown as the last button, where this sits in a dialog. */
  onDone?: () => void
}) {
  const { t } = useI18n()
  const navigate = useNavigate()
  const { permissions } = useAuth()
  const canEnroll = permissions.includes('agent.write')
  const readiness = useOnboardingProgress({ enabled: permissions.includes('agent.read') })
  // api-error-covered: readiness — without it the install counts as a shared one,
  // and private addresses stay off.
  const ownsBothEnds = readiness.data?.deployment_profile === 'single'
  // api-error-covered: gateway — the command then installs the newest release
  const gateway = useAgentGateway()
  const mint = useMintAgentEnrollToken()
  const [name, setName] = useState('')
  const [host, setHost] = useState<AgentHost>(initialHost)
  const [server, setServer] = useState(defaultControlPlaneURL)
  const [privateTargets, setPrivateTargets] = useState(true)
  const [made, setMade] = useState<{ token: AgentEnrollToken; agentID: string } | null>(null)
  const arrival = useAgentArrival(made?.agentID)

  function submit(event: FormEvent) {
    event.preventDefault()
    if (!canEnroll) return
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
          label={t('addAgent.name')}
          value={name}
          onChange={(event) => setName(event.target.value)}
          placeholder={t('addAgent.nameExample')}
          hint={t('addAgent.nameHint')}
        />
        <Select
          label={t('addAgent.host')}
          value={host}
          onChange={(event) => setHost(event.target.value as AgentHost)}
          options={HOSTS.filter((value) => !router || value !== 'browser').map((value) => ({
            value,
            label: t(`addAgent.host.${value}`),
          }))}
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
        {ownsBothEnds ? (
          <label className="flex items-start gap-2 text-data">
            <input
              type="checkbox"
              checked={privateTargets}
              onChange={(event) => setPrivateTargets(event.target.checked)}
            />
            <span>{t('addAgent.private')}</span>
          </label>
        ) : null}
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
        <Button type="submit" variant="primary" disabled={!canEnroll || mint.isPending}>
          <Icon name="targets" /> {t(mint.isPending ? 'addAgent.making' : 'addAgent.make')}
        </Button>
        {canEnroll ? null : (
          <p className="text-caption text-muted-foreground">
            {t('onboarding.permission.required', { permission: 'agent.write' })}
          </p>
        )}
      </form>
    )

  const command = agentInstallCommand(host, {
    token: made.token,
    server: server.trim().replace(/\/+$/, ''),
    name: name.trim(),
    allowPrivateTargets: ownsBothEnds && privateTargets,
    controlVersion: gateway.version,
    agentPort: gateway.port,
    router,
  })
  const agent = arrival.data
  const online = agent?.status === 'online'
  return (
    <div className="flex flex-col gap-4">
      <Step n={1} title={t(`addAgent.run.${host}`)}>
        <CommandBlock label={t('addAgent.command')} code={command} />
        <p className="text-caption text-muted-foreground">
          {t('addAgent.once')} <DateTime value={made.token.expires_at} />.
          {made.token.server_cert_pin ? ` ${t('addAgent.pin')}` : null}
        </p>
      </Step>
      <Step n={2} title={t('addAgent.wait')}>
        <p role="status" className="flex flex-wrap items-center gap-2 text-data">
          {arrival.isError ? (
            <>
              <Badge tone="warning">{t('addAgent.unknown')}</Badge>
              {t('addAgent.unknownDetail')}
            </>
          ) : agent ? (
            <>
              <Badge tone={online ? 'success' : 'neutral'}>
                {t(online ? 'addAgent.online' : 'addAgent.joined')}
              </Badge>
              <strong>{agent.name || agent.hostname}</strong>
              {online
                ? null
                : t('addAgent.joinedDetail', { address: agentsReach(server, gateway.port) })}
            </>
          ) : (
            <>
              <Badge tone="neutral">{t('addAgent.waiting')}</Badge>
              {t('addAgent.waitingDetail')}
            </>
          )}
        </p>
        {online ? null : (
          <p className="text-caption text-muted-foreground">
            {t(
              host === 'docker'
                ? 'addAgent.stuck.docker'
                : host === 'browser'
                  ? 'addAgent.stuck.browser'
                  : 'addAgent.stuck.package',
            )}
          </p>
        )}
      </Step>
      <div className="flex flex-wrap items-center gap-2">
        {online && !router ? (
          <Button variant="primary" onClick={() => void navigate('/targets?create=test')}>
            <Icon name="targets" /> {t('addAgent.createTest')}
          </Button>
        ) : null}
        <Button
          variant="secondary"
          onClick={() => {
            setMade(null)
            setName('')
          }}
        >
          {t('addAgent.another')}
        </Button>
        {onDone ? (
          <Button variant={online ? 'secondary' : 'primary'} onClick={onDone}>
            {t('admin.agentDialog.done')}
          </Button>
        ) : null}
      </div>
    </div>
  )
}

function Step({ n, title, children }: { n: number; title: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-2">
      <h3 className="text-data font-semibold">
        {n}. {title}
      </h3>
      {children}
    </section>
  )
}
