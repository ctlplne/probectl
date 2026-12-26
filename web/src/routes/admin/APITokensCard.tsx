// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect, useId, useState, type FormEvent, type ReactNode } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { useAgentGateway } from '../../api/agents'
import {
  useAPITokens,
  useCreateAPIToken,
  useRevokeAPIToken,
  type APIToken,
  type CreatedAPIToken,
} from '../../api/apiTokens'
import { useAuth } from '../../auth/useAuth'
import {
  Button,
  Card,
  CardBody,
  CardHeader,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Field,
  LoadingState,
  Modal,
  Select,
  Table,
  useToast,
  type Column,
} from '../../components'
import { CommandBlock } from '../../components/CommandBlock'
import { RowActionsMenu } from '../../components/RowActionsMenu'
import { useI18n } from '../../i18n/useI18n'
import { DateTime } from '../../time/DateTime'
import { downloadFile } from '../../viz/pathCsv'
import { defaultControlPlaneURL, isThisComputer } from '../enrollment'
import grafanaDashboard from './grafanaDashboard.json'
import {
  PRIVATE_TARGETS,
  TOKEN_USES,
  tokenScopes,
  tokenSnippets,
  tokenUseOf,
  type TokenUse,
} from './tokenUses'

/** Tokens for scripts and other tools: what each may do, when it was used, and how to use a new one. */
export function APITokensCard() {
  const { t } = useI18n()
  const { permissions } = useAuth()
  const { push } = useToast()
  const allowed = permissions.includes('security.keys')
  const tokens = useAPITokens(allowed)
  const revoke = useRevokeAPIToken()
  const [creating, setCreating] = useState(false)
  const [revoking, setRevoking] = useState<APIToken>()
  const { hash } = useLocation()
  useEffect(() => {
    if (hash === '#api-tokens')
      document.getElementById('api-tokens')?.scrollIntoView?.({ block: 'start' })
  }, [hash, tokens.isLoading])
  const kept = (tokens.data ?? []).filter((each) => !each.revoked_at)
  const live = kept.filter((each) => !each.expires_at || Date.parse(each.expires_at) > Date.now())

  const columns: Column<APIToken>[] = [
    { key: 'name', header: t('tokens.column.name'), render: (row) => <strong>{row.name}</strong> },
    {
      key: 'may',
      header: t('tokens.column.may'),
      render: (row) => {
        const board = row.scopes?.find((scope) => scope.startsWith('screen:'))?.slice(7)
        if (board)
          return <Link to={`/dashboards/custom/${board}`}>{t('tokens.use.screen.may')}</Link>
        const use = tokenUseOf(row.scopes)
        return use ? (
          t(`tokens.use.${use}.may`)
        ) : (
          <span className="break-words font-mono text-caption">
            {(row.scopes ?? []).join(', ')}
          </span>
        )
      },
    },
    {
      key: 'used',
      header: t('tokens.column.used'),
      render: (row) => (
        <span className="flex flex-col">
          <DateTime value={row.last_used_at} empty={t('tokens.neverUsed')} />
          <span className="text-caption text-muted-foreground">
            {t('tokens.expires')} <DateTime value={row.expires_at} />
          </span>
        </span>
      ),
    },
    {
      key: 'actions',
      header: <span className="sr-only">{t('tokens.column.actions')}</span>,
      align: 'end',
      render: (row) => (
        <RowActionsMenu
          label={t('tokens.actions', { name: row.name })}
          actions={[
            { label: t('tokens.revoke'), tone: 'danger', onSelect: () => setRevoking(row) },
          ]}
        />
      ),
    },
  ]

  return (
    <Card id="api-tokens">
      <CardHeader
        title={t('tokens.title')}
        description={t('tokens.description')}
        actions={
          allowed ? (
            <Button variant="primary" onClick={() => setCreating(true)}>
              {t('tokens.create')}
            </Button>
          ) : null
        }
      />
      <CardBody>
        {!allowed ? (
          <p>{t('onboarding.permission.required', { permission: 'security.keys' })}</p>
        ) : tokens.isLoading ? (
          <LoadingState label={t('tokens.loading')} />
        ) : tokens.isError ? (
          <ErrorState description={t('tokens.error')} />
        ) : live.length === 0 ? (
          <EmptyState title={t('tokens.none')} />
        ) : (
          <Table
            caption={t('tokens.title')}
            columns={columns}
            rows={live}
            rowKey={(row) => row.id}
          />
        )}
        {kept.length > live.length ? (
          <p className="pt-3 text-caption text-muted-foreground">
            {t('tokens.expired', { count: kept.length - live.length })}
          </p>
        ) : null}
      </CardBody>
      {creating ? <CreateTokenDialog onClose={() => setCreating(false)} /> : null}
      {revoking ? (
        <ConfirmDialog
          open
          title={t('tokens.revoke.title', { name: revoking.name })}
          confirmLabel={t('tokens.revoke')}
          pending={revoke.isPending}
          onClose={() => setRevoking(undefined)}
          onConfirm={() =>
            revoke.mutate(revoking.id, {
              onSuccess: () => setRevoking(undefined),
              onError: (error) =>
                push({ tone: 'danger', title: t('tokens.failed'), message: error.message }),
            })
          }
        >
          {t('tokens.revoke.body')}
        </ConfirmDialog>
      ) : null}
    </Card>
  )
}

const LIFETIMES = [30, 90, 365]

function saveGrafanaDashboard() {
  downloadFile(
    'probectl-network.json',
    'application/json',
    JSON.stringify(grafanaDashboard, null, 2) + '\n',
  )
}

/** What to click and paste in Grafana, in its own words for its own fields. The file is for those
 *  who keep Grafana's settings in one. */
function GrafanaSteps({
  server,
  token,
  children,
}: {
  server: string
  token: string
  children: ReactNode
}) {
  const { t } = useI18n()
  return (
    <>
      <ol className="flex list-decimal flex-col gap-4 ps-5">
        <li>{t('tokens.grafana.open')}</li>
        <li>
          <p className="pb-2">{t('tokens.grafana.url')}</p>
          <CommandBlock label={t('tokens.grafana.url')} code={`${server}/v1/grafana`} />
        </li>
        <li>
          <div className="flex flex-col gap-2">
            <p>{t('tokens.grafana.header')}</p>
            <CommandBlock label={t('tokens.grafana.header')} code="Authorization" />
            <p>{t('tokens.grafana.value')}</p>
            <CommandBlock label={t('tokens.grafana.value')} code={`Bearer ${token}`} />
          </div>
        </li>
        <li>{t('tokens.grafana.test')}</li>
        <li>
          <p className="pb-2">{t('tokens.dashboard')}</p>
          <Button onClick={saveGrafanaDashboard}>{t('tokens.dashboard.save')}</Button>
        </li>
      </ol>
      <details>
        <summary>{t('tokens.grafana.file')}</summary>
        <div className="pt-2">{children}</div>
      </details>
    </>
  )
}

function CreateTokenDialog({ onClose }: { onClose: () => void }) {
  const { t } = useI18n()
  const { tenant, permissions } = useAuth()
  const create = useCreateAPIToken()
  const formID = useId()
  // api-error-covered: gateway — the snippets then name no version
  const gateway = useAgentGateway()
  const [inside, setInside] = useState(false)
  const [chosen, setChosen] = useState<string[]>([])
  const [name, setName] = useState('')
  const [use, setUse] = useState<TokenUse>('read')
  const [days, setDays] = useState('90')
  const [tried, setTried] = useState(false)
  const [made, setMade] = useState<CreatedAPIToken>()
  const [server, setServer] = useState(defaultControlPlaneURL)

  const nothingChosen = use === 'custom' && chosen.length === 0

  function submit(event: FormEvent) {
    event.preventDefault()
    setTried(true)
    if (!name.trim() || nothingChosen) return
    create.mutate(
      {
        name: name.trim(),
        scopes: tokenScopes(use, permissions, inside, chosen),
        expires_in_hours: Number(days) * 24,
      },
      { onSuccess: setMade },
    )
  }

  if (made) {
    const snippets = tokenSnippets(use, server, tenant.id, made.token, gateway.version).map(
      (each) => (
        <div key={each.key} className="flex flex-col gap-2">
          <p>{t(`tokens.snippet.${each.key}`)}</p>
          <CommandBlock label={t(`tokens.snippet.${each.key}`)} code={each.code} />
        </div>
      ),
    )
    return (
      <Modal
        open
        title={t('tokens.made.title')}
        onClose={onClose}
        footer={
          <Button variant="primary" onClick={onClose}>
            {t('tokens.made.done')}
          </Button>
        }
      >
        <div className="flex flex-col gap-4">
          <p>{t('tokens.made.once')}</p>
          <CommandBlock label={t('tokens.made.token')} code={made.token} />
          <Field
            label={t('tokens.server')}
            type="url"
            value={server}
            onChange={(event) => setServer(event.target.value.trim())}
            hint={t(isThisComputer(server) ? 'tokens.server.local' : 'tokens.server.hint')}
          />
          {use === 'grafana' ? (
            <GrafanaSteps server={server} token={made.token}>
              {snippets}
            </GrafanaSteps>
          ) : (
            snippets
          )}
          <p className="text-caption text-muted-foreground">{t('tokens.made.ownCA')}</p>
        </div>
      </Modal>
    )
  }
  return (
    <Modal
      open
      title={t('tokens.create')}
      onClose={onClose}
      footer={
        <Button type="submit" form={formID} variant="primary" disabled={create.isPending}>
          {t('tokens.create')}
        </Button>
      }
    >
      <form id={formID} className="flex flex-col gap-4" onSubmit={submit}>
        <Select
          label={t('tokens.use')}
          hint={t(`tokens.use.${use}.hint`)}
          value={use}
          options={(Object.keys(TOKEN_USES) as TokenUse[]).map((value) => ({
            value,
            label: t(`tokens.use.${value}`),
          }))}
          onChange={(event) => setUse(event.target.value as TokenUse)}
        />
        {use === 'terraform' && permissions.includes(PRIVATE_TARGETS) ? (
          <label className="flex items-start gap-2">
            <input
              type="checkbox"
              checked={inside}
              onChange={(event) => setInside(event.target.checked)}
            />
            <span>{t('tokens.inside')}</span>
          </label>
        ) : null}
        {use === 'custom' ? (
          <TokenRights
            mine={permissions}
            chosen={chosen}
            onChange={setChosen}
            error={tried && nothingChosen ? t('tokens.rights.missing') : undefined}
          />
        ) : null}
        <Field
          label={t('tokens.name')}
          hint={t('tokens.name.hint')}
          error={tried && !name.trim() ? t('tokens.name.missing') : undefined}
          value={name}
          maxLength={120}
          onChange={(event) => setName(event.target.value)}
        />
        <Select
          label={t('tokens.lifetime')}
          value={days}
          options={LIFETIMES.map((value) => ({
            value: String(value),
            label: t('tokens.lifetime.days', { days: value }),
          }))}
          onChange={(event) => setDays(event.target.value)}
        />
        {create.isError ? <ErrorState description={create.error.message} /> : null}
      </form>
    </Modal>
  )
}

/** Each right by the name that a refusal gives it: "missing permission: tags.write". */
function TokenRights({
  mine,
  chosen,
  onChange,
  error,
}: {
  mine: string[]
  chosen: string[]
  onChange: (rights: string[]) => void
  error?: string
}) {
  const { t } = useI18n()
  const reads = (right: string) => right.endsWith('.read')
  const lists = [
    { legend: t('tokens.rights.read'), rights: mine.filter(reads) },
    { legend: t('tokens.rights.change'), rights: mine.filter((right) => !reads(right)) },
  ]
  return (
    <div className="flex flex-col gap-3">
      {lists.map((list) => (
        <fieldset key={list.legend}>
          <legend className="pb-1 text-caption font-semibold">{list.legend}</legend>
          <div className="grid grid-cols-2 gap-x-4 gap-y-1 max-sm:grid-cols-1">
            {[...list.rights].sort().map((right) => (
              <label key={right} className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={chosen.includes(right)}
                  onChange={(event) =>
                    onChange(
                      event.target.checked
                        ? [...chosen, right]
                        : chosen.filter((each) => each !== right),
                    )
                  }
                />
                <code className="text-caption">{right}</code>
              </label>
            ))}
          </div>
        </fieldset>
      ))}
      {error ? (
        <p role="alert" className="text-caption text-destructive">
          {error}
        </p>
      ) : null}
    </div>
  )
}
