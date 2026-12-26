// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent, type ReactNode } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  useFirstFlow,
  useFlowSenders,
  useSaveFlowSender,
  type FlowCollector,
  type FlowSender,
} from '../api/flowSenders'
import { useFlowIngestQuality } from '../api/planes'
import { useAuth } from '../auth/useAuth'
import { Badge, Button, EmptyState, Field, LoadingState, Modal, Select } from '../components'
import { CommandBlock } from '../components/CommandBlock'
import { formatInteger } from '../i18n/number'
import { useI18n } from '../i18n/useI18n'
import { CollectorConsoleLink } from './CollectorConsoleLink'
import type { RouterDraft } from './flowRouters'
import { ROUTER_MAKES, routerCommands, type RouterMake } from './routerCommands'

const PROTOCOLS = { netflow: 'NetFlow', ipfix: 'IPFIX', sflow: 'sFlow' } as const

/**
 * Connecting a router from start to finish: say which one it is, tell it where to
 * send, and watch its first record arrive. Without a collector there is nothing to
 * send to, so that comes first.
 */
export function ConnectRouter({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { t } = useI18n()
  return (
    <Modal open={open} wide onClose={onClose} title={t('router.connect')}>
      {open ? <Steps onClose={onClose} /> : null}
    </Modal>
  )
}

function Steps({ onClose }: { onClose: () => void }) {
  const { t } = useI18n()
  const navigate = useNavigate()
  const senders = useFlowSenders()
  const [router, setRouter] = useState<FlowSender>()

  if (senders.isPending) return <LoadingState label={t('router.loading')} />
  if (senders.isError)
    return (
      <p role="alert" className="text-data">
        {t('router.error')}
      </p>
    )
  const { collectors, takes_collectors: takesCollectors } = senders.data
  if (collectors.length === 0 && takesCollectors === false)
    return (
      <EmptyState
        icon="path"
        headingLevel={3}
        title={t('router.noBus.title')}
        description={t('router.noBus.body')}
      />
    )
  if (collectors.length === 0)
    return (
      <EmptyState
        icon="path"
        headingLevel={3}
        title={t('router.noCollector.title')}
        description={t('router.noCollector.body')}
        action={
          <Button
            variant="primary"
            onClick={() => void navigate('/admin?section=fleet&register_collector=flow')}
          >
            {t('router.noCollector.action')}
          </Button>
        }
      />
    )
  if (!router) return <RouterForm submitLabel={t('router.next')} onSaved={setRouter} />
  return <SendAndWatch router={router} collectors={collectors} onClose={onClose} />
}

/** Name, site and address of one router. Its address is fixed once it is known. */
export function RouterForm({
  draft,
  submitLabel,
  onSaved,
}: {
  draft?: RouterDraft
  submitLabel: string
  onSaved: (saved: FlowSender) => void
}) {
  const { t } = useI18n()
  const { permissions } = useAuth()
  const canWrite = permissions.includes('agent.write')
  const save = useSaveFlowSender()
  const senders = useFlowSenders()
  // api-error-covered: senders — a site can still be typed
  const sites = [...new Set((senders.data?.items ?? []).map((one) => one.site ?? ''))]
    .filter(Boolean)
    .sort()
  const [address, setAddress] = useState(draft?.address ?? '')
  const [name, setName] = useState(draft?.name ?? '')
  const [site, setSite] = useState(draft?.site ?? '')

  function submit(event: FormEvent) {
    event.preventDefault()
    if (!canWrite) return
    save.mutate(
      { address: address.trim(), name: name.trim(), site: site.trim() },
      { onSuccess: onSaved },
    )
  }
  return (
    <form className="flex flex-col gap-4" onSubmit={submit}>
      <Field
        label={t('router.address')}
        value={address}
        onChange={(event) => setAddress(event.target.value)}
        placeholder="192.0.2.1"
        hint={t('router.addressHint')}
        readOnly={Boolean(draft)}
        required
        dir="ltr"
      />
      <Field
        label={t('router.name')}
        value={name}
        onChange={(event) => setName(event.target.value)}
        placeholder="hq-edge-1"
        maxLength={120}
      />
      <Field
        label={t('router.site')}
        value={site}
        onChange={(event) => setSite(event.target.value)}
        placeholder="HQ"
        hint={t('router.siteHint')}
        maxLength={120}
        list="router-sites"
      />
      <datalist id="router-sites">
        {sites.map((one) => (
          <option key={one} value={one} />
        ))}
      </datalist>
      {save.isError ? (
        <p role="alert" className="text-caption text-destructive">
          {save.error.message}
        </p>
      ) : null}
      {canWrite ? null : (
        <p className="text-caption text-muted-foreground">
          {t('onboarding.permission.required', { permission: 'agent.write' })}
        </p>
      )}
      <Button
        type="submit"
        variant="primary"
        disabled={!canWrite || save.isPending || !address.trim()}
      >
        {submitLabel}
      </Button>
    </form>
  )
}

function SendAndWatch({
  router,
  collectors,
  onClose,
}: {
  router: FlowSender
  collectors: FlowCollector[]
  onClose: () => void
}) {
  const { locale, t } = useI18n()
  // One that takes the console's list is the one to send to.
  const usable = collectors.filter((one) => one.takes_list)
  const [chosen, setChosen] = useState((usable[0] ?? collectors[0]).id)
  const collector = collectors.find((one) => one.id === chosen) ?? collectors[0]
  const [picked, setPicked] = useState('')
  const address = collector.addresses.includes(picked) ? picked : collector.addresses[0]
  const [make, setMake] = useState<RouterMake>('cisco')
  const ports = Object.fromEntries(collector.listeners.map((one) => [one.protocol, one.port]))
  const commands = routerCommands(make, {
    collector: address ?? t('router.collectorAddress'),
    router: router.address,
    ports,
  })
  const arrival = useFirstFlow(router.address)
  const arrived = arrival.data?.items[0]
  const quality = useFlowIngestQuality(100)
  // api-error-covered: quality — the wait goes on without naming who was refused
  const refused = (quality.data?.items ?? []).filter((one) => one.state === 'refused')

  return (
    <div className="flex flex-col gap-5">
      <Step n={1} title={t('router.step.send', { name: router.name })}>
        {collectors.length > 1 ? (
          <Select
            label={t('router.collector')}
            value={chosen}
            onChange={(event) => setChosen(event.target.value)}
            options={collectors.map((one) => ({ value: one.id, label: one.name || one.hostname }))}
          />
        ) : null}
        {collector.takes_list ? null : (
          <CollectorConsoleLink plane="flow" collector={collector.name || collector.hostname} />
        )}
        {collector.addresses.length > 1 ? (
          <Select
            label={t('router.sendTo')}
            value={address}
            onChange={(event) => setPicked(event.target.value)}
            options={collector.addresses.map((one) => ({ value: one, label: one }))}
          />
        ) : null}
        {collector.listeners.length > 0 ? (
          <p className="text-data">
            {t('router.ports', {
              address: address ?? t('router.collectorAddress'),
              ports: collector.listeners
                .map((one) => `${PROTOCOLS[one.protocol]} ${one.port}`)
                .join(', '),
            })}
          </p>
        ) : null}
        <Select
          label={t('router.make')}
          value={make}
          onChange={(event) => setMake(event.target.value as RouterMake)}
          options={ROUTER_MAKES.map((value) => ({ value, label: t(`router.make.${value}`) }))}
        />
        {commands ? (
          <>
            {commands.heard || collector.listeners.length === 0 ? null : (
              <p role="alert" className="text-caption text-status-warning">
                {t('router.notHeard', { protocol: PROTOCOLS[commands.protocol] })}
              </p>
            )}
            <CommandBlock label={t('router.commands')} code={commands.lines} />
            {address && isName(address) ? (
              <p className="text-data">{t('router.nameHint', { name: address })}</p>
            ) : null}
            <p className="text-caption text-muted-foreground">{t('router.commandsHint')}</p>
          </>
        ) : (
          <p className="text-caption text-muted-foreground">{t('router.otherHint')}</p>
        )}
      </Step>
      <Step n={2} title={t('router.step.watch')}>
        <p role="status" className="flex flex-wrap items-center gap-2 text-data">
          {arrived ? (
            <>
              <Badge tone="success">{t('router.arrived')}</Badge>
              {t('router.arrivedDetail', { count: formatInteger(arrived.flows, locale) })}
            </>
          ) : arrival.isError ? (
            <>
              <Badge tone="warning">{t('addAgent.unknown')}</Badge>
              {t('router.unknown')}
            </>
          ) : (
            <>
              <Badge tone="neutral">{t('addAgent.waiting')}</Badge>
              {t('router.waiting')}
            </>
          )}
        </p>
        {arrived ? null : (
          <p className="text-caption text-muted-foreground">
            {t('router.stuck', { address: router.address })}
          </p>
        )}
        {arrived || refused.length === 0 ? null : (
          <p className="text-caption">
            {t('router.refusedMeanwhile', {
              addresses: refused.map((one) => one.exporter_address).join(', '),
            })}
          </p>
        )}
      </Step>
      <Button variant={arrived ? 'primary' : 'secondary'} onClick={onClose}>
        {t('admin.agentDialog.done')}
      </Button>
    </div>
  )
}

/** Whether an address has to be looked up. Many routers cannot do that, or refuse a name in this place. */
const isName = (address: string): boolean => /[g-z]/i.test(address) && !address.includes(':')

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
