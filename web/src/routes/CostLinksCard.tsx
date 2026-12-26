// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import {
  useCostLinks,
  useDeleteCostLink,
  useSaveCostLink,
  type CostLink,
  type CostLinkMonth,
} from '../api/costLinks'
import { useInterfaceOutlook } from '../api/interfaceOutlook'
import { useAuth } from '../auth/useAuth'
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
} from '../components'
import { RowActionsMenu } from '../components/RowActionsMenu'
import { formatNumber, formatPercentValue, formatUnit } from '../i18n/number'
import { useI18n } from '../i18n/useI18n'

/** What the links to transit providers, peers and exchanges cost for what they carry. */
export function CostLinksCard() {
  const { t, locale } = useI18n()
  const { permissions } = useAuth()
  const canRead = permissions.includes('flow.agreements.read')
  const canWrite = permissions.includes('flow.agreements.write')
  const links = useCostLinks(canRead)
  const remove = useDeleteCostLink()
  const [editing, setEditing] = useState<CostLink | 'new'>()
  const [removing, setRemoving] = useState<CostLink>()
  if (!canRead) return null
  const rows = links.data?.items ?? []
  const money = (amount: number, link: CostLink) =>
    formatNumber(amount, locale, {
      style: 'currency',
      currency: link.currency,
      maximumFractionDigits: amount !== 0 && Math.abs(amount) < 10 ? 2 : 0,
    })
  const mbps = (value: number) =>
    formatUnit(value, 'Mbps', locale, { maximumFractionDigits: value < 10 ? 1 : 0 })
  const month = (link: CostLink, value: CostLinkMonth | undefined) =>
    value ? (
      <>
        <strong>{money(value.cost, link)}</strong>
        <span className="block text-caption text-muted-foreground">
          {t(value.direction === 'in' ? 'links.used.in' : 'links.used.out', {
            rate: mbps(value.used_mbps),
          })}
        </span>
        {value.unused_cost ? (
          <span className="block text-caption text-muted-foreground">
            {t('links.unused', { cost: money(value.unused_cost, link) })}
          </span>
        ) : null}
        {value.measured_share < 0.95 ? (
          <span className="block text-caption text-muted-foreground">
            {t('links.measured', {
              share: formatPercentValue(Math.max(1, value.measured_share * 100), locale, {
                maximumFractionDigits: 0,
              }),
            })}
          </span>
        ) : null}
      </>
    ) : (
      <span className="text-muted-foreground">{t('links.unmeasured')}</span>
    )
  return (
    <Card>
      <CardHeader
        title={t('links.title')}
        description={t('links.description')}
        actions={
          canWrite ? (
            <Button
              variant={rows.length ? 'secondary' : 'primary'}
              onClick={() => setEditing('new')}
            >
              {t('links.add')}
            </Button>
          ) : undefined
        }
      />
      <CardBody>
        {links.isPending ? (
          <LoadingState />
        ) : links.isError ? (
          <ErrorState description={t('links.error')} />
        ) : (
          <Table
            caption={t('links.title')}
            rows={rows}
            rowKey={(link) => link.id}
            columns={[
              {
                key: 'link',
                header: t('links.link'),
                render: (link) => (
                  <>
                    <strong>{link.name}</strong>
                    <span className="block text-caption text-muted-foreground">
                      {`${link.device_name || link.device} · ${link.if_name || link.if_index}`}
                    </span>
                  </>
                ),
              },
              {
                key: 'terms',
                header: t('links.terms'),
                render: (link) => (
                  <>
                    {link.price_per_mbps > 0 ? (
                      <span className="block">
                        {t('links.price.each', { price: money(link.price_per_mbps, link) })}
                      </span>
                    ) : null}
                    <span className="block text-caption text-muted-foreground">
                      {[
                        link.speed_mbps > 0
                          ? t('links.speed.of', { rate: mbps(link.speed_mbps) })
                          : '',
                        link.commit_mbps > 0
                          ? t('links.commit.of', { rate: mbps(link.commit_mbps) })
                          : '',
                        link.monthly_fee > 0
                          ? t('links.fee.of', { fee: money(link.monthly_fee, link) })
                          : '',
                      ]
                        .filter(Boolean)
                        .join(', ')}
                    </span>
                  </>
                ),
              },
              {
                key: 'now',
                header: t('links.now'),
                numeric: true,
                render: (link) => month(link, link.this_month),
              },
              {
                key: 'each',
                header: t('links.each'),
                numeric: true,
                render: (link) =>
                  link.this_month?.cost_per_mbps ? money(link.this_month.cost_per_mbps, link) : '—',
              },
              {
                key: 'last',
                header: t('links.last'),
                numeric: true,
                render: (link) => month(link, link.last_month),
              },
              ...(canWrite
                ? [
                    {
                      key: 'actions',
                      header: t('links.actions'),
                      render: (link: CostLink) => (
                        <RowActionsMenu
                          label={t('links.actions.for', { name: link.name })}
                          actions={[
                            { label: t('links.change'), onSelect: () => setEditing(link) },
                            {
                              label: t('links.remove'),
                              tone: 'danger' as const,
                              onSelect: () => setRemoving(link),
                            },
                          ]}
                        />
                      ),
                    },
                  ]
                : []),
            ]}
            empty={
              <EmptyState icon="cost" title={t('links.none')} description={t('links.none.body')} />
            }
          />
        )}
      </CardBody>
      {editing ? (
        <LinkDialog
          link={editing === 'new' ? undefined : editing}
          onClose={() => setEditing(undefined)}
        />
      ) : null}
      <ConfirmDialog
        open={removing !== undefined}
        title={t('links.remove.title', { name: removing?.name ?? '' })}
        confirmLabel={t('links.remove')}
        pending={remove.isPending}
        onClose={() => {
          remove.reset()
          setRemoving(undefined)
        }}
        onConfirm={() =>
          removing && remove.mutate(removing.id, { onSuccess: () => setRemoving(undefined) })
        }
      >
        <p>{t('links.remove.body')}</p>
        {remove.isError ? <ErrorState description={remove.error.message} /> : null}
      </ConfirmDialog>
    </Card>
  )
}

function LinkDialog({ link, onClose }: { link?: CostLink; onClose: () => void }) {
  const { t } = useI18n()
  const { permissions } = useAuth()
  const save = useSaveCostLink()
  // api-error-covered: interfaces — the dialog then says that no interface is known
  const interfaces = useInterfaceOutlook(80, permissions.includes('metrics.read'))
  const [name, setName] = useState(link?.name ?? '')
  const [where, setWhere] = useState(
    link ? JSON.stringify([link.device, link.if_name, link.if_index]) : '',
  )
  const [speed, setSpeed] = useState(link?.speed_mbps ? String(link.speed_mbps) : '')
  const [price, setPrice] = useState(link?.price_per_mbps ? String(link.price_per_mbps) : '')
  const [commit, setCommit] = useState(link?.commit_mbps ? String(link.commit_mbps) : '')
  const [fee, setFee] = useState(link?.monthly_fee ? String(link.monthly_fee) : '')
  const [currency, setCurrency] = useState(link?.currency ?? 'USD')

  const known = new Map(
    (interfaces.data?.items ?? []).map((one) => [
      JSON.stringify([one.device, one.if_name ?? '', one.if_index ?? '']),
      `${one.device_name || one.device} · ${one.if_name || one.if_index}`,
    ]),
  )
  // The interface of a stored price stays a choice when its device is gone.
  if (link && where && !known.has(where)) known.set(where, `${link.device} · ${link.if_name}`)
  const options = [...known]
    .map(([value, label]) => ({ value, label }))
    .sort((a, b) => a.label.localeCompare(b.label, undefined, { numeric: true }))

  function submit(event: FormEvent) {
    event.preventDefault()
    const [device, ifName, ifIndex] = JSON.parse(where) as [string, string, string]
    save.mutate(
      {
        id: link?.id,
        link: {
          name: name.trim(),
          device,
          if_name: ifName,
          if_index: ifIndex,
          speed_mbps: Number(speed || 0),
          price_per_mbps: Number(price || 0),
          commit_mbps: Number(commit || 0),
          monthly_fee: Number(fee || 0),
          currency: currency.trim(),
        },
      },
      { onSuccess: onClose },
    )
  }
  return (
    <Modal
      open
      onClose={onClose}
      title={link ? t('links.change.title', { name: link.name }) : t('links.add')}
    >
      {interfaces.isLoading ? (
        <LoadingState />
      ) : options.length === 0 ? (
        <EmptyState
          title={t('links.nointerface')}
          description={t('links.nointerface.body')}
          action={<Link to="/planes/device">{t('links.nointerface.action')}</Link>}
        />
      ) : (
        <form className="flex flex-col gap-4" onSubmit={submit}>
          <Field
            label={t('links.name')}
            required
            maxLength={120}
            placeholder="Transit A"
            value={name}
            onChange={(event) => setName(event.target.value)}
          />
          <Select
            label={t('links.interface')}
            required
            value={where}
            options={[{ value: '', label: t('links.interface.choose') }, ...options]}
            onChange={(event) => setWhere(event.target.value)}
          />
          <Field
            label={t('links.speed')}
            hint={t('links.speed.hint')}
            type="number"
            min="0"
            step="any"
            value={speed}
            onChange={(event) => setSpeed(event.target.value)}
          />
          <div className="grid gap-4 sm:grid-cols-2">
            <Field
              label={t('links.price')}
              hint={t('links.price.hint')}
              type="number"
              min="0"
              step="any"
              required={!speed}
              value={price}
              onChange={(event) => setPrice(event.target.value)}
            />
            <Field
              label={t('links.currency')}
              required
              pattern="[A-Za-z]{3}"
              maxLength={3}
              value={currency}
              onChange={(event) => setCurrency(event.target.value.toUpperCase())}
            />
            <Field
              label={t('links.commit')}
              hint={t('links.commit.hint')}
              type="number"
              min="0"
              step="any"
              value={commit}
              onChange={(event) => setCommit(event.target.value)}
            />
            <Field
              label={t('links.fee')}
              hint={t('links.fee.hint')}
              type="number"
              min="0"
              step="any"
              value={fee}
              onChange={(event) => setFee(event.target.value)}
            />
          </div>
          {save.isError ? (
            <p role="alert" className="text-data text-destructive">
              {save.error.message}
            </p>
          ) : null}
          <div className="flex gap-2">
            <Button type="submit" variant="primary" disabled={save.isPending || !where}>
              {t('links.save')}
            </Button>
            <Button onClick={onClose}>{t('links.cancel')}</Button>
          </div>
        </form>
      )}
    </Modal>
  )
}
