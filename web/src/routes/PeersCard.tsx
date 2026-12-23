// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { usePeeringCandidates } from '../api/peers'
import type { PeeringCandidate } from '../api/sdk.gen'
import { useAuth } from '../auth/useAuth'
import {
  Button,
  Card,
  CardBody,
  CardHeader,
  EmptyState,
  ErrorState,
  Field,
  LoadingState,
  Select,
  Table,
} from '../components'
import { formatDuration, formatScaledBitRate } from '../i18n/number'
import { useI18n } from '../i18n/useI18n'
import { PublicDataPrompt } from './PublicData'
import { parseNetworks } from './routeLookup'

const WINDOWS = [
  { value: '1h', label: 'peers.window.hour', seconds: 3_600 },
  { value: '24h', label: 'peers.window.day', seconds: 86_400 },
  { value: '168h', label: 'peers.window.week', seconds: 604_800 },
  { value: '720h', label: 'peers.window.month', seconds: 2_592_000 },
] as const

const POLICIES = ['Open', 'Selective', 'Restrictive', 'No'] as const

/** Who most traffic goes to and comes from, and where to meet them without a provider. */
export function PeersCard() {
  const { t, locale } = useI18n()
  const { permissions } = useAuth()
  const [text, setText] = useState('')
  const [own, setOwn] = useState('')
  const [span, setSpan] = useState<string>('24h')
  const [bad, setBad] = useState(false)
  const list = usePeeringCandidates(own, span)
  if (!permissions.includes('flow.read')) return null
  const seconds = list.data?.measured_seconds ?? 1
  const rate = (bytes: number) => formatScaledBitRate((bytes * 8) / seconds, locale)

  function submit(event: FormEvent) {
    event.preventDefault()
    const networks = parseNetworks(text)
    const wrong = !networks || networks.length > 1
    setBad(wrong)
    if (!wrong) setOwn(networks[0] ? String(networks[0]) : '')
  }

  return (
    <Card>
      <CardHeader title={t('peers.title')} description={t('peers.description')} />
      <CardBody>
        <div className="flex flex-col gap-4">
          <form className="flex flex-wrap items-start gap-3" onSubmit={submit}>
            <Field
              label={t('peers.own')}
              hint={t('peers.own.hint')}
              error={bad ? t('route.watch.networks.bad') : undefined}
              value={text}
              dir="ltr"
              inputMode="numeric"
              autoComplete="off"
              onChange={(event) => setText(event.target.value)}
            />
            <Select
              label={t('peers.window')}
              value={span}
              onChange={(event) => setSpan(event.target.value)}
              options={WINDOWS.map((each) => ({ value: each.value, label: t(each.label) }))}
            />
            <Button className="mt-6" type="submit" variant="secondary">
              {t('peers.apply')}
            </Button>
          </form>
          {list.isPending ? (
            <LoadingState label={t('peers.loading')} />
          ) : list.isError ? (
            <ErrorState description={t('peers.error')} />
          ) : list.data.items.length === 0 ? (
            !list.data.ingest_running ? (
              <EmptyState
                icon="path"
                title={t('peers.empty.flow.title')}
                description={t('peers.empty.flow.body')}
                action={<Link to="/planes/flow">{t('peers.empty.flow.action')}</Link>}
              />
            ) : list.data.directory_on ? (
              <p role="status">{t('peers.empty.waiting')}</p>
            ) : (
              <PublicDataPrompt source="networks">
                <p>{t('peers.empty.names')}</p>
              </PublicDataPrompt>
            )
          ) : (
            <>
              {list.data.directory_on ? null : (
                <PublicDataPrompt source="networks">
                  <p>{t('peers.directory.off')}</p>
                </PublicDataPrompt>
              )}
              {list.data.directory_error ? (
                <p role="status">{t('peers.directory.failed')}</p>
              ) : null}
              {seconds < list.data.window_seconds ? (
                <p className="text-caption text-muted-foreground">
                  {t('peers.partial', { lasted: formatDuration(seconds, locale) })}
                </p>
              ) : null}
              <Table
                caption={t('peers.title')}
                rows={list.data.items}
                rowKey={(item) => String(item.asn)}
                columns={[
                  {
                    key: 'network',
                    header: t('peers.column.network'),
                    render: (item) => (
                      <span>
                        <strong>{item.name || `AS${item.asn}`}</strong>
                        {item.name ? (
                          <span className="block text-caption text-muted-foreground">
                            AS{item.asn}
                          </span>
                        ) : null}
                      </span>
                    ),
                  },
                  {
                    key: 'rate',
                    header: t('peers.column.traffic'),
                    numeric: true,
                    render: (item) => (
                      <strong>{formatScaledBitRate(item.bits_per_second, locale)}</strong>
                    ),
                  },
                  {
                    key: 'in',
                    header: t('peers.column.in'),
                    numeric: true,
                    render: (item) => rate(item.bytes_in),
                  },
                  {
                    key: 'out',
                    header: t('peers.column.out'),
                    numeric: true,
                    render: (item) => rate(item.bytes_out),
                  },
                  ...(list.data.directory_on
                    ? [
                        {
                          key: 'meet',
                          header: t('peers.column.meet'),
                          render: (item: PeeringCandidate) => (
                            <Meeting item={item} known={list.data.own_exchanges.length > 0} />
                          ),
                        },
                        {
                          key: 'policy',
                          header: t('peers.column.policy'),
                          render: (item: PeeringCandidate) => {
                            const policy = POLICIES.find((each) => each === item.policy)
                            return policy ? t(`peers.policy.${policy}`) : t('peers.meet.unknown')
                          },
                        },
                      ]
                    : []),
                ]}
              />
              {list.data.directory_on ? (
                <p className="text-caption text-muted-foreground">{t('peers.source')}</p>
              ) : null}
            </>
          )}
        </div>
      </CardBody>
    </Card>
  )
}

function Meeting({ item, known }: { item: PeeringCandidate; known: boolean }) {
  const { t } = useI18n()
  if (item.shared.length > 0) return item.shared.map((exchange) => exchange.name).join(', ')
  if (item.exchanges === 0) return t('peers.meet.unknown')
  return t(known ? 'peers.meet.none' : 'peers.meet.count', { count: item.exchanges })
}
