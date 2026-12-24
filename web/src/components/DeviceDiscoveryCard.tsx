// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMemo, useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import styles from './DeviceDiscoveryCard.module.css'
import { Badge, type BadgeTone } from './Badge'
import { Button } from './Button'
import { Card, CardBody, CardHeader } from './Card'
import { ConfirmDialog } from './ConfirmDialog'
import { Field } from './Input'
import { Select } from './Select'
import { EmptyState, LoadingState } from './States'
import { Table } from './Table'
import { TextArea } from './TextArea'
import { useToast } from './Toast'
import { cn } from '../lib/cn'
import { useAuth } from '../auth/useAuth'
import { CollectorConsoleLink } from '../routes/CollectorConsoleLink'
import { CollectorCredential } from '../routes/CollectorCredential'
import { useI18n } from '../i18n/useI18n'
import { formatDecimal } from '../i18n/number'
import { DateTime } from '../time/DateTime'
import {
  askedAddresses,
  useCreateDiscoveryJob,
  useDeleteDiscoveryJob,
  useDeviceCollectors,
  useDiscoveryJob,
  useDiscoveryJobs,
  useMonitoredAddresses,
  useReviewDiscoveryJob,
  useRunDiscoveryJob,
  type DeviceCollector,
  type DiscoveryJob,
  type DiscoveryResult,
  type DiscoveryStatus,
} from '../api/deviceDiscovery'

const RESCANS = [0, 6, 12, 24, 168] as const
type Rescan = (typeof RESCANS)[number]
const isRescan = (hours: number): hours is Rescan => (RESCANS as readonly number[]).includes(hours)
// What the list shows: a finished scan reads "Ready to review" only while a
// found device still waits for a decision.
type ScanState = Exclude<DiscoveryStatus, 'review'> | 'review' | 'reviewed' | 'empty'
const STATUS_TONE: Record<ScanState, BadgeTone> = {
  queued: 'neutral',
  running: 'info',
  review: 'warning',
  reviewed: 'success',
  empty: 'neutral',
  failed: 'danger',
}
const scanState = (j: DiscoveryJob): ScanState => {
  if (j.status !== 'review') return j.status
  if (j.pending > 0) return 'review'
  return j.answered > 0 ? 'reviewed' : 'empty'
}

/**
 * DeviceDiscoveryCard (blind test G3): scan, review, add. An admin starts a
 * scan on one of the tenant's device collectors; the collector runs it with
 * SNMP credentials only it holds; the admin adds the devices that answered.
 */
export function DeviceDiscoveryCard() {
  const { t } = useI18n()
  const navigate = useNavigate()
  const { permissions } = useAuth()
  const canRead = permissions.includes('agent.read')
  const canWrite = permissions.includes('agent.write')
  const collectors = useDeviceCollectors()
  const jobs = useDiscoveryJobs()
  const [selectedJob, setSelectedJob] = useState<string>()
  if (!canRead) return null
  const collectorName = (id: string) =>
    collectors.data?.find((c) => c.id === id)?.name ?? id.slice(0, 8)
  return (
    <Card>
      <CardHeader
        title={t('device.discovery.title')}
        description={t('device.discovery.subtitle')}
      />
      <CardBody className={styles.stack}>
        {collectors.isLoading || jobs.isLoading ? (
          <LoadingState />
        ) : collectors.isError || jobs.isError ? (
          <p className={styles.error}>{t('device.discovery.error')}</p>
        ) : (collectors.data ?? []).length === 0 ? (
          <EmptyState
            headingLevel={3}
            title={t('device.discovery.noCollector.title')}
            description={t('device.discovery.noCollector.body')}
            action={
              canWrite ? (
                <Button
                  variant="primary"
                  onClick={() => void navigate('/admin?section=fleet&register_collector=device')}
                >
                  {t('device.discovery.noCollector.action')}
                </Button>
              ) : null
            }
          />
        ) : (
          <>
            {canWrite ? <NewScanForm collectors={collectors.data ?? []} /> : null}
            <JobsTable
              jobs={jobs.data ?? []}
              collectorName={collectorName}
              canWrite={canWrite}
              onReview={setSelectedJob}
            />
            {selectedJob ? <ReviewPanel jobID={selectedJob} canWrite={canWrite} /> : null}
          </>
        )}
      </CardBody>
    </Card>
  )
}

const SNMP = { snmpv2c: 'SNMPv2c', snmpv3: 'SNMPv3' } as const

function NewScanForm({ collectors }: { collectors: DeviceCollector[] }) {
  const { t } = useI18n()
  const { push } = useToast()
  const create = useCreateDiscoveryJob()
  const [collector, setCollector] = useState(collectors[0]?.id ?? '')
  const [name, setName] = useState('')
  const [ranges, setRanges] = useState('')
  const [credential, setCredential] = useState('')
  const [transport, setTransport] = useState<'snmpv2c' | 'snmpv3'>('snmpv2c')
  const [rescan, setRescan] = useState(0)
  // What the chosen collector can scan with. It says so itself, so nobody has to know.
  const chosen = collectors.find((one) => one.id === collector)
  const known = (chosen?.credentials ?? []).flatMap((one) =>
    one.transports.flatMap((kind) => (kind === 'gnmi' ? [] : [{ name: one.name, kind }])),
  )
  const [picked, setPicked] = useState(0)
  // One that has not named them, because it never asked for work or is of an older version,
  // may still have some: then the name is typed. One that says it has none is told how to get one.
  const typed = chosen?.credentials === undefined
  const wanted = ranges
    .split(/[\n,]+/)
    .map((r) => r.trim())
    .filter(Boolean)
  // Without a name, a scan goes by what it scans.
  const title = name.trim() || (wanted[0] ?? '').slice(0, 120)
  const use = typed
    ? { name: credential.trim(), transport }
    : known.length > 0
      ? {
          name: known[Math.min(picked, known.length - 1)].name,
          transport: known[Math.min(picked, known.length - 1)].kind,
        }
      : { name: '', transport }

  const submit = (event: FormEvent) => {
    event.preventDefault()
    create.mutate(
      {
        name: title,
        collector_id: collector,
        ranges: wanted,
        credentials: [use],
        rescan_hours: rescan,
      },
      {
        onSuccess: () => {
          push({
            tone: 'success',
            title: t('device.discovery.started', { name: title }),
            message: t('device.discovery.startedHint'),
          })
          setName('')
        },
      },
    )
  }
  const version = (
    <Select
      label={t('device.discovery.transport')}
      value={transport}
      onChange={(e) => setTransport(e.target.value as 'snmpv2c' | 'snmpv3')}
      options={Object.entries(SNMP).map(([value, label]) => ({ value, label }))}
    />
  )
  return (
    <form className={styles.form} onSubmit={submit} aria-label={t('device.discovery.form.label')}>
      <div className={styles.grid}>
        <Select
          label={t('device.discovery.collector')}
          hint={
            <>
              {t('device.discovery.collectorHint')}{' '}
              <Link to="/admin?section=fleet&register_collector=device">
                {t('device.discovery.anotherCollector')}
              </Link>
            </>
          }
          value={collector}
          onChange={(e) => setCollector(e.target.value)}
          options={collectors.map((c) => ({ value: c.id, label: c.name }))}
        />
        <Field
          label={t('device.discovery.name')}
          value={name}
          maxLength={120}
          placeholder={title}
          onChange={(e) => setName(e.target.value)}
        />
        <Select
          label={t('device.discovery.rescan')}
          value={String(rescan)}
          onChange={(e) => setRescan(Number(e.target.value))}
          options={RESCANS.map((h) => ({
            value: String(h),
            label: t(`device.discovery.rescan.${h}`),
          }))}
        />
      </div>
      <TextArea
        label={t('device.discovery.ranges')}
        hint={t('device.discovery.rangesHint')}
        rows={3}
        value={ranges}
        onChange={(e) => setRanges(e.target.value)}
      />
      {typed ? (
        <>
          <div className={styles.grid}>
            <Field
              label={t('device.discovery.credential')}
              hint={t('device.discovery.credentialHint')}
              value={credential}
              maxLength={128}
              onChange={(e) => setCredential(e.target.value)}
            />
            {version}
          </div>
          {chosen && !chosen.linked ? (
            <CollectorConsoleLink plane="device" collector={chosen.name || chosen.hostname} />
          ) : null}
        </>
      ) : known.length === 0 ? (
        <>
          <div className={styles.grid}>{version}</div>
          <CollectorCredential kind={transport} collector={chosen.name || chosen.hostname} />
        </>
      ) : (
        <Select
          label={t('device.discovery.credentialPick')}
          hint={t('device.discovery.credentialPickHint')}
          value={String(Math.min(picked, known.length - 1))}
          onChange={(e) => setPicked(Number(e.target.value))}
          options={known.map((one, index) => ({
            value: String(index),
            label: `${one.name} (${SNMP[one.kind]})`,
          }))}
        />
      )}
      {create.isError ? (
        <p className={styles.error} role="alert">
          {create.error instanceof Error ? create.error.message : t('device.discovery.error')}
        </p>
      ) : null}
      <div className={styles.actions}>
        <Button type="submit" variant="primary" disabled={create.isPending || !title || !use.name}>
          {create.isPending ? t('device.discovery.starting') : t('device.discovery.start')}
        </Button>
      </div>
    </form>
  )
}

function JobsTable({
  jobs,
  collectorName,
  canWrite,
  onReview,
}: {
  jobs: DiscoveryJob[]
  collectorName: (id: string) => string
  canWrite: boolean
  onReview: (id: string) => void
}) {
  const { t, locale } = useI18n()
  const run = useRunDiscoveryJob()
  const remove = useDeleteDiscoveryJob()
  const [deleting, setDeleting] = useState<DiscoveryJob>()
  if (jobs.length === 0) return null
  return (
    <>
      <Table<DiscoveryJob>
        caption={t('device.discovery.jobs')}
        rows={jobs}
        rowKey={(j) => j.id}
        columns={[
          {
            key: 'name',
            header: t('device.discovery.col.name'),
            render: (j) => (
              <span className={cn(styles.cellStack, styles.nameCell)}>
                <strong>{j.name}</strong>
                <span className={cn(styles.muted, styles.nowrap)}>
                  {collectorName(j.collector_id)}
                </span>
              </span>
            ),
          },
          {
            key: 'ranges',
            header: t('device.discovery.col.ranges'),
            render: (j) => <code dir="ltr">{j.ranges.join(', ')}</code>,
          },
          {
            key: 'status',
            header: t('device.discovery.col.status'),
            render: (j) => (
              <span className={styles.cellStack}>
                <Badge tone={STATUS_TONE[scanState(j)]} className={styles.nowrap}>
                  {t(`device.discovery.status.${scanState(j)}`)}
                </Badge>
                <span className={styles.muted}>
                  {t(j.answered > 0 ? 'device.discovery.counts' : 'device.discovery.asked', {
                    answered: formatDecimal(j.answered, locale),
                    asked: formatDecimal(askedAddresses(j.ranges), locale),
                    pending: formatDecimal(j.pending, locale),
                  })}
                </span>
                <span className={styles.muted}>
                  {isRescan(j.rescan_hours) ? t(`device.discovery.rescan.${j.rescan_hours}`) : null}
                  {j.next_run_at ? (
                    <>
                      {' · '}
                      {t('device.discovery.col.next')} <DateTime value={j.next_run_at} />
                    </>
                  ) : null}
                </span>
                {j.last_error ? <span className={styles.error}>{j.last_error}</span> : null}
              </span>
            ),
          },
          {
            key: 'actions',
            header: t('device.discovery.col.actions'),
            render: (j) => (
              <span className={styles.actions}>
                <Button
                  size="sm"
                  onClick={() => onReview(j.id)}
                  aria-label={t('device.discovery.review', { name: j.name })}
                >
                  {t('device.discovery.reviewButton')}
                </Button>
                {canWrite ? (
                  <>
                    <Button
                      size="sm"
                      variant="ghost"
                      disabled={run.isPending || j.status === 'running'}
                      onClick={() => run.mutate(j.id)}
                      aria-label={t('device.discovery.runAgain', { name: j.name })}
                    >
                      ↻
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => setDeleting(j)}
                      aria-label={t('device.discovery.delete', { name: j.name })}
                    >
                      ✕
                    </Button>
                  </>
                ) : null}
              </span>
            ),
          },
        ]}
      />
      {run.isError ? (
        <p className={styles.error} role="alert">
          {run.error instanceof Error ? run.error.message : t('device.discovery.error')}
        </p>
      ) : null}
      <ConfirmDialog
        open={deleting !== undefined}
        title={t('device.discovery.deleteTitle')}
        confirmLabel={t('device.discovery.deleteConfirm')}
        confirmVariant="danger"
        pending={remove.isPending}
        onConfirm={() =>
          deleting &&
          remove.mutate(deleting.id, {
            onSuccess: () => setDeleting(undefined),
            onError: () => setDeleting(undefined),
          })
        }
        onClose={() => setDeleting(undefined)}
      >
        <p>{t('device.discovery.deleteBody', { name: deleting?.name ?? '' })}</p>
      </ConfirmDialog>
    </>
  )
}

function ReviewPanel({ jobID, canWrite }: { jobID: string; canWrite: boolean }) {
  const { t, locale } = useI18n()
  const view = useDiscoveryJob(jobID)
  const review = useReviewDiscoveryJob()
  // api-error-covered: monitored — without the list, a device that is monitored already reads "To review"
  const monitored = useMonitoredAddresses()
  const [chosen, setChosen] = useState<string[]>([])
  const results = useMemo(() => view.data?.results ?? [], [view.data])
  if (view.isLoading) return <LoadingState />
  if (view.isError || !view.data)
    return <p className={styles.error}>{t('device.discovery.error')}</p>
  const decide = (approve: boolean) =>
    review.mutate(
      { id: jobID, approve: approve ? chosen : [], ignore: approve ? [] : chosen },
      { onSuccess: () => setChosen([]) },
    )
  const decisionTone: Record<DiscoveryResult['decision'], BadgeTone> = {
    pending: 'warning',
    approved: 'success',
    ignored: 'neutral',
  }
  return (
    <section
      className={styles.stack}
      aria-label={t('device.discovery.results.title', { name: view.data.job.name })}
    >
      <h3 className={styles.heading}>
        {t('device.discovery.results.title', { name: view.data.job.name })}
      </h3>
      {results.length === 0 ? (
        <p className={styles.muted}>{t('device.discovery.results.empty')}</p>
      ) : (
        <>
          <Table<DiscoveryResult>
            caption={t('device.discovery.results.title', { name: view.data.job.name })}
            rows={results}
            rowKey={(r) => r.address}
            columns={[
              {
                key: 'select',
                header: t('device.discovery.col.select'),
                render: (r) => (
                  <input
                    type="checkbox"
                    disabled={!canWrite}
                    aria-label={t('device.discovery.selectDevice', { address: r.address })}
                    checked={chosen.includes(r.address)}
                    onChange={(e) =>
                      setChosen((c) =>
                        e.target.checked ? [...c, r.address] : c.filter((a) => a !== r.address),
                      )
                    }
                  />
                ),
              },
              {
                key: 'address',
                header: t('device.discovery.col.address'),
                render: (r) => <code dir="ltr">{r.address}</code>,
              },
              {
                key: 'name',
                header: t('device.discovery.col.sysName'),
                render: (r) => r.device.sys_name || '—',
              },
              {
                key: 'role',
                header: t('device.discovery.col.role'),
                render: (r) =>
                  r.device.role
                    ? `${r.device.role}${
                        r.device.confidence
                          ? ` (${formatDecimal(r.device.confidence * 100, locale, { maximumFractionDigits: 0 })}%)`
                          : ''
                      }`
                    : '—',
              },
              {
                key: 'decision',
                header: t('device.discovery.col.decision'),
                render: (r) => {
                  const already = r.decision === 'pending' && monitored.data?.has(r.address)
                  return (
                    <Badge
                      tone={already ? 'neutral' : decisionTone[r.decision]}
                      className={styles.nowrap}
                    >
                      {t(`device.discovery.decision.${already ? 'already' : r.decision}`)}
                    </Badge>
                  )
                },
              },
            ]}
          />
          {canWrite ? (
            <div className={styles.actions}>
              <Button
                variant="primary"
                disabled={chosen.length === 0 || review.isPending}
                onClick={() => decide(true)}
              >
                {t('device.discovery.approve')}
              </Button>
              <Button
                disabled={chosen.length === 0 || review.isPending}
                onClick={() => decide(false)}
              >
                {t('device.discovery.ignore')}
              </Button>
            </div>
          ) : null}
          {review.isError ? (
            <p className={styles.error} role="alert">
              {review.error instanceof Error ? review.error.message : t('device.discovery.error')}
            </p>
          ) : null}
        </>
      )}
    </section>
  )
}
