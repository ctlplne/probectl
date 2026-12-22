// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { getAlertDDoSReceipt } from '../api/alerts'
import { useCreateDashboard } from '../api/dashboardReporting'
import { getIncidentDDoSReport, incidentDDoSReceiptReference, type Signal } from '../api/incidents'
import type { IncidentDDoSReport } from '../api/sdk.gen'
import { useAuth } from '../auth/useAuth'
import {
  Button,
  Card,
  CardBody,
  CardHeader,
  ErrorState,
  LoadingState,
  Table,
  type Column,
} from '../components'
import { DDoSAssessmentEvidence } from './FlowDDoSAssessmentCard'
import { IncidentRoutingProposal } from './IncidentRoutingProposal'
import styles from './incidentDDoSReceipt.module.css'
import { DateTime } from '../time/DateTime'

// The proposal re-reads the finding's traffic over the finding's own period, and
// the control plane reads these. Faster rules exist; they cannot size a proposal.
const proposalWindows = [60, 120, 300]

const mitigationLabels = new Map([
  ['rtbh_review', 'RTBH'],
  ['flowspec_review', 'FlowSpec'],
  ['diversion_preview', 'Diversion'],
])

export function IncidentDDoSReceipt({
  signal,
  incidentID,
  allowRoutingReview = false,
}: {
  signal?: Signal
  incidentID: string
  allowRoutingReview?: boolean
}) {
  const reference = incidentDDoSReceiptReference(signal)
  if (!reference) return null
  const { rule, fingerprint, episode } = reference
  return (
    <DDoSReceipt
      key={episode}
      rule={rule}
      fingerprint={fingerprint}
      episode={episode}
      incidentID={incidentID}
      allowRoutingReview={allowRoutingReview}
    />
  )
}

function DDoSReceipt({
  rule,
  fingerprint,
  episode,
  incidentID,
  allowRoutingReview,
}: {
  rule: string
  fingerprint: string
  episode: string
  incidentID: string
  allowRoutingReview: boolean
}) {
  const [open, setOpen] = useState(false)
  const [reviewing, setReviewing] = useState(false)
  const [reportOpen, setReportOpen] = useState(false)
  const { tenant, user, permissions } = useAuth()
  const saveReport = useCreateDashboard()
  const canRead = ['alert.read', 'ai.query', 'flow.read'].every((permission) =>
    permissions.includes(permission),
  )
  const receipt = useQuery({
    queryKey: ['alert-ddos-receipt', tenant.id, user.id, permissions.join(','), rule, fingerprint],
    queryFn: ({ signal }) => getAlertDDoSReceipt(tenant.id, rule, fingerprint, signal),
    enabled: canRead && open,
    gcTime: 0,
  })
  const result = receipt.isSuccess && !receipt.isFetching ? receipt.data : undefined
  const matched = result?.incident_id === incidentID && result.episode_id === episode
  const windowSeconds = result
    ? (Date.parse(result.current.after.to) - Date.parse(result.current.after.from)) / 1000
    : 0
  const report = useQuery({
    queryKey: [
      'incident-ddos-report',
      tenant.id,
      user.id,
      permissions.join(','),
      incidentID,
      rule,
      fingerprint,
    ],
    queryFn: ({ signal }) =>
      getIncidentDDoSReport(tenant.id, incidentID, rule, fingerprint, signal),
    enabled: canRead && matched && reportOpen,
    gcTime: 0,
  })
  if (!canRead) return null
  return (
    <Card>
      <CardHeader title="Traffic pressure receipt" />
      <CardBody>
        {!open && <Button onClick={() => setOpen(true)}>Show original traffic evidence</Button>}
        {open && receipt.isFetching && <LoadingState label="Loading original traffic evidence" />}
        {open && receipt.isError && (
          <ErrorState title="Traffic evidence unavailable" description={receipt.error.message} />
        )}
        {open && result && matched && (
          <>
            <h3>First qualifying window</h3>
            <DDoSAssessmentEvidence result={result.previous} />
            <h3>Second qualifying window</h3>
            <DDoSAssessmentEvidence result={result.current} />
            {!reportOpen ? (
              <Button variant="secondary" onClick={() => setReportOpen(true)}>
                Open DDoS incident report
              </Button>
            ) : null}
            {reportOpen && report.isFetching ? (
              <LoadingState label="Loading DDoS incident report" />
            ) : null}
            {reportOpen && report.isError ? (
              <ErrorState title="DDoS report unavailable" description={report.error.message} />
            ) : null}
            {reportOpen && report.isSuccess && !report.isFetching ? (
              <>
                <IncidentTrafficReport report={report.data} />
                {permissions.includes('metrics.write') ? (
                  <Button
                    variant="secondary"
                    disabled={saveReport.isPending || saveReport.isSuccess}
                    onClick={() =>
                      saveReport.mutate({
                        name: `DDoS incident ${incidentID.slice(0, 8)}`,
                        preset: 'operator',
                        shared: false,
                        definition: {
                          ddos_report: {
                            incident_id: incidentID,
                            rule_id: rule,
                            receipt_fingerprint: fingerprint,
                          },
                          provenance: [
                            'Tenant traffic assessment receipt and retained observations.',
                          ],
                          redaction_state: 'Tenant-scoped source data',
                          coverage_limitations: [
                            'Source contributions and rates cover the observed windows.',
                          ],
                        },
                      })
                    }
                  >
                    Save incident report
                  </Button>
                ) : null}
                {saveReport.isSuccess ? <p role="status">Saved to your dashboards.</p> : null}
                {saveReport.isError ? <p role="alert">{saveReport.error.message}</p> : null}
              </>
            ) : null}
            {allowRoutingReview && result.current.direction === 'ingress' ? (
              !proposalWindows.includes(windowSeconds) ? (
                <p>
                  A routing proposal needs a finding measured over 1, 2 or 5 minutes. This one
                  covers {windowSeconds} seconds, so prepare it from a rule with a longer period.
                </p>
              ) : reviewing ? (
                <IncidentRoutingProposal
                  key={`${tenant.id}:${user.id}:${episode}`}
                  rule={rule}
                  receipt={fingerprint}
                  prefix={result.current.prefix}
                  windowSeconds={windowSeconds}
                />
              ) : (
                <Button variant="secondary" onClick={() => setReviewing(true)}>
                  Prepare routing proposal
                </Button>
              )
            ) : null}
          </>
        )}
        {open && result && !matched && (
          <ErrorState title="Traffic evidence does not match this incident" />
        )}
      </CardBody>
    </Card>
  )
}

type TopSource = IncidentDDoSReport['top_sources'][number]

const sourceColumns: Column<TopSource>[] = [
  { key: 'address', header: 'Source', render: (source) => source.address },
  { key: 'bytes', header: 'Bytes', numeric: true, render: (source) => source.bytes },
  { key: 'packets', header: 'Packets', numeric: true, render: (source) => source.packets },
]

function IncidentTrafficReport({ report }: { report: IncidentDDoSReport }) {
  return (
    <section aria-label="DDoS incident report" className={styles.report}>
      <h3>DDoS incident report</h3>
      <dl className={styles.facts}>
        <dt>Observed period</dt>
        <dd>
          <DateTime value={report.from} /> – <DateTime value={report.to} />
        </dd>
        <dt>Observed duration</dt>
        <dd>{report.observed_seconds} seconds</dd>
        <dt>Peak window-average bit rate</dt>
        <dd>{report.peak_bit_rate.per_second} bits per second</dd>
        <dt>Peak window-average packet rate</dt>
        <dd>{report.peak_packet_rate.per_second} packets per second</dd>
      </dl>
      <p>Rates divide the totals from flow reports ending in each window by the window duration.</p>
      <h4>Top observed source addresses by bytes</h4>
      <Table
        caption="Top observed source addresses by bytes"
        columns={sourceColumns}
        rows={report.top_sources}
        rowKey={(source) => source.address}
      />
      <h4>Recorded mitigation decisions</h4>
      {report.actions_visible ? (
        report.actions?.length ? (
          <ul>
            {report.actions.map((action) => (
              <li key={action.proposal_id}>
                {mitigationLabels.get(action.kind) ?? 'Mitigation'} · {action.state} ·{' '}
                <DateTime value={action.decided_at ?? action.created_at} />
              </li>
            ))}
          </ul>
        ) : (
          <p>No recorded mitigation decisions for this receipt.</p>
        )
      ) : (
        <p>Mitigation decisions require access to remediation proposals.</p>
      )}
    </section>
  )
}
