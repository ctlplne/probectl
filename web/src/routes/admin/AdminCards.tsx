// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { AdminQueryError } from './AdminQueryError'
import { useState } from 'react'
import styles from '../pages.module.css'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  Column,
  EmptyState,
  Field,
  Modal,
  Select,
  StatusDot,
  Table,
} from '../../components'
import { DiversionReviewDialog } from '../../components/DiversionReviewDialog'
import { RoutingTransferReviewDialog } from '../../components/RoutingTransferReviewDialog'
import { FlowSpecEvidence } from '../../components/FlowSpecEvidence'
import { FlowSpecHandoffDialog } from '../../components/FlowSpecHandoffDialog'
import { FlowSpecRouterQualification } from '../../components/FlowSpecRouterQualification'
import { ApiError } from '../../api/client'
import { useEditions } from '../../api/editions'
import { useKeys, useRotateKey, type KeyInfo, type KeyMode } from '../../api/keys'
import {
  useRemediations,
  useApproveFlowSpec,
  useDecideRemediation,
  useFlowSpecReview,
  useRTBHReview,
  type Proposal,
} from '../../api/remediation'
import type { RemediationFlowSpecHandoffInput, RemediationRTBHReview } from '../../api/sdk.gen'
import { useAuth } from '../../auth/useAuth'
import { useI18n } from '../../i18n/useI18n'
import { DateTime } from '../../time/DateTime'

/** RemediationCard (S-EE5, ee): AI-proposed remediations awaiting a human
 *  decision. probectl NEVER executes — Approve is a recorded, audited sign-off
 *  that an operator carries out elsewhere. Advisory-only by default: until an
 *  operator enables approvals, Approve is unavailable and the card says so.
 *  Unlicensed deployments answer 404 and the card renders NOTHING
 *  (hidden-unlicensed). */
export function RemediationCard() {
  const { t } = useI18n()
  const { tenant, user, permissions, hasScopedGrants } = useAuth()
  const identity = `${tenant.id}:${user.id}`
  const transferReviewAuthority = JSON.stringify([
    tenant.id,
    user.id,
    [...permissions].sort(),
    Boolean(hasScopedGrants),
  ])
  const canReadTransferReview =
    permissions.includes('remediation.propose') && permissions.includes('flow.agreements.read')
  const canReadTransferRollback =
    permissions.includes('remediation.propose') &&
    permissions.includes('entities.read') &&
    permissions.includes('metrics.read')
  const canOpenTransfer = (proposal: Proposal) =>
    canReadTransferReview || (proposal.state === 'approved' && canReadTransferRollback)
  const { data, isPending, isError, error } = useRemediations(true, identity)
  const decide = useDecideRemediation()
  const approveFlowSpec = useApproveFlowSpec()
  // WEB-21 (G8): a remediation decision is human-gated. The row never decides;
  // Approve/Reject fire only from the review dialog, after the operator has seen
  // the dry-run blast radius and the "probectl never executes" guardrail note.
  const [selection, setSelection] = useState<{
    identity: string
    proposal: Proposal
    handoff?: RemediationFlowSpecHandoffInput
  } | null>(null)
  const [handoffSelection, setHandoffSelection] = useState<{
    identity: string
    id: string
  } | null>(null)
  const currentSelection = selection?.identity === identity ? selection.proposal : null
  const diversion = currentSelection?.kind === 'diversion_preview' ? currentSelection : null
  const transfer = currentSelection?.kind === 'routing_transfer_review' ? currentSelection : null
  const reviewing = diversion || transfer ? null : currentSelection
  const handoffID = handoffSelection?.identity === identity ? handoffSelection.id : undefined
  const isRTBH = reviewing?.kind === 'rtbh_review'
  const isFlowSpec = reviewing?.kind === 'flowspec_review'
  const routing = isRTBH || isFlowSpec
  const rtbhReview = useRTBHReview(isRTBH ? reviewing?.id : undefined, identity)
  const flowSpecReview = useFlowSpecReview(isFlowSpec ? reviewing?.id : undefined, identity)
  const review = isFlowSpec ? flowSpecReview : rtbhReview
  const decisionPending = approveFlowSpec.isPending || decide.isPending
  const decisionError = approveFlowSpec.error ?? decide.error
  const ready =
    review.data &&
    !review.isError &&
    !review.isFetching &&
    Date.parse(review.data.expires_at) > Date.now()
  const fingerprint = ready ? review.data?.review_fingerprint : undefined

  // Hidden-unlicensed: render NOTHING until the API proves the feature is on.
  if (isPending) return null
  if (isError && error instanceof ApiError && error.status === 404) return null

  const approvalsEnabled = data?.approvals_enabled ?? false

  const columns: Column<Proposal>[] = [
    {
      key: 'title',
      header: t('remediation.column.proposal'),
      render: (p) => <strong>{p.title}</strong>,
    },
    {
      key: 'kind',
      header: t('remediation.column.kind'),
      render: (p) => <code>{p.kind}</code>,
    },
    {
      key: 'blast',
      header: t('remediation.column.blast'),
      render: (p) =>
        p.dry_run.blast_radius < 0 ? (
          <Badge tone="warning">{t('remediation.blast.unknown')}</Badge>
        ) : (
          <Badge tone={p.dry_run.blast_radius > 0 ? 'accent' : 'neutral'}>
            {p.dry_run.blast_radius}
          </Badge>
        ),
    },
    {
      key: 'state',
      header: t('remediation.column.state'),
      render: (p) =>
        p.state === 'proposed' ? (
          <StatusDot tone="warning" label={t('remediation.state.proposed')} />
        ) : p.state === 'approved' ? (
          <StatusDot tone="success" label={t('remediation.state.approved')} />
        ) : p.state === 'rejected' ? (
          <StatusDot tone="neutral" label={t('remediation.state.rejected')} />
        ) : (
          <StatusDot tone="neutral" label={t('remediation.state.applied')} />
        ),
    },
    {
      key: 'actions',
      header: t('remediation.column.decision'),
      render: (p) =>
        p.kind === 'diversion_preview' && (p.state === 'proposed' || p.state === 'approved') ? (
          <Button variant="ghost" onClick={() => setSelection({ identity, proposal: p })}>
            {p.state === 'approved' ? 'Open preview receipt' : 'Review local preview'}
          </Button>
        ) : p.kind === 'routing_transfer_review' &&
          (p.state === 'proposed' || p.state === 'approved') ? (
          canOpenTransfer(p) ? (
            <Button variant="ghost" onClick={() => setSelection({ identity, proposal: p })}>
              {p.state === 'approved'
                ? 'Open approved routing transfer'
                : 'Review routing transfer'}
            </Button>
          ) : null
        ) : p.kind === 'flowspec_review' && p.state === 'approved' ? (
          <Button variant="ghost" onClick={() => setHandoffSelection({ identity, id: p.id })}>
            Open handoff
          </Button>
        ) : p.state !== 'proposed' ? (
          <span>{p.decided_by ? t('remediation.decidedBy', { actor: p.decided_by }) : '—'}</span>
        ) : (
          <Button variant="ghost" onClick={() => setSelection({ identity, proposal: p })}>
            {t('remediation.review')}
          </Button>
        ),
    },
  ]

  return (
    <Card>
      <CardHeader
        title={t('remediation.card.title')}
        description={t('remediation.card.description')}
      />
      <CardBody>
        {!isError && data?.approvals_enabled === false ? (
          <p role="status" className={styles.editionsLede}>
            <Badge tone="neutral">{t('remediation.advisoryBadge')}</Badge>{' '}
            {t('remediation.advisoryMessage', {
              env: 'PROBECTL_REMEDIATION_APPROVALS_ENABLED=true',
            })}
          </p>
        ) : null}
        {isError ? (
          <AdminQueryError error={error} description={t('remediation.error')} />
        ) : (
          <Table
            caption={t('remediation.table.caption')}
            columns={columns}
            rows={data?.items ?? []}
            rowKey={(p) => p.id}
            empty={
              <EmptyState
                icon="admin"
                title={t('remediation.empty.title')}
                description={t('remediation.empty.description')}
              />
            }
          />
        )}
        {decisionError ? (
          <p role="alert" className={styles.editionsLede}>
            {decisionError.message}
          </p>
        ) : null}
        {reviewing ? (
          <Modal
            open
            onClose={() => setSelection(null)}
            title={t('remediation.reviewTitle', { title: reviewing.title })}
            footer={
              <>
                <Button variant="ghost" onClick={() => setSelection(null)}>
                  {t('remediation.cancel')}
                </Button>
                <Button
                  variant="ghost"
                  disabled={decisionPending}
                  onClick={() => {
                    decide.mutate({ id: reviewing.id, decision: 'reject' })
                    setSelection(null)
                  }}
                >
                  {t('remediation.reject')}
                </Button>
                <Button
                  variant="primary"
                  disabled={
                    !approvalsEnabled ||
                    decisionPending ||
                    (routing && (!fingerprint || !permissions.includes('remediation.approve')))
                  }
                  onClick={() => {
                    if (routing && !fingerprint) return
                    if (isFlowSpec && fingerprint) {
                      approveFlowSpec.mutate({
                        id: reviewing.id,
                        input: {
                          review_fingerprint: fingerprint,
                          handoff: selection?.handoff,
                        },
                      })
                    } else {
                      decide.mutate({
                        id: reviewing.id,
                        decision: 'approve',
                        fingerprint,
                      })
                    }
                    setSelection(null)
                  }}
                >
                  {t('remediation.approve')}
                </Button>
              </>
            }
          >
            <dl>
              <dt>{t('remediation.column.kind')}</dt>
              <dd>
                <code>{reviewing.kind}</code>
              </dd>
              <dt>{t('remediation.column.blast')}</dt>
              <dd>
                {reviewing.dry_run.blast_radius < 0
                  ? t('remediation.blast.unknown')
                  : reviewing.dry_run.blast_radius}
              </dd>
              {reviewing.dry_run.impacted_services?.length ? (
                <>
                  <dt>{t('remediation.impactedServices')}</dt>
                  <dd>{reviewing.dry_run.impacted_services.join(', ')}</dd>
                </>
              ) : null}
              {reviewing.dry_run.impacted_prefixes?.length ? (
                <>
                  <dt>{t('remediation.impactedPrefixes')}</dt>
                  <dd>{reviewing.dry_run.impacted_prefixes.join(', ')}</dd>
                </>
              ) : null}
              {reviewing.rationale ? (
                <>
                  <dt>{t('remediation.rationale')}</dt>
                  <dd>{reviewing.rationale}</dd>
                </>
              ) : null}
            </dl>
            {routing && review.isPending ? <p role="status">Loading routing review…</p> : null}
            {routing && review.isError ? (
              <p role="alert">Current routing evidence is unavailable.</p>
            ) : null}
            {isRTBH && rtbhReview.data && !rtbhReview.isError ? (
              <RoutingReviewEvidence review={rtbhReview.data} />
            ) : null}
            {isFlowSpec && flowSpecReview.data && !flowSpecReview.isError ? (
              <>
                <dl aria-label="FlowSpec mitigation evidence">
                  <FlowSpecEvidence preview={flowSpecReview.data.proposal} />
                  <dt>Benign packet limit</dt>
                  <dd>{flowSpecReview.data.max_known_benign_packets}</dd>
                  <dt>Review expires</dt>
                  <dd>
                    <DateTime value={flowSpecReview.data.expires_at} />
                  </dd>
                </dl>
                {ready && fingerprint ? (
                  <FlowSpecRouterQualification
                    key={fingerprint}
                    proposalID={reviewing.id}
                    fingerprint={fingerprint}
                    prepared={Boolean(selection?.handoff)}
                    onPrepare={(handoff) =>
                      setSelection((current) =>
                        current?.proposal.id === reviewing.id && current.identity === identity
                          ? { ...current, handoff }
                          : current,
                      )
                    }
                  />
                ) : null}
              </>
            ) : null}
            <p role="note" className={styles.editionsLede}>
              {t('remediation.reviewGuardrail')}
            </p>
          </Modal>
        ) : null}
        {diversion ? (
          <DiversionReviewDialog
            key={`${identity}:${diversion.id}`}
            proposal={diversion}
            identity={identity}
            canApprove={approvalsEnabled && permissions.includes('remediation.approve')}
            onClose={() => setSelection(null)}
          />
        ) : null}
        {transfer && canOpenTransfer(transfer) ? (
          <RoutingTransferReviewDialog
            key={`${transferReviewAuthority}:${transfer.id}`}
            proposal={transfer}
            identity={transferReviewAuthority}
            canDecide={permissions.includes('remediation.approve')}
            canReadReview={canReadTransferReview}
            canReadRollback={canReadTransferRollback}
            approvalsEnabled={approvalsEnabled}
            onClose={() => setSelection(null)}
          />
        ) : null}
        {handoffID ? (
          <FlowSpecHandoffDialog
            id={handoffID}
            identity={identity}
            allowWithdraw={permissions.includes('remediation.approve')}
            onClose={() => setHandoffSelection(null)}
          />
        ) : null}
      </CardBody>
    </Card>
  )
}

function RoutingReviewEvidence({ review }: { review: RemediationRTBHReview }) {
  const { announcement, impact, upstream_template: upstream } = review.candidate
  return (
    <dl aria-label="Routing mitigation evidence">
      <dt>Proposed prefix and community</dt>
      <dd>
        {announcement.prefix} · {announcement.community}
      </dd>
      {upstream ? (
        <>
          <dt>Published transit template</dt>
          <dd>
            {upstream.provider} (AS{upstream.session_asn}) · {upstream.scope}.{' '}
            <a href={upstream.source}>Carrier policy</a>
          </dd>
        </>
      ) : null}
      <dt>Observation window</dt>
      <dd>
        <DateTime value={impact.from} /> – <DateTime value={impact.to} />
      </dd>
      <dt>Matched traffic</dt>
      <dd>
        {impact.matched.bytes} bytes · {impact.matched.packets} packets
      </dd>
      <dt>Known benign traffic</dt>
      <dd>
        {impact.known_benign.bytes} bytes · {impact.known_benign.packets} packets
      </dd>
      <dt>Unclassified traffic</dt>
      <dd>
        {impact.unclassified.bytes} bytes · {impact.unclassified.packets} packets
      </dd>
      <dt>Benign packet limit</dt>
      <dd>{review.max_known_benign_packets}</dd>
      <dt>Review expires</dt>
      <dd>
        <DateTime value={review.expires_at} />
      </dd>
    </dl>
  )
}

/** KeysCard (S-T6, ee): the tenant's at-rest key chain — versions, mode,
 *  state — with managed rotation, BYOK and HYOK (F34). Key MATERIAL never reaches the
 *  browser. Unlicensed deployments answer 404 and the card renders nothing
 *  (hidden-unlicensed, the usage-card pattern). */
export function KeysCard() {
  const { data, isPending, isError, error } = useKeys()
  const editions = useEditions()
  const readOnly = editions.data?.features?.some(
    (feature) => feature.name === 'byok' && feature.mode === 'read_only',
  )
  const rotate = useRotateKey()
  const [mode, setMode] = useState<KeyMode>('managed')
  const [byokRef, setByokRef] = useState('')
  const [kmsKeyURL, setKmsKeyURL] = useState('')

  // Hidden-unlicensed: render NOTHING until the API proves the keyring is
  // installed — no frame during pending, no card at all on the 404.
  if (isPending) return null
  if (isError && error instanceof ApiError && error.status === 404) return null

  const columns: Column<KeyInfo>[] = [
    {
      key: 'version',
      header: 'Version',
      render: (k) => <strong>v{k.version}</strong>,
    },
    {
      key: 'mode',
      header: 'Mode',
      render: (k) => <Badge tone={k.mode === 'managed' ? 'neutral' : 'accent'}>{k.mode}</Badge>,
    },
    {
      key: 'source',
      header: 'Key source',
      render: (k) =>
        k.mode === 'hyok' && k.kms_key_url ? (
          <code>{k.kms_key_url}</code>
        ) : k.mode === 'byok' ? (
          'Your secret manager'
        ) : (
          'Wrapped by the deployment key'
        ),
    },
    {
      key: 'state',
      header: 'State',
      render: (k) =>
        k.state === 'active' ? (
          <StatusDot tone="success" label="Active" />
        ) : k.state === 'retired' ? (
          <StatusDot tone="neutral" label="Retired (decrypt-only)" />
        ) : (
          <StatusDot tone="danger" label="Destroyed" />
        ),
    },
    {
      key: 'created',
      header: 'Created',
      render: (k) => <DateTime value={k.created_at} />,
    },
  ]

  return (
    <Card>
      <CardHeader
        title="Encryption keys"
        description="Your tenant's at-rest key chain. Rotation re-keys new data immediately; retired versions stay decrypt-only (no downtime). BYOK points at YOUR secret manager; HYOK keeps the key inside YOUR KMS, which must agree to every read. If you revoke either, your data becomes unreadable (no shared-key fallback)."
      />
      <CardBody>
        {isError ? (
          <AdminQueryError error={error} description="Could not load the key chain." />
        ) : (
          <>
            <Table
              caption="Tenant key chain"
              columns={columns}
              rows={data ?? []}
              rowKey={(k) => String(k.version)}
              empty={
                <EmptyState
                  icon="admin"
                  title="No tenant key yet"
                  description="A managed key is provisioned automatically on first use, or rotate one in now."
                />
              }
            />
            <form
              className={styles.actions}
              onSubmit={(e) => {
                e.preventDefault()
                if (readOnly) return
                rotate.mutate(
                  mode === 'hyok'
                    ? { mode, kms_key_url: kmsKeyURL, byok_ref: byokRef }
                    : mode === 'byok'
                      ? { mode, byok_ref: byokRef }
                      : { mode },
                )
              }}
            >
              <Select
                label="Key mode"
                value={mode}
                onChange={(e) => setMode(e.target.value as KeyMode)}
                options={[
                  { value: 'managed', label: 'Managed (probectl wraps the key)' },
                  { value: 'byok', label: 'BYOK (key in your secret manager)' },
                  { value: 'hyok', label: 'HYOK (key stays in your KMS)' },
                ]}
                disabled={readOnly}
              />
              {mode === 'byok' ? (
                <Field
                  label="BYOK secret reference"
                  value={byokRef}
                  onChange={(e) => setByokRef(e.target.value)}
                  placeholder="vault:kv/tenants/acme#kek"
                  required
                  disabled={readOnly}
                />
              ) : null}
              {mode === 'hyok' ? (
                <>
                  <Field
                    label="KMS transit key URL"
                    value={kmsKeyURL}
                    onChange={(e) => setKmsKeyURL(e.target.value)}
                    placeholder="https://kms.example.com/v1/transit/keys/acme"
                    required
                    disabled={readOnly}
                  />
                  <Field
                    label="KMS token secret reference"
                    value={byokRef}
                    onChange={(e) => setByokRef(e.target.value)}
                    placeholder="vault:kv/tenants/acme#kms-token"
                    required
                    disabled={readOnly}
                  />
                </>
              ) : null}
              <Button type="submit" variant="primary" disabled={rotate.isPending || readOnly}>
                {mode === 'hyok'
                  ? 'Activate HYOK'
                  : mode === 'byok'
                    ? 'Activate BYOK'
                    : 'Rotate managed key'}
              </Button>
            </form>
            {readOnly ? (
              <p role="note" className={styles.editionsLede}>
                Key rotation is unavailable while the license is read-only. Existing keys remain
                available for decryption.
              </p>
            ) : null}
            {editions.isError ? (
              <p role="alert" className={styles.editionsLede}>
                Could not load license state. Rotation requests will be checked by the server.
              </p>
            ) : null}
            {rotate.isSuccess ? (
              <p className={styles.editionsLede}>
                Rotated — new data seals under v{rotate.data.version}.
              </p>
            ) : null}
            {rotate.isError ? (
              <p role="alert" className={styles.editionsLede}>
                {rotate.error.message}
              </p>
            ) : null}
          </>
        )}
      </CardBody>
    </Card>
  )
}
