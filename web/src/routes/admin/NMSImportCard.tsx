// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { useAuth } from '../../auth/useAuth'
import { ApiError } from '../../api/client'
import { useEntityContexts } from '../../api/entities'
import {
  advanceImportPlan,
  appendImportExportPage,
  applyImportAlertTarget,
  applyImportReview,
  configureImportSource,
  finalizeImportReview,
  importDiff,
  importPollProposals,
  importRows,
  previewImportPollTarget,
  previewImportAlertTarget,
  setImportReviewChoices,
  sealImportExportPreview,
  startImportExportPreview,
  startImportPlan,
  verifyImportBeforeApply,
  type ImportChoice,
  type ImportDiffItem,
  type ImportDiffPage,
  type ImportExportSource,
  type LiveImportSource,
  type ImportRow,
  type ImportRowsPage,
  type ImportPollProposalsPage,
  type ImportPollTargetPreview,
  type ImportAlertTargetPreview,
  type ImportAlertTargetApplyResult,
} from '../../api/nmsImport'
import {
  Button,
  Card,
  CardBody,
  CardHeader,
  Field,
  Select,
  Table,
  type Column,
} from '../../components'
import styles from '../pages.module.css'

type ChoiceAction = ImportChoice['action'] | ''
type PendingChoice = { action: ChoiceAction; target_entity_id: string }

function readExportFile(file: File, asArchive = false): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onerror = () => reject(new Error('Saved export page could not be read.'))
    reader.onload = () => {
      if (typeof reader.result !== 'string') {
        reject(new Error('Saved export page did not contain text.'))
        return
      }
      resolve(asArchive ? reader.result.slice(reader.result.indexOf(',') + 1) : reader.result)
    }
    if (asArchive) reader.readAsDataURL(file)
    else reader.readAsText(file)
  })
}

function canCreateImportRow(row: ImportRow): boolean {
  if (row.object_kind === 'prefix')
    return row.unmapped_codes.every(
      (code) => code === 'sightline_additional_columns' || code === 'defenseflow_additional_fields',
    )
  if (row.object_kind === 'device' || row.object_kind === 'site')
    return row.unmapped_codes.length === 0
  if (row.object_kind === 'group')
    return (
      Boolean(row.label) &&
      row.unmapped_codes.includes('group_unmapped') &&
      row.unmapped_codes.every(
        (code) => code === 'group_unmapped' || code === 'dynamic_predicate_unmapped',
      )
    )
  if (row.object_kind === 'membership')
    return row.unmapped_codes.length === 1 && row.unmapped_codes[0] === 'group_unmapped'
  if (row.object_kind === 'poll_setting')
    return (
      Boolean(row.parent_external_id) &&
      (row.poll_seconds ?? 0) >= 15 &&
      (row.poll_seconds ?? 0) <= 86400 &&
      row.unmapped_codes.length === 1 &&
      row.unmapped_codes[0] === 'poll_proposal'
    )
  return false
}

function canRemoveImportMember(row: ImportRow): boolean {
  return (
    row.object_kind === 'membership' &&
    row.unmapped_codes.length === 1 &&
    row.unmapped_codes[0] === 'member_removal_candidate'
  )
}

export function NMSImportCard() {
  const { tenant, permissions, rmmInventorySync } = useAuth()
  if (!permissions.includes('nms.import.read')) return null
  return (
    <ImportContents
      key={tenant.id}
      tenantID={tenant.id}
      canWrite={permissions.includes('nms.import.write')}
      canSyncRMM={rmmInventorySync === true}
      canPreviewTarget={permissions.includes('entities.read')}
      canApplyAlert={
        permissions.includes('nms.import.write') &&
        permissions.includes('entities.read') &&
        permissions.includes('alert.write')
      }
    />
  )
}

function ImportContents({
  tenantID,
  canWrite,
  canSyncRMM,
  canPreviewTarget,
  canApplyAlert,
}: {
  tenantID: string
  canWrite: boolean
  canSyncRMM: boolean
  canPreviewTarget: boolean
  canApplyAlert: boolean
}) {
  const contexts = useEntityContexts(tenantID)
  const available = useMemo(
    () => contexts.data?.pages.flatMap((page) => page.items) ?? [],
    [contexts.data],
  )
  const [contextID, setContextID] = useState('')
  const selectedContext = available.find((item) => item.context_id === contextID)
  const [instanceRef, setInstanceRef] = useState('')
  const [inventoryAlias, setInventoryAlias] = useState('')
  const [exportInstanceRef, setExportInstanceRef] = useState('')
  const [origin, setOrigin] = useState('')
  const [credentialRef, setCredentialRef] = useState('')
  const [liveKind, setLiveKind] = useState<LiveImportSource>('librenms')
  const [planID, setPlanID] = useState('')
  const [exportKind, setExportKind] = useState<ImportExportSource>('orion')
  const [exportResource, setExportResource] = useState('nodes')
  const [exportFile, setExportFile] = useState<File | null>(null)
  const [prefixFields, setPrefixFields] = useState({ external_id: '', label: '', prefix: '' })
  const [capturedFormat, setCapturedFormat] = useState<ImportExportSource | null>(null)
  const [archiveMember, setArchiveMember] = useState('')
  const [archiveFormat, setArchiveFormat] = useState('json')
  const [archiveRecordsPath, setArchiveRecordsPath] = useState('')
  const capturedArchive = capturedFormat === 'defenseflow'
  const capturedPrefix = capturedFormat === 'sightline' || capturedArchive
  const [exportPageNumber, setExportPageNumber] = useState(0)
  const [exportFirstRow, setExportFirstRow] = useState(0)
  const [isExportPreview, setIsExportPreview] = useState(false)
  const [snapshotHash, setSnapshotHash] = useState('')
  const [reviewHash, setReviewHash] = useState('')
  const [proofReady, setProofReady] = useState(false)
  const [applyComplete, setApplyComplete] = useState(false)
  const [page, setPage] = useState<ImportRowsPage | null>(null)
  const [diffPage, setDiffPage] = useState<ImportDiffPage | null>(null)
  const [pollItemID, setPollItemID] = useState('')
  const [pollAgentID, setPollAgentID] = useState('')
  const [pollAddress, setPollAddress] = useState('')
  const [pollPreview, setPollPreview] = useState<ImportPollTargetPreview | null>(null)
  const [pollProposals, setPollProposals] = useState<ImportPollProposalsPage | null>(null)
  const [alertRuleID, setAlertRuleID] = useState('')
  const [alertAgentID, setAlertAgentID] = useState('')
  const [alertAddress, setAlertAddress] = useState('')
  const [alertPreview, setAlertPreview] = useState<ImportAlertTargetPreview | null>(null)
  const [alertResult, setAlertResult] = useState<ImportAlertTargetApplyResult | null>(null)
  const [choices, setChoices] = useState<Record<number, PendingChoice>>({})
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')

  useEffect(() => {
    if (!contextID && available.length > 0) setContextID(available[0].context_id)
  }, [available, contextID])

  function chooseContext(next: string) {
    setContextID(next)
    setInstanceRef('')
    setInventoryAlias('')
    setExportInstanceRef('')
    setOrigin('')
    setPlanID('')
    setExportFile(null)
    setExportPageNumber(0)
    setExportFirstRow(0)
    setIsExportPreview(false)
    setSnapshotHash('')
    setReviewHash('')
    setProofReady(false)
    setApplyComplete(false)
    setPage(null)
    setDiffPage(null)
    setPollPreview(null)
    setPollProposals(null)
    setAlertPreview(null)
    setAlertResult(null)
    setAlertRuleID('')
    setAlertAgentID('')
    setAlertAddress('')
    setChoices({})
    setCredentialRef('')
    setMessage('')
    setError('')
  }

  async function run(action: () => Promise<void>) {
    setBusy(true)
    setError('')
    setMessage('')
    try {
      await action()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Import request failed.')
    } finally {
      setBusy(false)
    }
  }

  function showPage(next: ImportRowsPage) {
    setPage(next)
    setPollPreview(null)
    setPollProposals(null)
    setAlertPreview(null)
    setAlertResult(null)
    setSnapshotHash(next.snapshot_hash)
    setChoices(
      Object.fromEntries(
        next.items.map((row) => [
          row.row_number,
          {
            action: row.reviewed ? (row.action as ChoiceAction) : '',
            target_entity_id: row.target_entity_id ?? '',
          },
        ]),
      ),
    )
  }

  function configure(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    void run(async () => {
      await configureImportSource({
        context_id: contextID,
        instance_ref: instanceRef,
        https_origin: origin,
        credential_ref: credentialRef,
        source_kind: liveKind,
      })
      setOrigin('')
      setCredentialRef('')
      setMessage('Source configured in this routing context. Start a new inert plan when ready.')
    })
  }

  function start() {
    void run(async () => {
      const result = await startImportPlan(contextID, instanceRef, liveKind)
      setPlanID(result.plan_id)
      setIsExportPreview(false)
      setSnapshotHash('')
      setReviewHash('')
      setProofReady(false)
      setApplyComplete(false)
      setPage(null)
      setDiffPage(null)
      setChoices({})
      setMessage('Inert capture plan started. Advance one source endpoint per request.')
    })
  }

  function syncInventory(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    void run(async () => {
      const result = await startImportPlan(contextID, inventoryAlias, 'rmm')
      setPlanID(result.plan_id)
      setIsExportPreview(false)
      setCapturedFormat(null)
      setSnapshotHash('')
      setReviewHash('')
      setProofReady(false)
      setApplyComplete(false)
      setPage(null)
      setDiffPage(null)
      setChoices({})
      showPage(await importRows(contextID, result.plan_id))
      setMessage('Site inventory captured. Review the device candidates before applying changes.')
    })
  }

  function startExportPreview() {
    void run(async () => {
      const result = await startImportExportPreview(contextID, exportKind, exportInstanceRef)
      setPlanID(result.plan_id)
      setIsExportPreview(true)
      setCapturedFormat(exportKind)
      setExportResource(
        exportKind === 'orion' ? 'nodes' : exportKind === 'zabbix' ? 'hosts' : 'devices',
      )
      setExportPageNumber(0)
      setExportFirstRow(0)
      setExportFile(null)
      setPrefixFields({ external_id: '', label: '', prefix: '' })
      setArchiveMember('')
      setArchiveFormat('json')
      setArchiveRecordsPath('')
      setSnapshotHash('')
      setReviewHash('')
      setProofReady(false)
      setApplyComplete(false)
      setPage(null)
      setDiffPage(null)
      setChoices({})
      setMessage(
        exportKind === 'sightline' || exportKind === 'defenseflow'
          ? 'Preview started. Select the customer export and enter its exact field names.'
          : 'Documented-export preview started. Upload each saved JSON page in source order.',
      )
    })
  }

  function appendExportPage(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!exportFile) return
    void run(async () => {
      const limitMiB = capturedPrefix ? 16 : 64
      if (exportFile.size > limitMiB * (1 << 20))
        throw new Error(`Export page exceeds the ${limitMiB} MiB limit.`)
      const raw = await readExportFile(exportFile, capturedArchive)
      let body = raw
      let sourceRows = 0
      let resource = exportResource
      if (capturedArchive) {
        const recordsPath: unknown =
          archiveFormat === 'json' && archiveRecordsPath.trim()
            ? JSON.parse(archiveRecordsPath)
            : []
        if (!Array.isArray(recordsPath) || recordsPath.some((name) => typeof name !== 'string'))
          throw new Error('Enter the JSON records path as an array of field names.')
        resource = 'protected_objects'
        body = JSON.stringify({
          configuration_zip_base64: raw,
          member: archiveMember,
          format: archiveFormat,
          records_path: recordsPath,
          field_mapping: prefixFields,
        })
      } else if (capturedPrefix) {
        resource = 'managed_objects'
        body = JSON.stringify({ column_mapping: prefixFields, csv: raw })
      } else if (capturedFormat === 'zabbix') {
        // A Zabbix export is one nested document; the server counts its rows.
        JSON.parse(raw)
      } else {
        const decoded: unknown = JSON.parse(raw)
        const records = Array.isArray(decoded)
          ? decoded
          : decoded && typeof decoded === 'object' && 'results' in decoded
            ? decoded.results
            : null
        if (!Array.isArray(records)) throw new Error('Export page has no documented row array.')
        sourceRows = records.length
      }
      const receipt = await appendImportExportPage(
        contextID,
        planID,
        resource,
        exportPageNumber,
        exportFirstRow,
        body,
      )
      const importedRows =
        capturedPrefix || capturedFormat === 'zabbix' ? receipt.row_count : sourceRows
      setExportPageNumber(exportPageNumber + 1)
      setExportFirstRow(exportFirstRow + importedRows)
      setExportFile(null)
      setMessage(
        capturedPrefix
          ? `${importedRows} protected prefixes captured. Seal the preview to review them.`
          : `${importedRows} rows captured. Continue with the next saved source page.`,
      )
    })
  }

  function sealExportPreview() {
    void run(async () => {
      const result = await sealImportExportPreview(
        contextID,
        planID,
        exportPageNumber,
        exportFirstRow,
      )
      setSnapshotHash(result.snapshot_hash)
      showPage(await importRows(contextID, planID))
      setMessage(
        'Submitted pages sealed as a preview. Review unmapped fields; source completeness is unproven.',
      )
    })
  }

  function advance() {
    void run(async () => {
      const result = await advanceImportPlan(contextID, planID)
      setMessage(
        result.snapshot_hash
          ? 'Every source page was read twice and matched; the capture is sealed for review.'
          : `${result.completed_stage} complete; next stage: ${result.next_stage}.`,
      )
      if (result.snapshot_hash) {
        setSnapshotHash(result.snapshot_hash)
        showPage(await importRows(contextID, planID))
      }
    })
  }

  function load(cursor?: number) {
    void run(async () => {
      showPage(await importRows(contextID, planID, cursor))
      setMessage('Redacted source rows loaded. Review every row before finalizing.')
    })
  }

  function previewPollTarget(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!page) return
    void run(async () => {
      const preview = await previewImportPollTarget({
        context_id: contextID,
        source_id: page.source_id,
        item_external_id: pollItemID,
        agent_id: pollAgentID,
        target_address: pollAddress,
      })
      setPollPreview(preview)
      setMessage('Current source item and assigned device-agent target verified. No agent changed.')
    })
  }

  function loadPollProposals(cursor?: string) {
    if (!page) return
    void run(async () => {
      setPollProposals(await importPollProposals(contextID, page.source_id, cursor))
      setMessage('Applied source cadence proposals loaded. Agent configuration is still separate.')
    })
  }

  function previewAlertTarget(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!page) return
    void run(async () => {
      const preview = await previewImportAlertTarget({
        context_id: contextID,
        source_id: page.source_id,
        rule_external_id: alertRuleID,
        agent_id: alertAgentID,
        target_address: alertAddress,
      })
      setAlertPreview(preview)
      setAlertResult(null)
      setMessage(
        'Finite source rule and current operator-owned agent target verified. No alert changed.',
      )
    })
  }

  function applyAlertTarget() {
    if (!alertPreview) return
    void run(async () => {
      const result = await applyImportAlertTarget(alertPreview)
      setAlertResult(result)
      setMessage(
        result.created
          ? 'Disabled, channel-free native alert created. Enable it separately after review.'
          : 'Existing native alert unchanged. Its enabled state was not changed.',
      )
    })
  }

  function setChoice(row: ImportRow, patch: Partial<PendingChoice>) {
    setChoices((current) => ({
      ...current,
      [row.row_number]: {
        action: current[row.row_number]?.action ?? '',
        target_entity_id: current[row.row_number]?.target_entity_id ?? '',
        ...patch,
      },
    }))
  }

  function saveChoices() {
    if (!page) return
    const batch: ImportChoice[] = page.items.flatMap((row) => {
      const choice = choices[row.row_number]
      if (
        !choice?.action ||
        (row.reviewed &&
          row.action === choice.action &&
          (row.target_entity_id ?? '') === choice.target_entity_id)
      )
        return []
      return [
        {
          row_number: row.row_number,
          action: choice.action,
          ...(choice.action === 'update' ? { target_entity_id: choice.target_entity_id } : {}),
        },
      ]
    })
    if (batch.length === 0) {
      setMessage('Choose an action for at least one row on this page.')
      return
    }
    void run(async () => {
      await setImportReviewChoices(contextID, planID, snapshotHash, batch)
      const cursor = page.items.length > 0 ? page.items[0].row_number - 1 : undefined
      showPage(await importRows(contextID, planID, cursor))
      setMessage(
        `${batch.length} explicit choice${batch.length === 1 ? '' : 's'} saved. No destination changed.`,
      )
    })
  }

  function finalize() {
    void run(async () => {
      const result = await finalizeImportReview(contextID, planID, snapshotHash)
      setReviewHash(result.review_hash)
      setProofReady(false)
      setApplyComplete(false)
      setDiffPage(await importDiff(contextID, planID, result.review_hash))
      setMessage(`Dry run frozen: ${result.review_hash}. No destination changed.`)
      const cursor = page && page.items.length > 0 ? page.items[0].row_number - 1 : undefined
      showPage(await importRows(contextID, planID, cursor))
    })
  }

  function loadDiff(cursor?: number) {
    void run(async () => {
      const next = await importDiff(contextID, planID, reviewHash, cursor)
      setDiffPage(next)
      setSnapshotHash(next.snapshot_hash)
      setMessage('Pending reviewed choices loaded. Reading this page made no destination change.')
    })
  }

  function verifySource() {
    void run(async () => {
      setProofReady(false)
      const result = await verifyImportBeforeApply(contextID, planID, snapshotHash, reviewHash)
      setProofReady(result.ready)
      setMessage(
        result.ready
          ? 'Source recheck complete. Apply one reviewed chunk within 60 seconds.'
          : `${result.verified_stage} rechecked; next source endpoint: ${result.next_stage}.`,
      )
    })
  }

  const isProtectedPrefixReview = page?.items.some((row) => row.object_kind === 'prefix') === true
  const requireSourceRecheck = page?.requires_source_verification ?? !isProtectedPrefixReview

  function applyChunk() {
    void run(async () => {
      const result = await applyImportReview(contextID, planID, snapshotHash, reviewHash)
      setProofReady(false)
      setApplyComplete(result.state === 'applied')
      if (page) {
        const cursor = page.items.length > 0 ? page.items[0].row_number - 1 : undefined
        showPage(await importRows(contextID, planID, cursor))
      }
      setMessage(
        `${result.applied} applied, ${result.skipped} skipped; ${result.remaining} rows remain. ` +
          (result.state === 'applied'
            ? 'Import complete.'
            : requireSourceRecheck
              ? 'Recheck the source before the next chunk.'
              : 'Apply the next reviewed chunk.'),
      )
    })
  }

  const diffColumns: Column<ImportDiffItem>[] = [
    {
      key: 'source',
      header: 'Source identity',
      render: (row) => `${row.object_kind} ${row.external_id}`,
    },
    { key: 'action', header: 'Decision', render: (row) => row.action },
    {
      key: 'changes',
      header: 'Destination change',
      render: (row) => (row.changed_fields.length > 0 ? row.changed_fields.join(', ') : 'None'),
    },
    {
      key: 'destination',
      header: 'Exact destination',
      render: (row) =>
        row.target_entity_id ? <code>{row.target_entity_id}</code> : 'New or unchanged',
    },
    {
      key: 'labels',
      header: 'Reviewed value',
      render: (row) => {
        if (row.object_kind === 'poll_setting' && row.proposed_poll_seconds)
          return `${row.current_poll_seconds ? `${row.current_poll_seconds}s` : 'New'} → ${row.proposed_poll_seconds}s`
        if (row.object_kind === 'prefix' && row.proposed_network_prefix)
          return `${row.current_label || 'New'} → ${row.proposed_label} · ${row.proposed_network_prefix}`
        return row.proposed_label
          ? `${row.current_label || 'New'} → ${row.proposed_label}`
          : 'No change'
      },
    },
    {
      key: 'residual',
      header: 'Still unmapped',
      render: (row) => (row.unmapped_codes.length > 0 ? row.unmapped_codes.join(', ') : 'None'),
    },
  ]

  const columns: Column<ImportRow>[] = [
    {
      key: 'source',
      header: 'Source row',
      render: (row) => (
        <span className={styles.stack}>
          <strong>
            {row.object_kind}: {row.label || row.external_id}
          </strong>
          <small>
            <code>{row.external_id}</code>
            {row.address ? ` · ${row.address}` : ''}
            {row.object_kind === 'poll_setting' && row.poll_seconds
              ? ` · ${row.poll_seconds}s proposal for host ${row.parent_external_id}`
              : ''}
          </small>
        </span>
      ),
    },
    {
      key: 'unmapped',
      header: 'Unmapped fields',
      render: (row) => (row.unmapped_codes.length > 0 ? row.unmapped_codes.join(', ') : 'None'),
    },
    {
      key: 'applied',
      header: 'Apply status and source binding',
      render: (row) => (
        <span className={styles.stack}>
          <strong>{row.state}</strong>
          {row.applied_at ? <time dateTime={row.applied_at}>{row.applied_at}</time> : null}
          {row.bound_entity_id ? (
            <small>
              Bound entity <code>{row.bound_entity_id}</code>
              {row.binding_plan_id ? (
                <>
                  {' '}
                  via plan <code>{row.binding_plan_id}</code>
                </>
              ) : null}
            </small>
          ) : null}
        </span>
      ),
    },
    {
      key: 'choice',
      header: 'Explicit choice',
      render: (row) =>
        canWrite && !reviewHash ? (
          <Select
            label={`Choice for ${row.object_kind} ${row.external_id}`}
            value={choices[row.row_number]?.action ?? ''}
            onChange={(event) =>
              setChoice(row, { action: event.target.value as ChoiceAction, target_entity_id: '' })
            }
            options={[
              { value: '', label: 'Choose action' },
              ...(canCreateImportRow(row)
                ? [
                    { value: 'create', label: 'Create' },
                    ...(row.object_kind === 'device' ||
                    row.object_kind === 'site' ||
                    row.object_kind === 'prefix'
                      ? [{ value: 'update', label: 'Update exact ID' }]
                      : row.object_kind === 'group'
                        ? [{ value: 'update', label: 'Update source group' }]
                        : row.object_kind === 'poll_setting'
                          ? [{ value: 'update', label: 'Update source proposal' }]
                          : []),
                  ]
                : []),
              ...(canRemoveImportMember(row)
                ? [{ value: 'remove', label: 'Remove exact member' }]
                : []),
              { value: 'skip', label: 'Skip' },
              ...(row.unmapped_codes.length > 0 ? [{ value: 'unmapped', label: 'Unmapped' }] : []),
            ]}
          />
        ) : row.reviewed ? (
          row.action
        ) : (
          'Awaiting review'
        ),
    },
    {
      key: 'target',
      header: 'Update target',
      render: (row) =>
        canWrite &&
        !reviewHash &&
        choices[row.row_number]?.action === 'update' &&
        (row.object_kind === 'device' ||
          row.object_kind === 'site' ||
          row.object_kind === 'prefix') ? (
          <Field
            label={`Exact target entity ID for ${row.external_id}`}
            value={choices[row.row_number]?.target_entity_id ?? ''}
            onChange={(event) => setChoice(row, { target_entity_id: event.target.value })}
          />
        ) : row.target_entity_id ? (
          <code>{row.target_entity_id}</code>
        ) : (
          '—'
        ),
    },
  ]

  return (
    <Card data-nms-import>
      <CardHeader
        title="Incumbent NMS import"
        description="Capture redacted source inventory per tenant and routing context. Review every action before a destination can change."
      />
      <CardBody>
        <div className={styles.stack}>
          <div className={styles.row}>
            <Select
              label="Import routing context"
              value={contextID}
              onChange={(event) => chooseContext(event.target.value)}
              options={[
                { value: '', label: 'Choose a site and VRF' },
                ...available.map((item) => ({
                  value: item.context_id,
                  label: `${item.site_label} / ${item.vrf_label}`,
                })),
              ]}
            />
            {contexts.hasNextPage ? (
              <Button
                onClick={() => void contexts.fetchNextPage()}
                disabled={contexts.isFetchingNextPage}
              >
                Load more contexts
              </Button>
            ) : null}
          </div>
          {contexts.isError ? (
            <p role="alert">
              {contexts.error instanceof ApiError && contexts.error.status === 403
                ? 'Routing contexts could not be loaded: choosing one needs the entities.read permission.'
                : 'Routing contexts could not be loaded.'}
            </p>
          ) : null}
          {selectedContext ? (
            <p>
              Selected routing context:{' '}
              <strong>
                {selectedContext.site_label} / {selectedContext.vrf_label}
              </strong>
            </p>
          ) : null}
          {canWrite && contextID ? (
            <form className={styles.form} onSubmit={configure}>
              <h3>Configure live source</h3>
              <p>
                Live access requires deployment-approved HTTPS egress and a tenant-scoped secret
                reference. For PRTG, the reference names a PRTG API v2 API key. For Orion, it names
                an account as user:password.
              </p>
              <div className={styles.row}>
                <Select
                  label="Live source"
                  value={liveKind}
                  onChange={(event) => setLiveKind(event.target.value as LiveImportSource)}
                  options={[
                    { value: 'librenms', label: 'LibreNMS' },
                    { value: 'prtg', label: 'PRTG Network Monitor (API v2)' },
                    { value: 'orion', label: 'SolarWinds Orion (SWIS)' },
                  ]}
                />
                <Field
                  label="Source instance"
                  required
                  value={instanceRef}
                  onChange={(event) => setInstanceRef(event.target.value)}
                />
                <Field
                  label="HTTPS origin"
                  required
                  value={origin}
                  onChange={(event) => setOrigin(event.target.value)}
                />
                <Field
                  label="Credential reference"
                  required
                  value={credentialRef}
                  onChange={(event) => setCredentialRef(event.target.value)}
                />
                <Button type="submit" disabled={busy}>
                  Configure source
                </Button>
              </div>
            </form>
          ) : null}
          {canWrite && contextID ? (
            <Button onClick={start} disabled={busy || !instanceRef}>
              Start inert plan
            </Button>
          ) : null}
          {contextID && canWrite && canSyncRMM ? (
            <form className={styles.form} onSubmit={syncInventory}>
              <div className={styles.row}>
                <Field
                  label="RMM site alias"
                  required
                  maxLength={128}
                  value={inventoryAlias}
                  onChange={(event) => setInventoryAlias(event.target.value)}
                />
                <Button type="submit" disabled={busy || !inventoryAlias}>
                  Sync RMM inventory
                </Button>
              </div>
            </form>
          ) : null}
          {canWrite && contextID ? (
            <div className={styles.stack}>
              <h3>Saved vendor export preview</h3>
              <p>Use the exact field names from a customer-authorized protected-object export.</p>
              <div className={styles.row}>
                <Field
                  label="Export instance"
                  required
                  value={exportInstanceRef}
                  onChange={(event) => setExportInstanceRef(event.target.value)}
                />
                <Select
                  label="Export source format"
                  value={exportKind}
                  onChange={(event) => {
                    const kind = event.target.value as ImportExportSource
                    setExportKind(kind)
                  }}
                  options={[
                    { value: 'orion', label: 'SolarWinds Orion SWIS' },
                    { value: 'prtg', label: 'PRTG API v2 experimental' },
                    { value: 'zabbix', label: 'Zabbix host configuration export (JSON)' },
                    { value: 'sightline', label: 'NETSCOUT Arbor Sightline CSV' },
                    { value: 'defenseflow', label: 'Radware DefenseFlow configuration ZIP' },
                  ]}
                />
                <Button onClick={startExportPreview} disabled={busy || !exportInstanceRef}>
                  Start export preview
                </Button>
              </div>
              {isExportPreview && planID ? (
                <>
                  <form className={styles.form} onSubmit={appendExportPage}>
                    <div className={styles.row}>
                      {capturedPrefix ? (
                        <>
                          {capturedArchive ? (
                            <>
                              <Field
                                label="ZIP member path"
                                required
                                value={archiveMember}
                                onChange={(event) => setArchiveMember(event.target.value)}
                              />
                              <Select
                                label="ZIP member format"
                                value={archiveFormat}
                                onChange={(event) => setArchiveFormat(event.target.value)}
                                options={[
                                  { value: 'json', label: 'JSON' },
                                  { value: 'csv', label: 'CSV' },
                                ]}
                              />
                              {archiveFormat === 'json' ? (
                                <Field
                                  label="JSON records path"
                                  placeholder='["inventory", "objects"]'
                                  value={archiveRecordsPath}
                                  onChange={(event) => setArchiveRecordsPath(event.target.value)}
                                />
                              ) : null}
                            </>
                          ) : null}
                          {(
                            [
                              ['external_id', 'Protected object ID field'],
                              ['label', 'Protected object label field'],
                              ['prefix', 'Network prefix field'],
                            ] as const
                          ).map(([key, label]) => (
                            <Field
                              key={key}
                              label={label}
                              required
                              value={prefixFields[key]}
                              onChange={(event) =>
                                setPrefixFields({ ...prefixFields, [key]: event.target.value })
                              }
                            />
                          ))}
                        </>
                      ) : (
                        <>
                          <Select
                            label="Source resource"
                            value={exportResource}
                            onChange={(event) => setExportResource(event.target.value)}
                            options={
                              capturedFormat === 'orion'
                                ? [
                                    { value: 'nodes', label: 'Nodes' },
                                    { value: 'groups', label: 'Groups' },
                                    { value: 'rules', label: 'Alert rules' },
                                  ]
                                : capturedFormat === 'zabbix'
                                  ? [{ value: 'hosts', label: 'Hosts' }]
                                  : [
                                      { value: 'devices', label: 'Devices' },
                                      { value: 'groups', label: 'Groups' },
                                      { value: 'probes', label: 'Probes' },
                                    ]
                            }
                          />
                          <Field
                            label="Page number"
                            type="number"
                            min={0}
                            required
                            value={exportPageNumber}
                            onChange={(event) => setExportPageNumber(Number(event.target.value))}
                          />
                          <Field
                            label="First row offset"
                            type="number"
                            min={0}
                            required
                            value={exportFirstRow}
                            onChange={(event) => setExportFirstRow(Number(event.target.value))}
                          />
                        </>
                      )}
                      <Field
                        key={exportPageNumber}
                        label={
                          capturedArchive
                            ? 'Customer configuration ZIP'
                            : capturedPrefix
                              ? 'Saved managed-object CSV'
                              : 'Saved JSON export page'
                        }
                        type="file"
                        accept={
                          capturedArchive
                            ? 'application/zip,.zip'
                            : capturedPrefix
                              ? 'text/csv,.csv'
                              : 'application/json,.json'
                        }
                        onChange={(event) => setExportFile(event.target.files?.[0] ?? null)}
                      />
                      <Button
                        type="submit"
                        disabled={busy || !exportFile || (capturedPrefix && exportPageNumber > 0)}
                      >
                        Capture page
                      </Button>
                    </div>
                  </form>
                  <Button onClick={sealExportPreview} disabled={busy || exportPageNumber < 1}>
                    Seal submitted preview
                  </Button>
                </>
              ) : null}
            </div>
          ) : null}
          {contextID ? (
            <div className={styles.row}>
              <Field
                label="Import plan ID"
                value={planID}
                onChange={(event) => {
                  setPlanID(event.target.value)
                  setPage(null)
                  setSnapshotHash('')
                  setReviewHash('')
                  setProofReady(false)
                  setApplyComplete(false)
                  setDiffPage(null)
                  setPollPreview(null)
                  setPollProposals(null)
                  setAlertPreview(null)
                  setAlertResult(null)
                  setAlertRuleID('')
                  setAlertAgentID('')
                  setAlertAddress('')
                }}
              />
              <Button onClick={() => load()} disabled={busy || !planID}>
                Load redacted rows
              </Button>
              {canWrite && !isExportPreview && !page ? (
                <Button onClick={advance} disabled={busy || !planID}>
                  Advance one endpoint
                </Button>
              ) : null}
            </div>
          ) : null}
          {error ? <p role="alert">{error}</p> : null}
          {message ? <p role="status">{message}</p> : null}
          {page ? (
            <div className={styles.stack}>
              <p>
                {page.row_count} source rows · source <code>{page.source_id}</code> · snapshot{' '}
                <code>{snapshotHash}</code>. Unsupported fields remain visible; no action is
                automatic.
              </p>
              <Table
                caption="Import source rows"
                rows={page.items}
                rowKey={(row) => String(row.row_number)}
                columns={columns}
              />
              <div className={styles.row}>
                {canWrite && !reviewHash ? (
                  <Button onClick={saveChoices} disabled={busy || page.items.length === 0}>
                    Save page choices
                  </Button>
                ) : null}
                {page.next_cursor !== undefined ? (
                  <Button onClick={() => load(page.next_cursor)} disabled={busy}>
                    Next source page
                  </Button>
                ) : null}
                {canWrite && !reviewHash ? (
                  <Button onClick={finalize} disabled={busy}>
                    Finalize dry run
                  </Button>
                ) : null}
              </div>
            </div>
          ) : null}
          {page ? (
            <div className={styles.stack}>
              <Button onClick={() => loadPollProposals()} disabled={busy}>
                List applied polling proposals
              </Button>
              {pollProposals ? (
                <div>
                  <h3>Inert source cadences</h3>
                  {pollProposals.items.length === 0 ? (
                    <p>No applied cadence proposals on this page.</p>
                  ) : null}
                  <ul>
                    {pollProposals.items.map((proposal) => (
                      <li key={proposal.item_external_id}>
                        Item <code>{proposal.item_external_id}</code> for source host{' '}
                        <code>{proposal.host_external_id}</code>: {proposal.poll_seconds}s, revision{' '}
                        {proposal.revision}.{' '}
                        {canPreviewTarget ? (
                          <Button
                            onClick={() => {
                              setPollItemID(proposal.item_external_id)
                              setPollPreview(null)
                            }}
                          >
                            Select item
                          </Button>
                        ) : null}
                      </li>
                    ))}
                  </ul>
                  {pollProposals.next_cursor ? (
                    <Button
                      onClick={() => loadPollProposals(pollProposals.next_cursor)}
                      disabled={busy}
                    >
                      Next proposal page
                    </Button>
                  ) : null}
                </div>
              ) : null}
            </div>
          ) : null}
          {canPreviewTarget && page ? (
            <form className={styles.form} onSubmit={previewPollTarget}>
              <h3>Preview an applied polling proposal</h3>
              <p>
                Select the exact source item and current assigned agent target. This view contains
                no device credential and does not change the running agent.
              </p>
              <div className={styles.row}>
                <Field
                  label="Source item UUID"
                  required
                  value={pollItemID}
                  onChange={(event) => setPollItemID(event.target.value)}
                />
                <Field
                  label="Assigned agent ID"
                  required
                  value={pollAgentID}
                  onChange={(event) => setPollAgentID(event.target.value)}
                />
                <Field
                  label="Assigned target address"
                  required
                  value={pollAddress}
                  onChange={(event) => setPollAddress(event.target.value)}
                />
                <Button type="submit" disabled={busy}>
                  Verify current target
                </Button>
              </div>
              {pollPreview ? (
                <p role="status">
                  Canonical device <code>{pollPreview.entity_id}</code> on agent{' '}
                  <code>{pollPreview.agent_id}</code> at <code>{pollPreview.target_address}</code>:{' '}
                  {pollPreview.poll_seconds}s, revision {pollPreview.revision}. Apply a separately
                  reviewed device-agent configuration to activate it.
                </p>
              ) : null}
            </form>
          ) : null}
          {canPreviewTarget && page ? (
            <form className={styles.form} onSubmit={previewAlertTarget}>
              <h3>Review a LibreNMS port-down alert</h3>
              <p>
                Enter the exact source rule and assigned agent target. The source address cannot
                choose a target. Preview never creates or enables an alert.
              </p>
              <div className={styles.row}>
                <Field
                  label="Source rule ID"
                  required
                  value={alertRuleID}
                  onChange={(event) => {
                    setAlertRuleID(event.target.value)
                    setAlertPreview(null)
                    setAlertResult(null)
                  }}
                />
                <Field
                  label="Alert agent ID"
                  required
                  value={alertAgentID}
                  onChange={(event) => {
                    setAlertAgentID(event.target.value)
                    setAlertPreview(null)
                    setAlertResult(null)
                  }}
                />
                <Field
                  label="Alert target address"
                  required
                  value={alertAddress}
                  onChange={(event) => {
                    setAlertAddress(event.target.value)
                    setAlertPreview(null)
                    setAlertResult(null)
                  }}
                />
                <Button type="submit" disabled={busy}>
                  Verify alert target
                </Button>
              </div>
              {alertPreview ? (
                <div className={styles.stack} role="status">
                  <p>
                    {alertPreview.name} ({alertPreview.severity}) on canonical device{' '}
                    <code>{alertPreview.entity_id}</code>. Native rule: interface operational status
                    equals down, limited to agent <code>{alertPreview.agent_id}</code> and device{' '}
                    <code>{alertPreview.target_address}</code>. It will be disabled with no
                    notification channels.
                  </p>
                  {canApplyAlert ? (
                    <Button type="button" onClick={applyAlertTarget} disabled={busy}>
                      Create disabled alert
                    </Button>
                  ) : null}
                  {alertResult ? (
                    <p>
                      Native alert <code>{alertResult.alert_rule_id}</code>:
                      {alertResult.created ? ' created disabled' : ' unchanged'}.
                    </p>
                  ) : null}
                </div>
              ) : null}
            </form>
          ) : null}
          {planID ? (
            <div className={styles.row}>
              <Field
                label="Frozen review hash"
                value={reviewHash}
                onChange={(event) => {
                  setReviewHash(event.target.value)
                  setProofReady(false)
                  setApplyComplete(false)
                  setDiffPage(null)
                }}
              />
              <Button onClick={() => loadDiff()} disabled={busy || !reviewHash}>
                Load destination comparison
              </Button>
            </div>
          ) : null}
          {diffPage ? (
            <div className={styles.stack}>
              <p>
                {diffPage.row_count} reviewed source rows. Pending choices are shown here; reading
                this comparison makes no destination change.
              </p>
              <Table
                caption="Import destination comparison"
                rows={diffPage.items}
                rowKey={(row) => String(row.row_number)}
                columns={diffColumns}
              />
              {diffPage.next_cursor !== undefined ? (
                <Button onClick={() => loadDiff(diffPage.next_cursor)} disabled={busy}>
                  Next comparison page
                </Button>
              ) : null}
              {canWrite && !applyComplete ? (
                <div className={styles.row}>
                  {requireSourceRecheck ? (
                    <Button onClick={verifySource} disabled={busy || !snapshotHash || !reviewHash}>
                      Recheck next source endpoint
                    </Button>
                  ) : null}
                  <Button
                    onClick={applyChunk}
                    disabled={busy || (requireSourceRecheck && !proofReady)}
                  >
                    Apply one reviewed chunk
                  </Button>
                </div>
              ) : null}
            </div>
          ) : null}
        </div>
      </CardBody>
    </Card>
  )
}
