// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect, useRef, useState, type FormEvent } from 'react'
import { apiFetch } from '../api/client'
import { useExportIncidentEvidence, type Incident } from '../api/incidents'
import type { IncidentVerdictCitation, IncidentVerdictResponse } from '../api/sdk.gen'
import { useAuth } from '../auth/useAuth'
import { Button, Card, CardBody, CardHeader, ErrorState } from '../components'
import { IncidentWindowPicker } from './IncidentWindowPicker'
import { DateTime } from '../time/DateTime'
import styles from './flowExplorer.module.css'
import { AgentName } from '../components/AgentName'

const required = ['incident.read', 'entities.read', 'metrics.read', 'events.read', 'test.read']
const labels: Record<string, string> = {
  unknown: 'Unknown',
  your_network: 'Your network',
  carrier: 'Carrier',
  wider_internet: 'Wider internet',
  remote_service: 'Remote service',
}
const providerLabels: Record<string, string> = {
  aws: 'AWS',
  azure: 'Azure',
  google: 'Google',
  google_cloud: 'Google Cloud',
  microsoft_365: 'Microsoft 365',
  salesforce: 'Salesforce',
  zoom: 'Zoom',
}

export function IncidentVerdictCard({ incident }: { incident: Incident }) {
  const { tenant, user, permissions, hasScopedGrants } = useAuth()
  if (!required.every((permission) => permissions.includes(permission))) return null
  const identity = JSON.stringify([
    tenant.id,
    user.id,
    [...permissions].sort(),
    Boolean(hasScopedGrants),
    incident.id,
  ])
  return (
    <Card>
      <CardHeader
        title="Fault domain · preview"
        description="Compare the original evidence for each possible fault location. Thin coverage stays unknown."
      />
      <CardBody>
        <VerdictForm key={identity} incident={incident} />
      </CardBody>
    </Card>
  )
}

function VerdictForm({ incident }: { incident: Incident }) {
  const { permissions } = useAuth()
  const exportEvidence = useExportIncidentEvidence(incident.id)
  const [exported, setExported] = useState(false)
  const [incidentWindow] = useState(() => ({
    from: incident.started_at,
    to: new Date().toISOString(),
  }))
  const [from, setFrom] = useState(incidentWindow.from)
  const [to, setTo] = useState(incidentWindow.to)
  const [result, setResult] = useState<IncidentVerdictResponse>()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const lifetime = useRef({
    active: true,
    epoch: 0,
    request: undefined as AbortController | undefined,
  })
  const clear = () => {
    lifetime.current.epoch++
    lifetime.current.request?.abort()
    setResult(undefined)
    setError('')
    setExported(false)
    setBusy(false)
  }
  useEffect(() => {
    const current = lifetime.current
    current.active = true
    const invalidate = () => clear()
    window.addEventListener('focus', invalidate)
    document.addEventListener('visibilitychange', invalidate)
    return () => {
      current.active = false
      current.epoch++
      current.request?.abort()
      window.removeEventListener('focus', invalidate)
      document.removeEventListener('visibilitychange', invalidate)
    }
  }, [])
  useEffect(() => {
    if (!result?.valid_until) return
    let timer: ReturnType<typeof setTimeout> | undefined
    const check = () => {
      const remaining = Date.parse(result.valid_until!) - Date.now()
      if (!Number.isFinite(remaining) || remaining <= 0) {
        clear()
        setError('Current source authority expired. Run a fresh evaluation.')
      } else timer = setTimeout(check, Math.min(remaining, 2_147_483_647))
    }
    check()
    return () => clearTimeout(timer)
  }, [result])
  async function submit(event: FormEvent) {
    event.preventDefault()
    clear()
    const epoch = ++lifetime.current.epoch
    const request = new AbortController()
    lifetime.current.request = request
    setBusy(true)
    try {
      if (!from.trim() || !to.trim())
        throw new Error('Choose a from/to window with explicit UTC offsets.')
      const value = await apiFetch<IncidentVerdictResponse>(
        `/incidents/${encodeURIComponent(incident.id)}/verdict`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          signal: request.signal,
          body: JSON.stringify({ from: from.trim(), to: to.trim() }),
        },
      )
      if (lifetime.current.active && lifetime.current.epoch === epoch && !request.signal.aborted)
        setResult(value)
    } catch (reason) {
      if (lifetime.current.active && lifetime.current.epoch === epoch && !request.signal.aborted)
        setError(reason instanceof Error ? reason.message : 'Incident verdict is unavailable.')
    } finally {
      if (lifetime.current.active && lifetime.current.epoch === epoch) setBusy(false)
    }
  }
  async function exportSigned() {
    if (!result) return
    lifetime.current.request?.abort()
    const epoch = ++lifetime.current.epoch
    const request = new AbortController()
    lifetime.current.request = request
    setBusy(true)
    setError('')
    setExported(false)
    try {
      const bytes = await exportEvidence.mutateAsync({
        verdict: { from: result.from, to: result.to },
        signal: request.signal,
      })
      if (!lifetime.current.active || lifetime.current.epoch !== epoch || request.signal.aborted)
        return
      const blob = new Blob([new Uint8Array(bytes)], {
        type: 'application/vnd.probectl.evidence+json',
      })
      const href = URL.createObjectURL(blob)
      try {
        const anchor = document.createElement('a')
        anchor.href = href
        anchor.download = `probectl-incident-${incident.id}-fault-evidence.json`
        anchor.click()
      } finally {
        URL.revokeObjectURL(href)
      }
      setExported(true)
    } catch (reason) {
      if (lifetime.current.active && lifetime.current.epoch === epoch && !request.signal.aborted)
        setError(reason instanceof Error ? reason.message : 'Signed fault evidence is unavailable.')
    } finally {
      exportEvidence.reset()
      if (lifetime.current.active && lifetime.current.epoch === epoch) setBusy(false)
    }
  }

  return (
    <div className={styles.stack}>
      <p>
        Current interface, probe, and routing observations inform the verdict. Confidence reflects
        evidence coverage and agreement.
      </p>
      <form
        onSubmit={(event) => void submit(event)}
        className={styles.stack}
        aria-label="Incident fault domain"
      >
        <div className={styles.grid}>
          <IncidentWindowPicker
            subject="Verdict"
            incident={incidentWindow}
            from={from}
            to={to}
            onChange={(nextFrom, nextTo) => {
              clear()
              setFrom(nextFrom)
              setTo(nextTo)
            }}
          />
          <Button type="submit" disabled={busy}>
            {busy ? 'Evaluating…' : 'Evaluate fault domain'}
          </Button>
        </div>
      </form>
      {error ? <ErrorState title="Fault domain unavailable" description={error} /> : null}
      {result ? (
        <div className={styles.stack} aria-live="polite">
          {permissions.includes('ai.query') ? (
            <div className={styles.actions}>
              <Button type="button" disabled={busy} onClick={() => void exportSigned()}>
                Export signed fault evidence
              </Button>
              <p>The export re-evaluates this window under current permissions.</p>
            </div>
          ) : null}
          {exported ? (
            <p>Signed evidence downloaded. Verify it with the offline incident verifier.</p>
          ) : null}
          <p>
            <strong>{labels[result.domain] ?? result.domain}</strong> · {result.confidence} evidence
          </p>
          <p>{readable(result.reason)}</p>
          {result.remote_provider ? (
            <details>
              <summary>
                HTTPS peer ranges ·{' '}
                {providerLabels[result.remote_provider.provider] ??
                  readable(result.remote_provider.provider)}
                {result.remote_provider.service ? ` · ${result.remote_provider.service}` : null}
              </summary>
              <ul>
                {result.remote_provider.sources.map((source) => (
                  <li key={`${source.publisher}:${source.digest}`}>
                    {providerLabels[source.publisher] ?? readable(source.publisher)} · fetched{' '}
                    <DateTime value={source.fetched_at} />
                  </li>
                ))}
              </ul>
            </details>
          ) : null}
          <p>
            Evaluated <DateTime value={result.evaluated_at} />
            {result.valid_until ? (
              <>
                {' '}
                · Source authority until <DateTime value={result.valid_until} />
              </>
            ) : null}
          </p>
          {result.hypotheses.map((hypothesis) => (
            <section
              key={hypothesis.domain}
              className={styles.group}
              aria-label={labels[hypothesis.domain] ?? hypothesis.domain}
            >
              <h3>{labels[hypothesis.domain] ?? hypothesis.domain}</h3>
              <p>{hypothesis.confidence} evidence</p>
              <Citations title="Supporting observations" values={hypothesis.for} />
              <Citations title="Contradicting observations" values={hypothesis.against} />
              {hypothesis.missing.length ? (
                <>
                  <h4>Missing coverage</h4>
                  <ul>
                    {hypothesis.missing.map((reason) => (
                      <li key={reason}>{readable(reason)}</li>
                    ))}
                  </ul>
                </>
              ) : null}
            </section>
          ))}
        </div>
      ) : null}
    </div>
  )
}

function readable(reason: string) {
  return reason.replace(/_/g, ' ')
}
function Citations({ title, values }: { title: string; values: IncidentVerdictCitation[] }) {
  return (
    <div>
      <h4>{title}</h4>
      {values.length ? (
        <ol className={styles.roleSources}>
          {values.map((value) => (
            <li
              key={`${value.source_kind ?? 'entity_evidence'}:${value.path_round_id ?? value.evidence_id ?? `${value.routing?.view_id}:${value.routing?.generation_id}:${value.routing?.sequence}:${value.routing?.address}`}`}
            >
              {readable(value.reason)} · <DateTime value={value.observed_at} />
              <details>
                <summary>Original observation</summary>
                <dl className={styles.summary}>
                  <div>
                    <dt>Context</dt>
                    <dd>{value.context_id}</dd>
                  </div>
                  <div>
                    <dt>Entity</dt>
                    <dd>{value.entity_id}</dd>
                  </div>
                  {value.evidence_id ? (
                    <div>
                      <dt>Evidence</dt>
                      <dd>{value.evidence_id}</dd>
                    </div>
                  ) : null}
                  {value.peer_asn !== undefined ? (
                    <div>
                      <dt>Carrier ASN</dt>
                      <dd>AS{value.peer_asn}</dd>
                    </div>
                  ) : null}
                  {value.handoff_interface_id ? (
                    <div>
                      <dt>Hand-off interface</dt>
                      <dd>{value.handoff_interface_id}</dd>
                    </div>
                  ) : null}
                  {value.routing ? (
                    <>
                      <div>
                        <dt>Selected routing view</dt>
                        <dd>{value.routing.view_id}</dd>
                      </div>
                      <div>
                        <dt>Routing generation / sequence</dt>
                        <dd>
                          {value.routing.generation_id} / {value.routing.sequence}
                        </dd>
                      </div>
                      <div>
                        <dt>Observed responder / selected prefix</dt>
                        <dd>
                          {value.routing.addresses_redacted
                            ? 'Responder details redacted'
                            : `${value.routing.address} / ${value.routing.prefix}`}
                        </dd>
                      </div>
                      <div>
                        <dt>Selected prefix origin</dt>
                        <dd>
                          AS{value.routing.origin_asn} (routing context, not forwarding proof)
                        </dd>
                      </div>
                    </>
                  ) : null}
                  {value.path_round_id ? (
                    <div>
                      <dt>Control-plane path round</dt>
                      <dd>{value.path_round_id}</dd>
                    </div>
                  ) : null}
                  <div>
                    <dt>Agent</dt>
                    <dd>
                      <AgentName id={value.agent_id} />
                    </dd>
                  </div>
                  <div>
                    <dt>Document digest</dt>
                    <dd>{value.digest}</dd>
                  </div>
                </dl>
              </details>
            </li>
          ))}
        </ol>
      ) : (
        <p>No qualifying observation.</p>
      )}
    </div>
  )
}
