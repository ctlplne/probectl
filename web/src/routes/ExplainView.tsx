// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { forwardRef, useRef } from 'react'
import { Badge, Button, Card, CardBody, CardHeader, ErrorState } from '../components'
import {
  confidenceTone,
  normalizeAnswer,
  useAsk,
  type Answer,
  type Citation,
  type Evidence,
} from '../api/ai'
import { DateTime } from '../time/DateTime'
import { useAuth } from '../auth/useAuth'
import type { PivotContext } from './pivotContext'
import { resolveClaims } from './explanationGrounding'
import styles from './explainView.module.css'

export interface ExplainViewProps {
  surface: string
  /** What the button says. */
  action?: string
  question: string
  subject?: Record<string, string | undefined>
  pivotContext: PivotContext
  onEvidenceSelect?: (evidence: Evidence) => void
  onAnswer?: (answer: Answer) => void
  initialAnswer?: Answer
}

function requestSubject(
  surface: string,
  subject: Record<string, string | undefined> | undefined,
  pivotContext: PivotContext,
): Record<string, string> {
  const clean: Record<string, string> = { surface }
  for (const [key, value] of Object.entries(subject ?? {})) {
    if (value && key !== 'tenant' && key !== 'tenant_id' && key !== 'evidence_id')
      clean[key] = value
  }
  for (const [key, value] of Object.entries(pivotContext.filters)) {
    if (value) clean[`filter_${key}`] = value
  }
  if (pivotContext.selection?.kind === 'entity') clean.node = pivotContext.selection.id
  return clean
}

export function ReasoningBadge({ answer }: { answer: Answer }) {
  const receipt = answer.reasoning
  if (!receipt) return <Badge tone="warning">Sovereignty state unavailable</Badge>

  switch (receipt.execution) {
    case 'builtin_local':
      return <Badge tone="success">Built-in · local/air-gapped</Badge>
    case 'local_adapter':
      return <Badge tone="success">{receipt.adapter} · local adapter</Badge>
    case 'external_adapter':
      return <Badge tone="warning">{receipt.adapter} · external · tenant consent granted</Badge>
    case 'builtin_fallback':
      return (
        <Badge tone="warning">
          Built-in fallback · local/air-gapped
          {receipt.attempted_adapter ? ` · ${receipt.attempted_adapter} unavailable` : ''}
        </Badge>
      )
    default:
      return <Badge tone="warning">Sovereignty state unavailable</Badge>
  }
}

export function ExplainView({
  surface,
  action = 'Explain this view',
  question,
  subject,
  pivotContext,
  onEvidenceSelect,
  onAnswer,
  initialAnswer,
}: ExplainViewProps) {
  const ask = useAsk()
  const { permissions } = useAuth()
  const canExplain = permissions.includes('ai.query')
  const inspector = useRef<HTMLElement>(null)
  const rawDisplayedAnswer = ask.data ?? initialAnswer
  const displayedAnswer = rawDisplayedAnswer ? normalizeAnswer(rawDisplayedAnswer) : undefined

  function explain() {
    if (!canExplain) return
    const range =
      pivotContext.from && pivotContext.to
        ? { start: pivotContext.from, end: pivotContext.to }
        : undefined
    ask.mutate(
      {
        question,
        subject: requestSubject(surface, subject, pivotContext),
        ...(range ? { range } : {}),
      },
      {
        onSuccess: (answer) => {
          onAnswer?.(answer)
          requestAnimationFrame(() => inspector.current?.focus())
        },
      },
    )
  }

  return (
    <div className={styles.explain}>
      {!initialAnswer ? (
        <>
          <Button variant="primary" onClick={explain} disabled={!canExplain || ask.isPending}>
            {ask.isPending ? 'Explaining…' : action}
          </Button>
          {!canExplain ? (
            <p className={styles.insufficient}>ai.query is required to explain this view.</p>
          ) : null}
        </>
      ) : null}
      {ask.isError ? (
        <ErrorState description="This view could not be explained within your authorized scope." />
      ) : null}
      {displayedAnswer ? (
        <ExplanationInspector
          ref={inspector}
          answer={displayedAnswer}
          onEvidenceSelect={onEvidenceSelect}
        />
      ) : null}
    </div>
  )
}

function CitationLinks({
  citations,
  evidence,
  onSelect,
}: {
  citations: Citation[]
  /** In the order of the list below, which numbers them. */
  evidence: Evidence[]
  onSelect: (evidenceID: string) => void
}) {
  return (
    <span className={styles.citations} aria-label="Exact evidence citations">
      {citations.map(({ evidence_id: id }) => {
        const number = evidence.findIndex((item) => item.id === id) + 1
        return (
          <a
            key={id}
            href={`#ev-${id}`}
            aria-label={`${number}: ${evidence[number - 1]?.title ?? id}`}
            onClick={(event) => {
              event.preventDefault()
              document.getElementById(`ev-${id}`)?.focus()
              onSelect(id)
            }}
          >
            {number}
          </a>
        )
      })}
    </span>
  )
}

const ExplanationInspector = forwardRef<
  HTMLElement,
  { answer: Answer; onEvidenceSelect?: (evidence: Evidence) => void }
>(function ExplanationInspector({ answer, onEvidenceSelect }, ref) {
  const claims = resolveClaims(answer)
  const insufficient = answer.insufficient_evidence || !claims.rootResolved
  const cited = new Set(
    [...claims.rootCitations, ...claims.findings.flatMap((finding) => finding.citations)].map(
      (citation) => citation.evidence_id,
    ),
  )
  // The numbers of the citations go up in the order in which they are read.
  const evidence = [
    ...[...cited].flatMap((id) => answer.evidence.filter((item) => item.id === id)),
    ...answer.evidence.filter((item) => !cited.has(item.id)),
  ]
  const selectEvidence = (id: string) => {
    const evidence = answer.evidence.find((item) => item.id === id)
    if (evidence) onEvidenceSelect?.(evidence)
  }

  return (
    <section
      ref={ref}
      tabIndex={-1}
      className={styles.inspector}
      aria-label="Explanation inspector"
    >
      <Card>
        <CardHeader
          title="Explanation"
          actions={
            <div className={styles.badges}>
              <Badge tone={confidenceTone(answer.confidence)}>{answer.confidence} confidence</Badge>
              <ReasoningBadge answer={answer} />
            </div>
          }
        />
        <CardBody>
          {claims.rootResolved ? (
            <div className={styles.claim}>
              <p>{answer.root_cause}</p>
              <CitationLinks
                citations={claims.rootCitations}
                evidence={evidence}
                onSelect={selectEvidence}
              />
            </div>
          ) : (
            <p className={styles.insufficient} role="status">
              {/* The server itself writes the reason of an abstention. A claim that lost its
                  citations is a model's, and stays out. */}
              {(answer.insufficient_evidence && answer.root_cause) ||
                'Insufficient evidence: no causal headline with exact, authorized citations can be shown for this view.'}
            </p>
          )}

          {claims.findings.length > 0 ? (
            <ol className={styles.findings} aria-label="Grounded findings">
              {claims.findings.map((finding, index) => (
                <li key={`${index}-${finding.statement}`} className={styles.claim}>
                  <p>{finding.statement}</p>
                  <CitationLinks
                    citations={finding.citations}
                    evidence={evidence}
                    onSelect={selectEvidence}
                  />
                </li>
              ))}
            </ol>
          ) : null}
          {claims.suppressedClaims > 0 ? (
            <p className={styles.suppressed}>
              {claims.suppressedClaims} unresolved causal claim
              {claims.suppressedClaims === 1 ? '' : 's'} suppressed because its citations did not
              resolve.
            </p>
          ) : null}

          {evidence.length > 0 ? (
            <EvidenceList evidence={evidence} cited={cited.size} />
          ) : insufficient ? null : (
            <p className={styles.insufficient}>No authorized evidence was returned.</p>
          )}
        </CardBody>
      </Card>
    </section>
  )
})

function EvidenceList({ evidence, cited }: { evidence: Evidence[]; cited: number }) {
  // Without a citation nothing stands out, so everything is shown.
  const shown = cited > 0 ? cited : evidence.length
  return (
    <div className={styles.evidenceBlock}>
      <h3>What it is based on</h3>
      <EvidenceItems evidence={evidence.slice(0, shown)} />
      {evidence.length > shown ? (
        <details>
          <summary>{evidence.length - shown} more that were read and are not used above</summary>
          <EvidenceItems evidence={evidence.slice(shown)} />
        </details>
      ) : null}
    </div>
  )
}

function EvidenceItems({ evidence }: { evidence: Evidence[] }) {
  return (
    <ul className={styles.evidence}>
      {evidence.map((item) => (
        <li key={item.id} id={`ev-${item.id}`} tabIndex={-1}>
          <span>
            {item.title || item.summary || item.ref || item.domain}
            {item.title && item.summary ? (
              <span className="block text-caption text-muted-foreground">{item.summary}</span>
            ) : null}
          </span>
          <Badge tone="neutral">{item.plane || item.domain}</Badge>
          {item.occurred_at ? <DateTime value={item.occurred_at} /> : null}
          {item.fields?.path_health ? (
            <details>
              <summary>Original path observations</summary>
              <pre className={styles.rawEvidence} aria-label="Complete original path evidence">
                {JSON.stringify(item.fields.path_health, null, 2)}
              </pre>
            </details>
          ) : null}
        </li>
      ))}
    </ul>
  )
}
