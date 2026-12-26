// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useId, useState } from 'react'
import { createPortal, flushSync } from 'react-dom'
import { useQuery } from '@tanstack/react-query'
import { useAgentNames } from '../api/agents'
import { usePathVantages } from '../api/paths'
import type { Test } from '../api/tests'
import { Button, Field } from '../components'
import { useTime } from '../time/useTime'
import { fromZonedInput, toZonedInput } from '../time/zonedInput'
import { downloadCSV, downloadFile, safeFileName } from '../viz/pathCsv'
import { readOnlyMarkup, snapshotDocument, snapshotStyles } from '../viz/pathSnapshotFile'
import { TestReportDocument, type TestReportDocumentProps } from '../viz/TestReportDocument'
import { LONGEST, lastTrouble, shownAround, type Span } from '../viz/testReport'
import {
  agentsIn,
  endsOf,
  measurementsCSV,
  measurementsOf,
  reportMeasures,
  waysOf,
} from './measurementFiles'
import { typeName } from './testForm'

const HOUR = 3_600_000

/**
 * What a test measured, to hand to somebody who has no account here: a page for the provider that anybody can
 * open and print, or a spreadsheet. The browser makes both, and nothing is uploaded.
 */
export function TestTakeaway({
  test,
  trouble,
}: {
  test: Test
  /** When it was bad, if that is known: the time of an incident. */
  trouble?: { from: string; to: string }
}) {
  const { timeZone, timeZoneLabel } = useTime()
  // api-error-covered: names, vantages — the IDs stay, and a report without a way says so
  const names = useAgentNames()
  const vantages = usePathVantages(test.id)
  const hint = useId()
  const [title, setTitle] = useState(test.name)
  const [reference, setReference] = useState('')
  const [hidden, setHidden] = useState(true)
  const [chosen, setChosen] = useState<{ from?: string; to?: string }>({})
  const [busy, setBusy] = useState(false)
  const [said, setSaid] = useState<{ text: string; bad?: boolean }>()
  const [capture, setCapture] = useState<{ host: HTMLElement; props: TestReportDocumentProps }>()

  // Without an incident, it is the last time that the test went bad within a day.
  const lately = useQuery({
    queryKey: ['test-takeaway', test.id, 'lately'],
    enabled: !trouble,
    retry: false,
    staleTime: Infinity,
    queryFn: async () => {
      const now = Date.now()
      const measured = await measurementsOf(test, { from: now - 24 * HOUR, to: now })
      const ends = endsOf(test, agentsIn(measured), [], new Map(), false)
      const found = lastTrouble(reportMeasures(measured, ends), measured.step)
      return { found: Boolean(found), ...(found ?? { from: now - HOUR, to: now }) }
    },
  })
  const [opened] = useState(() => Date.now())
  const suggested: Span = trouble
    ? { from: Date.parse(trouble.from), to: Date.parse(trouble.to) }
    : (lately.data ?? { from: opened - HOUR, to: opened })
  const from = chosen.from ?? toZonedInput(new Date(suggested.from).toISOString(), timeZone)
  const to = chosen.to ?? toZonedInput(new Date(suggested.to).toISOString(), timeZone)
  const span: Span = {
    from: Date.parse(fromZonedInput(from, timeZone)),
    to: Date.parse(fromZonedInput(to, timeZone)),
  }
  const wrong = !(span.from < span.to)
    ? 'The end has to be after the beginning.'
    : span.to - span.from > LONGEST
      ? 'That is longer than seven days. Choose a shorter time.'
      : undefined

  async function make(what: 'report' | 'spreadsheet') {
    if (wrong) {
      setSaid({ text: wrong, bad: true })
      return
    }
    setBusy(true)
    setSaid(undefined)
    try {
      const shown = what === 'report' ? shownAround(span, Date.now()) : span
      const places = vantages.data ?? []
      const measured = await measurementsOf(test, shown)
      const inTime = measured.series.some(({ lines }) =>
        lines.some(({ points }) => points.some((p) => p.ts >= span.from && p.ts < span.to)),
      )
      if (!inTime) {
        setSaid({ text: 'Nothing was measured in this time, so there is no file.', bad: true })
        return
      }
      const stamp = new Date(span.from).toISOString().slice(0, 16).replace(/[-:]/g, '')
      if (what === 'spreadsheet') {
        const ends = endsOf(test, agentsIn(measured), places, names, false)
        downloadCSV(safeFileName('csv', test.name, stamp), measurementsCSV(measured, ends))
        setSaid({ text: 'The spreadsheet is on your computer. Its times are UTC.' })
        return
      }
      const ends = endsOf(test, agentsIn(measured), places, names, hidden)
      const ways = await waysOf(test, places, span, ends, hidden).catch(() => undefined)
      const props: TestReportDocumentProps = {
        title: title.trim() || test.name,
        reference: reference.trim() || undefined,
        how: `${typeName(test.type)}, every ${test.interval_seconds} seconds`,
        step: measured.step,
        trouble: span,
        shown,
        measures: reportMeasures(measured, ends),
        during: ways?.during ?? [],
        before: ways?.before ?? [],
        hidden,
        madeAt: new Date(),
      }
      const host = document.createElement('div')
      flushSync(() => setCapture({ host, props }))
      const markup = readOnlyMarkup(host)
      flushSync(() => setCapture(undefined))
      downloadFile(
        safeFileName('html', 'report', props.title, stamp),
        'text/html;charset=utf-8',
        snapshotDocument({ title: props.title, styles: snapshotStyles(document, markup), markup }),
      )
      setSaid({
        text: `The report is on your computer. Anybody can open it, without an account.${
          ways ? '' : ' The way of the packets could not be read, so it is not in it.'
        }`,
      })
    } catch (reason) {
      setSaid({
        text: reason instanceof Error ? reason.message : 'The measurements cannot be read.',
        bad: true,
      })
    } finally {
      setBusy(false)
    }
  }

  return (
    <form
      className="flex flex-col gap-3"
      aria-label="Report or spreadsheet"
      onSubmit={(event) => {
        event.preventDefault()
        void make('report')
      }}
    >
      <p className="text-data text-muted-foreground">
        One page for your provider or your customer: how it was while it was bad, how it was before
        and after, and where on the way it went wrong. Or every single value as a spreadsheet.
      </p>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field
          label={`Bad from (${timeZoneLabel})`}
          type="datetime-local"
          value={from}
          onChange={(event) => setChosen((now) => ({ ...now, from: event.target.value }))}
        />
        <Field
          label={`Bad until (${timeZoneLabel})`}
          type="datetime-local"
          value={to}
          onChange={(event) => setChosen((now) => ({ ...now, to: event.target.value }))}
        />
      </div>
      {!trouble && !chosen.from && !chosen.to && lately.data ? (
        <p className="text-caption text-muted-foreground">
          {lately.data.found
            ? 'This is the last time that it was bad.'
            : 'It was not bad within the last day. This is the last hour.'}
        </p>
      ) : null}
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Title" value={title} onChange={(event) => setTitle(event.target.value)} />
        <Field
          label="Circuit or ticket number"
          value={reference}
          placeholder="Not required"
          onChange={(event) => setReference(event.target.value)}
        />
      </div>
      <label className="flex items-start gap-2 text-data">
        <input
          type="checkbox"
          checked={hidden}
          aria-describedby={hint}
          onChange={(event) => setHidden(event.target.checked)}
        />
        <span>
          Leave out private addresses and the names of agents
          <span id={hint} className="block text-caption text-muted-foreground">
            For the report. Private addresses become private-1, private-2, and the places that
            measured are numbered. The title is what you write, and every measurement stays.
          </span>
        </span>
      </label>
      <div className="flex flex-wrap gap-2">
        <Button type="submit" variant="primary" disabled={busy}>
          {busy ? 'Reading the measurements…' : 'Download the report'}
        </Button>
        <Button disabled={busy} onClick={() => void make('spreadsheet')}>
          Download a spreadsheet
        </Button>
      </div>
      <p role={said?.bad ? 'alert' : 'status'} className="text-data">
        {said?.text}
      </p>
      {capture ? createPortal(<TestReportDocument {...capture.props} />, capture.host) : null}
    </form>
  )
}
