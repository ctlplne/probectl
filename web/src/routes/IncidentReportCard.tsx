// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState } from 'react'
import { useQueries } from '@tanstack/react-query'
import { testQuery } from '../api/tests'
import type { Incident } from '../api/incidents'
import { Button, Card, CardBody, CardHeader, ErrorState, LoadingState, Select } from '../components'
import { TestTakeaway } from './TestTakeaway'
import { windowOf } from './incidentWindow'

const MOST_TESTS = 20

/** The tests that saw an incident, the one with the most to say first. */
function testsIn(incident: Incident): string[] {
  const seen = new Map<string, number>()
  for (const { attributes } of incident.signals ?? []) {
    const id = attributes?.test_id
    if (id) seen.set(id, (seen.get(id) ?? 0) + 1)
  }
  return [...seen].sort((a, b) => b[1] - a[1]).map(([id]) => id)
}

/** The proof for a provider: one page about the connection that a test of this incident measured. */
export function IncidentReportCard({ incident }: { incident: Incident }) {
  const ids = testsIn(incident).slice(0, MOST_TESTS)
  const [chosen, setChosen] = useState<string>()
  // The time of an open incident ends when somebody begins to write, and must not move from then on.
  const [trouble, setTrouble] = useState<{ from: string; to: string }>()
  const found = useQueries({ queries: trouble ? ids.map(testQuery) : [] })
  if (ids.length === 0) return null
  const tests = found.flatMap(({ data }) => (data ? [data] : [])) // a deleted one is left out
  const test = tests.find(({ id }) => id === chosen) ?? tests[0]
  return (
    <Card>
      <CardHeader
        title="Report for the provider"
        description="What a test of this incident measured, on one page that anybody can open."
      />
      <CardBody>
        {!trouble ? (
          <Button onClick={() => setTrouble(windowOf(incident))}>Write the report</Button>
        ) : test ? (
          <div className="flex flex-col gap-3">
            {tests.length > 1 ? (
              <Select
                label="About the test"
                value={test.id}
                onChange={(event) => setChosen(event.target.value)}
                options={tests.map(({ id, name }) => ({ value: id, label: name }))}
              />
            ) : null}
            <TestTakeaway key={test.id} test={test} trouble={trouble} />
          </div>
        ) : found.some(({ isPending }) => isPending) ? (
          <LoadingState label="Loading the tests…" />
        ) : (
          <ErrorState description="The tests of this incident cannot be read. They may be deleted." />
        )}
      </CardBody>
    </Card>
  )
}
