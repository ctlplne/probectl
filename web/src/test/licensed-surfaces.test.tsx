// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { cleanup, waitFor } from '@testing-library/react'
import { expect, test, vi } from 'vitest'
import { defaultFetch, pathOf } from './fetchStub'
import { renderApp } from './renderApp'

const licensed = /^\/v1\/(remediation|security\/keys)/

function visit(path: string, surfaces: string[]) {
  const base = defaultFetch()
  const asked: string[] = []
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
    asked.push(pathOf(input))
    return base(input, init)
  })
  renderApp(path, {
    me: {
      licensed_surfaces: surfaces,
      permissions: [
        'ai.query',
        'directory.read',
        'flow.read',
        'incident.read',
        'lifecycle.erase',
        'remediation.propose',
        'security.keys',
        'threat.read',
      ],
    },
  })
  return asked
}

// DPR-1105: in the free edition these pages collected a failed request for a
// panel they never show. Each one reads its panel when the server serves it.
test.each([
  '/incidents?incident=30000000-0000-4000-8000-000000000001',
  '/security',
  '/admin?section=identity',
  '/admin?section=operations',
])('%s reads a licensed surface only where the server serves it', async (path) => {
  const served = visit(path, ['remediation', 'security_keys'])
  await waitFor(() => expect(served.filter((p) => licensed.test(p))).not.toEqual([]))
  cleanup()

  const free = visit(path, [])
  const others = served.filter((p) => !licensed.test(p))
  await waitFor(() => expect(free).toEqual(expect.arrayContaining(others)))
  expect(free.filter((p) => licensed.test(p))).toEqual([])
})
