// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { expect, test } from 'vitest'
import { edgePath, layoutTopology, T_NODE_W } from '../viz/topoLayout'

const nodes = [
  { id: 'hop:a', kind: 'hop', label: '198.18.0.2' },
  { id: 'device:a', kind: 'device', label: 'router-a' },
  { id: 'device:b', kind: 'device', label: 'router-b' },
  { id: 'service:x', kind: 'service', label: 'shop' },
  { id: 'service:y', kind: 'service', label: 'stock' },
  { id: 'service:z', kind: 'service', label: 'till' },
]

test('a link ends at the box that it leads to, whichever way it runs', () => {
  const layout = layoutTopology(nodes, [
    { from: 'device:a', to: 'hop:a', kind: 'device' },
    { from: 'hop:a', to: 'service:x', kind: 'flow' },
    { from: 'service:x', to: 'service:y', kind: 'flow' },
    { from: 'service:x', to: 'service:z', kind: 'flow' },
  ])
  const at = new Map(layout.nodes.map((node) => [node.id, node.x]))
  const [back, on, near, far] = layout.edges
  // Back to the hops on the left: from the left side of the device to the right side of the hop.
  expect([back.x1, back.x2]).toEqual([at.get('device:a'), at.get('hop:a')! + T_NODE_W])
  expect([on.x1, on.x2]).toEqual([at.get('hop:a')! + T_NODE_W, at.get('service:x')])
  expect([near.x1, near.x2]).toEqual([
    at.get('service:x')! + T_NODE_W,
    at.get('service:y')! + T_NODE_W,
  ])
  // In the last column a curve has only the margin, and two of them do not cover each other.
  const reach = (edge: typeof near) => {
    const out = Number(/C (\S+) /.exec(edgePath(edge))![1])
    return edge.x1 + (out - edge.x1) * 0.75
  }
  expect(reach(far)).toBeLessThan(layout.width)
  expect(reach(near)).toBeLessThan(reach(far))
})
