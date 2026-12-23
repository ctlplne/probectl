// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test } from 'vitest'
import type { Agent } from '../api/agents'
import { insideOf, looksPrivate } from '../routes/privateTarget'
import { emptyDraft, type TestDraft } from '../routes/testForm'

describe('an address inside a network', () => {
  test.each([
    '10.0.0.5',
    '172.16.0.11:5060',
    '172.31.255.1',
    '192.168.1.1',
    '127.0.0.1:5432',
    '100.64.0.1',
    '169.254.169.254',
    '198.18.0.3',
    '[fd00::7]:443',
    'fd00::7',
    '::1',
    'fe80::1',
    'http://10.0.0.5:8080/health',
    'https://[::1]/',
    'printer',
    'pbx:5060',
    'localhost',
    'app.localhost',
    'nas.local',
    'pbx.trial.test:5060',
    'wiki.corp.',
    'router.home.arpa',
  ])('%s is one', (target) => expect(looksPrivate(target)).toBe(true))

  test.each([
    '1.1.1.1',
    '172.32.0.1',
    '100.128.0.1',
    '203.0.113.9:443',
    '2606:4700:4700::1111',
    '[2606:4700:4700::1111]:53',
    'https://app.example.com/login',
    'pbx.example.com',
    'test.example.org',
    'internal.example.com',
    'http://',
    'hq to dc',
    '',
  ])('%s is not', (target) => expect(looksPrivate(target)).toBe(false))
})

test('a new test is asked about by what it would ask', () => {
  const draft = (over: Partial<TestDraft>): TestDraft => ({ ...emptyDraft, ...over })
  const agents = [
    { id: 'a', name: 'hq', advertise_address: '10.0.0.2' },
    { id: 'b', name: 'cloud', advertise_address: '203.0.113.7' },
  ] as Agent[]
  const between = (target: string, sources: string[], direction: 'one_way' | 'both' = 'one_way') =>
    draft({ kind: 'agent', agents: { target, sources, direction } })

  expect(insideOf(draft({ target: '10.0.0.5' }), agents)).toBe('10.0.0.5')
  expect(insideOf(draft({ target: '1.1.1.1' }), agents)).toBeUndefined()
  expect(insideOf(between('a', ['b']), agents)).toBe('hq (10.0.0.2)')
  // Going both ways, the agent that starts is asked as well.
  expect(insideOf(between('b', ['a']), agents)).toBeUndefined()
  expect(insideOf(between('b', ['a'], 'both'), agents)).toBe('hq (10.0.0.2)')
  // A DNS test asks its name servers, never the name that it looks up.
  const dns = { record: 'A', servers: '1.1.1.1 192.168.1.1', transport: 'udp', dnssec: false }
  expect(insideOf(draft({ kind: 'dns', target: 'nas.lan', dns }), agents)).toBe('192.168.1.1')
  expect(insideOf(draft({ kind: 'dns', target: 'nas.lan' }), agents)).toBeUndefined()
  expect(insideOf(draft({ kind: 'noop', target: 'anything' }), agents)).toBeUndefined()
})
