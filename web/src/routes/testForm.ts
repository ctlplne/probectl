// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { TestInput } from '../api/tests'
import { agentTestParams, emptyAgentTest, type AgentTestChoice } from './agentTests'
import type { ChromeRecording } from './chromeRecording'

/** What a person picks; several of them are one test type to the agents. */
export type TestKind =
  | 'http'
  | 'icmp'
  | 'dns'
  | 'tcp'
  | 'udp'
  | 'voice'
  | 'sip'
  | 'agent'
  | 'browser-rendered'
  | 'browser-recorded'
  | 'browser-http'
  | 'browser-api'
  | 'noop'

interface KindInfo {
  kind: TestKind
  /** In the list of types. */
  label: string
  /** What the target field takes, with an example. */
  target: string
  example: string
  hint?: string
  /** How the far end is set up, when the target needs something of its own. */
  setup?: { text: string; code: string; note: string }
}

export const TEST_KINDS: KindInfo[] = [
  {
    kind: 'icmp',
    label: 'Ping: is a host reachable, and how fast',
    target: 'Host name or IP address',
    example: '1.1.1.1',
  },
  {
    kind: 'http',
    label: 'Web address: does it answer, and how fast',
    target: 'Web address',
    example: 'https://app.example.com/health',
  },
  {
    kind: 'browser-rendered',
    label: 'Page load: open a page in a real browser',
    target: 'Web address',
    example: 'https://app.example.com/',
  },
  {
    kind: 'browser-recorded',
    label: 'Login or checkout: replay what you recorded in Chrome',
    target: 'Web address',
    example: '',
  },
  {
    kind: 'dns',
    label: 'DNS: does a name resolve, and how fast',
    target: 'Name to look up',
    example: 'app.example.com',
  },
  {
    kind: 'tcp',
    label: 'TCP port: does a service accept connections',
    target: 'Host and port',
    example: 'db.example.com:5432',
  },
  {
    kind: 'udp',
    label: 'UDP echo: loss and delay to a service that echoes',
    target: 'Host and port',
    example: 'echo.example.com:7',
    hint: 'The service must send back what it receives, as an echo service does.',
  },
  {
    kind: 'sip',
    label: 'Phone server (SIP): does it answer, and how fast',
    target: 'Host name or IP address, with a port if it is not the usual one',
    example: 'pbx.example.com',
    hint: 'Its name or IP address, with a port if it is not the usual one. No call is placed and no phone rings.',
  },
  {
    kind: 'voice',
    label: 'Voice call: how a phone call would sound',
    target: 'Host and port',
    example: 'far-office.example.com:5004',
    hint: 'What listens there must send every packet back. A phone server does not do that.',
    setup: {
      text: 'A plain UDP echo does that. On a Linux computer at the far end, with socat from its packages, one line starts one:',
      code: 'socat -T 30 UDP4-LISTEN:5004,fork,reuseaddr,range=10.0.0.0/8 PIPE',
      note: 'Set range to the network of your agents, so that nobody else gets an answer. The target is then that computer, with :5004 behind its name.',
    },
  },
  {
    kind: 'agent',
    label: 'Between your own agents: loss, delay and the way there',
    target: '',
    example: '',
  },
  {
    kind: 'browser-http',
    label: 'Several web requests in a row, without a browser',
    target: 'Web address',
    example: 'https://app.example.com/login',
  },
  {
    kind: 'browser-api',
    label: 'API: several calls that depend on each other',
    target: 'Web address',
    example: 'https://api.example.com/v1/orders',
  },
  {
    kind: 'noop',
    label: 'Nothing: checks that agents run tests at all',
    target: 'Anything',
    example: '',
    hint: 'Not required.',
  },
]

export const kindInfo = (kind: TestKind): KindInfo =>
  TEST_KINDS.find((info) => info.kind === kind) ?? TEST_KINDS[0]

export const RECORD_TYPES = [
  'A',
  'AAAA',
  'CNAME',
  'MX',
  'NS',
  'TXT',
  'SOA',
  'SRV',
  'PTR',
  'CAA',
] as const

export const needsBrowser = (kind: TestKind): boolean =>
  kind === 'browser-rendered' || kind === 'browser-recorded'

export interface TestDraft {
  kind: TestKind
  name: string
  target: string
  interval: number
  allowPrivate: boolean
  /** Empty: every agent, those added later included. */
  runOn: string[]
  dns: { record: string; servers: string; transport: string; dnssec: boolean }
  http: { method: string; status: string; text: string; follow: boolean; body: string }
  voice: { codec: string; seconds: number }
  sip: { transport: string }
  recording: ChromeRecording | null
  /** Words the last page of a recording must show. */
  ending: string
  apiSteps: string
  agents: AgentTestChoice
}

export const DEFAULT_API_STEPS = JSON.stringify(
  [
    { name: 'Request', action: 'request', request: { method: 'GET' } },
    { name: 'Check status', action: 'assert_status', status: 200 },
  ],
  null,
  2,
)

export const emptyDraft: TestDraft = {
  kind: 'icmp',
  name: '',
  target: '',
  interval: 60,
  allowPrivate: false,
  runOn: [],
  dns: { record: 'A', servers: '', transport: 'udp', dnssec: false },
  http: { method: 'GET', status: '', text: '', follow: true, body: '' },
  voice: { codec: 'g711', seconds: 3 },
  sip: { transport: 'udp' },
  recording: null,
  ending: '',
  apiSteps: DEFAULT_API_STEPS,
  agents: emptyAgentTest,
}

export const nameServersOf = (draft: TestDraft): string[] =>
  draft.kind === 'dns' ? [...new Set(draft.dns.servers.split(/[\s,]+/).filter(Boolean))] : []

/** The name a test gets when a person gives none: what it looks at. */
export function suggestedName(draft: TestDraft): string {
  const target = draft.recording?.startURL ?? draft.target.trim()
  let host = target
  try {
    host = new URL(target).host || target
  } catch {
    // Not a web address: the target is the name.
  }
  switch (draft.kind) {
    case 'agent':
    case 'noop':
      return ''
    case 'dns':
      return host && `DNS ${host}`
    case 'sip':
      return host && `Phone server ${host}`
    case 'browser-rendered':
      return host && `Page ${host}`
    case 'browser-recorded':
      return draft.recording?.title || (host && `Visit to ${host}`)
    default:
      return host
  }
}

/** Why a draft is not a test yet, or nothing. */
export function draftProblem(draft: TestDraft): string {
  if (draft.kind === 'browser-recorded' && !draft.recording) return 'Add the recording first.'
  if (!draft.name.trim() && !suggestedName(draft)) return 'Give the test a name.'
  return ''
}

function pageScript(name: string, url: string): string {
  return JSON.stringify({
    name: name || 'browser',
    start_url: url,
    steps: [
      { name: 'open', action: 'goto' },
      { name: 'status', action: 'assert_status', status: 200 },
    ],
  })
}

/**
 * testRequests turns a draft into what the server creates: one test, or one for
 * each name server, so that each server's answers and failures stay its own.
 * It throws on API steps that are not a list.
 */
export function testRequests(draft: TestDraft): TestInput[] {
  const { kind } = draft
  const name = draft.name.trim() || suggestedName(draft)
  const target =
    kind === 'agent' ? draft.agents.target : (draft.recording?.startURL ?? draft.target.trim())
  const params: Record<string, string> = {}
  if (draft.allowPrivate) params.allow_private_targets = 'true'
  if (draft.runOn.length > 0 && kind !== 'agent') params.run_on_agents = draft.runOn.join(',')

  switch (kind) {
    case 'agent':
      Object.assign(params, agentTestParams(draft.agents))
      break
    case 'http': {
      const { method, status, text, follow, body } = draft.http
      if (method !== 'GET') params.method = method
      if (status.trim()) params.expect_status = status.trim()
      if (text) params.expect_text = text
      if (!follow) params.follow_redirects = 'false'
      if (body && method !== 'GET' && method !== 'HEAD') params.body = body
      break
    }
    case 'voice':
      if (draft.voice.codec !== 'g711') params.codec = draft.voice.codec
      if (draft.voice.seconds !== 3) params.duration_seconds = String(draft.voice.seconds)
      break
    case 'sip':
      if (draft.sip.transport !== 'udp') params.transport = draft.sip.transport
      break
    case 'dns':
      if (draft.dns.record !== 'A') params.type = draft.dns.record
      if (draft.dns.transport !== 'udp') params.transport = draft.dns.transport
      if (draft.dns.dnssec) params.dnssec = 'true'
      break
    case 'browser-http':
    case 'browser-rendered':
      params.browser_driver = kind === 'browser-http' ? 'http' : 'browser'
      params.script = pageScript(name, target)
      break
    case 'browser-recorded':
      params.browser_driver = 'browser'
      params.script = JSON.stringify({
        name,
        start_url: target,
        steps: [
          ...(draft.recording?.steps ?? []),
          ...(draft.ending.trim()
            ? [{ name: 'Check the last page', action: 'assert_text', value: draft.ending.trim() }]
            : []),
        ],
      })
      break
    case 'browser-api': {
      const steps: unknown = JSON.parse(draft.apiSteps)
      if (!Array.isArray(steps) || steps.length === 0)
        throw new Error('Enter a JSON array with at least one step.')
      params.browser_driver = 'http'
      // The steps go out as they were typed: a number keeps its digits.
      params.script = `{"name":${JSON.stringify(name)},"start_url":${JSON.stringify(target)},"steps":${draft.apiSteps.trim()}}`
      break
    }
  }

  const one = (own: Partial<TestInput>, extra?: Record<string, string>): TestInput => {
    const all = { ...params, ...extra }
    return {
      name,
      type: kind.startsWith('browser') ? 'browser' : kind,
      target,
      interval_seconds: draft.interval,
      timeout_seconds: kind.startsWith('browser') ? 60 : 3,
      ...(Object.keys(all).length > 0 ? { params: all } : {}),
      enabled: true,
      ...own,
    }
  }
  const servers = nameServersOf(draft)
  if (servers.length === 0) return [one({})]
  return servers.map((server) =>
    one({ name: servers.length > 1 ? `${name} from ${server}` : name }, { server }),
  )
}
