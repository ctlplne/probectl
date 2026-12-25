// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { TestInput } from '../api/tests'
import { agentTestParams, emptyAgentTest, type AgentTestChoice } from './agentTests'
import type { ChromeRecording } from './chromeRecording'
import { pivotHref } from './pivotContext'

/**
 * How many seconds a new test waits for its answer. A whole page often takes longer than a
 * packet, and one in a real browser much longer. The API has the same defaults.
 */
export const waitOf = (kind: string): number =>
  kind.startsWith('browser') ? 60 : kind === 'http' ? 10 : 3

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

const TYPE_NAMES: Record<string, string> = {
  icmp: 'Ping',
  tcp: 'TCP port',
  udp: 'UDP echo',
  dns: 'DNS',
  http: 'Web address',
  browser: 'Browser',
  voice: 'Voice call',
  sip: 'Phone server',
  agent: 'Between agents',
  a2a: 'Agent mesh',
  noop: 'Nothing',
}

/** The types that a list of tests can be narrowed to. */
export const TEST_TYPES = Object.keys(TYPE_NAMES)

/** What a type of test is called in a list. */
export const typeName = (type: string): string => TYPE_NAMES[type] ?? type

/** The way that a test's traffic takes, hop by hop. */
export const pathHref = (test: { id: string }): string =>
  pivotHref('/path', { filters: { path_test: test.id } })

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
  http: {
    method: string
    status: string
    text: string
    follow: boolean
    body: string
    /** What the test calls itself; empty leaves that to the agent. */
    userAgent: string
  }
  /** The far end of a call: another agent, which answers by itself, or an echo at the target. */
  voice: { codec: string; seconds: number; far: 'agent' | 'echo' }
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
  http: { method: 'GET', status: '', text: '', follow: true, body: '', userAgent: '' },
  voice: { codec: 'g711', seconds: 3, far: 'agent' },
  sip: { transport: 'udp' },
  recording: null,
  ending: '',
  apiSteps: DEFAULT_API_STEPS,
  agents: emptyAgentTest,
}

/**
 * What a test that sends packets measures of each: its round trip, or how long a connection takes.
 * Its whole run lasts much longer, because it waits between the packets.
 */
export function roundTripOf(test: { type?: string }): 'rtt' | 'connect' | undefined {
  if (test.type === 'tcp') return 'connect'
  return ['icmp', 'udp', 'voice', 'sip', 'agent'].includes(test.type ?? '') ? 'rtt' : undefined
}

export const callsAgent = (draft: TestDraft): boolean =>
  draft.kind === 'voice' && draft.voice.far === 'agent'

export const nameServersOf = (draft: TestDraft): string[] =>
  draft.kind === 'dns' ? [...new Set(draft.dns.servers.split(/[\s,]+/).filter(Boolean))] : []

type Names = ReadonlyMap<string, string>
const NOBODY: Names = new Map()

/** Which agents are at the two ends: "hq to branch". */
function endsOf({ sources, target }: AgentTestChoice, names: Names): string {
  const from = sources.map((id) => names.get(id) ?? '').filter(Boolean)
  const to = names.get(target)
  if (!to || from.length === 0) return ''
  return `${from.length > 2 ? `${from.length} agents` : from.join(' and ')} to ${to}`
}

/** The name a test gets when a person gives none: what it looks at. */
export function suggestedName(draft: TestDraft, names = NOBODY): string {
  const target = draft.recording?.startURL ?? draft.target.trim()
  let host = target
  try {
    host = new URL(target).host || target
  } catch {
    // Not a web address: the target is the name.
  }
  if (callsAgent(draft)) {
    const ends = endsOf(draft.agents, names)
    return ends && `Call from ${ends}`
  }
  switch (draft.kind) {
    case 'agent':
      return endsOf(draft.agents, names)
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
export function draftProblem(draft: TestDraft, names = NOBODY): string {
  if (draft.kind === 'browser-recorded' && !draft.recording) return 'Add the recording first.'
  if (!draft.name.trim() && !suggestedName(draft, names)) return 'Give the test a name.'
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
export function testRequests(draft: TestDraft, names = NOBODY): TestInput[] {
  const { kind } = draft
  const name = draft.name.trim() || suggestedName(draft, names)
  const toAgent = kind === 'agent' || callsAgent(draft)
  const target = toAgent ? draft.agents.target : (draft.recording?.startURL ?? draft.target.trim())
  const params: Record<string, string> = {}
  if (draft.allowPrivate) params.allow_private_targets = 'true'
  if (draft.runOn.length > 0 && !toAgent) params.run_on_agents = draft.runOn.join(',')

  switch (kind) {
    case 'agent':
      Object.assign(params, agentTestParams(draft.agents))
      break
    case 'http': {
      const { method, status, text, follow, body, userAgent } = draft.http
      if (method !== 'GET') params.method = method
      if (status.trim()) params.expect_status = status.trim()
      if (text) params.expect_text = text
      if (userAgent.trim()) params.user_agent = userAgent.trim()
      if (!follow) params.follow_redirects = 'false'
      if (body && method !== 'GET' && method !== 'HEAD') params.body = body
      break
    }
    case 'voice':
      if (toAgent)
        Object.assign(params, agentTestParams({ ...draft.agents, direction: 'one_way' }), {
          measure: 'voice',
        })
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
      type: kind.startsWith('browser') ? 'browser' : toAgent ? 'agent' : kind,
      target,
      interval_seconds: draft.interval,
      timeout_seconds: waitOf(kind),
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
