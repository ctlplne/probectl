// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, test, vi } from 'vitest'
import { parseChromeRecording, RecordingError, typesASecret } from '../routes/chromeRecording'
import { emptyDraft, testRequests, type TestDraft } from '../routes/testForm'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import { renderApp } from './renderApp'

/** What the Recorder panel of Chrome exports for a login. */
const recording = {
  title: 'Log in',
  steps: [
    { type: 'setViewport', width: 1200, height: 800 },
    { type: 'navigate', url: 'about:blank' },
    { type: 'navigate', url: 'https://shop.example/login', assertedEvents: [] },
    {
      type: 'click',
      selectors: [['aria/Email'], ['main > input:nth-of-type(1)'], ['#email'], ['pierce/#email']],
    },
    { type: 'change', value: 'ada', selectors: [['aria/Email'], ['#email']] },
    { type: 'change', value: 'ada@shop.example', selectors: [['aria/Email'], ['#email']] },
    { type: 'keyDown', key: 'Tab' },
    { type: 'keyUp', key: 'Tab' },
    { type: 'change', value: 'hunter2', selectors: [['aria/Password'], ['input[name=pw]']] },
    { type: 'keyDown', key: 'Enter' },
    { type: 'click', selectors: [['aria/Checkout'], ['xpath///*[@id="root"]/button']] },
    { type: 'click', selectors: [['#frame', '#pay']] },
    { type: 'click', selectors: [['aria/Done']] },
    { type: 'emulateNetworkConditions' },
  ],
}

const agents = [
  { id: '11111111-1111-4111-8111-111111111111', name: 'hq', hostname: 'hq', capabilities: [] },
  {
    id: '22222222-2222-4222-8222-222222222222',
    name: 'branch',
    hostname: 'b',
    capabilities: [],
    advertise_address: '10.20.0.7',
  },
  // Runs no tests, so the form neither counts nor offers it.
  {
    id: '33333333-3333-4333-8333-333333333333',
    name: 'routers',
    hostname: 'r',
    capabilities: ['collector', 'flow'],
  },
]

describe('a recording from Chrome', () => {
  test('becomes the steps that a visitor took', () => {
    const { title, startURL, steps, skipped } = parseChromeRecording(JSON.stringify(recording))
    expect(title).toBe('Log in')
    expect(startURL).toBe('https://shop.example/login')
    expect(steps).toEqual([
      { name: 'Open shop.example', action: 'goto', url: 'https://shop.example/login' },
      { name: 'Click Email', action: 'click', selector: '#email' },
      // Chrome recorded the typing twice; the last one has it all.
      { name: 'Fill in Email', action: 'fill', selector: '#email', value: 'ada@shop.example' },
      { name: 'Fill in Password', action: 'fill', selector: 'input[name=pw]', value: 'hunter2' },
      { name: 'Press Enter', action: 'click' },
      { name: 'Click Checkout', action: 'click', selector: 'xpath=//*[@id="root"]/button' },
      { name: 'Click #frame >> #pay', action: 'click', selector: '#frame >> #pay' },
      { name: 'Click Done', action: 'click', selector: 'text=Done' },
    ])
    expect(steps.filter(typesASecret).map((step) => step.name)).toEqual(['Fill in Password'])
    // What a test cannot repeat is said, not dropped in silence.
    expect(skipped).toEqual(['emulateNetworkConditions'])
  })

  test('keeps what the recording says the page must show', () => {
    const { steps, skipped, waitedFor } = parseChromeRecording(
      JSON.stringify({
        title: 'Shop',
        steps: [
          { type: 'navigate', url: 'https://shop.example/' },
          { type: 'waitForElement', selectors: [['h1']] },
          { type: 'waitForElement', selectors: [['h1']], properties: { innerText: ' Welcome ' } },
        ],
      }),
    )
    expect(steps).toEqual([
      { name: 'Open shop.example', action: 'goto', url: 'https://shop.example/' },
      { name: 'Check for "Welcome"', action: 'assert_text', value: 'Welcome' },
    ])
    expect(skipped).toEqual([])
    // Without words there is nothing to check, and the form says so.
    expect(waitedFor).toEqual(['h1'])
  })

  test('that is not one says what to do', () => {
    for (const [text, reason] of [
      ['not json', /export it as a JSON file/],
      ['{"title":"x"}', /no steps/],
      ['{"steps":[{"type":"click","selectors":[["#a"]]}]}', /never opens a page/],
      [
        JSON.stringify({
          steps: Array.from({ length: 101 }, () => ({
            type: 'navigate',
            url: 'https://a.example',
          })),
        }),
        /101 steps; a test takes 100/,
      ],
    ] as const) {
      expect(() => parseChromeRecording(text)).toThrow(RecordingError)
      expect(() => parseChromeRecording(text)).toThrow(reason)
    }
  })
})

describe('what the form asks the server for', () => {
  const draft = (patch: Partial<TestDraft>): TestDraft => ({ ...emptyDraft, ...patch })

  test('a DNS test for each name server, so that each has its own answers', () => {
    const requests = testRequests(
      draft({
        kind: 'dns',
        target: ' app.example.com ',
        dns: { ...emptyDraft.dns, record: 'MX', servers: '8.8.8.8\n1.1.1.1, 8.8.8.8' },
      }),
    )
    expect(requests.map(({ name, target, params }) => ({ name, target, params }))).toEqual([
      {
        name: 'DNS app.example.com from 8.8.8.8',
        target: 'app.example.com',
        params: { type: 'MX', server: '8.8.8.8' },
      },
      {
        name: 'DNS app.example.com from 1.1.1.1',
        target: 'app.example.com',
        params: { type: 'MX', server: '1.1.1.1' },
      },
    ])
  })

  test('only what differs from the usual', () => {
    expect(testRequests(draft({ kind: 'icmp', target: '1.1.1.1' }))).toEqual([
      {
        name: '1.1.1.1',
        type: 'icmp',
        target: '1.1.1.1',
        interval_seconds: 60,
        timeout_seconds: 3,
        enabled: true,
      },
    ])
    const [web] = testRequests(
      draft({
        kind: 'http',
        target: 'https://app.example.com/login',
        runOn: [agents[1].id],
        http: {
          method: 'POST',
          status: '200',
          text: 'Welcome',
          follow: false,
          body: 'a=b',
          userAgent: ' our-monitor/1 ',
        },
      }),
    )
    expect(web.name).toBe('app.example.com')
    expect(web.params).toEqual({
      run_on_agents: agents[1].id,
      method: 'POST',
      expect_status: '200',
      expect_text: 'Welcome',
      follow_redirects: 'false',
      body: 'a=b',
      user_agent: 'our-monitor/1',
    })
    const [call] = testRequests(
      draft({
        kind: 'voice',
        target: 'pbx:5004',
        voice: { codec: 'g729', seconds: 5, far: 'echo' },
      }),
    )
    expect(call).toMatchObject({ name: 'pbx:5004', type: 'voice', target: 'pbx:5004' })
    expect(call.params).toEqual({ codec: 'g729', duration_seconds: '5' })
    const [server] = testRequests(draft({ kind: 'sip', target: 'pbx.example.com' }))
    expect(server).toMatchObject({ name: 'Phone server pbx.example.com', type: 'sip' })
    expect(server.params).toBeUndefined()
    const [trunk] = testRequests(
      draft({ kind: 'sip', target: 'sip.example.com', sip: { transport: 'tls' } }),
    )
    expect(trunk.params).toEqual({ transport: 'tls' })
  })
})

describe('creating a test', () => {
  function backend() {
    const posted: Record<string, unknown>[] = []
    const base = defaultFetch()
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input)
      if (path === '/v1/agents') return jsonResponse({ items: agents })
      if (path === '/v1/tests' && init?.method === 'POST') {
        const body = JSON.parse(String(init.body)) as Record<string, unknown>
        posted.push(body)
        return jsonResponse({ ...body, id: `new-${posted.length}` }, 201)
      }
      return base(input, init)
    })
    return posted
  }

  async function openForm(
    user: ReturnType<typeof userEvent.setup>,
    permissions = ['test.read', 'test.write', 'agent.read', 'test.allow_private'],
  ) {
    renderApp('/targets', { me: { permissions } })
    await user.click((await screen.findAllByRole('button', { name: /new test/i }))[0])
    return screen.findByRole('dialog', { name: 'Create test' })
  }

  test('runs where a person says, and opens its results', async () => {
    const posted = backend()
    const user = userEvent.setup()
    const dialog = await openForm(user)
    await user.selectOptions(within(dialog).getByLabelText('Type'), 'http')
    await user.type(within(dialog).getByLabelText('Target'), 'https://shop.example/')
    expect(await within(dialog).findByLabelText(/^Every agent: 2 now/)).toBeChecked()
    await user.click(within(dialog).getByLabelText('Only these'))
    expect(within(dialog).queryByLabelText('routers')).not.toBeInTheDocument()
    await user.click(within(dialog).getByLabelText('branch'))
    await user.click(within(dialog).getByText('More options'))
    await user.type(within(dialog).getByLabelText('The page must say'), 'Welcome')
    await user.click(within(dialog).getByRole('button', { name: 'Create' }))

    await waitFor(() => expect(posted).toHaveLength(1))
    expect(posted[0]).toMatchObject({
      name: 'shop.example',
      type: 'http',
      params: { run_on_agents: agents[1].id, expect_text: 'Welcome' },
    })
    const results = await screen.findByRole('dialog', { name: /shop.example — latest results/ })
    expect(within(results).getByRole('region', { name: 'shop.example over time' })).toBeVisible()
  })

  test('places a call between two agents, with nothing to set up at the far end', async () => {
    const posted = backend()
    const user = userEvent.setup()
    const dialog = await openForm(user)
    await user.selectOptions(within(dialog).getByLabelText('Type'), 'voice')
    await user.selectOptions(await within(dialog).findByLabelText('Call this agent'), agents[1].id)
    expect(within(dialog).queryByLabelText('Direction')).toBeNull()
    // Of two agents, the other one calls.
    expect(within(dialog).getByText(/^The call comes from/)).toHaveTextContent(
      /^The call comes from hq .*, your only other agent\.$/,
    )
    expect(within(dialog).queryByRole('group', { name: 'Call from' })).toBeNull()
    expect(within(dialog).getByText(/The agent answers by itself, on UDP port 5004/)).toBeVisible()
    // Its address is inside a network. Picking your own agent says that this is meant.
    expect(
      within(dialog).getByText(
        /^branch \(10\.20\.0\.7\) is inside your network\. By choosing your own agent/,
      ),
    ).toBeVisible()
    expect(within(dialog).queryByText('Allow an address inside your network')).toBeNull()
    await user.click(within(dialog).getByRole('button', { name: 'Create' }))
    await waitFor(() => expect(posted).toHaveLength(1))
    expect(posted[0]).toMatchObject({
      name: 'Call from hq to branch',
      type: 'agent',
      target: agents[1].id,
      params: {
        source_agents: agents[0].id,
        direction: 'one_way',
        measure: 'voice',
        allow_private_targets: 'true',
      },
    })
    const results = await screen.findByRole('dialog', { name: /Call from hq to branch/ })
    // A call is judged by how it sounds.
    expect(within(results).getByLabelText('Show')).toHaveDisplayValue('How a call would sound')
  })

  test('says beside the address that it needs a permission, and creates once it is given', async () => {
    const posted = backend()
    const user = userEvent.setup()
    const dialog = await openForm(user)
    await user.type(within(dialog).getByLabelText('Target'), '10.0.0.5')
    expect(
      within(dialog).getByText(/^10\.0\.0\.5 is inside your network\. Tick this/),
    ).toBeVisible()
    await user.click(
      within(dialog).getByRole('checkbox', { name: 'Allow an address inside your network' }),
    )
    await user.click(within(dialog).getByRole('button', { name: 'Create' }))
    await waitFor(() => expect(posted).toHaveLength(1))
    expect(posted[0]).toMatchObject({
      target: '10.0.0.5',
      params: { allow_private_targets: 'true' },
    })
  })

  test('asks before a test goes inside the network, and takes no for an answer', async () => {
    const posted = backend()
    const user = userEvent.setup()
    const dialog = await openForm(user)
    await user.type(within(dialog).getByLabelText('Target'), '10.0.0.5')
    await user.click(within(dialog).getByRole('button', { name: 'Create' }))
    await user.click(await within(dialog).findByRole('button', { name: 'No, change it' }))
    expect(within(dialog).queryByRole('alert')).toBeNull()
    await user.clear(within(dialog).getByLabelText('Target'))
    await user.type(within(dialog).getByLabelText('Target'), 'one.one.one.one')
    await user.click(within(dialog).getByRole('button', { name: 'Create' }))
    await waitFor(() => expect(posted).toHaveLength(1))
    expect(posted[0]).toMatchObject({ target: 'one.one.one.one' })
    expect(posted[0].params).toBeUndefined()
  })

  test('tells who may not allow it that an administrator has to', async () => {
    const posted = backend()
    const user = userEvent.setup()
    const dialog = await openForm(user, ['test.read', 'test.write', 'agent.read'])
    await user.type(within(dialog).getByLabelText('Target'), 'printer.lan')
    await user.click(within(dialog).getByRole('button', { name: 'Create' }))
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(
      /^printer\.lan looks like .* Only an administrator may let a test go there/,
    )
    await user.click(within(dialog).getByRole('button', { name: 'Create it anyway' }))
    await waitFor(() => expect(posted).toHaveLength(1))
    expect(posted[0].params).toBeUndefined()
  })

  test('asks a phone server, and says what a voice call needs at the other end', async () => {
    const posted = backend()
    const user = userEvent.setup()
    const dialog = await openForm(user)
    await user.selectOptions(within(dialog).getByLabelText('Type'), 'voice')
    await user.selectOptions(within(dialog).getByLabelText('The far end of the call'), 'echo')
    await user.click(within(dialog).getByText('How to set one up'))
    expect(within(dialog).getByLabelText('Echo at the far end')).toHaveTextContent(
      'socat -T 30 UDP4-LISTEN:5004,fork,reuseaddr',
    )
    await user.selectOptions(within(dialog).getByLabelText('Type'), 'sip')
    expect(within(dialog).getByText(/No call is placed and no phone rings/)).toBeVisible()
    await user.type(within(dialog).getByLabelText('Target'), 'pbx.shop.example')
    await user.click(within(dialog).getByText('More options'))
    await user.selectOptions(within(dialog).getByLabelText('How it is reached'), 'tls')
    await user.click(within(dialog).getByRole('button', { name: 'Create' }))
    await waitFor(() => expect(posted).toHaveLength(1))
    expect(posted[0]).toMatchObject({
      name: 'Phone server pbx.shop.example',
      type: 'sip',
      target: 'pbx.shop.example',
      params: { transport: 'tls' },
    })
  })

  test('replays a login recorded in Chrome', async () => {
    const posted = backend()
    const user = userEvent.setup()
    const dialog = await openForm(user)
    await user.selectOptions(within(dialog).getByLabelText('Type'), 'browser-recorded')
    expect(within(dialog).getByRole('button', { name: 'Create' })).toBeDisabled()
    expect(within(dialog).getByText(/None of your agents has a browser yet/)).toBeVisible()
    await user.upload(
      within(dialog).getByLabelText('Recording'),
      new File([JSON.stringify(recording)], 'log-in.json', { type: 'application/json' }),
    )
    const password = await within(dialog).findByLabelText('Fill in Password')
    expect(password).toHaveAttribute('type', 'password')
    await user.clear(password)
    await user.type(password, 'made-for-testing')
    expect(within(dialog).getByText(/Use an account made for testing/)).toBeVisible()
    expect(within(dialog).getByText(/emulateNetworkConditions/)).toBeVisible()
    await user.type(within(dialog).getByLabelText('Words on the last page'), 'Thank you')
    await user.click(within(dialog).getByRole('button', { name: 'Create' }))

    await waitFor(() => expect(posted).toHaveLength(1))
    expect(posted[0]).toMatchObject({ name: 'Log in', type: 'browser', timeout_seconds: 60 })
    const params = posted[0].params as Record<string, string>
    expect(params.browser_driver).toBe('browser')
    const script = JSON.parse(params.script) as { start_url: string; steps: { value?: string }[] }
    expect(script.start_url).toBe('https://shop.example/login')
    expect(script.steps.map((step) => step.value).filter(Boolean)).toEqual([
      'ada@shop.example',
      'made-for-testing',
      'Thank you',
    ])
  })

  test('a file that is no recording is refused beside the field', async () => {
    backend()
    const user = userEvent.setup()
    const dialog = await openForm(user)
    await user.selectOptions(within(dialog).getByLabelText('Type'), 'browser-recorded')
    await user.upload(
      within(dialog).getByLabelText('Recording'),
      new File(['{}'], 'x.json', { type: 'application/json' }),
    )
    expect(await within(dialog).findByText(/no steps/)).toBeVisible()
    expect(within(dialog).getByRole('button', { name: 'Create' })).toBeDisabled()
  })
})
