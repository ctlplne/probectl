// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, expect, test, vi } from 'vitest'
import { Providers } from '../App'
import { AuthContext } from '../auth/AuthProvider'
import { TimeProvider } from '../time/TimeProvider'
import { DeviceDiscoveryCard } from '../components/DeviceDiscoveryCard'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'

afterEach(() => vi.unstubAllGlobals())

const JOB = '55555555-5555-4555-8555-555555555555'
const collector = { id: 'c1', name: 'branch-collector', hostname: 'dc-1', linked: true }

function renderCard(permissions: string[]) {
  render(
    <Providers>
      <AuthContext.Provider
        value={{
          tenant: { id: 't', name: 'Acme', slug: 'acme' },
          tenants: [],
          user: { id: 'admin', email: 'admin@acme.example', name: 'Admin' },
          permissions,
          switchTenant: () => {},
          signOut: () => {},
        }}
      >
        <TimeProvider>
          <MemoryRouter>
            <DeviceDiscoveryCard />
          </MemoryRouter>
        </TimeProvider>
      </AuthContext.Provider>
    </Providers>,
  )
}

test('an admin starts a scan, reviews what answered and adds a device', async () => {
  const fallback = defaultFetch()
  const posted: unknown[] = []
  const reviews: unknown[] = []
  let job = {
    id: JOB,
    tenant_id: 't',
    collector_id: 'c1',
    name: 'branch',
    ranges: ['10.1.0.0/29'],
    credentials: [{ name: 'snmp-prod', transport: 'snmpv2c' }],
    rescan_hours: 24,
    status: 'review',
    next_run_at: '2026-12-18T10:00:00Z',
    created_at: '2026-12-17T10:00:00Z',
    answered: 2,
    pending: 2,
  }
  const results = [
    {
      job_id: JOB,
      address: '10.1.0.1',
      decision: 'pending',
      device: { address: '10.1.0.1', sys_name: 'edge-r1', role: 'router', confidence: 0.9 },
      first_seen_at: '2026-12-17T10:01:00Z',
      last_seen_at: '2026-12-17T10:01:00Z',
    },
    {
      job_id: JOB,
      address: '10.1.0.2',
      decision: 'pending',
      device: { address: '10.1.0.2', sys_name: 'access-sw1', role: 'switch', confidence: 0.8 },
      first_seen_at: '2026-12-17T10:01:00Z',
      last_seen_at: '2026-12-17T10:01:00Z',
    },
  ]
  let jobs: (typeof job)[] = []
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
    const path = pathOf(input)
    const method = init?.method ?? 'GET'
    if (path === '/v1/device-discovery/collectors')
      return Promise.resolve(jsonResponse({ items: [collector] }))
    if (path === '/v1/device-discovery/jobs' && method === 'GET')
      return Promise.resolve(jsonResponse({ items: jobs }))
    if (path === '/v1/device-discovery/jobs' && method === 'POST') {
      const body = JSON.parse(String(init?.body)) as Record<string, unknown>
      posted.push(body)
      if ((body.ranges as string[])[0].startsWith('8.'))
        return Promise.resolve(
          jsonResponse(
            {
              error: {
                code: 'validation',
                message:
                  'unsafe range "8.8.8.0/24": range must be private, loopback, or link-local',
              },
            },
            422,
          ),
        )
      jobs = [job]
      return Promise.resolve(jsonResponse(job, 201))
    }
    if (path === `/v1/device-discovery/jobs/${JOB}`)
      return Promise.resolve(jsonResponse({ job, results }))
    // The switch sends data already, from the collector's own settings. The router did, last week.
    if (path === '/v1/devices')
      return Promise.resolve(
        jsonResponse({
          items: [
            { address: '10.1.0.2', last_seen: new Date().toISOString() },
            { address: '10.1.0.1', last_seen: '2026-12-10T10:01:00Z' },
          ],
        }),
      )
    if (path === `/v1/device-discovery/jobs/${JOB}/review`) {
      const body = JSON.parse(String(init?.body)) as { approve: string[]; ignore: string[] }
      reviews.push(body)
      for (const r of results) {
        if (body.approve.includes(r.address)) r.decision = 'approved'
        if (body.ignore.includes(r.address)) r.decision = 'ignored'
      }
      job = { ...job, pending: results.filter((r) => r.decision === 'pending').length }
      jobs = [job]
      return Promise.resolve(jsonResponse({ changed: body.approve.length + body.ignore.length }))
    }
    return fallback(input, init)
  })
  renderCard(['agent.read', 'agent.write'])

  const form = await screen.findByRole('form', { name: 'New scan' })
  await userEvent.type(within(form).getByLabelText('Ranges'), '8.8.8.0/24')
  await userEvent.type(within(form).getByLabelText('SNMP credential name'), 'snmp-prod')
  await userEvent.selectOptions(within(form).getByLabelText('Repeat'), '24')
  await userEvent.click(within(form).getByRole('button', { name: 'Start scan' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('range must be private')

  // Without a name it goes by what it scans; with one, by that.
  expect(posted[0]).toMatchObject({ name: '8.8.8.0/24' })
  await userEvent.type(within(form).getByLabelText('Name (optional)'), 'branch')
  await userEvent.clear(within(form).getByLabelText('Ranges'))
  await userEvent.type(within(form).getByLabelText('Ranges'), '10.1.0.0/29')
  await userEvent.click(within(form).getByRole('button', { name: 'Start scan' }))
  await waitFor(() => expect(posted).toHaveLength(2))
  expect(posted[1]).toEqual({
    name: 'branch',
    collector_id: 'c1',
    ranges: ['10.1.0.0/29'],
    credentials: [{ name: 'snmp-prod', transport: 'snmpv2c' }],
    rescan_hours: 24,
  })

  expect(await screen.findByText('Ready to review')).toBeInTheDocument()
  // The schedule rides under the status, so the table keeps four columns.
  const scans = screen.getByRole('table', { name: 'Scans' })
  expect(within(scans).getAllByRole('columnheader')).toHaveLength(4)
  expect(within(scans).getByText(/Every day · Next scan/)).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Review branch' }))
  const panel = await screen.findByRole('region', { name: 'Devices that answered branch' })
  expect(within(panel).getByText('edge-r1')).toBeInTheDocument()
  expect(within(panel).getByText('router (90%)')).toBeInTheDocument()
  expect(await within(panel).findByText('Already monitored')).toBeInTheDocument()
  expect(within(panel).getAllByText('To review')).toHaveLength(1)
  await userEvent.click(within(panel).getByRole('checkbox', { name: 'Select 10.1.0.1' }))
  await userEvent.click(within(panel).getByRole('button', { name: 'Add selected to monitoring' }))
  await waitFor(() => expect(reviews).toEqual([{ approve: ['10.1.0.1'], ignore: [] }]))
  expect(await within(panel).findByText('Monitored')).toBeInTheDocument()
  // One device still waits, so the scan still asks for review.
  expect(await screen.findByText('2 of 6 answered · 1 undecided')).toBeInTheDocument()
  expect(screen.getByText('Ready to review')).toBeInTheDocument()
  await userEvent.click(within(panel).getByRole('checkbox', { name: 'Select 10.1.0.2' }))
  await userEvent.click(within(panel).getByRole('button', { name: 'Ignore selected' }))
  await waitFor(() => expect(reviews).toHaveLength(2))
  // Nothing is left to decide: the list says so instead of "Ready to review".
  expect(await screen.findByText('Reviewed')).toBeInTheDocument()
  expect(screen.getByText('2 of 6 answered · 0 undecided')).toBeInTheDocument()
  expect(screen.queryByText('Ready to review')).not.toBeInTheDocument()
})

test('without a device collector the card says how to get one, and readers cannot start scans', async () => {
  const fallback = defaultFetch()
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
    const path = pathOf(input)
    if (path === '/v1/device-discovery/collectors')
      return Promise.resolve(jsonResponse({ items: [] }))
    if (path === '/v1/device-discovery/jobs') return Promise.resolve(jsonResponse({ items: [] }))
    return fallback(input, init)
  })
  renderCard(['agent.read'])
  expect(await screen.findByText('No device collector yet')).toBeInTheDocument()
  expect(screen.queryByRole('form', { name: 'New scan' })).toBeNull()
})

test('the credentials that the collector has are offered by name', async () => {
  const fallback = defaultFetch()
  const posted: Record<string, unknown>[] = []
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
    const path = pathOf(input)
    if (path === '/v1/device-discovery/collectors')
      return Promise.resolve(
        jsonResponse({
          items: [
            {
              ...collector,
              credentials: [
                { name: 'core', transports: ['snmpv2c', 'snmpv3'] },
                { name: 'streaming', transports: ['gnmi'] },
              ],
            },
            { id: 'c2', name: 'quiet', hostname: 'dc-2', linked: false },
            {
              ...collector,
              id: 'c3',
              name: 'empty',
              credentials: [{ name: 'streaming', transports: ['gnmi'] }],
            },
          ],
        }),
      )
    if (path === '/v1/device-discovery/jobs' && init?.method === 'POST') {
      posted.push(JSON.parse(String(init.body)) as Record<string, unknown>)
      return Promise.resolve(jsonResponse({}, 201))
    }
    if (path === '/v1/device-discovery/jobs') return Promise.resolve(jsonResponse({ items: [] }))
    return fallback(input, init)
  })
  renderCard(['agent.read', 'agent.write', 'security.keys'])
  const form = await screen.findByRole('form', { name: 'New scan' })
  const pick = within(form).getByLabelText('Credential')
  expect([...(pick as HTMLSelectElement).options].map((option) => option.text)).toEqual([
    'core (SNMPv2c)',
    'core (SNMPv3)',
  ])
  await userEvent.selectOptions(pick, 'core (SNMPv3)')
  await userEvent.type(within(form).getByLabelText('Name (optional)'), 'branch')
  await userEvent.type(within(form).getByLabelText('Ranges'), '10.1.0.0/29')
  await userEvent.click(within(form).getByRole('button', { name: 'Start scan' }))
  await waitFor(() =>
    expect(posted[0]).toMatchObject({ credentials: [{ name: 'core', transport: 'snmpv3' }] }),
  )
  expect(await screen.findByText('Scan started: branch')).toBeInTheDocument()

  // One that has never asked for work is told how, and its credential is typed.
  await userEvent.selectOptions(within(form).getByLabelText('Collector'), 'c2')
  expect(within(form).getByLabelText('SNMP credential name')).toBeInTheDocument()
  expect(within(form).getByText(/quiet has not asked for scans yet/)).toBeInTheDocument()

  // One that has no login for SNMP is told where to put one. The scan waits for it.
  await userEvent.selectOptions(within(form).getByLabelText('Collector'), 'c3')
  expect(within(form).getByText(/empty has no login for this yet/)).toBeInTheDocument()
  const lines = () => within(form).getByLabelText('Login for the collector')
  expect(lines()).toHaveTextContent('PROBECTL_DEVICE_CRED_SNMP_COMMUNITY=<community>')
  await userEvent.selectOptions(within(form).getByLabelText('SNMP version'), 'SNMPv3')
  expect(lines()).toHaveTextContent('PROBECTL_DEVICE_CRED_SNMP_AUTH_PASS=')
  await userEvent.type(within(form).getByLabelText('Name (optional)'), 'branch')
  expect(within(form).getByRole('button', { name: 'Start scan' })).toBeDisabled()
  expect(within(form).getByRole('link', { name: 'Add another collector' })).toHaveAttribute(
    'href',
    '/admin?section=fleet&register_collector=device',
  )
})
