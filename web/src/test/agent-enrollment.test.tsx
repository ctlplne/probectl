// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from './renderApp'
import { assertNoDoublePrefix, defaultFetch, jsonResponse, pathOf } from './fetchStub'
import { agentInstallCommand, laptopInstallCommand, type AgentInstall } from '../routes/enrollment'

const token = {
  token: 'pjt_testtoken',
  id: 'enrtok_1',
  tenant_id: '00000000-0000-0000-0000-000000000001',
  expires_at: '2026-06-20T20:00:00Z',
  server_cert_pin: '012345abcdef',
}

interface Backend {
  body?: Record<string, unknown>
  /** What the registry says about the agent the key was made for. */
  agent?: Record<string, unknown>
  profile?: string
  listening?: boolean
  /** The server's certificate is from an authority that computers know, so the key holds no fingerprint. */
  publicCertificate?: boolean
}

function enrollmentFetch(backend: Backend) {
  const base = defaultFetch()
  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    assertNoDoublePrefix(input)
    const path = pathOf(input)
    const method = init?.method ?? 'GET'
    if (path === '/v1/agents/enroll-tokens' && method === 'POST') {
      backend.body = JSON.parse(String(init!.body)) as Record<string, unknown>
      return jsonResponse(
        {
          ...token,
          server_cert_pin: backend.publicCertificate ? undefined : token.server_cert_pin,
        },
        201,
      )
    }
    const url = new URL(String(input instanceof Request ? input.url : input), 'https://x.invalid')
    if (path === '/v1/agents' && url.searchParams.has('id')) {
      expect(url.searchParams.get('id')).toBe(backend.body?.agent_id)
      return jsonResponse({
        items: backend.agent ? [{ id: backend.body?.agent_id, ...backend.agent }] : [],
      })
    }
    if (path === '/v1/agents' && url.searchParams.get('limit') === '1')
      return jsonResponse({
        items: [],
        control_version: '0.7.11',
        agent_transport_running: backend.listening ?? true,
      })
    if (path === '/v1/onboarding/progress' && backend.profile) {
      const answer = await base(input, init)
      return jsonResponse({ ...(await answer.json()), deployment_profile: backend.profile })
    }
    return base(input, init)
  }) as unknown as typeof fetch
}

const me = { permissions: ['agent.read', 'agent.write'] }

async function makeCommand(user: ReturnType<typeof userEvent.setup>) {
  const server = screen.getByLabelText('Address of this server')
  await user.clear(server)
  await user.type(server, 'https://control.example:8443')
  await user.click(screen.getByRole('button', { name: 'Make the install command' }))
}

describe('adding a test agent (JOURNEY-002)', () => {
  test('speaks of a fingerprint only when the command holds one', async () => {
    vi.stubGlobal('fetch', enrollmentFetch({ publicCertificate: true }))
    const user = userEvent.setup()
    renderApp('/admin', { me })
    await user.click(await screen.findByRole('button', { name: 'Add a test agent' }))
    await makeCommand(user)
    const command = (await screen.findByLabelText('Install command')).textContent
    expect(command).not.toContain('ENROLL_CA_PIN')
    expect(screen.getByText(/^The key in it works once, until/)).toBeVisible()
    expect(screen.queryByText(/fingerprint/)).toBeNull()
  })

  test('gives one whole command, and says when the agent is online', async () => {
    const backend: Backend = { profile: 'single' }
    vi.stubGlobal('fetch', enrollmentFetch(backend))
    const user = userEvent.setup()
    renderApp('/admin', { me })

    await user.click(await screen.findByRole('button', { name: 'Add a test agent' }))
    const dialog = await screen.findByRole('dialog', { name: 'Add a test agent' })
    await user.type(within(dialog).getByLabelText('Name'), 'branch office')
    const server = within(dialog).getByLabelText('Address of this server')
    await user.clear(server)
    await user.type(server, 'https://control.example:8443/')
    expect(await within(dialog).findByLabelText(/may reach private addresses/)).toBeChecked()
    await user.click(within(dialog).getByRole('button', { name: 'Make the install command' }))

    const command = (await within(dialog).findByLabelText('Install command')).textContent
    expect(command).toContain('docker run -d --name probectl-agent')
    expect(screen.getByText(/holds the fingerprint of this server's certificate/)).toBeVisible()
    expect(command).toContain('ghcr.io/ctlplne/probectl-agent:0.7.11')
    expect(command).toContain("-e PROBECTL_AGENT_ENROLL_SERVER='https://control.example:8443' ")
    expect(command).toContain("-e PROBECTL_AGENT_HOSTNAME='branch office'")
    expect(command).toContain("-e PROBECTL_AGENT_ALLOW_PRIVATE_TARGETS='true'")
    expect(backend.body).toEqual({
      agent_id: expect.stringMatching(/^[0-9a-f-]{36}$/) as string,
      name: 'branch office',
      ttl_seconds: 3600,
    })

    expect(within(dialog).getByRole('status')).toHaveTextContent(/^Waiting/)
    // It has its identity, and nothing opens the port for agents: that is not done yet.
    backend.agent = { name: 'branch office', hostname: 'branch office', status: 'registered' }
    await waitFor(() =>
      expect(within(dialog).getByRole('status')).toHaveTextContent(
        /^Joinedbranch office.*connects to control\.example:9443 now/,
      ),
    )
    expect(within(dialog).queryByRole('button', { name: 'Create its first test' })).toBeNull()
    expect(within(dialog).getByText(/docker logs probectl-agent/)).toBeVisible()
    backend.agent = { name: 'branch office', hostname: 'branch office', status: 'online' }
    await waitFor(() =>
      expect(within(dialog).getByRole('status')).toHaveTextContent('Onlinebranch office'),
    )
    expect(within(dialog).getByRole('button', { name: 'Create its first test' })).toBeVisible()
  }, 15_000)

  test('a shared install keeps private addresses off, and offers no switch for them', async () => {
    vi.stubGlobal('fetch', enrollmentFetch({ profile: 'multi-tenant' }))
    const user = userEvent.setup()
    renderApp('/admin', { me })
    await user.click(await screen.findByRole('button', { name: 'Add a test agent' }))
    const dialog = await screen.findByRole('dialog', { name: 'Add a test agent' })
    expect(within(dialog).queryByLabelText(/private addresses/)).not.toBeInTheDocument()
    await makeCommand(user)
    expect(await within(dialog).findByLabelText('Install command')).not.toHaveTextContent('PRIVATE')
  })

  test('WEB-22: the key is forgotten when the dialog closes', async () => {
    vi.stubGlobal('fetch', enrollmentFetch({}))
    const user = userEvent.setup()
    renderApp('/admin', { me })
    await user.click(await screen.findByRole('button', { name: 'Add a test agent' }))
    await makeCommand(user)
    expect(await screen.findByText(/pjt_testtoken/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Done' }))
    expect(screen.queryByText(/pjt_testtoken/)).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Add a test agent' }))
    expect(screen.queryByText(/pjt_testtoken/)).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Make the install command' })).toBeInTheDocument()
  })

  test('says so when this server does not listen for agents', async () => {
    vi.stubGlobal('fetch', enrollmentFetch({ listening: false }))
    renderApp('/onboarding', { me })
    expect(await screen.findByText(/does not listen for agents/)).toBeVisible()
  })

  test('without the right to add agents there is no command', async () => {
    vi.stubGlobal('fetch', enrollmentFetch({}))
    renderApp('/onboarding', { me: { permissions: ['agent.read'] } })
    expect(await screen.findByRole('button', { name: 'Make the install command' })).toBeDisabled()
  })
})

describe('the install command', () => {
  const install: AgentInstall = {
    token,
    server: 'https://control.example:8443',
    name: 'edge-1',
    allowPrivateTargets: false,
    controlVersion: 'v0.7.11-local',
  }

  test('keeps the key out of the process list and of the shell history', () => {
    for (const host of ['docker', 'deb', 'rpm', 'installed'] as const) {
      const lines = agentInstallCommand(host, install).split('\n')
      const holding = lines.filter((line) => line.includes(token.token))
      expect(holding, host).toHaveLength(1)
      // A leading space, and a shell builtin: neither history nor ps shows it.
      expect(holding[0]).toMatch(/^ (export|printf) /)
    }
  })

  test('installs the version this server runs', () => {
    expect(agentInstallCommand('docker', install)).toContain(
      'ghcr.io/ctlplne/probectl-agent:0.7.11\n',
    )
    expect(agentInstallCommand('docker', { ...install, controlVersion: undefined })).toContain(
      'ghcr.io/ctlplne/probectl-agent:latest\n',
    )
    expect(agentInstallCommand('deb', install)).toContain(
      '/releases/download/v0.7.11/probectl-agent_0.7.11_$(dpkg --print-architecture).deb"',
    )
    expect(agentInstallCommand('rpm', install)).toContain(
      '/releases/download/v0.7.11/probectl-agent-0.7.11-1.$(uname -m).rpm"',
    )
    expect(agentInstallCommand('installed', install)).toBe(
      " printf '%s\\n' 'pjt_testtoken' | sudo probectl-agent join \\\n" +
        "  --server 'https://control.example:8443' --ca-pin '012345abcdef' \\\n" +
        "  --expected-tenant '00000000-0000-0000-0000-000000000001' --name 'edge-1'",
    )
  })

  test('quotes what a person typed', () => {
    const typed = { ...install, name: "it's; rm -rf /", server: "https://x'; echo unsafe" }
    for (const host of ['docker', 'installed'] as const) {
      const command = agentInstallCommand(host, typed)
      expect(command).toContain("'it'\\''s; rm -rf /'")
      expect(command).toContain("'https://x'\\''; echo unsafe'")
    }
  })

  test('names the port for agents when it is not the usual one', () => {
    const moved = { ...install, agentPort: 9444 }
    expect(agentInstallCommand('docker', moved)).toContain(
      "-e PROBECTL_AGENT_GRPC_ADDR='control.example:9444'",
    )
    expect(agentInstallCommand('installed', moved)).toContain(
      "--ca-pin '012345abcdef' --grpc-addr 'control.example:9444' \\\n",
    )
    const laptop = { token, server: install.server, name: '', sites: [], agentPort: 9444 }
    expect(laptopInstallCommand('macos', laptop)).toContain("--grpc-addr 'control.example:9444'")
    expect(agentInstallCommand('docker', { ...install, agentPort: 9443 })).not.toContain('GRPC')
  })

  test('a browser agent beside the trial finds it in the network of the computer', () => {
    const here = { ...install, server: 'https://localhost:8443' }
    expect(agentInstallCommand('browser', here)).toContain('--network host')
    expect(agentInstallCommand('browser', install)).not.toContain('--network host')
  })

  test('without a pin the computer has to trust the certificate already', () => {
    const trusted = { ...install, token: { ...token, server_cert_pin: undefined } }
    expect(agentInstallCommand('docker', trusted)).not.toContain('CA_PIN')
    expect(agentInstallCommand('installed', trusted)).not.toContain('--ca-pin')
  })
})
