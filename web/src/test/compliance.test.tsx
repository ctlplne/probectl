// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import axe from 'axe-core'
import { renderApp } from './renderApp'
import { jsonResponse } from './fetchStub'
import type { ComplianceResponse, SegmentationPolicyRecord } from '../api/compliance'

/** S46 surface: segmentation verdicts + the never-overclaim coverage block. */

function fixture(): ComplianceResponse {
  return {
    compliance_running: true,
    items: [
      {
        policy: 'pci-segmentation',
        rule_id: 'corp-to-cde',
        from: 'corp',
        to: 'cde',
        ports: 'all ports',
        frameworks: { 'pci-dss': 'Req 1.3 — network segmentation of the CDE' },
        verdict: 'violation',
        violations: 2,
        observed_pairs: 2,
        samples: [
          {
            src: '10.20.1.5',
            dst: '10.10.2.9',
            dst_port: 443,
            bytes: 4096,
            source: 'flow',
            at: '2026-06-04T12:00:00Z',
          },
        ],
        first_violated: '2026-06-04T12:00:00Z',
        last_violated: '2026-06-04T12:01:00Z',
      },
      {
        policy: 'pci-segmentation',
        rule_id: 'dmz-to-cde-db',
        from: 'dmz',
        to: 'cde',
        ports: 'ports 3306,5432',
        verdict: 'observed_clean',
        violations: 0,
        observed_pairs: 5,
      },
      {
        policy: 'pci-segmentation',
        rule_id: 'guest-to-cde',
        from: 'guest',
        to: 'cde',
        ports: 'all ports',
        verdict: 'not_observed',
        violations: 0,
        observed_pairs: 0,
      },
    ],
    coverage: {
      flow_observed: true,
      ebpf_observed: false,
      observations: 7,
      zones_seen: 3,
      zones_total: 4,
      notes: [
        'no eBPF-plane (S20) flows observed — host-level traffic is invisible',
        '3 of 4 declared zones have observed endpoints — quiet zones are NOT proven isolated',
        'verdicts cover OBSERVED traffic only; absence of traffic is not proof of blocking',
      ],
    },
  }
}

function stubWith(resp: ComplianceResponse | Record<string, unknown>) {
  return vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input)
    if (url.endsWith('/v1/compliance')) return jsonResponse(resp)
    return jsonResponse({ error: { code: 'not_found', message: 'not found' } }, 404)
  }) as unknown as typeof fetch
}

describe('compliance / segmentation validation (S46)', () => {
  test('shows all three verdicts with framework tags and coverage caveats', async () => {
    vi.stubGlobal('fetch', stubWith(fixture()))
    renderApp('/compliance', { me: { permissions: ['threat.read', 'audit.read'] } })

    const table = await screen.findByRole('table', {
      name: /segmentation verdicts/i,
    })
    expect(within(table).getByText('violation')).toBeInTheDocument()
    expect(within(table).getByText('observed clean')).toBeInTheDocument()
    // The honest verdict: never "compliant" for unobserved pairs.
    expect(within(table).getByText('not observed')).toBeInTheDocument()
    expect(within(table).queryByText(/^compliant$/i)).toBeNull()
    // PCI framework mapping rides the boundary.
    expect(within(table).getByText(/pci-dss: Req 1.3/)).toBeInTheDocument()

    // Coverage caveats are front and center.
    const note = screen.getByRole('note', { name: /coverage caveats/i })
    expect(within(note).getByText(/not proven isolated/i)).toBeInTheDocument()
    expect(within(note).getByText(/absence of traffic is not proof/i)).toBeInTheDocument()

    // Evidence download is offered.
    expect(screen.getByRole('button', { name: /download audit evidence/i })).toBeInTheDocument()
  })

  test('download evidence click uses exactly one version prefix', async () => {
    const assign = vi.fn()
    vi.stubGlobal('location', { assign, href: '', pathname: '/' })
    vi.stubGlobal('fetch', stubWith(fixture()))
    renderApp('/compliance', { me: { permissions: ['threat.read', 'audit.read'] } })

    await userEvent.click(await screen.findByRole('button', { name: /download audit evidence/i }))

    expect(assign).toHaveBeenCalledWith('/v1/compliance/evidence')
  })

  test('keeps the segmentation table visible for a threat reader with restricted exports', async () => {
    vi.stubGlobal('fetch', stubWith(fixture()))
    renderApp('/compliance', { me: { permissions: ['threat.read'] } })

    await screen.findByRole('table', { name: /segmentation verdicts/i })
    expect(screen.queryByRole('button', { name: /download audit evidence/i })).toBeNull()
    expect(screen.queryByRole('button', { name: /download auditor bundle/i })).toBeNull()
  })

  test('shows the filename and independently trusted signer option to an audit reader', async () => {
    vi.stubGlobal('fetch', stubWith(fixture()))
    renderApp('/compliance', { me: { permissions: ['threat.read', 'audit.read'] } })

    await screen.findByRole('button', { name: /download auditor bundle/i })
    expect(screen.getByText(/obtain the signer fingerprint from the operator/i)).toBeInTheDocument()
    expect(screen.getByText(/--expected-fingerprint/)).toHaveTextContent(
      'probectl-auditor-bundle.json',
    )
  })

  test('honesty: unwired validator renders as not wired', async () => {
    vi.stubGlobal('fetch', stubWith({ compliance_running: false, items: [] }))
    renderApp('/compliance')
    expect(await screen.findByText(/compliance validator not wired/i)).toBeInTheDocument()
  })

  test('a tenant declares, edits and deletes its own policy', async () => {
    const sent: { method: string; url: string; body?: unknown }[] = []
    let stored: SegmentationPolicyRecord[] = []
    const verdicts = stubWith({ compliance_running: true, items: [] })
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (!url.includes('/v1/compliance/policies')) return verdicts(input, init)
      const method = init?.method ?? 'GET'
      if (method === 'GET') return jsonResponse({ items: stored })
      const body = init?.body ? JSON.parse(String(init.body)) : undefined
      sent.push({ method, url: url.slice(url.indexOf('/v1/')), body })
      if (method === 'DELETE') {
        stored = []
        return new Response(null, { status: 204 })
      }
      const at = '2026-06-04T12:00:00Z'
      stored = [
        {
          name: body.policy.name,
          policy: body.policy,
          revision: (body.revision ?? 0) + 1,
          created_at: at,
          updated_at: at,
        },
      ]
      return jsonResponse(stored[0], method === 'POST' ? 201 : 200)
    })
    renderApp('/compliance', { me: { permissions: ['threat.read', 'alert.write'] } })
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Declare your first policy' }))
    const dialog = await screen.findByRole('dialog', { name: 'Declare a segmentation policy' })
    const form = within(dialog)
    await user.click(form.getByRole('button', { name: 'Save policy' }))
    expect(form.getByText(/Give the policy a name/)).toBeInTheDocument()
    await user.type(form.getByLabelText('Policy name'), 'Payment Systems')
    await user.type(form.getByLabelText('Zone 1'), 'office')
    await user.type(form.getByLabelText('Address ranges of zone 1'), '10.20.0.0/16')
    await user.type(form.getByLabelText('Zone 2'), 'vault')
    await user.type(form.getByLabelText('Address ranges of zone 2'), '10.10.0.0/16, 10.11.0.0/16')
    // The first rule already runs from the first zone to the second.
    expect(form.getByLabelText('From (rule 1)')).toHaveDisplayValue('office')
    expect(form.getByLabelText('To (rule 1)')).toHaveDisplayValue('vault')
    await user.selectOptions(form.getByLabelText('To (rule 1)'), 'office')
    await user.click(form.getByRole('button', { name: 'Save policy' }))
    expect(form.getByText(/Choose two different zones/)).toBeInTheDocument()
    await user.selectOptions(form.getByLabelText('To (rule 1)'), 'vault')
    // A zone that goes leaves its rule to choose again.
    await user.click(form.getByRole('button', { name: 'Add zone' }))
    await user.type(form.getByLabelText('Zone 3'), 'lab')
    await user.click(form.getByRole('button', { name: 'Add rule' }))
    await user.selectOptions(form.getByLabelText('To (rule 2)'), 'lab')
    await user.click(form.getByRole('button', { name: 'Remove zone 3' }))
    expect(form.getByLabelText('To (rule 2)')).toHaveDisplayValue('Choose a zone')
    await user.click(form.getByRole('button', { name: 'Remove rule 2' }))
    await user.type(form.getByLabelText('Ports (rule 1)'), '443 https')
    await user.click(form.getByRole('button', { name: 'Save policy' }))
    expect(form.getByText(/A port is a number/)).toBeInTheDocument()
    await user.clear(form.getByLabelText('Ports (rule 1)'))
    await user.type(form.getByLabelText('Ports (rule 1)'), '443, 5432')
    await user.click(form.getByLabelText('Both directions (rule 1)'))
    await user.click(form.getByRole('button', { name: 'Save policy' }))

    const table = await screen.findByRole('table', { name: 'Segmentation policies' })
    expect(await within(table).findByText('payment-systems')).toBeInTheDocument()
    expect(within(table).getByText('office, vault')).toBeInTheDocument()
    const declared = {
      name: 'payment-systems',
      zones: [
        { name: 'office', cidrs: ['10.20.0.0/16'] },
        { name: 'vault', cidrs: ['10.10.0.0/16', '10.11.0.0/16'] },
      ],
      rules: [
        {
          id: 'office-to-vault',
          from: 'office',
          to: 'vault',
          ports: [443, 5432],
          bidirectional: true,
        },
      ],
    }
    expect(sent).toEqual([
      { method: 'POST', url: '/v1/compliance/policies', body: { policy: declared } },
    ])

    // Renaming a zone takes its rules along; the rule keeps its ID.
    await user.click(screen.getByRole('button', { name: 'Edit payment-systems' }))
    const editor = within(
      await screen.findByRole('dialog', { name: 'Edit policy payment-systems' }),
    )
    await user.clear(editor.getByLabelText('Zone 2'))
    await user.type(editor.getByLabelText('Zone 2'), 'cards')
    await user.click(editor.getByRole('button', { name: 'Save policy' }))
    expect(await within(table).findByText('office, cards')).toBeInTheDocument()
    expect(sent[1]).toMatchObject({
      method: 'PUT',
      url: '/v1/compliance/policies/payment-systems',
      body: { revision: 1, policy: { rules: [{ id: 'office-to-vault', to: 'cards' }] } },
    })

    await user.click(screen.getByRole('button', { name: 'Delete payment-systems' }))
    await user.click(await screen.findByRole('button', { name: 'Delete policy' }))
    expect(await screen.findByText('No policy of your own yet')).toBeInTheDocument()
    expect(sent[2]).toEqual({
      method: 'DELETE',
      url: '/v1/compliance/policies/payment-systems',
      body: undefined,
    })
  })

  test('a reader is told what declaring a policy needs', async () => {
    const verdicts = stubWith({ compliance_running: true, items: [] })
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) =>
      String(input).includes('/v1/compliance/policies')
        ? jsonResponse({ items: [] })
        : verdicts(input, init),
    )
    renderApp('/compliance', { me: { permissions: ['threat.read'] } })
    expect(await screen.findByText(/needs the alert.write permission/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^declare/i })).not.toBeInTheDocument()
  })

  test('legacy null collections render the honest zero-policy state instead of a blank page', async () => {
    vi.stubGlobal(
      'fetch',
      stubWith({
        compliance_running: true,
        items: null,
        coverage: {
          flow_observed: false,
          ebpf_observed: false,
          observations: 0,
          zones_seen: 0,
          zones_total: 0,
          notes: null,
        },
      }),
    )
    renderApp('/compliance')
    expect(await screen.findByText(/no policies declared/i)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /recheck declared policies/i })).toBeInTheDocument()
  })

  test('a11y: the compliance page passes the axe baseline', async () => {
    vi.stubGlobal('fetch', stubWith(fixture()))
    const { container } = renderApp('/compliance')
    await screen.findByRole('table', { name: /segmentation verdicts/i })
    const results = await axe.run(container, {
      rules: { 'color-contrast': { enabled: false } },
    })
    expect(results.violations).toEqual([])
  })
})
