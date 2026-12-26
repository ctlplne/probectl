// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { RowActionsMenu } from '../components/RowActionsMenu'
import { I18nProvider } from '../i18n/I18nProvider'
import { TestLatency, TestLoss, TestStatus } from '../routes/TestHealthCells'
import type { Test } from '../api/tests'

vi.mock('../time/useTime', () => ({
  useTime: () => ({ format: (at: string) => ({ text: at }) }),
}))

const base: Test = {
  id: 't1',
  tenant_id: '00000000-0000-0000-0000-000000000001',
  name: 'legacy-tcp',
  type: 'tcp',
  target: '127.0.0.1:1',
  enabled: true,
  created_at: '2026-12-16T00:00:00Z',
  updated_at: '2026-12-16T00:00:00Z',
}

function wrap(node: React.ReactNode) {
  return (
    <I18nProvider>
      <MemoryRouter>{node}</MemoryRouter>
    </I18nProvider>
  )
}

function cell(node: React.ReactNode) {
  return render(wrap(node))
}

describe('test health cells', () => {
  test('a test no agent will run reads as a warning with its reason, never as healthy', () => {
    cell(
      <TestStatus
        test={{
          ...base,
          run_check: {
            state: 'will_not_run',
            reason: 'private_target',
            detail: 'set the exception',
          },
        }}
      />,
    )
    expect(screen.getByText("Won't run")).toBeInTheDocument()
    expect(screen.getByText(/The target is inside a private network/)).toBeInTheDocument()
    expect(screen.queryByText(/enabled|passing/i)).not.toBeInTheDocument()
  })

  test('a test some agents refuse still shows how it does where it runs', () => {
    const refusedFor = (reason: string) => ({
      state: 'refused' as const,
      reason,
      detail: 'what to do about it',
      refusing_agents: [
        { agent_id: 'a1', agent_name: 'branch', reason },
        { agent_id: 'a2', agent_name: 'hq', reason },
      ],
    })
    const passing = {
      state: 'passing' as const,
      agents_reporting: 1,
      agents_failing: 0,
      recent: [],
    }
    const nowhere = {
      state: 'no_data' as const,
      agents_reporting: 0,
      agents_failing: 0,
      recent: [],
    }
    const show = (reason: string, health: typeof passing | typeof nowhere) => (
      <TestStatus test={{ ...base, run_check: refusedFor(reason), health }} />
    )
    const { rerender } = cell(show('private_target', passing))
    expect(screen.getByText('Passing')).toBeInTheDocument()
    expect(screen.getByText('Not run by 2 agents: private target')).toBeInTheDocument()
    expect(screen.queryByText('Refused by agents')).not.toBeInTheDocument()

    rerender(wrap(show('private_target', nowhere)))
    expect(screen.getByText('Refused by agents')).toBeInTheDocument()

    // A page test runs on the agents that have a browser, and that is no fault of
    // the others. Where none has one, the way to get one is a click away.
    rerender(wrap(show('needs_browser', passing)))
    expect(screen.queryByText(/not run by/i)).not.toBeInTheDocument()
    rerender(wrap(show('needs_browser', nowhere)))
    expect(screen.getByText('Waits for a browser')).toBeInTheDocument()
    expect(screen.queryByText('Refused by agents')).not.toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Add an agent with a browser' })).toHaveAttribute(
      'href',
      '/admin?section=fleet&add_agent=browser',
    )
  })

  test('failing shows the agents and the error; passing and no data are distinct', () => {
    const { rerender } = cell(
      <TestStatus
        test={{
          ...base,
          run_check: { state: 'ok' },
          health: {
            state: 'failing',
            agents_reporting: 2,
            agents_failing: 1,
            last_error: 'connection refused',
            recent: [],
          },
        }}
      />,
    )
    expect(screen.getByText('Failing on 1 of 2')).toBeInTheDocument()
    expect(screen.getByText('connection refused')).toBeInTheDocument()
    rerender(
      wrap(
        <TestStatus
          test={{
            ...base,
            health: { state: 'passing', agents_reporting: 1, agents_failing: 0, recent: [] },
          }}
        />,
      ),
    )
    expect(screen.getByText('Passing')).toBeInTheDocument()
    // A call that nobody can follow is not passing, although the other side answered.
    rerender(
      wrap(
        <TestStatus
          test={{
            ...base,
            health: {
              state: 'degraded',
              agents_reporting: 2,
              agents_failing: 0,
              agents_degraded: 1,
              problem: 'calls sound poor, 2.9 of 5',
              recent: [],
            },
          }}
        />,
      ),
    )
    expect(screen.getByText('Poor on 1 of 2')).toBeInTheDocument()
    expect(screen.getByText('calls sound poor, 2.9 of 5')).toBeInTheDocument()
    expect(screen.queryByText('Passing')).not.toBeInTheDocument()
    // It stayed "Passing" for as long as nobody restarted the server (DPR-1426).
    rerender(
      wrap(
        <TestStatus
          test={{
            ...base,
            health: {
              state: 'no_data',
              agents_reporting: 0,
              agents_failing: 0,
              recent: [],
              last_run_at: new Date(Date.now() - 12 * 60_000).toISOString(),
            },
          }}
        />,
      ),
    )
    expect(screen.getByText('No new results')).toBeInTheDocument()
    expect(
      screen.getByText(/^The last one came 12 min(ute)?s?\.? ago\. Is its agent online\?$/),
    ).toBeInTheDocument()

    rerender(wrap(<TestStatus test={{ ...base, enabled: false }} />))
    expect(screen.getByText('Disabled')).toBeInTheDocument()
  })

  test('latency shows the value and a trend; loss shows a percentage', () => {
    cell(
      <>
        <TestLatency
          test={{
            ...base,
            health: {
              state: 'passing',
              agents_reporting: 1,
              agents_failing: 0,
              latency_ms: 12.34,
              loss_ratio: 0.25,
              recent: [
                { at: '2026-12-16T00:00:00Z', success: true, duration_ms: 10 },
                { at: '2026-12-16T00:00:10Z', success: true, duration_ms: 14 },
              ],
            },
          }}
        />
        <TestLoss
          test={{
            ...base,
            health: {
              state: 'passing',
              agents_reporting: 1,
              agents_failing: 0,
              loss_ratio: 0.25,
              recent: [],
            },
          }}
        />
      </>,
    )
    expect(screen.getByText('12.3 ms')).toBeInTheDocument()
    expect(screen.getByRole('img', { name: 'legacy-tcp latency, last 2 runs' })).toBeInTheDocument()
    expect(screen.getByText('25%')).toBeInTheDocument()
  })
})

describe('row actions menu', () => {
  test('opens from the keyboard, moves with arrows, skips disabled items and closes on Escape', async () => {
    const user = userEvent.setup()
    const results = vi.fn()
    render(
      <RowActionsMenu
        label="Actions for edge-dns"
        actions={[
          { label: 'Results', onSelect: results },
          {
            label: 'Delete',
            onSelect: vi.fn(),
            disabled: true,
            disabledReason: 'Requires test.write',
          },
          { label: 'View as YAML', onSelect: vi.fn() },
        ]}
      />,
    )
    const trigger = screen.getByRole('button', { name: 'Actions for edge-dns' })
    expect(trigger).toHaveAttribute('aria-expanded', 'false')
    trigger.focus()
    await user.keyboard('{ArrowDown}')
    expect(screen.getByRole('menuitem', { name: 'Results' })).toHaveFocus()
    await user.keyboard('{ArrowDown}')
    expect(screen.getByRole('menuitem', { name: 'View as YAML' })).toHaveFocus()
    expect(screen.getByRole('menuitem', { name: 'Delete' })).toBeDisabled()
    await user.keyboard('{Escape}')
    expect(screen.queryByRole('menu')).not.toBeInTheDocument()
    expect(trigger).toHaveFocus()
    await user.click(trigger)
    await user.click(screen.getByRole('menuitem', { name: 'Results' }))
    expect(results).toHaveBeenCalledOnce()
    expect(screen.queryByRole('menu')).not.toBeInTheDocument()
  })

  // Pressing the button of a row at the edge scrolls it into view, or the page still moves.
  test('goes along with its button when the page scrolls', async () => {
    const user = userEvent.setup()
    render(
      <RowActionsMenu
        label="Actions for edge-dns"
        actions={[{ label: 'Results', onSelect: vi.fn() }]}
      />,
    )
    const trigger = screen.getByRole('button', { name: 'Actions for edge-dns' })
    const at = (bottom: number) =>
      vi
        .spyOn(trigger, 'getBoundingClientRect')
        .mockReturnValue(new DOMRect(300, bottom - 30, 30, 30))
    at(200)
    await user.click(trigger)
    expect(screen.getByRole('menu')).toHaveStyle({ top: '204px' })
    at(120)
    fireEvent.scroll(document)
    expect(screen.getByRole('menu')).toHaveStyle({ top: '124px' })
  })
})

describe('relative age', () => {
  test('rounds to the largest whole unit and never goes into the future', async () => {
    const { relativeAge } = await import('../time/relative')
    const now = Date.parse('2026-12-16T12:00:00Z')
    expect(relativeAge('2026-12-16T11:59:48Z', now, 'en')).toBe('12 sec. ago')
    expect(relativeAge('2026-12-16T11:55:00Z', now, 'en')).toBe('5 min. ago')
    expect(relativeAge('2026-12-16T09:00:00Z', now, 'en')).toBe('3 hr. ago')
    expect(relativeAge('2026-12-14T12:00:00Z', now, 'en')).toBe('2 days ago')
    expect(relativeAge('2026-12-16T12:00:30Z', now, 'en')).toBe('0 sec. ago')
  })
})
