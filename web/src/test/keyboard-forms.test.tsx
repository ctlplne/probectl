// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState } from 'react'
import { expect, test, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Button, Field, Modal, NumberField, Select } from '../components'
import { renderApp } from './renderApp'

function Every({ onValue }: { onValue: (value: number) => void }) {
  const [value, setValue] = useState(60)
  return (
    <>
      <NumberField
        label="Interval"
        value={value}
        onValue={(next) => {
          setValue(next)
          onValue(next)
        }}
      />
      <button onClick={() => setValue(300)}>Five minutes</button>
    </>
  )
}

test('a number field holds what one types, also nothing for a moment', async () => {
  const user = userEvent.setup()
  const heard = vi.fn()
  render(<Every onValue={heard} />)
  const field = screen.getByLabelText('Interval')
  await user.click(field)
  await user.keyboard('{Backspace}{Backspace}')
  expect(field).toHaveValue(null) // and not 0
  await user.keyboard('45')
  expect(field).toHaveDisplayValue('45') // and not 045
  expect(heard).toHaveBeenLastCalledWith(45)
  await user.clear(field)
  await user.tab()
  expect(field).toHaveValue(45) // what counts, once one leaves
  await user.click(screen.getByRole('button', { name: 'Five minutes' }))
  expect(field).toHaveValue(300)
})

test('Enter in a field presses the main button of a dialog, and nothing that deletes', async () => {
  const user = userEvent.setup()
  const [create, remove] = [vi.fn(), vi.fn()]
  const dialog = (variant: 'primary' | 'danger', press: () => void, disabled = false) => (
    <Modal
      open
      onClose={() => undefined}
      title="A dialog"
      footer={
        <>
          <Button>Cancel</Button>
          <Button variant={variant} onClick={press} disabled={disabled}>
            Go
          </Button>
        </>
      }
    >
      <Field label="Name" />
      <Select label="Kind" options={[{ value: 'a', label: 'A' }]} />
      <label>
        Text <textarea />
      </label>
    </Modal>
  )
  const { rerender } = render(dialog('primary', create))
  await user.type(screen.getByLabelText('Name'), 'shop{Enter}')
  expect(create).toHaveBeenCalledOnce()
  await user.type(screen.getByLabelText('Text'), 'a line{Enter}another')
  screen.getByLabelText('Kind').focus()
  await user.keyboard('{Enter}')
  expect(create).toHaveBeenCalledOnce()
  rerender(dialog('primary', create, true))
  await user.type(screen.getByLabelText('Name'), '{Enter}')
  expect(create).toHaveBeenCalledOnce()
  rerender(dialog('danger', remove))
  await user.type(screen.getByLabelText('Name'), '{Enter}')
  expect(remove).not.toHaveBeenCalled()
})

test('one goes through the tabs of the planes with the arrow keys', async () => {
  const user = userEvent.setup()
  renderApp('/planes')
  const bgp = await screen.findByRole('tab', { name: 'BGP' })
  bgp.focus()
  expect(bgp).toHaveAttribute('aria-selected', 'true')
  await user.keyboard('{ArrowRight}')
  const flow = screen.getByRole('tab', { name: 'Flow' })
  expect(flow).toHaveFocus()
  expect(flow).toHaveAttribute('aria-selected', 'true')
  await user.keyboard('{Home}{ArrowLeft}')
  const last = screen.getAllByRole('tab').at(-1)
  expect(last).toHaveFocus()
  expect(last).toHaveAttribute('aria-selected', 'true')
  // Tab leads out of them, and does not stop at each.
  expect(screen.getAllByRole('tab').filter((tab) => tab.tabIndex === 0)).toEqual([last])
})
