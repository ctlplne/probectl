// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState } from 'react'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { es } from '../i18n/messages.es'

// The setup gives every test all languages. Here the modules start fresh, as on a first visit.
async function firstVisit(initialLocale: string) {
  const { messages } = await import('../i18n/messages')
  const { I18nProvider } = await import('../i18n/I18nProvider')
  const { useI18n } = await import('../i18n/useI18n')
  function Page() {
    const { t, setLocale } = useI18n()
    const [clicks, setClicks] = useState(0)
    return (
      <>
        <h1>{t('onboarding.page.title')}</h1>
        <button onClick={() => setClicks(clicks + 1)}>{`clicked ${clicks}`}</button>
        <button onClick={() => setLocale('es')}>Español</button>
      </>
    )
  }
  const view = render(
    <I18nProvider initialLocale={initialLocale}>
      <Page />
    </I18nProvider>,
  )
  return { messages, view }
}

describe('languages come when somebody uses them', () => {
  beforeEach(() => {
    vi.resetModules()
  })
  afterEach(() => {
    vi.doUnmock('../i18n/messages.es')
  })

  test('a first visit in Spanish never shows English first', async () => {
    const { messages, view } = await firstVisit('es-MX')
    expect(messages.es).toBeUndefined()
    expect(view.container).toBeEmptyDOMElement()
    expect(
      await screen.findByRole('heading', { name: es['onboarding.page.title'] }),
    ).toBeInTheDocument()
    expect(document.documentElement.lang).toBe('es-mx')
    expect(messages.ar).toBeUndefined()
  })

  test('changing the language keeps the page and what somebody did on it', async () => {
    const user = userEvent.setup()
    await firstVisit('en')
    expect(screen.getByRole('heading', { name: 'Get started' })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'clicked 0' }))
    await user.click(screen.getByRole('button', { name: 'Español' }))
    expect(
      await screen.findByRole('heading', { name: es['onboarding.page.title'] }),
    ).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'clicked 1' })).toBeInTheDocument()
  })

  test('texts that cannot be fetched leave a page in English, not an empty one', async () => {
    vi.doMock('../i18n/messages.es', () => {
      throw new Error('the server is away')
    })
    await firstVisit('es')
    expect(await screen.findByRole('heading', { name: 'Get started' })).toBeInTheDocument()
  })
})
