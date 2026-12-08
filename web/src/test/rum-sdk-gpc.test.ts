// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

import { afterEach, describe, expect, it, vi } from 'vitest'

// The RUM SDK is a browser IIFE keyed off document.currentScript's data-*
// attributes; load it by evaluating the shipped source in jsdom (WEB-12).
const sdkSource = readFileSync(resolve(__dirname, '../../public/probectl-rum.js'), 'utf8')

function loadSDK() {
  const script = document.createElement('script')
  script.setAttribute('data-key', 'pk_test')
  script.setAttribute('data-endpoint', 'https://probectl.example/ingest/rum')
  Object.defineProperty(document, 'currentScript', { value: script, configurable: true })
  // eslint-disable-next-line @typescript-eslint/no-implied-eval
  new Function(sdkSource)()
}

describe('probectl RUM SDK honours Global Privacy Control (WEB-12)', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    delete (window as unknown as Record<string, unknown>).probectlRUM
    delete (navigator as unknown as Record<string, unknown>).globalPrivacyControl
    delete (navigator as unknown as Record<string, unknown>).sendBeacon
  })

  it('does not arm when navigator.globalPrivacyControl is set', () => {
    Object.defineProperty(navigator, 'globalPrivacyControl', { value: true, configurable: true })
    loadSDK()
    expect((window as unknown as Record<string, unknown>).probectlRUM).toBeUndefined()
  })

  it('arms normally when no privacy signal is present', () => {
    loadSDK()
    expect((window as unknown as Record<string, unknown>).probectlRUM).toBeDefined()
  })

  it('sends no pagehide beacon before consent and only one after consent', () => {
    const sendBeacon = vi.fn(() => true)
    Object.defineProperty(navigator, 'sendBeacon', { value: sendBeacon, configurable: true })
    loadSDK()
    window.dispatchEvent(new Event('pagehide'))
    expect(sendBeacon).not.toHaveBeenCalled()
    const sdk = (window as unknown as { probectlRUM: { consent(): void } }).probectlRUM
    sdk.consent()
    window.dispatchEvent(new Event('pagehide'))
    window.dispatchEvent(new Event('pagehide'))
    expect(sendBeacon).toHaveBeenCalledTimes(1)
  })

  it('counts only consented, explicitly reported API failures without request details', () => {
    const payloads: string[] = []
    const sendBeacon = vi.fn(() => true)
    Object.defineProperty(navigator, 'sendBeacon', { value: sendBeacon, configurable: true })
    vi.stubGlobal(
      'Blob',
      class {
        constructor(parts: string[]) {
          payloads.push(parts.join(''))
        }
      },
    )
    loadSDK()
    const sdk = (
      window as unknown as {
        probectlRUM: { consent(): void; revoke(): void; reportFailedRequest(): void }
      }
    ).probectlRUM
    sdk.reportFailedRequest()
    sdk.consent()
    sdk.reportFailedRequest()
    sdk.revoke()
    sdk.reportFailedRequest()
    sdk.consent()
    sdk.reportFailedRequest()
    window.dispatchEvent(new Event('pagehide'))
    sdk.reportFailedRequest()
    expect(sendBeacon).toHaveBeenCalledTimes(1)
    expect(payloads).toHaveLength(1)
    const beacon = JSON.parse(payloads[0]) as Record<string, unknown>
    expect(beacon.failed_requests).toBe(2)
    expect(beacon).not.toHaveProperty('url')
  })
})
