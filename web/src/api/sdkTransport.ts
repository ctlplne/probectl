// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// The browser SDK may use a relative same-origin URL only on an HTTPS page
// when it carries a bearer. Explicit control-plane URLs always require HTTPS.
export function validateSDKBaseUrl(baseUrl: string, token?: string): string {
  const invalid = () =>
    new Error('probectl SDK: base URL must use HTTPS without credentials, query, or fragment')
  if (baseUrl === '') {
    if (token && (typeof location === 'undefined' || location.protocol !== 'https:'))
      throw invalid()
    return ''
  }
  if (baseUrl.trim() !== baseUrl || baseUrl.includes('?') || baseUrl.includes('#')) throw invalid()
  let parsed: URL
  try {
    parsed = new URL(baseUrl)
  } catch {
    throw invalid()
  }
  if (
    parsed.protocol !== 'https:' ||
    !parsed.hostname ||
    parsed.username ||
    parsed.password ||
    parsed.pathname.includes('%') ||
    parsed.pathname.includes('\\') ||
    parsed.pathname.includes('//')
  ) {
    throw invalid()
  }
  return parsed.href.replace(/\/$/, '')
}
