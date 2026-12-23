// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { Test } from '../api/tests'
import { redact } from './codeExport'

/** The test as a Terraform resource, and the lines that take the existing test over. */
export function testAsTerraform(test: Test): string {
  const label = resourceLabel(test.name)
  const params = Object.entries(test.params ?? {}).map(([key, value]) => {
    const kept = redact(value, key)
    return `    ${quoted(key)} = ${quoted(typeof kept === 'string' ? kept : JSON.stringify(kept))}`
  })
  return [
    'import {',
    `  to = probectl_test.${label}`,
    `  id = ${quoted(test.id)}`,
    '}',
    '',
    `resource "probectl_test" "${label}" {`,
    `  name             = ${quoted(test.name)}`,
    `  type             = ${quoted(test.type)}`,
    ...(test.target ? [`  target           = ${quoted(test.target)}`] : []),
    `  interval_seconds = ${test.interval_seconds}`,
    `  timeout_seconds  = ${test.timeout_seconds}`,
    `  enabled          = ${test.enabled}`,
    ...(params.length > 0 ? ['  params = {', ...params, '  }'] : []),
    '}',
  ].join('\n')
}

/** The call that makes such a test. Its body is a file, so that no shell reads it. */
export function testAsCall(test: Test, server: string): string {
  const body = redact({
    name: test.name,
    type: test.type,
    target: test.target,
    interval_seconds: test.interval_seconds,
    timeout_seconds: test.timeout_seconds,
    enabled: test.enabled,
    params: test.params,
  })
  return [
    'curl -X POST \\',
    '  -H "Authorization: Bearer $PROBECTL_API_TOKEN" \\',
    '  -H "Content-Type: application/json" \\',
    `  --data @- "${server}/v1/tests" <<'JSON'`,
    JSON.stringify(body, null, 2),
    'JSON',
  ].join('\n')
}

/** A string for HCL: JSON's escapes, and no template that Terraform would fill in. */
function quoted(text: string): string {
  return JSON.stringify(text).replace(/([$%])\{/g, '$1$1{')
}

function resourceLabel(name: string): string {
  const plain =
    name
      .toLowerCase()
      .match(/[a-z0-9]+/g)
      ?.join('_') ?? ''
  return /^[a-z]/.test(plain) ? plain : ['test', plain].filter(Boolean).join('_')
}
