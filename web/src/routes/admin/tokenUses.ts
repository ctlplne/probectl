// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

/** What a token is for, and the least that it needs for that. */
export const TOKEN_USES = {
  read: ['read'],
  grafana: ['metrics.read', 'flow.read', 'test.read', 'agent.read'],
  terraform: ['test.read', 'test.write', 'alert.read', 'alert.write', 'agent.read'],
  all: [] as string[],
}

export type TokenUse = keyof typeof TOKEN_USES

/** Which use a token was made for, when its rights are exactly those of one. */
export function tokenUseOf(scopes: string[] | null | undefined): TokenUse | undefined {
  const key = (list: string[]) => [...list].sort().join(' ')
  const wanted = key(scopes ?? [])
  return (Object.keys(TOKEN_USES) as TokenUse[]).find((use) => key(TOKEN_USES[use]) === wanted)
}

/** What to paste where, with the new token in it. */
export function tokenSnippets(use: TokenUse, server: string, tenant: string, token: string) {
  const bearer = `Authorization: Bearer ${token}`
  switch (use) {
    case 'grafana':
      return [
        {
          key: 'grafana',
          code: [
            'apiVersion: 1',
            'datasources:',
            '  - name: probectl',
            '    type: prometheus',
            '    access: proxy',
            `    url: ${server}/v1/grafana`,
            '    jsonData:',
            '      httpMethod: POST',
            '      httpHeaderName1: Authorization',
            '    secureJsonData:',
            `      httpHeaderValue1: Bearer ${token}`,
          ].join('\n'),
        },
      ] as const
    case 'terraform':
      return [
        {
          key: 'terraformEnv',
          code: [
            `export PROBECTL_API_URL=${server}`,
            `export PROBECTL_TENANT=${tenant}`,
            `export PROBECTL_API_TOKEN=${token}`,
          ].join('\n'),
        },
        {
          key: 'terraform',
          code: [
            'terraform {',
            '  required_providers {',
            '    probectl = { source = "ctlplne/probectl" }',
            '  }',
            '}',
            '',
            'provider "probectl" {} # reads the three settings above',
          ].join('\n'),
        },
      ] as const
    default:
      return [{ key: 'curl', code: `curl -H "${bearer}" "${server}/v1/tests?limit=5"` }] as const
  }
}
