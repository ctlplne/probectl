// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

/** What a token is for, and the least that it needs for that. */
export const TOKEN_USES = {
  read: ['read'],
  assistant: ['read', 'ai.query'],
  grafana: ['metrics.read', 'flow.read', 'test.read', 'agent.read'],
  terraform: [
    'test.read',
    'test.write',
    'alert.read',
    'alert.write',
    'agent.read',
    'incident.read',
    'tags.read',
    'tags.write',
  ],
  all: [] as string[],
  custom: [] as string[],
}

/** Lets a test ask an address inside a network. Only who holds it can give it on. */
export const PRIVATE_TARGETS = 'test.allow_private'

/** The rights of a new token. It never gets one that its maker does not have. */
export function tokenScopes(use: TokenUse, mine: string[], inside: boolean, chosen: string[]) {
  if (use === 'custom') return chosen
  if (use !== 'terraform') return TOKEN_USES[use]
  return [...TOKEN_USES.terraform, ...(inside ? [PRIVATE_TARGETS] : [])].filter((each) =>
    mine.includes(each),
  )
}

export type TokenUse = keyof typeof TOKEN_USES

/** Which use a token was made for, when its rights are exactly those of one. */
export function tokenUseOf(scopes: string[] | null | undefined): TokenUse | undefined {
  const key = (list: string[]) => [...list].sort().join(' ')
  const wanted = key((scopes ?? []).filter((each) => each !== PRIVATE_TARGETS))
  return (Object.keys(TOKEN_USES) as TokenUse[]).find(
    (use) => use !== 'custom' && key(TOKEN_USES[use]) === wanted,
  )
}

/** Where an AI application asks: the same server, on the port that ./server.sh mcp on opens. */
function mcpAddress(server: string): string {
  try {
    const url = new URL(server)
    url.port = '9444'
    return `${url.origin}/`
  } catch {
    return server
  }
}

/** What to paste where, with the new token in it. */
export function tokenSnippets(
  use: TokenUse,
  server: string,
  tenant: string,
  token: string,
  controlVersion = '',
) {
  const version = /^v?(\d+\.\d+\.\d+)/.exec(controlVersion)?.[1]
  const bearer = `Authorization: Bearer ${token}`
  switch (use) {
    case 'assistant':
      return [
        {
          key: 'mcp',
          code: JSON.stringify(
            {
              mcpServers: {
                probectl: {
                  type: 'http',
                  url: mcpAddress(server),
                  headers: { Authorization: `Bearer ${token}` },
                },
              },
            },
            null,
            2,
          ),
        },
      ] as const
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
        {
          key: 'terraformGet',
          code: [
            version
              ? `version=${version}`
              : "version=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/ctlplne/probectl/releases/latest | sed 's|.*/v||')",
            "platform=$(uname -s | tr A-Z a-z)_$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')",
            'mirror="$HOME/probectl-tf-mirror"',
            'dir="$mirror/registry.terraform.io/ctlplne/probectl/$version/$platform"',
            'mkdir -p "$dir"',
            'curl -fL -o "$dir/terraform-provider-probectl_v$version" "https://github.com/ctlplne/probectl/releases/download/v$version/terraform-provider-probectl_v${version}_$platform"',
            'chmod 755 "$dir/terraform-provider-probectl_v$version"',
            'terraform init -plugin-dir="$mirror"',
          ].join('\n'),
        },
      ] as const
    default:
      return [{ key: 'curl', code: `curl -H "${bearer}" "${server}/v1/tests?limit=5"` }] as const
  }
}
