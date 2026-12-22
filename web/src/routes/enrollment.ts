// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { AgentEnrollToken } from '../api/agents'

export function defaultControlPlaneURL(): string {
  if (typeof window === 'undefined' || window.location.protocol !== 'https:') {
    return 'https://<control-host>:8443'
  }
  return window.location.origin
}

const shellQuote = (value: string): string => `'${value.replace(/'/g, "'\\''")}'`

/** Where a test agent is going to run, and so which command installs it. */
export type AgentHost = 'docker' | 'deb' | 'rpm' | 'installed' | 'browser'

export interface AgentInstall {
  token: AgentEnrollToken
  /** This server as that computer reaches it: https://host:8443. */
  server: string
  name: string
  allowPrivateTargets: boolean
  /** The version this control plane runs, such as 0.7.11 or v0.7.11-local. */
  controlVersion?: string
}

/**
 * agentInstallCommand is everything between a bare Linux computer and an agent
 * that is online. The key it holds works once and expires within the hour. The
 * line with it starts with a space, which keeps it out of most shells' history,
 * and no process list shows it.
 */
export function agentInstallCommand(host: AgentHost, install: AgentInstall): string {
  const { token, server, name, allowPrivateTargets } = install
  const version = /^v?(\d+\.\d+\.\d+)/.exec(install.controlVersion ?? '')?.[1]
  if (host === 'docker' || host === 'browser') {
    const settings: [string, string | undefined][] = [
      ...(host === 'docker' ? ([['STATE_DIR', '/state']] as [string, string][]) : []),
      ['JOIN_TOKEN', undefined], // taken from the shell, so the command does not hold it
      ['ENROLL_SERVER', server],
      ...(token.server_cert_pin
        ? ([['ENROLL_CA_PIN', token.server_cert_pin]] as [string, string][])
        : []),
      ['ENROLL_EXPECTED_TENANT', token.tenant_id],
      ...(name ? ([['HOSTNAME', name]] as [string, string][]) : []),
      ...(allowPrivateTargets ? ([['ALLOW_PRIVATE_TARGETS', 'true']] as [string, string][]) : []),
    ]
    return [
      ` export PROBECTL_AGENT_JOIN_TOKEN=${shellQuote(token.token)}`,
      ...(host === 'docker'
        ? [
            'docker run -d --name probectl-agent --restart unless-stopped --network host \\',
            '  --user 0:0 --cap-drop ALL --cap-add NET_RAW -v probectl-agent:/state \\',
          ]
        : [
            // Chromium keeps its pages in shared memory, which Docker keeps small.
            'docker run -d --name probectl-browser-agent --restart unless-stopped --shm-size 1g \\',
            '  --cap-drop ALL -v probectl-browser-agent:/var/lib/probectl-agent \\',
          ]),
      ...settings.map(
        ([key, value]) =>
          `  -e PROBECTL_AGENT_${key}${value === undefined ? '' : `=${shellQuote(value)}`} \\`,
      ),
      `  ghcr.io/ctlplne/probectl-${host === 'browser' ? 'browser-' : ''}agent:${version ? `v${version}` : 'latest'}`,
      'unset PROBECTL_AGENT_JOIN_TOKEN',
    ].join('\n')
  }
  const join = [
    ` printf '%s\\n' ${shellQuote(token.token)} | sudo probectl-agent join \\`,
    `  --server ${shellQuote(server)}${token.server_cert_pin ? ` --ca-pin ${shellQuote(token.server_cert_pin)}` : ''} \\`,
    `  --expected-tenant ${shellQuote(token.tenant_id)}`,
  ]
  if (name) join[2] += ` --name ${shellQuote(name)}`
  if (allowPrivateTargets) join[2] += ' --allow-private-targets'
  if (host === 'installed') return join.join('\n')
  const release = `https://github.com/ctlplne/probectl/releases/download/v${version}`
  const install_ =
    host === 'deb'
      ? [
          `curl -fLO "${release}/probectl-agent_${version}_$(dpkg --print-architecture).deb"`,
          `sudo apt-get install -y "./probectl-agent_${version}_$(dpkg --print-architecture).deb"`,
        ]
      : [`sudo dnf install -y "${release}/probectl-agent-${version}-1.$(uname -m).rpm"`]
  return [...install_, ...join].join('\n')
}
