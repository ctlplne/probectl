// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { AgentEnrollToken } from '../api/agents'
import { ROUTES_LISTEN } from './bgpRouterCommands'

export function defaultControlPlaneURL(): string {
  if (typeof window === 'undefined' || window.location.protocol !== 'https:') {
    return 'https://<control-host>:8443'
  }
  return window.location.origin
}

/** A server that calls itself localhost cannot be found from another computer. */
export function isThisComputer(server: string): boolean {
  try {
    return ['localhost', '127.0.0.1', '[::1]'].includes(new URL(server).hostname)
  } catch {
    return false
  }
}

const shellQuote = (value: string): string => `'${value.replace(/'/g, "'\\''")}'`

/** The port that an agent takes when nobody names another one. */
export const AGENT_PORT = 9443

/** Where agents connect to, once they have their identity. */
export function agentsReach(server: string, port = AGENT_PORT): string {
  try {
    return `${new URL(server).hostname}:${port}`
  } catch {
    return `:${port}`
  }
}

/** The same, when it is not what an agent would try by itself. */
const agentAddress = (server: string, port: number | undefined): string | undefined =>
  port && port !== AGENT_PORT ? agentsReach(server, port) : undefined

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
  /** The port on which agents reach this control plane. */
  agentPort?: number
  /** A BGP router runs on that computer, and the agent takes its routes. */
  router?: boolean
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
  const address = agentAddress(server, install.agentPort)
  if (host === 'docker' || host === 'browser') {
    const settings: [string, string | undefined][] = [
      ...(host === 'docker' ? ([['STATE_DIR', '/state']] as [string, string][]) : []),
      ['JOIN_TOKEN', undefined], // taken from the shell, so the command does not hold it
      ['ENROLL_SERVER', server],
      ...(address ? ([['GRPC_ADDR', address]] as [string, string][]) : []),
      ...(token.server_cert_pin
        ? ([['ENROLL_CA_PIN', token.server_cert_pin]] as [string, string][])
        : []),
      ['ENROLL_EXPECTED_TENANT', token.tenant_id],
      ...(name ? ([['HOSTNAME', name]] as [string, string][]) : []),
      ...(allowPrivateTargets ? ([['ALLOW_PRIVATE_TARGETS', 'true']] as [string, string][]) : []),
      ...(install.router ? ([['ROUTES_LISTEN', ROUTES_LISTEN]] as [string, string][]) : []),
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
            // A server that calls itself localhost is found from the computer's own network alone.
            `docker run -d --name probectl-browser-agent --restart unless-stopped --shm-size 1g ${isThisComputer(server) ? '--network host ' : ''}\\`,
            '  --cap-drop ALL -v probectl-browser-agent:/var/lib/probectl-agent \\',
          ]),
      ...settings.map(
        ([key, value]) =>
          `  -e PROBECTL_AGENT_${key}${value === undefined ? '' : `=${shellQuote(value)}`} \\`,
      ),
      // A release tags its images without the v.
      `  ghcr.io/ctlplne/probectl-${host === 'browser' ? 'browser-' : ''}agent:${version ?? 'latest'}`,
      'unset PROBECTL_AGENT_JOIN_TOKEN',
    ].join('\n')
  }
  const join = [
    ` printf '%s\\n' ${shellQuote(token.token)} | sudo probectl-agent join \\`,
    `  --server ${shellQuote(server)}${token.server_cert_pin ? ` --ca-pin ${shellQuote(token.server_cert_pin)}` : ''} \\`,
    `  --expected-tenant ${shellQuote(token.tenant_id)}`,
  ]
  if (address) join[1] = join[1].replace(/ \\$/, ` --grpc-addr ${shellQuote(address)} \\`)
  if (name) join[2] += ` --name ${shellQuote(name)}`
  if (allowPrivateTargets) join[2] += ' --allow-private-targets'
  if (install.router) join[2] += ' --routes'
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

/** What a person's laptop runs. */
export type LaptopSystem = 'windows' | 'macos' | 'linux'

const powerShellQuote = (value: string): string => `'${value.replace(/'/g, "''")}'`

/**
 * laptopInstallCommand downloads the endpoint agent and joins it to this server, for the
 * person who is signed in. It needs no administrator. The key goes in on standard input,
 * so no process list shows it.
 */
export function laptopInstallCommand(
  system: LaptopSystem,
  install: {
    token: AgentEnrollToken
    server: string
    name: string
    /** The https addresses to check from there. */
    sites: string[]
    controlVersion?: string
    agentPort?: number
  },
): string {
  const { token, server, name, sites } = install
  const version = /^v?(\d+\.\d+\.\d+)/.exec(install.controlVersion ?? '')?.[1]
  const quote = system === 'windows' ? powerShellQuote : shellQuote
  const more = system === 'windows' ? ' `' : ' \\'
  const address = agentAddress(server, install.agentPort)
  const join = [
    `--server ${quote(server)}${token.server_cert_pin ? ` --ca-pin ${quote(token.server_cert_pin)}` : ''}`,
    ...(address ? [`--grpc-addr ${quote(address)}`] : []),
    `--expected-tenant ${quote(token.tenant_id)}${name ? ` --name ${quote(name)}` : ''}`,
    ...sites.map((site) => `--target ${quote(site)}`),
  ].join(`${more}\n  `)
  const release = `https://github.com/ctlplne/probectl/releases/download/v${version}`
  switch (system) {
    case 'windows':
      return [
        `$agent = "$env:TEMP\\probectl-endpoint.exe"`,
        `$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }`,
        `Invoke-WebRequest -UseBasicParsing "${release}/probectl-endpoint_v${version}_windows_$arch.exe" -OutFile $agent`,
        `${quote(token.token)} | & $agent join${more}`,
        `  ${join}`,
      ].join('\n')
    case 'macos':
      return [
        `git clone --depth 1 --branch v${version} https://github.com/ctlplne/probectl.git`,
        `(cd probectl && go build -o probectl-endpoint ./cmd/probectl-endpoint)`,
        ` printf '%s\\n' ${quote(token.token)} | probectl/probectl-endpoint join${more}`,
        `  ${join}`,
      ].join('\n')
    default:
      return [
        `curl -fL -o probectl-endpoint "${release}/probectl-endpoint_v${version}_linux_$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"`,
        `chmod +x probectl-endpoint`,
        ` printf '%s\\n' ${quote(token.token)} | ./probectl-endpoint join${more}`,
        `  ${join}`,
      ].join('\n')
  }
}
