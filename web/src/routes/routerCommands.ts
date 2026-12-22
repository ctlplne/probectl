// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

/** The makes of router whose commands are written out. */
export const ROUTER_MAKES = [
  'cisco',
  'juniper',
  'arista',
  'mikrotik',
  'fortinet',
  'linux',
  'other',
] as const
export type RouterMake = (typeof ROUTER_MAKES)[number]

type Protocol = 'netflow' | 'ipfix' | 'sflow'

/** What each make sends with these commands. */
const SENDS: Record<RouterMake, Protocol | undefined> = {
  cisco: 'netflow',
  juniper: 'ipfix',
  arista: 'sflow',
  mikrotik: 'netflow',
  fortinet: 'netflow',
  linux: 'ipfix',
  other: undefined,
}

export interface RouterCommands {
  protocol: Protocol
  port: number
  /** False: no collector listens for what this make sends. */
  heard: boolean
  lines: string
}

const USUAL_PORTS: Record<Protocol, number> = { netflow: 2055, ipfix: 4739, sflow: 6343 }

/**
 * The commands that make a router of one make send its flow to the collector.
 * They follow each vendor's own configuration guide; interface names and sampling
 * rates are the reader's to change.
 */
export function routerCommands(
  make: RouterMake,
  to: { collector: string; router: string; ports: Partial<Record<Protocol, number>> },
): RouterCommands | undefined {
  const protocol = SENDS[make]
  if (!protocol) return undefined
  const port = to.ports[protocol] ?? USUAL_PORTS[protocol]
  return {
    protocol,
    port,
    heard: to.ports[protocol] !== undefined,
    lines: LINES[make](to.collector, port, to.router),
  }
}

type Write = (collector: string, port: number, router: string) => string

const LINES: Record<RouterMake, Write> = {
  cisco: (collector, port) => `flow record PROBECTL
 match ipv4 protocol
 match ipv4 source address
 match ipv4 destination address
 match transport source-port
 match transport destination-port
 match interface input
 collect interface output
 collect counter bytes long
 collect counter packets long
 collect timestamp sys-uptime first
 collect timestamp sys-uptime last
flow exporter PROBECTL
 destination ${collector}
 transport udp ${port}
 export-protocol netflow-v9
 template data timeout 60
flow monitor PROBECTL
 record PROBECTL
 exporter PROBECTL
 cache timeout active 60
interface GigabitEthernet0/0/0
 ip flow monitor PROBECTL input`,
  juniper: (
    collector,
    port,
    router,
  ) => `set services flow-monitoring version-ipfix template PROBECTL flow-active-timeout 60
set services flow-monitoring version-ipfix template PROBECTL template-refresh-rate seconds 60
set services flow-monitoring version-ipfix template PROBECTL ipv4-template
set forwarding-options sampling instance PROBECTL input rate 1000
set forwarding-options sampling instance PROBECTL family inet output flow-server ${collector} port ${port}
set forwarding-options sampling instance PROBECTL family inet output flow-server ${collector} version-ipfix template PROBECTL
set forwarding-options sampling instance PROBECTL family inet output inline-jflow source-address ${router}
set chassis fpc 0 sampling-instance PROBECTL
set interfaces ge-0/0/0 unit 0 family inet sampling input`,
  arista: (collector, port) => `sflow sample 16384
sflow destination ${collector} ${port}
sflow source-interface Management1
sflow run`,
  mikrotik: (
    collector,
    port,
  ) => `/ip traffic-flow set enabled=yes interfaces=all active-flow-timeout=1m
/ip traffic-flow target add dst-address=${collector} port=${port} version=9`,
  fortinet: (collector, port, router) => `config system netflow
  set active-flow-timeout 60
  config collectors
    edit 1
      set collector-ip "${collector}"
      set collector-port ${port}
      set source-ip "${router}"
    next
  end
end
config system interface
  edit "port1"
    set netflow-sampler both
  next
end`,
  linux: (collector, port) => `sudo softflowd -i eth0 -v 10 -n ${collector}:${port} -t maxlife=60`,
  other: () => '',
}
