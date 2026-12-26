// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { controlPlaneVantage, type HopNode, type Path, type PathOverlayItem } from '../api/paths'
import { toSources } from './pathOverlayModel'

function ipv4Octets(ip: string): number[] | undefined {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip)
  if (!m) return undefined
  const octets = m.slice(1).map(Number)
  return octets.every((n) => n <= 255) ? octets : undefined
}

/**
 * Whether an address is private, shared or local space, which says something
 * about the inside of a network and nothing a provider needs: RFC 1918,
 * carrier-grade NAT (RFC 6598), loopback, link-local and "this network" for
 * IPv4; loopback, unique-local and link-local for IPv6, and IPv4-mapped forms.
 */
export function isPrivateAddress(ip: string): boolean {
  const v4 = ipv4Octets(ip)
  if (v4) {
    const [a, b] = v4
    return (
      a === 10 ||
      a === 127 ||
      a === 0 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254)
    )
  }
  const v6 = ip.toLowerCase()
  if (!v6.includes(':')) return false
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(v6)
  if (mapped) return isPrivateAddress(mapped[1])
  if (v6 === '::1' || v6 === '::') return true
  if (v6.startsWith('::')) return false
  const first = Number.parseInt(v6.split(':')[0], 16)
  if (Number.isNaN(first)) return false
  return (first & 0xfe00) === 0xfc00 || (first & 0xffc0) === 0xfe80
}

/** What to say of a station that belongs to no named network. */
export function unnamedNetwork(ip?: string): string {
  return ip && isPrivateAddress(ip) ? 'A private network' : 'Not known'
}

/** The rounds as they may leave the organisation, and what was replaced. */
export interface SharedRounds {
  items: PathOverlayItem[]
  /** Each private address and the placeholder that stands for it. */
  addresses: ReadonlyMap<string, string>
}

/**
 * Prepares rounds for someone outside the organisation (a provider's
 * support desk): every private, shared or local address becomes private-1,
 * private-2… (one placeholder per address everywhere it appears, numbered in
 * the order the routes meet them), a private hop loses its reverse-DNS name,
 * and agents become Vantage 1, Vantage 2… with their IDs left out. Public
 * hops, their networks, names and every measurement stay as they are.
 */
export function redactForSharing(items: readonly PathOverlayItem[]): SharedRounds {
  const addresses = new Map<string, string>()
  const hide = (ip: string) => {
    if (!isPrivateAddress(ip)) return ip
    let name = addresses.get(ip)
    if (!name) {
      name = `private-${addresses.size + 1}`
      addresses.set(ip, name)
    }
    return name
  }
  // Number the routes' own addresses first, in the order they are met.
  for (const item of items)
    for (const hop of [...item.path.hops].sort((a, b) => a.ttl - b.ttl))
      for (const node of hop.nodes) hide(node.ip)

  const vantages = new Map<string, string>()
  for (const item of items)
    if (item.vantage !== controlPlaneVantage && !vantages.has(item.vantage))
      vantages.set(item.vantage, `Vantage ${vantages.size + 1}`)
  const vantageID = (v: string): Path['vantage'] =>
    v === controlPlaneVantage
      ? controlPlaneVantage
      : `agent:${(vantages.get(v) ?? 'vantage').toLowerCase().replace(' ', '-')}`
  // An agent test's far end is often another vantage: call it by that name.
  const agentNames = new Map(
    items.flatMap((i) => (i.agent_id ? [[i.agent_id, vantages.get(i.vantage) ?? 'agent']] : [])),
  )

  const shared = items.map((item, index): PathOverlayItem => {
    const name = vantages.get(item.vantage)
    const peer =
      item.peer_agent_id || item.peer_agent_name
        ? (agentNames.get(item.peer_agent_id ?? '') ?? '(name hidden)')
        : undefined
    const path = sharedPath(item.path, hide, vantageID)
    return {
      vantage: vantageID(item.vantage),
      label: name ?? item.label,
      ...(item.direction ? { direction: item.direction } : {}),
      ...(peer ? { peer_agent_name: peer } : {}),
      round_id: `round-${index + 1}`,
      observed_at: item.observed_at,
      path: peer ? { ...path, target: peer } : path, // the target of a test between agents is an agent's ID
    }
  })
  return { items: shared, addresses }
}

function sharedPath(
  path: Path,
  hide: (ip: string) => string,
  vantageID: (v: string) => Path['vantage'],
): Path {
  const node = (n: HopNode): HopNode => {
    const hidden = hide(n.ip)
    const { hostname, quoted_source: quoted, ...rest } = n
    return {
      ...rest,
      ip: hidden,
      ...(hostname && hidden === n.ip ? { hostname } : {}),
      ...(quoted ? { quoted_source: hide(quoted) } : {}),
    }
  }
  return {
    ...path,
    target: hide(path.target),
    target_ip: hide(path.target_ip),
    vantage: vantageID(path.vantage),
    hops: path.hops.map((h) => ({ ttl: h.ttl, nodes: h.nodes.map(node) })),
    links: path.links.map((l) => ({ ...l, from: hide(l.from), to: hide(l.to) })),
    ...(path.inferred_mpls
      ? {
          inferred_mpls: path.inferred_mpls.map((m) => ({
            ...m,
            from: hide(m.from),
            to: hide(m.to),
          })),
        }
      : {}),
    ...(path.mtu
      ? {
          mtu: {
            ...path.mtu,
            ...(path.mtu.drops
              ? { drops: path.mtu.drops.map((d) => ({ ...d, ip: hide(d.ip) })) }
              : {}),
          },
        }
      : {}),
  }
}

/** What a shared snapshot's title calls the target: the shared round's own
 * target, never the page's label, which can name agents. */
export function sharedTarget(shown: readonly PathOverlayItem[]): string {
  return shown[0]?.peer_agent_name ?? toSources(shown)[0]?.path.target ?? 'the target'
}
