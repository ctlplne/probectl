// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { SegmentationPolicy } from '../api/compliance'

/** What the policy form holds while a person types: lists are plain text. */
export interface PolicyDraft {
  name: string
  zones: { name: string; cidrs: string }[]
  rules: RuleDraft[]
}

export interface RuleDraft {
  id: string
  /** Positions in zones, so that a rule follows its zone's name; -1 is none. */
  from: number
  to: number
  ports: string
  description: string
  bidirectional: boolean
  /** Audit mappings set through the API; the form keeps them. */
  frameworks?: Record<string, string>
}

export function newDraft(): PolicyDraft {
  return {
    name: '',
    zones: [
      { name: '', cidrs: '' },
      { name: '', cidrs: '' },
    ],
    rules: [{ id: '', from: 0, to: 1, ports: '', description: '', bidirectional: false }],
  }
}

export function draftOf(policy: SegmentationPolicy): PolicyDraft {
  const position = (name: string) => policy.zones.findIndex((zone) => zone.name === name)
  return {
    name: policy.name,
    zones: policy.zones.map((zone) => ({ name: zone.name, cidrs: zone.cidrs.join(', ') })),
    rules: policy.rules.map((rule) => ({
      id: rule.id,
      from: position(rule.from),
      to: position(rule.to),
      ports: (rule.ports ?? []).join(', '),
      description: rule.description ?? '',
      bidirectional: rule.bidirectional ?? false,
      frameworks: rule.frameworks,
    })),
  }
}

/** withoutZone removes one zone; a rule that named it must choose again. */
export function withoutZone(draft: PolicyDraft, removed: number): PolicyDraft {
  const move = (at: number) => (at === removed ? -1 : at > removed ? at - 1 : at)
  return {
    ...draft,
    zones: draft.zones.filter((_, at) => at !== removed),
    rules: draft.rules.map((rule) => ({ ...rule, from: move(rule.from), to: move(rule.to) })),
  }
}

const words = (text: string) => text.split(/[\s,]+/).filter(Boolean)

/** policyOf turns the form into a policy, or says what is missing. */
export function policyOf(draft: PolicyDraft): { policy: SegmentationPolicy } | { problem: string } {
  const name = draft.name.replace(/^-+|-+$/g, '')
  if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(name))
    return { problem: 'Give the policy a name of letters, digits and dashes.' }
  const zones = draft.zones.map((zone) => ({ name: zone.name.trim(), cidrs: words(zone.cidrs) }))
  if (zones.some((zone) => zone.name === '' || zone.cidrs.length === 0))
    return { problem: 'Give every zone a name and an address range, or remove it.' }
  const ids = new Set(draft.rules.map((rule) => rule.id).filter(Boolean))
  const rules: SegmentationPolicy['rules'] = []
  for (const rule of draft.rules) {
    const from = zones[rule.from]?.name
    const to = zones[rule.to]?.name
    if (from === undefined || to === undefined || from === to)
      return { problem: 'Choose two different zones for every rule.' }
    const ports = words(rule.ports).map(Number)
    if (ports.some((port) => !Number.isInteger(port) || port < 0 || port > 65535))
      return { problem: 'A port is a number from 0 to 65535.' }
    let id = rule.id
    for (let n = 1; !id; n++) {
      const candidate = `${from}-to-${to}${n > 1 ? `-${n}` : ''}`
      if (!ids.has(candidate)) id = candidate
    }
    ids.add(id)
    rules.push({
      id,
      from,
      to,
      ...(ports.length > 0 ? { ports } : {}),
      ...(rule.description.trim() ? { description: rule.description.trim() } : {}),
      ...(rule.bidirectional ? { bidirectional: true } : {}),
      ...(rule.frameworks ? { frameworks: rule.frameworks } : {}),
    })
  }
  return { policy: { name, zones, rules } }
}
