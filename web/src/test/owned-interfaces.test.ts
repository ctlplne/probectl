// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test } from 'vitest'
import type { PathEntityHop } from '../api/paths'
import type { PathHealthCounter, PathHealthErrorTrend, PathInterfaceHealth } from '../api/sdk.gen'
import { NEAR_CAPACITY_PCT, ownedInterfaces } from '../viz/ownedInterfaces'

const scope = { tenant_id: 't', context_id: 'c' }

function hop(
  ip: string,
  status: 'resolved' | 'unresolved' | 'conflict',
  health?: Partial<PathInterfaceHealth>,
): PathEntityHop {
  return {
    ttl: 1,
    ip,
    resolution: {
      scope,
      alias: { kind: 'address', value: ip },
      status,
      ...(status === 'resolved' ? { entity_id: `device-${ip}` } : {}),
      more_candidates: false,
    },
    ...(health
      ? {
          health: {
            status: 'observed_originals',
            from: '2026-06-04T11:00:00Z',
            to: '2026-06-04T12:00:00Z',
            method: 'original_counter_poll_start_mean',
            config_coverage: 'unavailable_no_context_bound_archive',
            counters: [],
            interface_id: `if-${ip}`,
            device_id: `dev-${ip}`,
            ...health,
          },
        }
      : {}),
  }
}

function utilisation(metric: string, numerator: string, denominator = '1'): PathHealthCounter {
  return {
    metric: `probectl.device.if.${metric}`,
    rate_kind: 'exact_under_explicit_physical_bound',
    rate_unit: 'bits/s',
    utilization_numerator: numerator,
    utilization_denominator: denominator,
  }
}

function trend(metric: string, state: PathHealthErrorTrend['state']): PathHealthErrorTrend {
  return {
    metric: `probectl.device.if.${metric}`,
    model: 'baseline',
    observations: [],
    rate_kind: 'minimum_under_counter_continuity',
    sensitivity: 3,
    baseline_samples: 12,
    state,
  }
}

describe('owned interfaces on the path', () => {
  test('claims a device only where the registry resolved one', () => {
    const owned = ownedInterfaces([
      hop('10.0.0.1', 'resolved'),
      hop('10.0.0.2', 'unresolved'),
      hop('10.0.0.3', 'conflict'),
    ])
    expect(Array.from(owned.keys())).toEqual(['10.0.0.1'])
    expect(owned.get('10.0.0.1')).toMatchObject({
      entityId: 'device-10.0.0.1',
      state: 'unknown',
      summary: 'Interface health needs the metrics.read permission',
    })
  })

  test('rising errors are a problem, named by direction', () => {
    const owned = ownedInterfaces([
      hop('10.0.0.1', 'resolved', {
        error_trends: [
          trend('in.errors', 'rising_minimum_rate'),
          trend('out.errors', 'within_baseline'),
        ],
      }),
    ])
    expect(owned.get('10.0.0.1')).toMatchObject({
      state: 'problem',
      summary: 'Errors rising (in errors)',
      interfaceId: 'if-10.0.0.1',
      deviceId: 'dev-10.0.0.1',
    })
  })

  test('utilisation at the threshold is a problem, compared exactly and shown as written', () => {
    const atThreshold = ownedInterfaces([
      hop('10.0.0.1', 'resolved', {
        counters: [utilisation('in.octets', '181', '2'), utilisation('out.octets', '12')],
      }),
    ]).get('10.0.0.1')
    expect(atThreshold?.state).toBe('problem')
    expect(atThreshold?.summary).toBe('In octets 181/2% utilised')
    expect(atThreshold?.utilisation).toEqual([
      { metric: 'in octets', percent: '181/2%' },
      { metric: 'out octets', percent: '12%' },
    ])
    // 179/2 = 89.5% sits just under the threshold.
    const under = ownedInterfaces([
      hop('10.0.0.1', 'resolved', { counters: [utilisation('in.octets', '179', '2')] }),
    ]).get('10.0.0.1')
    expect(under?.state).toBe('healthy')
    expect(under?.summary).toBe(`No rising errors; utilisation under ${NEAR_CAPACITY_PCT}%`)
  })

  test('a counter it cannot read is not a judgement', () => {
    const owned = ownedInterfaces([
      hop('10.0.0.1', 'resolved', {
        counters: [utilisation('in.octets', '9.5'), utilisation('out.octets', '40', '0')],
        error_trends: [trend('in.errors', 'insufficient_contiguous_history')],
      }),
      hop('10.0.0.2', 'resolved', { status: 'not_current_polled_interface' }),
    ])
    expect(owned.get('10.0.0.1')).toMatchObject({
      state: 'unknown',
      summary: 'Counters polled, too little history to judge',
      utilisation: [],
    })
    expect(owned.get('10.0.0.2')).toMatchObject({
      state: 'unknown',
      summary: 'Not a polled interface now',
    })
  })
})
