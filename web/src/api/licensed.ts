// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useAuth } from '../auth/useAuth'
import { ApiError, apiFetch } from './client'

/**
 * Reads a licensed surface. When the server says it does not serve that
 * surface, this answers 404 as the server would, without asking: the free
 * edition used to collect a failed request on every page that shows a licensed
 * panel (DPR-1105). An unlicensed panel stays hidden either way.
 */
export function useLicensedFetch(surface: 'remediation' | 'security_keys') {
  const { licensedSurfaces } = useAuth()
  const served = licensedSurfaces?.includes(surface) ?? true
  return <T>(path: string): Promise<T> =>
    served ? apiFetch<T>(path) : Promise.reject(new ApiError(404, 'not found'))
}
