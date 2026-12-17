// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { CustomDashboardWindow } from '../../api/customDashboards'
import type { DashboardTimeScopeDefinition } from '../dashboardTimeScope'

/** A board's rolling window uses the dashboard time scope's own labels. */
export const WINDOW_LABEL_KEYS: Record<
  CustomDashboardWindow,
  DashboardTimeScopeDefinition['labelKey']
> = {
  '15m': 'dashboard.scope.time.option.15m',
  '1h': 'dashboard.scope.time.option.1h',
  '6h': 'dashboard.scope.time.option.6h',
  '24h': 'dashboard.scope.time.option.24h',
}

export const CUSTOM_WINDOWS: CustomDashboardWindow[] = ['15m', '1h', '6h', '24h']
