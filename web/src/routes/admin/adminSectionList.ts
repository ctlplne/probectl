// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

export type AdminSectionID =
  'fleet' | 'identity' | 'inventory' | 'tags' | 'data' | 'operations' | 'editions'

interface AdminSection {
  id: AdminSectionID
  title: string
  /** What lives here, in the words an admin searches with. */
  keywords: string
}

/**
 * Admin & Settings, split into sub-pages. Each card lives in exactly one
 * section; the search finds a section by what it contains, so an admin can
 * find SCIM, NetBox or the license without scrolling one long page.
 */
export const ADMIN_SECTIONS: AdminSection[] = [
  {
    id: 'fleet',
    title: 'Agents & collectors',
    keywords:
      'agents enroll token collector register rollout upgrade fleet flow ingest quality device collection outcomes opentelemetry otlp otel export stream collector send results',
  },
  {
    id: 'identity',
    title: 'Identity & access',
    keywords:
      'sso oidc saml okta entra login sign-in password invite scim abac rbac roles users people directory api tokens keys byok envelope secrets vault backends break-glass consent provider access',
  },
  {
    id: 'inventory',
    title: 'Inventory & topology',
    keywords:
      'entity registry routing context interface roles bgp routing bindings hierarchy sites regions nms import solarwinds librenms zabbix',
  },
  {
    id: 'tags',
    title: 'Tags',
    keywords: 'tenant tags definitions rules assignments subject resolution netbox preview',
  },
  {
    id: 'data',
    title: 'Data & retention',
    keywords:
      'public data internet outages networks names routes rpki threat lifecycle retention export erasure deletion siem forwarding audit posture ai consent remote model mcp outside',
  },
  {
    id: 'operations',
    title: 'Operations & support',
    keywords:
      'internal destinations webhook allowlist egress private remediation approvals support bundle prospect engagement design partner',
  },
  {
    id: 'editions',
    title: 'Editions & license',
    keywords: 'editions license enterprise msp commercial features',
  },
]

export function adminSection(value: string | null): AdminSectionID {
  return ADMIN_SECTIONS.find((s) => s.id === value)?.id ?? 'fleet'
}
