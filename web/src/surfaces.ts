// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

/**
 * The capability→surface registry (S-FE6) — the contract the CI
 * frontend-coverage gate enforces so backend↔frontend coverage never silently
 * drifts again. Every user-facing capability declares its Surface:
 *
 *  - "native":      a first-class screen on the S8a shell. The gate renders
 *                   the route and fails if it is the placeholder (or breaks
 *                   the a11y bar).
 *  - "federated":   served through an interoperability surface by design
 *                   (Prometheus / OTLP / API / CLI). External clients are
 *                   optional and never substitute for a native product screen.
 *                   The gate verifies the declared EVIDENCE exists ("file:<repo-relative path>",
 *                   "openapi:<path>" in the control plane's OpenAPI spec, or
 *                   "cli:<probectl command>" in the terminal surface).
 *  - "none-by-design": deliberately no current surface. The gate requires a
 *                   reason, and the feature denominator test still counts it.
 *  - "dev-showcase": a routed development aid outside the product capability
 *                    denominator and tenant navigation.
 *
 * Adding a nav destination without registering it here fails the gate; so
 * does declaring a native surface that renders the placeholder. Adding a PRD
 * F-number or plane without mapping it here also fails. Coverage +
 * consistency, not polish (the S-FE6 'watch out for').
 */

export type SurfaceKind = 'native' | 'federated' | 'none-by-design' | 'dev-showcase'
export type SurfaceLiveReceiptStatus = 'live-green' | 'static-only' | 'non-live'

export interface SurfaceLiveReceipt {
  status: SurfaceLiveReceiptStatus
  /**
   * Live receipt proof uses the same repo-relative discipline as normal
   * surface evidence, plus:
   *
   *  - "ci:<repo-relative workflow>:<literal needle>"
   *  - "test:<repo-relative test file>:<literal test/function needle>"
   */
  evidence: string[]
  /** Why this row is not live-green yet, or what the live receipt proves. */
  note: string
}

const STATIC_NATIVE_RECEIPT: SurfaceLiveReceipt = {
  status: 'static-only',
  evidence: [
    'ci:.github/workflows/ci.yml:npm run coverage-gate',
    'test:web/src/test/surface-coverage.test.tsx:every native surface renders a real screen',
  ],
  note: 'Native route renders and passes the frontend coverage/a11y gate, but no live e2e or integration receipt is currently bound to this row.',
}

const FEDERATED_NON_LIVE_RECEIPT: SurfaceLiveReceipt = {
  status: 'non-live',
  evidence: [
    'ci:.github/workflows/ci.yml:npm run coverage-gate',
    'test:web/src/test/surface-coverage.test.tsx:every declared file, OpenAPI, and CLI evidence exists',
  ],
  note: 'Federated/API/CLI surface is verified by static contract evidence; it is not a native served-screen e2e row.',
}

const NONE_BY_DESIGN_RECEIPT: SurfaceLiveReceipt = {
  status: 'non-live',
  evidence: [
    'ci:.github/workflows/ci.yml:npm run coverage-gate',
    'test:web/src/test/surface-coverage.test.tsx:future/non-GA contract features stay explicit none-by-design declarations',
  ],
  note: 'Deliberately no served surface in the current GA denominator; the gate preserves the explicit product exclusion.',
}

const FULL_STACK_TOPOLOGY_RECEIPT: SurfaceLiveReceipt = {
  status: 'live-green',
  evidence: ['ci:.github/workflows/nightly.yml:make e2e', 'test:test/e2e/e2e_test.go:TestE2E'],
  note: 'Black-box e2e boots compose plus real binaries, ingests tenant-separated eBPF fixture flows through Kafka, and reads the tenant-scoped /v1/topology API.',
}

const TOPOLOGY_LIVE_RECEIPT: SurfaceLiveReceipt = {
  status: 'live-green',
  evidence: [
    'ci:.github/workflows/ci.yml:make test-integration',
    'test:internal/topology/realstack_integration_test.go:TestTopologyGraphRealStack',
  ],
  note: 'The integration lane builds two tenants’ graphs on the same address from real SNMP/LLDP (shipped device agent against net-snmp), control-plane path discovery and the shipped BGP analyzer, and proves through the API, CLI and Topology page that each graph, what-if blast radius and RCA topology walk is the tenant’s own, and that a moved LLDP neighbor updates the live graph. No eBPF input.',
}

const SLO_AUTHORING_RECEIPT: SurfaceLiveReceipt = {
  status: 'live-green',
  evidence: [
    'ci:.github/workflows/ci.yml:make test-integration',
    'test:internal/control/slo_authoring_integration_test.go:TestSLODefinitionsAreAuthoredAuditedAndStayInTheirTenant',
  ],
  note: 'Integration CI creates, edits and deletes a tenant SLO through the API on real Postgres with row-level security; the engine evaluates it at once, a stale edit and a deployment name are refused, each write is audited, another replica loads it, and another tenant can neither see nor change it.',
}

const COST_MAPS_RECEIPT: SurfaceLiveReceipt = {
  status: 'live-green',
  evidence: [
    'ci:.github/workflows/ci.yml:make test-integration',
    'test:internal/control/cost_maps_integration_test.go:TestTenantCostMapsPriceOnlyTheirTenantAndAreAudited',
  ],
  note: 'Integration CI sets one tenant’s own zone, owner and budget maps through the API on real Postgres with row-level security; its flow is priced and attributed with them while another tenant’s identical flow is not, a stale edit and a malformed rule are refused, each write is audited and another replica loads the maps.',
}

const CROSS_PLANE_INCIDENT_RECEIPT: SurfaceLiveReceipt = {
  status: 'live-green',
  evidence: [
    'ci:.github/workflows/ci.yml:make test-integration',
    'test:internal/control/crossplane_e2e_integration_test.go:TestCrossPlaneCorrelationE2E',
  ],
  note: 'Integration CI drives real Kafka and Postgres/RLS; BGP plus threat signals coalesce into exactly one tenant-scoped incident with cross-plane evidence.',
}

const DEVICE_LIVE_RECEIPT: SurfaceLiveReceipt = {
  status: 'live-green',
  evidence: [
    'ci:.github/workflows/ci.yml:device-live',
    'test:internal/device/snmp_test.go:TestSNMPIntegration',
    'ci:.github/workflows/ci.yml:make test-integration',
    'test:internal/device/realstack_integration_test.go:TestDeviceTelemetryRealStack',
  ],
  note: 'The device-live CI job drives the real gosnmp wire path against loopback snmpd; the integration lane runs each tenant’s shipped device agent against its own net-snmp agent (SNMPv3 and v2c) and proves live counters, LLDP neighbors and traps reach only that tenant’s API, CLI and Device page. gNMI stays mock-proven.',
}

const AI_LIVE_RECEIPT: SurfaceLiveReceipt = {
  status: 'live-green',
  evidence: [
    'ci:.github/workflows/ci.yml:make test-integration',
    'test:internal/ai/realstack_integration_test.go:TestAIRootCauseRealStack',
  ],
  note: 'The integration lane gives two tenants different faults in the shipped stores (a BGP hijack plus a service outage correlated into one incident; a route leak) and asks why through the API, CLI and Ask page: the builtin adapter answers locally, every citation resolves to the tenant’s own incident signal, BGP event, Prometheus series or topology node, and the Explorer reads only the caller’s path and topology rows.',
}

const EXPLORER_LIVE_RECEIPT: SurfaceLiveReceipt = {
  status: 'live-green',
  evidence: [
    'ci:.github/workflows/ci.yml:make test-integration',
    'test:internal/ai/realstack_integration_test.go:TestAIRootCauseRealStack',
    'test:internal/flow/realstack_integration_test.go:TestNativeFlowExplorerRealStack',
  ],
  note: 'The native flow real-stack receipt runs signed collector registration and four protocol senders for two tenants through policy-bound stores, then checks REST, CLI, MCP, stateless planning and the rendered Explorer. CI development transport and the separate production TLS image receipt have distinct scopes.',
}

const NMS_IMPORT_LIVE_RECEIPT: SurfaceLiveReceipt = {
  status: 'live-green',
  evidence: [
    'ci:.github/workflows/ci.yml:nms-vendor-live',
    'test:internal/store/nmsimport_vendor_integration_test.go:TestNMSVendorLiveImportTwoTenants',
    'test:internal/control/nmsimport_export_integration_test.go:TestNMSImportExportPreviewRoutesKeepVendorPagesInOneTenant',
    'test:web/src/test/nms-import.test.tsx:Admin export preview uploads documented pages within each selected tenant',
  ],
  note: 'CI imports from live LibreNMS and Zabbix fixtures into two Postgres tenants. Separate paired-tenant REST/MCP and rendered Admin tests cover the documented-export preview. Orion and PRTG have no live Windows-trial claim.',
}

const EBPF_LIVE_RECEIPT: SurfaceLiveReceipt = {
  status: 'live-green',
  evidence: [
    'ci:.github/workflows/ci.yml:ebpf-kernel-matrix',
    'test:internal/ebpf/live_smoke_ebpf_test.go:TestLiveLoadAttachL4Flow',
  ],
  note: 'The eBPF kernel matrix compiles the BPF objects with the pinned toolchain and loads/attaches the live programs on real LTS kernels.',
}

export interface SurfaceDecl {
  /** The user-facing capability, in product language. */
  capability: string
  /** PRD F-number(s) or plane IDs from featureCatalog.ts covered by this surface. */
  featureIds?: string[]
  /** The sprint that owns (or will own) the surface. */
  sprint: string
  kind: SurfaceKind
  /** The app route (native kind only). */
  route?: string
  /**
   * Served proof: "file:<repo-relative>" | "openapi:<api path>" |
   * "cli:<probectl command>". Required for federated surfaces; optional for
   * native surfaces when a PRD row needs API/CLI parity proof.
   */
  evidence?: string[]
  /** Required for none-by-design declarations. */
  noneReason?: string
  /**
   * Deliberately OUTSIDE the tenant nav (S-T1+): a native surface that must
   * not be discoverable from the tenant app — e.g. the provider/operator
   * console, a separate privilege domain (and hidden-unlicensed at the API).
   * The render + a11y gates still apply; only the nav-membership rule is
   * waived.
   */
  offNav?: boolean
  /** Latest served-path receipt state for the declared operator surface. */
  liveReceipt: SurfaceLiveReceipt
}

export const SURFACES: SurfaceDecl[] = [
  {
    capability:
      'Tenant tag definitions, rules, owned assignments and reviewed NetBox imports (preview)',
    featureIds: ['F58'],
    sprint: 'S-TAGS',
    kind: 'native',
    route: '/admin',
    evidence: [
      'file:web/src/routes/admin/TenantTagsCard.tsx',
      'file:web/src/routes/admin/TenantTagRulesCard.tsx',
      'file:web/src/routes/admin/TenantTagAssignmentsCard.tsx',
      'file:web/src/routes/admin/TagSubjectResolutionCard.tsx',
      'file:web/src/routes/admin/NetBoxTagPreviewCard.tsx',
      'file:web/src/test/tenant-tags-admin.test.tsx',
      'openapi:/v1/tags',
      'openapi:/v1/entity-contexts/{context_id}/resolved-tags',
      'openapi:/v1/entity-contexts/{context_id}/tag-imports/netbox/preview',
      'openapi:/v1/entity-contexts/{context_id}/tag-imports/netbox/apply',
    ],
    liveReceipt: {
      status: 'live-green',
      evidence: [
        'ci:.github/workflows/ci.yml:netbox-live',
        'test:internal/control/tag_import_live_netbox_served_integration_test.go:TestStockNetBoxPreviewStaysTenantScopedInServedAdmin',
        'ci:.github/workflows/ci.yml:e2e (release image, production auth, two tenants)',
        'test:test/e2e/tag_admin_test.go:func proveReleaseTagAdmin',
      ],
      note: 'The stock TLS NetBox Admin review, shipped alert and report consumers, lifecycle erasure, and production-auth release-image tag operations passed with tenant-scoped receipts.',
    },
  },
  // --- native screens (S8a shell) ---
  {
    capability: 'Design-system developer gallery',
    sprint: 'W10',
    kind: 'dev-showcase',
    route: '/gallery',
    offNav: true,
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Scheduled agent-to-service synthetic test CRUD + per-type result detail',
    featureIds: ['PLANE_ACTIVE_SYNTHETIC', 'F1', 'F2', 'F4', 'F5', 'F15'],
    sprint: 'S9/S-FE5',
    kind: 'native',
    route: '/targets',
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Owned-vantage coverage gaps from local agent labels and result recency',
    featureIds: ['PLANE_ACTIVE_SYNTHETIC', 'F1'],
    sprint: 'I-02506421',
    kind: 'native',
    route: '/targets',
    offNav: true,
    evidence: [
      'openapi:/v1/coverage/vantages',
      'cli:probectl coverage vantages',
      'file:web/src/routes/CoveragePanel.tsx',
      'file:docs/outside-in.md',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Cross-plane coverage debt from exact tenant-local evidence',
    featureIds: [
      'PLANE_ACTIVE_SYNTHETIC',
      'PLANE_BGP_ROUTING',
      'PLANE_FLOW_ANALYTICS',
      'PLANE_DEVICE_TELEMETRY',
      'PLANE_EBPF_HOST_L7',
    ],
    sprint: 'I-2dbf001d',
    kind: 'native',
    route: '/targets',
    offNav: true,
    evidence: [
      'openapi:/v1/coverage/debt',
      'cli:probectl coverage debt',
      'file:web/src/routes/CoveragePanel.tsx',
      'file:docs/features/active-testing.md',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'First-run tenant onboarding: enroll agent, create test, invite teammates',
    featureIds: ['F1', 'F2', 'F25'],
    sprint: 'JOURNEY-001',
    kind: 'native',
    route: '/onboarding',
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Keyboard command API and pointer-free J1-J6 journey parity',
    featureIds: ['F1', 'F3', 'F9', 'F28', 'F51'],
    sprint: 'X15',
    kind: 'native',
    route: '/onboarding',
    offNav: true,
    evidence: [
      'file:web/src/shell/journeyCommands.ts',
      'file:docs/ux/keyboard-command-reference.md',
      'file:web/src/test/journeys/keyboard-only.test.tsx',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Truthful six-state data surfaces and transport-isolated demo workspace',
    featureIds: ['F1', 'F3', 'F6', 'F8', 'F9', 'F11', 'F18'],
    sprint: 'X18',
    kind: 'native',
    route: '/targets',
    offNav: true,
    evidence: [
      'file:docs/ux/demo-mode.md',
      'file:web/src/components/HonestDataState.tsx',
      'file:web/src/data/surfaceTruth.ts',
      'file:web/src/demo/DemoMode.tsx',
      'file:web/src/test/empty-states.test.tsx',
      'file:web/src/test/demo-mode.test.tsx',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'AI test authoring + auto-discovery',
    featureIds: ['F45'],
    sprint: 'S26',
    kind: 'native',
    route: '/targets',
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Path / topology visualization',
    featureIds: ['F3'],
    sprint: 'S11',
    kind: 'native',
    route: '/path',
    liveReceipt: FULL_STACK_TOPOLOGY_RECEIPT,
  },
  {
    capability: 'Current path-hop identity in an operator-bound routing context',
    featureIds: ['F3', 'F40'],
    sprint: 'FX-2',
    kind: 'native',
    route: '/path',
    offNav: true,
    evidence: [
      'file:web/src/routes/PathPage.tsx',
      'file:web/src/test/path-history.test.tsx',
      'openapi:/v1/tests/{id}/path/entities',
      'cli:probectl entities path-resolve',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability:
      'Every vantage on one path graph: networks, silent hops, forwarding loss and delay steps',
    featureIds: ['F3'],
    sprint: 'PV-1',
    kind: 'native',
    route: '/path',
    offNav: true,
    evidence: [
      'openapi:/v1/tests/{id}/path/overlay',
      'cli:probectl test path-overlay <id>',
      'file:web/src/viz/PathOverlayView.tsx',
      'file:web/src/test/path-overlay-view.test.tsx',
      'file:docs/path-discovery.md',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Path measurement-fidelity receipt and legacy-safe acquisition limits',
    featureIds: ['F3'],
    sprint: 'I-8a4b2a1c',
    kind: 'native',
    route: '/path',
    offNav: true,
    evidence: [
      'openapi:/v1/tests/{id}/path',
      'openapi:/v1/tests/{id}/path/history',
      'cli:probectl test path <id>',
      'cli:probectl test path-history <id>',
      'file:web/src/routes/PathPage.tsx',
      'file:docs/architecture.md',
    ],
    liveReceipt: FULL_STACK_TOPOLOGY_RECEIPT,
  },
  {
    capability: 'Confirmed path changes and labeled MPLS inference',
    featureIds: ['F3'],
    sprint: 'FX-30',
    kind: 'native',
    route: '/path',
    offNav: true,
    evidence: [
      'openapi:/v1/tests/{id}/path/history',
      'openapi:/v1/changes',
      'cli:probectl test path-history <id>',
      'file:web/src/routes/ChangeTimelinePage.tsx',
      'file:web/src/routes/PathPage.tsx',
      'file:docs/mcp.md',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Incidents list + cross-plane timeline',
    featureIds: ['F9'],
    sprint: 'S17',
    kind: 'native',
    route: '/incidents',
    evidence: [
      'openapi:/v1/incidents/{id}/journal',
      'cli:probectl incident journal',
      'cli:probectl incident journal-append',
    ],
    liveReceipt: CROSS_PLANE_INCIDENT_RECEIPT,
  },
  {
    capability: 'Current canonical identity for a cited incident signal',
    featureIds: ['F9', 'F40'],
    sprint: 'FX-2',
    kind: 'native',
    route: '/incidents',
    offNav: true,
    evidence: [
      'file:web/src/routes/EntityCurrentPivot.tsx',
      'file:web/src/test/entity-current-pivot.test.tsx',
      'openapi:/v1/entities/resolve',
      'cli:probectl entities resolve',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Alerting: active alerts, bounded evaluation receipts, silence/ack, rule config',
    featureIds: ['F8', 'F27'],
    sprint: 'S-FE1',
    kind: 'native',
    route: '/alerts',
    evidence: ['openapi:/v1/alerts/{id}/evaluations', 'cli:probectl alert evaluations'],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Notification channels: named once, used by rules and told about incidents',
    featureIds: ['F8', 'F27'],
    sprint: 'S-FE1',
    kind: 'native',
    route: '/alerts',
    evidence: [
      'openapi:/v1/notification-channels',
      'openapi:/v1/notification-channels/{id}/test',
      'cli:probectl notification-channel list',
      'file:web/src/routes/NotificationChannels.tsx',
    ],
    liveReceipt: {
      status: 'live-green',
      evidence: [
        'ci:.github/workflows/ci.yml:make test-integration',
        'test:internal/control/notification_channels_integration_test.go:TestChannelsNamedOnceServeRulesAndHearAboutIncidents',
      ],
      note: 'Two tenants on real Postgres: a rule and an incident reach the channel of their own tenant only, a stored key never comes back, and a channel that a rule uses cannot be removed.',
    },
  },
  {
    capability: 'Attack detection for a protected network, with the router lines to stop it',
    featureIds: ['F8', 'F17'],
    sprint: 'FX-18',
    kind: 'native',
    route: '/security',
    evidence: [
      'openapi:/v1/explorer/flow-views/{id}/ddos-assessment',
      'file:web/src/routes/AttackDetection.tsx',
      'file:web/src/routes/trafficRule.ts',
    ],
    liveReceipt: {
      status: 'live-green',
      evidence: [
        'ci:.github/workflows/ci.yml:make test-integration',
        'test:internal/control/alert_ddos_fixed_limit_integration_test.go:TestAFixedLimitFindsAnAttackWithoutAWeekOfHistory',
      ],
      note: 'The rule behind the card finds an attack on real stores without a week of history. The router lines are for a person to run; probectl changes no router.',
    },
  },
  {
    capability: 'TLS/cert posture inventory + trustctl handoff',
    featureIds: ['F36'],
    sprint: 'S-FE2',
    kind: 'native',
    route: '/security',
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Threat-intel / IOC + NDR detection triage',
    featureIds: ['F37', 'F38'],
    sprint: 'S-FE3/S42',
    kind: 'native',
    route: '/security',
    liveReceipt: CROSS_PLANE_INCIDENT_RECEIPT,
  },
  {
    capability: 'Endpoint / last-mile / WiFi DEM fleet + attribution',
    featureIds: ['F16', 'F46'],
    sprint: 'S-FE4',
    kind: 'native',
    route: '/endpoints',
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'AI assistant (NL query + RCA with citations + offline handoff)',
    featureIds: ['F13'],
    sprint: 'S24/I-04ad3b83',
    kind: 'native',
    route: '/ask',
    evidence: [
      'openapi:/v1/ai/ask',
      'cli:probectl ai ask',
      'file:web/src/ai/handoff.ts',
      'file:test/fixtures/ai-handoff/answer.json',
      'file:docs/ai-rca.md',
    ],
    liveReceipt: AI_LIVE_RECEIPT,
  },
  {
    capability: 'Counter-backed capacity forecasts, measured bills and recorded agreements',
    featureIds: ['F13', 'F17'],
    sprint: 'FX-6',
    kind: 'native',
    route: '/capacity',
    evidence: [
      'file:web/src/routes/CapacityAgreementsPage.tsx',
      'openapi:/v1/flows/capacity/agreements',
      'openapi:/v1/flows/capacity/agreements/{id}',
      'openapi:/v1/flows/capacity/agreements/{id}/revisions',
      'openapi:/v1/flows/capacity/agreements/{id}/check',
      'openapi:/v1/flows/capacity/forecast',
      'file:web/src/routes/CapacityForecastCheck.tsx',
      'file:web/src/routes/CapacityBillCheck.tsx',
      'cli:probectl capacity forecast',
      'cli:probectl capacity-agreements check',
      'cli:probectl capacity-agreements list',
      'cli:probectl capacity-agreements revisions',
    ],
    liveReceipt: {
      status: 'static-only',
      evidence: [
        'test:web/src/test/capacity-agreements.test.tsx:financial screen keeps exact revisions',
      ],
      note: 'Configuration, measured billing and forecast screens are implemented in preview. Complete current-source service and browser/accessibility proofs plus original SNMP, lifecycle and exact-main acceptance remain required; implementation is not completed qualification.',
    },
  },
  {
    capability: 'Structured telemetry Explorer + logical execution receipts',
    featureIds: ['F13', 'F17'],
    sprint: 'X7',
    kind: 'native',
    route: '/explore',
    evidence: [
      'openapi:/v1/explorer/query',
      'openapi:/v1/explorer/compare',
      'cli:probectl explorer query',
      'cli:probectl explorer compare',
      'file:web/src/routes/NativeFlowPage.tsx',
      'openapi:/v1/explorer/flow-views',
      'openapi:/v1/explorer/flow-filters',
    ],
    liveReceipt: EXPLORER_LIVE_RECEIPT,
  },
  {
    capability: 'Saved flow field changes with before and after evidence',
    featureIds: ['F17'],
    sprint: 'FX-17',
    kind: 'native',
    route: '/explore',
    evidence: [
      'openapi:/v1/explorer/flow-views/{id}/field-comparison',
      'cli:probectl explorer field-compare',
      'file:web/src/routes/FlowFieldComparisonCard.tsx',
    ],
    liveReceipt: {
      status: 'live-green',
      evidence: [
        'ci:.github/workflows/ci.yml:make test-integration',
        'test:web/src/test/native-flow.test.tsx:compares saved field keys with exact evidence',
        'test:internal/control/flow_field_sources_integration_test.go:TestFieldComparisonReadsExactOwnedTopThreeHundred',
        'test:internal/control/flow_field_golden_integration_test.go:TestGoldenFieldReplaysKeepEveryOriginalDimensionInTwoTenantReaders',
        'test:internal/control/flow_field_served_integration_test.go:TestFieldComparisonServedKeepsBothTenantsAndThemes',
        'test:internal/control/flow_field_history_integration_test.go:TestFieldHourlyHistoryReadsBothTenantCohortsFromClickHouse',
        'test:internal/control/flow_field_history_served_integration_test.go:TestFieldHourlyHistoryServedInBothThemes',
      ],
      note: 'The paired tenant ClickHouse reader preserves exact cutoffs, recovers all seven planted field changes and checks 168 or 672 historical hourly rankings. The served browser proof uses controlled records in both themes.',
    },
  },
  {
    capability: 'Passive DDoS assessment for a saved flow query',
    featureIds: ['F17'],
    sprint: 'FX-18',
    kind: 'native',
    route: '/explore',
    evidence: [
      'openapi:/v1/explorer/flow-views/{id}/ddos-assessment',
      'cli:probectl explorer ddos-assess',
      'file:web/src/routes/FlowDDoSAssessmentCard.tsx',
    ],
    liveReceipt: {
      status: 'live-green',
      evidence: [
        'ci:.github/workflows/ci.yml:make test-integration',
        'test:internal/control/flow_ddos_assessment_integration_test.go:TestDDoSAssessmentUsesOnlyOriginalScopedTenantTraffic',
        'test:internal/control/flow_ddos_served_integration_test.go:TestDDoSAssessmentServedKeepsBothTenantsAndThemes',
      ],
      note: 'The paired tenant read validates the protected prefix and saved filters against original ClickHouse inputs. Served Chromium uses controlled source records in both themes.',
    },
  },
  {
    capability: 'Scheduled traffic pressure incidents and original receipts',
    featureIds: ['F8', 'F17'],
    sprint: 'FX-18',
    kind: 'native',
    route: '/alerts',
    evidence: [
      'openapi:/v1/alerts/rules/{id}/ddos-receipt',
      'cli:probectl alert ddos-receipt',
      'file:web/src/routes/AlertQuerySourceDialog.tsx',
      'file:web/src/routes/IncidentDDoSReceipt.tsx',
    ],
    liveReceipt: {
      status: 'live-green',
      evidence: [
        'ci:.github/workflows/ci.yml:make test-integration',
        'test:internal/control/alert_ddos_source_integration_test.go:TestScheduledDDoSUsesAdjacentOwnedWindowsAndSuppressesOneBurst',
        'test:internal/control/alert_ddos_served_integration_test.go:TestScheduledDDoSEditorAndReceiptServedInBothThemes',
        'test:internal/tenantlife/alert_seasonal_flow_subject_integration_test.go:TestScheduledDDoSReceiptSubjectErasureKeepsSiblingAndStructuralReferences',
      ],
      note: 'The real tenant stores verify two adjacent detections, one cited episode and suppression of the sibling burst. The served browser proof uses controlled records in both themes.',
    },
  },
  {
    capability: 'Scheduled field incidents and exact source receipts',
    featureIds: ['F8', 'F17'],
    sprint: 'FX-17',
    kind: 'native',
    route: '/alerts',
    evidence: [
      'openapi:/v1/alerts/rules/{id}/field-receipt',
      'cli:probectl alert field-receipt',
      'file:web/src/routes/AlertQuerySourceDialog.tsx',
      'file:web/src/routes/IncidentFieldReceipt.tsx',
    ],
    liveReceipt: {
      status: 'live-green',
      evidence: [
        'ci:.github/workflows/ci.yml:make test-integration',
        'test:internal/control/alert_field_source_integration_test.go:TestScheduledFieldChangeCommitsOneCitedTenantEpisode',
        'test:internal/flow/scheduled_field_realstack_integration_test.go:TestScheduledFieldEpisodeUsesShippedCollectorAndTenantStore',
        'test:internal/control/flow_field_history_integration_test.go:TestFieldHourlyHistoryReadsBothTenantCohortsFromClickHouse',
        'test:internal/control/alert_field_served_integration_test.go:TestScheduledFieldEditorAndReceiptServedInBothThemes',
        'test:internal/tenantlife/alert_seasonal_flow_subject_integration_test.go:TestScheduledFieldReceiptSubjectErasureKeepsSiblingAndStructuralReferences',
      ],
      note: 'Two enrolled IPFIX collector lanes exercise one exact cited episode and a stable sibling. The browser editor and receipt viewer use controlled original flow records in both themes.',
    },
  },
  {
    capability: 'Current canonical identity for an authorized Explorer address',
    featureIds: ['F17', 'F40'],
    sprint: 'FX-2',
    kind: 'native',
    route: '/explore',
    offNav: true,
    evidence: [
      'file:web/src/routes/EntityCurrentPivot.tsx',
      'file:web/src/routes/NativeFlowPage.tsx',
      'file:web/src/test/entity-current-pivot.test.tsx',
      'file:web/src/test/native-flow.test.tsx',
      'openapi:/v1/entities/resolve',
      'cli:probectl entities resolve',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Curated dashboards + tenant-safe PDF/CSV reporting',
    featureIds: ['F9'],
    sprint: 'S45',
    kind: 'native',
    route: '/dashboards',
    evidence: [
      'openapi:/v1/dashboards',
      'openapi:/v1/dashboards/{id}/manifest',
      'openapi:/v1/dashboard-manifests/import',
      'openapi:/v1/dashboard-report-schedules',
      'openapi:/v1/dashboard-reports',
      'openapi:/v1/dashboard-report-artifacts',
      'cli:probectl dashboard export',
      'cli:probectl dashboard import',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Agent fleet admin',
    featureIds: ['F1'],
    sprint: 'S9',
    kind: 'native',
    route: '/admin',
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Interface role configuration and current explanation preview',
    featureIds: ['F18'],
    sprint: 'FX-4',
    kind: 'native',
    route: '/admin',
    offNav: true,
    evidence: [
      'file:web/src/routes/admin/InterfaceRolesCard.tsx',
      'file:web/src/test/interface-roles-admin.test.tsx',
      'file:docs/features/interface-roles.md',
      'openapi:/v1/entity-contexts/{context_id}/interface-role-policy',
      'openapi:/v1/entity-contexts/{context_id}/interfaces/{id}/role',
      'openapi:/v1/entity-contexts/{context_id}/interfaces/{id}/role-override',
      'cli:probectl interface-roles explain',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Operator routing-context and canonical source assignment',
    featureIds: ['F18', 'F40'],
    sprint: 'FX-2',
    kind: 'native',
    route: '/admin',
    offNav: true,
    evidence: [
      'file:web/src/routes/admin/EntityRegistryCard.tsx',
      'file:web/src/test/entityRegistry.test.tsx',
      'openapi:/v1/entity-contexts',
      'openapi:/v1/entity-source-contexts',
      'cli:probectl entities contexts-create',
      'cli:probectl entities sources-assign',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Incumbent NMS import and documented-export preview',
    featureIds: ['F18', 'F40'],
    sprint: 'FX-2b',
    kind: 'native',
    route: '/admin',
    offNav: true,
    evidence: [
      'file:web/src/routes/admin/NMSImportCard.tsx',
      'file:web/src/test/nms-import.test.tsx',
      'openapi:/v1/nms-imports/export-plans',
      'openapi:/v1/nms-imports/{id}/export-pages',
      'cli:probectl nms-import export-start',
      'cli:probectl nms-import export-page',
    ],
    liveReceipt: NMS_IMPORT_LIVE_RECEIPT,
  },
  {
    capability: 'Topology dependency graph + what-if impact simulation',
    featureIds: ['F40'],
    sprint: 'S43',
    kind: 'native',
    route: '/topology',
    liveReceipt: TOPOLOGY_LIVE_RECEIPT,
  },
  {
    capability: 'Directional traffic and capacity preview for a link or node failure',
    featureIds: ['F40'],
    sprint: 'FX-11',
    kind: 'native',
    route: '/topology',
    offNav: true,
    evidence: [
      'file:web/src/routes/TopologyTrafficWhatIf.tsx',
      'openapi:/v1/topology/whatif',
      'openapi:/v1/topology/whatif/export',
      'cli:probectl topology whatif',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Historical Kubernetes workload, Pod, and Service inventory',
    featureIds: ['F40'],
    sprint: 'FX-44',
    kind: 'native',
    route: '/topology',
    offNav: true,
    evidence: [
      'file:web/src/routes/TopologyPage.tsx',
      'file:web/src/test/topology-tenant-cache.test.tsx',
      'openapi:/v1/topology',
      'cli:probectl topology show',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Current tenant and routing-context entity identity with cited source evidence',
    featureIds: ['F3', 'F6', 'F9', 'F17', 'F18', 'F40'],
    sprint: 'FX-2',
    kind: 'native',
    route: '/topology',
    offNav: true,
    evidence: [
      'file:web/src/routes/EntityCurrentPivot.tsx',
      'file:web/src/routes/admin/EntityRegistryCard.tsx',
      'file:web/src/test/entity-current-pivot.test.tsx',
      'openapi:/v1/entities',
      'openapi:/v1/entities/resolve',
      'openapi:/v1/tests/{id}/path/entities',
      'cli:probectl entities list',
      'cli:probectl entities path-resolve',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Network egress cost summary + budgets (FinOps showback)',
    featureIds: ['F41'],
    sprint: 'S44',
    kind: 'native',
    route: '/cost',
    liveReceipt: COST_MAPS_RECEIPT,
  },
  {
    capability: 'SLOs, error budgets + multi-window burn rates (OpenSLO)',
    featureIds: ['F42'],
    sprint: 'S45',
    kind: 'native',
    route: '/slos',
    liveReceipt: SLO_AUTHORING_RECEIPT,
  },
  {
    capability: 'Segmentation validation + audit evidence (PCI/NIST/zero-trust)',
    featureIds: ['F43'],
    sprint: 'S46',
    kind: 'native',
    route: '/compliance',
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Scheduled CMMC audit evidence (AU.L2-3.3.1 preview)',
    featureIds: ['F43'],
    sprint: 'FX-15c',
    kind: 'native',
    route: '/dashboards',
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Collective internet-outage view (open data + your vantages)',
    featureIds: ['F7', 'F19'],
    sprint: 'S47a',
    kind: 'native',
    route: '/outages',
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability:
      'Published network-service source inspection and captured service dimensions (preview)',
    featureIds: ['F7'],
    sprint: 'FX-8',
    kind: 'native',
    route: '/explore',
    offNav: true,
    evidence: [
      'file:web/src/routes/FlowServiceSources.tsx',
      'file:web/src/test/flow-service-sources.test.tsx',
      'file:internal/control/service_sources_served_integration_test.go',
      'openapi:/v1/opendata/enrichment',
      'cli:probectl opendata enrich',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'RUM convergence: real-user impact joined with synthetic coverage',
    featureIds: ['F20'],
    sprint: 'S47b',
    kind: 'native',
    route: '/endpoints',
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Voice/RTP quality tests: MOS (E-model), jitter, loss',
    featureIds: ['F21'],
    sprint: 'S47c',
    kind: 'native',
    route: '/targets',
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Carbon/energy estimate (ESG view of network traffic)',
    featureIds: ['F48'],
    sprint: 'S48',
    kind: 'native',
    route: '/cost',
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Secret-backend config + credential health',
    featureIds: ['F31'],
    sprint: 'S41',
    kind: 'native',
    route: '/admin',
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Editions / license state (Admin → Editions)',
    featureIds: ['F32'],
    sprint: 'S-T0',
    kind: 'native',
    route: '/admin',
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability:
      'Tenant data lifecycle and isolation visibility: retention, redacted export, residency, and erasure',
    featureIds: ['F34', 'F50', 'F55'],
    sprint: 'S-T5',
    kind: 'native',
    route: '/admin',
    evidence: [
      'file:web/src/routes/admin/LifecycleCards.tsx',
      'file:web/src/test/lifecycle.test.tsx',
      'openapi:/v1/isolation/status',
      'openapi:/v1/lifecycle/retention',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Guarded remediation proposal review and explicit human approval',
    featureIds: ['F44'],
    sprint: 'S52',
    kind: 'native',
    route: '/admin',
    evidence: [
      'file:web/src/routes/admin/AdminCards.tsx',
      'file:web/src/test/remediation.test.tsx',
      'openapi:/v1/remediation/proposals',
      'openapi:/v1/remediation/proposals/{id}/approve',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Per-tenant encryption key chain, managed rotation, and BYOK activation',
    featureIds: ['F56'],
    sprint: 'S-T8',
    kind: 'native',
    route: '/admin',
    evidence: [
      'file:web/src/routes/admin/AdminCards.tsx',
      'file:web/src/test/keys.test.tsx',
      'openapi:/v1/security/keys',
      'openapi:/v1/security/keys/rotate',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Change-intelligence candidates and evidence inspection in incident investigations',
    featureIds: ['F39'],
    sprint: 'S42',
    kind: 'native',
    route: '/incidents',
    evidence: [
      'file:web/src/routes/IncidentRoom.tsx',
      'file:web/src/routes/RoutingChangeMetadata.tsx',
      'file:web/src/routes/ChangeTimelinePage.tsx',
      'file:web/src/routes/ChangeEffects.tsx',
      'file:web/src/test/change-effects.test.tsx',
      'openapi:/v1/changes/{id}/effects',
      'cli:probectl oncall change-effects',
      'file:web/src/test/change-timeline-page.test.tsx',
      'file:web/src/test/routing-change-metadata.test.tsx',
      'file:web/src/test/incidents.test.tsx',
      'openapi:/v1/changes',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Change overlays on bounded path investigations',
    featureIds: ['F39'],
    sprint: 'S42/X3',
    kind: 'native',
    route: '/path',
    evidence: [
      'file:web/src/routes/PathPage.tsx',
      'file:web/src/test/path-viz.test.tsx',
      'openapi:/v1/changes',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Change and BGP evidence queries in the structured telemetry Explorer',
    featureIds: ['F39'],
    sprint: 'S42/X7',
    kind: 'native',
    route: '/explore',
    evidence: [
      'file:web/src/routes/ExplorerPage.tsx',
      'file:web/src/test/explorer.test.tsx',
      'openapi:/v1/explorer/query',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  // The provider/operator console (ee/) is deliberately OFF the tenant nav: a
  // separate privilege domain, hidden when unlicensed (the API 404s).
  {
    capability:
      'Provider console: ranked MSP operations, isolation lifecycle, showback, fairness, governance, and break-glass',
    featureIds: ['F34', 'F51', 'F52', 'F53', 'F54', 'F57'],
    sprint: 'S-T1',
    kind: 'native',
    route: '/provider',
    offNav: true,
    evidence: [
      'file:ee/web/provider/ProviderConsole.tsx',
      'file:web/src/test/provider-console.test.tsx',
      'file:web/src/test/journeys/msp-ops.test.tsx',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },

  {
    capability: 'Broker-coordinated agent-to-agent scheduling and live mesh measurements',
    featureIds: ['F2'],
    sprint: 'S8/W7',
    kind: 'native',
    route: '/topology',
    evidence: [
      'openapi:/v1/a2a/sessions',
      'openapi:/v1/a2a/mesh',
      'cli:probectl a2a create-session',
      'cli:probectl a2a start-mesh',
      'cli:probectl a2a mesh-status',
      'file:web/src/routes/TopologyPage.tsx',
      'file:docs/adr/a2a-broker-coordination.md',
    ],
    liveReceipt: {
      status: 'live-green',
      evidence: [
        'ci:.github/workflows/ci.yml:make test-integration',
        'test:web/src/test/topology.test.tsx:shows the round trip and jitter of each site pair beside its loss',
        'test:internal/canary/agent_mesh_shipped_integration_test.go:TestShippedAgentMeshMeasuresEverySitePair',
        'test:internal/control/a2a_mesh_results_integration_test.go:TestA2AMeshSignedLoopbackResultsAndTenantIsolation',
      ],
      note: 'Shipped agents at three sites of one tenant and two of another measure every directed pair. A site that stops answering reads degraded with its loss in its own tenant incident, and the Topology card shows the pairs in both themes.',
    },
  },

  // --- federated surfaces (by design) ---
  {
    capability: 'Prometheus-compatible metrics query API for optional operator clients',
    featureIds: ['F30'],
    sprint: 'S40',
    kind: 'federated',
    evidence: ['openapi:/v1/grafana/api/v1/query'],
    liveReceipt: FEDERATED_NON_LIVE_RECEIPT,
  },
  {
    capability: 'Prometheus federation + remote-write interop',
    featureIds: ['F30'],
    sprint: 'S40',
    kind: 'federated',
    evidence: ['openapi:/v1/prometheus/federate', 'openapi:/v1/prometheus/write'],
    liveReceipt: FEDERATED_NON_LIVE_RECEIPT,
  },
  {
    capability: 'What a link to a provider costs, from its polled busy rate',
    featureIds: ['F41'],
    sprint: 'S44',
    kind: 'native',
    route: '/cost',
    evidence: [
      'openapi:/v1/cost/links',
      'openapi:/v1/cost/links/{id}',
      'cli:probectl cost links',
      'file:web/src/routes/CostLinksCard.tsx',
    ],
    liveReceipt: {
      status: 'live-green',
      evidence: [
        'ci:.github/workflows/ci.yml:make test-integration',
        'test:internal/control/cost_links_integration_test.go:TestALinksCostComesFromItsOwnTenantsPolledRate',
      ],
      note: 'Two tenants on real Postgres poll a router at the same private address; each prices its own link, sees its own rate, and the audit stream repeats no price.',
    },
  },
  {
    capability: "Test results to the tenant's own OpenTelemetry receiver",
    featureIds: ['F12'],
    sprint: 'S22',
    kind: 'native',
    route: '/admin',
    evidence: [
      'openapi:/v1/otlp-export',
      'openapi:/v1/otlp-export/test',
      'cli:probectl otlp export',
      'file:web/src/routes/admin/OTelExportCard.tsx',
    ],
    liveReceipt: {
      status: 'live-green',
      evidence: [
        'ci:.github/workflows/ci.yml:make test-integration',
        'test:internal/control/otlp_export_integration_test.go:TestTestResultsGoToEachTenantsOwnOpenTelemetryReceiver',
      ],
      note: "Two tenants on real Postgres: each receiver gets its own tenant's results once and under the names people gave, one that was away gets what it missed, and a stored key never comes back.",
    },
  },
  {
    capability: 'OTLP ingest/export (OpenTelemetry interop)',
    featureIds: ['F12'],
    sprint: 'S22',
    kind: 'federated',
    evidence: ['file:docs/otlp.md'],
    liveReceipt: FEDERATED_NON_LIVE_RECEIPT,
  },
  {
    capability: 'CMDB CI correlation (incidents/agents → ServiceNow)',
    featureIds: ['F30'],
    sprint: 'S40',
    kind: 'federated',
    evidence: ['openapi:/v1/cmdb/lookup', 'openapi:/v1/incidents/{id}/cis'],
    liveReceipt: FEDERATED_NON_LIVE_RECEIPT,
  },
  {
    capability: 'Tenant fleet health and safe-action review',
    featureIds: ['F28'],
    sprint: 'X12',
    kind: 'native',
    route: '/admin',
    evidence: [
      'openapi:/v1/agents',
      'file:web/src/routes/admin/AdminPage.tsx',
      'file:web/src/test/journeys/fleet-health.test.tsx',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Staged fleet rollout controls',
    featureIds: ['F28'],
    sprint: 'E7',
    kind: 'native',
    route: '/admin',
    evidence: [
      'file:web/src/routes/admin/RolloutCard.tsx',
      'file:web/src/test/rollout-console.test.tsx',
      'file:docs/ops/fleet-rollout.md',
      'file:internal/cli/surfaces.go',
      'openapi:/v1/rollouts',
      'openapi:/v1/rollouts/{id}/verify',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'BGP/routing monitoring events and analyzer output',
    featureIds: ['PLANE_BGP_ROUTING', 'F6'],
    sprint: 'S13',
    kind: 'native',
    route: '/planes/bgp',
    evidence: [
      'openapi:/v1/bgp/events',
      'cli:probectl bgp events',
      'openapi:/v1/bgp/routers',
      'cli:probectl bgp routers',
      'openapi:/v1/bgp/routes',
      'cli:probectl bgp routes',
      'file:web/src/routes/OwnRouters.tsx',
      'file:docs/bgp-own-routers.md',
      'cli:probectl bgp setup',
      'file:docs/bgp.md',
      'openapi:/v1/bgp/visibility/{id}/paths',
      'cli:probectl bgp path-history',
      'file:web/src/routes/BGPASPathHistory.tsx',
      'file:docs/bgp-as-path-history.md',
      'openapi:/v1/bgp/sessions/{router_id}',
      'cli:probectl bgp session-history',
      'file:web/src/routes/BMPSessionHistory.tsx',
      'file:docs/bgp-session-history.md',
      'openapi:/v1/bgp/visibility/{id}/rpki-posture',
      'cli:probectl bgp rpki-posture',
      'file:web/src/routes/BGPRPKIPosture.tsx',
      'openapi:/v1/bgp/visibility',
      'file:web/src/routes/RouteLookupCard.tsx',
      'file:web/src/routes/WatchedPrefixes.tsx',
      'openapi:/v1/flows/peering-candidates',
      'file:web/src/routes/PeersCard.tsx',
      'openapi:/v1/public-data',
      'cli:probectl public-data list',
      'file:web/src/routes/PublicData.tsx',
    ],
    liveReceipt: CROSS_PLANE_INCIDENT_RECEIPT,
  },
  {
    capability: 'Flow analytics APIs and ClickHouse-backed views',
    featureIds: ['PLANE_FLOW_ANALYTICS', 'F17'],
    sprint: 'S32',
    kind: 'native',
    route: '/planes/flow',
    evidence: [
      'openapi:/v1/flows/top',
      'openapi:/v1/flows/capacity',
      'openapi:/v1/flows/anomalies',
      'openapi:/v1/flows/ingest-quality',
      'cli:probectl flow quality',
      'file:web/src/components/FlowIngestQualityCard.tsx',
      'file:docs/flow.md',
      'file:docs/features/telemetry-planes.md',
    ],
    liveReceipt: FULL_STACK_TOPOLOGY_RECEIPT,
  },
  {
    capability:
      'Device telemetry, hardware inventory, physical adjacency, topology attribution, and cross-source identity conflict review',
    featureIds: ['PLANE_DEVICE_TELEMETRY', 'F18'],
    sprint: 'S33',
    kind: 'native',
    route: '/planes/device',
    evidence: [
      'openapi:/v1/devices',
      'openapi:/v1/device/metrics',
      'openapi:/v1/device/neighbors',
      'openapi:/v1/device/collection-outcomes',
      'openapi:/v1/device/identity-conflicts',
      'openapi:/v1/device/syslog',
      'openapi:/v1/device/syslog/patterns',
      'openapi:/v1/device/traps',
      'openapi:/v1/device/configs',
      'openapi:/v1/device/physical-inventory',
      'cli:probectl device list',
      'cli:probectl device metrics',
      'cli:probectl device neighbors',
      'cli:probectl device outcomes',
      'cli:probectl device conflicts',
      'cli:probectl device traps',
      'cli:probectl device physical-inventory',
      'file:web/src/routes/DevicePhysicalInventoryCard.tsx',
      'file:docs/features/telemetry-planes.md',
      'file:docs/device-telemetry.md',
    ],
    liveReceipt: DEVICE_LIVE_RECEIPT,
  },
  {
    capability: 'eBPF host/L7 visibility and service map',
    featureIds: ['PLANE_EBPF_HOST_L7', 'F11'],
    sprint: 'S31',
    kind: 'native',
    route: '/planes/ebpf',
    evidence: [
      'openapi:/v1/ebpf/service-map',
      'cli:probectl ebpf service-map',
      'file:docs/features/telemetry-planes.md',
    ],
    liveReceipt: EBPF_LIVE_RECEIPT,
  },
  {
    capability: 'REST/gRPC API and CLI command surface',
    featureIds: ['F10'],
    sprint: 'DESIGN-002',
    kind: 'native',
    route: '/docs/api',
    evidence: ['openapi:/openapi.json', 'file:cmd/probectl', 'file:proto'],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'MCP server tools and transport',
    featureIds: ['F14'],
    sprint: 'S25',
    kind: 'federated',
    evidence: ['file:docs/mcp.md', 'file:internal/ai/mcp'],
    liveReceipt: FEDERATED_NON_LIVE_RECEIPT,
  },
  {
    capability: 'Identity, SCIM, ABAC, and delegated administration',
    featureIds: ['F22', 'F25'],
    sprint: 'S-T2',
    kind: 'native',
    route: '/admin',
    evidence: [
      'file:docs/auth/self-hosted-idp.md',
      'file:docs/scim-abac.md',
      'openapi:/v1/abac/policies',
      'openapi:/v1/directory/scim-tokens',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Audit log and tamper-evident verification',
    featureIds: ['F23'],
    sprint: 'DESIGN-003',
    kind: 'native',
    route: '/audit',
    evidence: ['openapi:/v1/audit', 'openapi:/v1/audit/verify'],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Tenant / org / team / project hierarchy',
    featureIds: ['F24'],
    sprint: 'S-T3',
    kind: 'federated',
    evidence: ['openapi:/v1/hierarchy', 'file:internal/cli/surfaces.go'],
    liveReceipt: FEDERATED_NON_LIVE_RECEIPT,
  },
  {
    // DPR-254: the API and CLI had always served the hierarchy and there was no
    // screen, so a tenant administrator could only see and change the structure
    // their roles and ABAC rules are written against from a terminal.
    capability: 'Tenant hierarchy administration',
    featureIds: ['F24'],
    sprint: 'DPR-254',
    kind: 'native',
    route: '/admin',
    evidence: [
      'openapi:/v1/hierarchy',
      'openapi:/v1/hierarchy/orgs',
      'file:web/src/routes/admin/HierarchyCard.tsx',
      'file:web/src/routes/admin/hierarchyTree.ts',
      'file:web/src/test/hierarchy-card.test.tsx',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'SIEM export and tenant-routed forwarding',
    featureIds: ['F26'],
    sprint: 'S38',
    kind: 'federated',
    evidence: [
      'openapi:/v1/siem/status',
      'cli:probectl siem status',
      'file:docs/siem.md',
      'file:internal/siem',
    ],
    liveReceipt: FEDERATED_NON_LIVE_RECEIPT,
  },
  {
    // DPR-254: posture only, and deliberately secret-free — the API returns
    // booleans for "endpoint configured" and "token configured" plus
    // scheme-free host:port, never the path, query or ingest token.
    capability: 'SIEM delivery posture',
    featureIds: ['F26'],
    sprint: 'DPR-254',
    kind: 'native',
    route: '/admin',
    evidence: [
      'openapi:/v1/siem/status',
      'cli:probectl siem status',
      'file:web/src/routes/admin/SIEMPostureCard.tsx',
      'file:web/src/test/siem-posture-card.test.tsx',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'IaC and GitOps deployment surfaces',
    featureIds: ['F29'],
    sprint: 'S39',
    kind: 'federated',
    evidence: ['file:deploy/terraform/README.md', 'file:deploy/gitops/README.md'],
    liveReceipt: FEDERATED_NON_LIVE_RECEIPT,
  },
  {
    capability: 'Multi-region / HA runbooks and reference deployment',
    featureIds: ['F33'],
    sprint: 'S50',
    kind: 'federated',
    evidence: ['file:docs/ha.md', 'file:cmd/probectl-control/ha_reference_coherence_test.go'],
    liveReceipt: FEDERATED_NON_LIVE_RECEIPT,
  },
  {
    capability: 'Supportability: native self-observability, diagnostics, bundles, health evidence',
    featureIds: ['F35'],
    sprint: 'S51',
    kind: 'native',
    route: '/admin',
    evidence: [
      'file:docs/supportability.md',
      'file:web/src/routes/admin/LifecycleCards.tsx',
      'openapi:/v1/diagnostics',
      'openapi:/v1/diagnostics/bundle',
    ],
    liveReceipt: STATIC_NATIVE_RECEIPT,
  },
  {
    capability: 'Network chaos experiments and dependency matrix',
    featureIds: ['F47'],
    sprint: 'S53',
    kind: 'none-by-design',
    noneReason:
      'Library/test-harness only: internal/chaos and cmd/probectl-chaos-dependency-drill can exercise local faults, but no REST, UI, MCP, probectl operator CLI, or agent-control surface serves chaos until a human-gated and audited operator workflow exists.',
    liveReceipt: NONE_BY_DESIGN_RECEIPT,
  },

  // --- declared none-by-design surfaces (deliberate product exclusions) ---

  {
    capability: 'Plugin/detection marketplace',
    featureIds: ['F49'],
    sprint: 'Phase 4 future bet',
    kind: 'none-by-design',
    noneReason:
      'PRD v1.0 marks F49 as outside the GA completeness denominator and a deliberate Phase-4 future bet; the detection-as-code substrate exists, but no current GA surface is promised.',
    liveReceipt: NONE_BY_DESIGN_RECEIPT,
  },
]

/** RegistryViolation is one coverage/consistency failure (gate output). */
export interface RegistryViolation {
  capability: string
  problem: string
}

/** checkRegistryShape runs the pure (render-free) registry checks: every nav
 *  destination is registered, every routed declaration points at a nav
 *  destination or a child of one, and every declaration is well-formed. The render/a11y checks
 *  live in the gate test (they need the DOM). */
export function checkRegistryShape(
  navRoutes: string[],
  surfaces: SurfaceDecl[],
): RegistryViolation[] {
  const violations: RegistryViolation[] = []
  const routed = new Map<string, SurfaceDecl[]>()
  for (const s of surfaces) {
    if (s.kind !== 'dev-showcase' && (!s.featureIds || s.featureIds.length === 0)) {
      violations.push({
        capability: s.capability,
        problem: 'surface declares no PRD featureIds',
      })
    }
    if (s.kind === 'none-by-design') {
      if (!s.noneReason || s.noneReason.trim() === '') {
        violations.push({
          capability: s.capability,
          problem: 'none-by-design surface declares no reason',
        })
      }
      if (s.route) {
        violations.push({
          capability: s.capability,
          problem: 'none-by-design surface must not declare a route',
        })
      }
      if (s.evidence && s.evidence.length > 0) {
        violations.push({
          capability: s.capability,
          problem: 'none-by-design surface must not declare federated evidence',
        })
      }
      continue
    }
    if (s.kind === 'federated') {
      if (!s.evidence || s.evidence.length === 0) {
        violations.push({
          capability: s.capability,
          problem: 'federated surface declares no evidence',
        })
      }
      continue
    }
    if (!s.route) {
      violations.push({ capability: s.capability, problem: `${s.kind} surface declares no route` })
      continue
    }
    routed.set(s.route, [...(routed.get(s.route) ?? []), s])
  }
  for (const nav of navRoutes) {
    if (!routed.has(nav) && ![...routed.keys()].some((route) => isChildRoute(nav, route))) {
      violations.push({
        capability: `nav:${nav}`,
        problem: 'nav destination has no registered surface (register it native)',
      })
    }
  }
  for (const [route, decls] of routed) {
    if (
      !navRoutes.some((nav) => route === nav || isChildRoute(nav, route)) &&
      !decls.every((d) => d.offNav)
    ) {
      violations.push({
        capability: decls[0].capability,
        problem: `route ${route} is not a nav destination`,
      })
    }
    const kinds = new Set(decls.map((d) => d.kind))
    if (kinds.size > 1) {
      violations.push({
        capability: decls[0].capability,
        problem: `route ${route} is declared with conflicting surface kinds`,
      })
    }
  }
  return violations
}

function isChildRoute(parent: string, route: string): boolean {
  return route.startsWith(`${parent}/`)
}
