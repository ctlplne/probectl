// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import {
  lazy,
  Suspense,
  useEffect,
  type ComponentType,
  type LazyExoticComponent,
  type ReactNode,
} from 'react'
import { Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { AppShell } from '../shell/AppShell'
import { NAV } from '../nav/ia'
import { DemoModeProvider } from '../demo/DemoMode'
import { AuthProvider } from '../auth/AuthProvider'
import { TenantLoginHint } from '../auth/TenantLoginHint'
import { useAuth } from '../auth/useAuth'
import { ProductIdentity } from '../brand/ProductIdentity'
import { TimeProvider } from '../time/TimeProvider'
import { useI18n } from '../i18n/useI18n'
import { resolveLocale } from '../i18n/core'
import { LoadingState } from '../components'
import { NotFoundPage, PlaceholderPage } from './RoutePage'

/** AuthPreferenceBridge syncs the signed-in tenant/user's preferred locale into
 *  the i18n context. It needs the tenant session, so it lives inside the tenant
 *  AuthProvider (WEB-10 moved it here from App.tsx, which no longer mounts auth). */
function AuthPreferenceBridge({ children }: { children: ReactNode }) {
  const { tenant, user } = useAuth()
  const { locale, setLocale } = useI18n()
  const preferredLocale = user.locale ?? tenant.locale

  useEffect(() => {
    if (!preferredLocale) return
    const next = resolveLocale(preferredLocale)
    if (next !== locale) setLocale(next)
  }, [locale, preferredLocale, setLocale])

  return <>{children}</>
}

/** TenantApp is the layout for every tenant surface: it mounts the tenant
 *  authentication gate (AuthProvider), the locale bridge, time and demo-mode
 *  context, then the AppShell. The provider console is a SIBLING route outside
 *  this element, so it never passes through the tenant auth gate (WEB-10). */
function TenantApp({ children = <AppShell /> }: { children?: ReactNode }) {
  return (
    <AuthProvider>
      <TenantLoginHint />
      <AuthPreferenceBridge>
        <TimeProvider>
          <DemoModeProvider>{children}</DemoModeProvider>
        </TimeProvider>
      </AuthPreferenceBridge>
    </AuthProvider>
  )
}

const ProviderConsole = lazy(() =>
  import('@ee/provider/ProviderConsole').then((module) => ({ default: module.ProviderConsole })),
)
const FullBoard = lazy(() =>
  import('../screen/FullBoard').then((module) => ({ default: module.FullBoard })),
)
const ScreenApp = lazy(() =>
  import('../screen/ScreenApp').then((module) => ({ default: module.ScreenApp })),
)
const TargetsPage = lazy(() =>
  import('./pages').then((module) => ({ default: module.TargetsPage })),
)
const PathPage = lazy(() => import('./PathPage').then((module) => ({ default: module.PathPage })))
const PlanesPage = lazy(() =>
  import('./PlanesPage').then((module) => ({ default: module.PlanesPage })),
)
const TopologyPage = lazy(() =>
  import('./TopologyPage').then((module) => ({ default: module.TopologyPage })),
)
const CostPage = lazy(() => import('./CostPage').then((module) => ({ default: module.CostPage })))
const CapacityAgreementsPage = lazy(() =>
  import('./CapacityAgreementsPage').then((module) => ({ default: module.CapacityAgreementsPage })),
)
const SLOsPage = lazy(() => import('./SLOsPage').then((module) => ({ default: module.SLOsPage })))
const CompliancePage = lazy(() =>
  import('./CompliancePage').then((module) => ({ default: module.CompliancePage })),
)
const OutagesPage = lazy(() =>
  import('./OutagesPage').then((module) => ({ default: module.OutagesPage })),
)
const IncidentsPage = lazy(() =>
  import('./IncidentsPage').then((module) => ({ default: module.IncidentsPage })),
)
const AlertsPage = lazy(() =>
  import('./AlertsPage').then((module) => ({ default: module.AlertsPage })),
)
const SecurityPage = lazy(() =>
  import('./SecurityPage').then((module) => ({ default: module.SecurityPage })),
)
const EndpointsPage = lazy(() =>
  import('./EndpointsPage').then((module) => ({ default: module.EndpointsPage })),
)
const AskPage = lazy(() => import('./AskPage').then((module) => ({ default: module.AskPage })))
const ExplorerPage = lazy(() =>
  import('./ExplorerPage').then((module) => ({ default: module.ExplorerPage })),
)
const DashboardsPage = lazy(() =>
  import('./DashboardsPage').then((module) => ({ default: module.DashboardsPage })),
)
const CustomDashboardView = lazy(() =>
  import('./customDashboards/CustomDashboardView').then((module) => ({
    default: module.CustomDashboardView,
  })),
)
const CustomDashboardBuilder = lazy(() =>
  import('./customDashboards/CustomDashboardBuilder').then((module) => ({
    default: module.CustomDashboardBuilder,
  })),
)
const OnboardingPage = lazy(() =>
  import('./OnboardingPage').then((module) => ({ default: module.OnboardingPage })),
)
const ApiDocsPage = lazy(() =>
  import('./ApiDocsPage').then((module) => ({ default: module.ApiDocsPage })),
)
const AuditPage = lazy(() =>
  import('./AuditPage').then((module) => ({ default: module.AuditPage })),
)
const Gallery = lazy(() => import('./Gallery').then((module) => ({ default: module.Gallery })))
const AdminPage = lazy(() =>
  import('./admin/AdminPage').then((module) => ({ default: module.AdminPage })),
)

/**
 * The provider console lives outside web/, so it cannot resolve react-router.
 * DPR-155: it still has to know whether the URL asks for the demo workspace —
 * it is outside DemoModeProvider by design, and without this it answered
 * `?demo=1` with live provider data. The route reads the query string and hands
 * it over; the console decides what to do with it.
 */
function ProviderRoute() {
  const { search } = useLocation()
  return (
    <Suspense
      fallback={
        <main className="grid gap-3 p-4">
          <ProductIdentity platform />
          <LoadingState label="Loading page…" />
        </main>
      }
    >
      <ProviderConsole search={search} />
    </Suspense>
  )
}

function deferred(Page: LazyExoticComponent<ComponentType>) {
  return (
    <Suspense fallback={<LoadingState label="Loading page…" />}>
      <Page />
    </Suspense>
  )
}

/** The route tree (kept separate from the router so tests can supply their own). */
export function AppRoutes() {
  return (
    <Routes>
      {/* The provider/operator console (S-T1, ee/) — OUTSIDE the tenant
          AppShell: a visually-separate surface for a separate privilege
          domain. Not in the tenant nav; the API behind it is hidden
          (404) unless the deployment holds a provider license. */}
      <Route path="/provider/*" element={<ProviderRoute />} />
      {/* A screen in a hallway signs in with a code and not with the company, so it is outside the gate
          for people as well. */}
      <Route path="/screen" element={deferred(ScreenApp)} />
      {/* The same for somebody who is signed in: the board without the shell around it. */}
      <Route
        path="/dashboards/custom/:id/full"
        element={<TenantApp>{deferred(FullBoard)}</TenantApp>}
      />
      <Route element={<TenantApp />}>
        <Route index element={<Navigate to="/onboarding" replace />} />
        <Route path="/onboarding" element={deferred(OnboardingPage)} />
        <Route path="/targets" element={deferred(TargetsPage)} />
        <Route path="/path" element={deferred(PathPage)} />
        <Route path="/planes" element={deferred(PlanesPage)} />
        <Route path="/planes/:plane" element={deferred(PlanesPage)} />
        <Route path="/incidents" element={deferred(IncidentsPage)} />
        <Route path="/alerts" element={deferred(AlertsPage)} />
        <Route path="/security" element={deferred(SecurityPage)} />
        <Route path="/endpoints" element={deferred(EndpointsPage)} />
        <Route path="/ask" element={deferred(AskPage)} />
        <Route path="/explore" element={deferred(ExplorerPage)} />
        <Route path="/dashboards" element={deferred(DashboardsPage)} />
        <Route path="/dashboards/custom/new" element={deferred(CustomDashboardBuilder)} />
        <Route path="/dashboards/custom/:id" element={deferred(CustomDashboardView)} />
        <Route path="/dashboards/custom/:id/edit" element={deferred(CustomDashboardBuilder)} />
        <Route path="/topology" element={deferred(TopologyPage)} />
        <Route path="/cost" element={deferred(CostPage)} />
        <Route path="/capacity" element={deferred(CapacityAgreementsPage)} />
        <Route path="/slos" element={deferred(SLOsPage)} />
        <Route path="/compliance" element={deferred(CompliancePage)} />
        <Route path="/outages" element={deferred(OutagesPage)} />
        <Route path="/admin" element={deferred(AdminPage)} />
        <Route path="/docs/api" element={deferred(ApiDocsPage)} />
        <Route path="/audit" element={deferred(AuditPage)} />
        {NAV.filter(
          (n) =>
            ![
              '/targets',
              '/onboarding',
              '/path',
              '/planes',
              '/incidents',
              '/alerts',
              '/security',
              '/endpoints',
              '/ask',
              '/explore',
              '/dashboards',
              '/topology',
              '/cost',
              '/capacity',
              '/slos',
              '/compliance',
              '/outages',
              '/admin',
              '/docs/api',
              '/audit',
            ].includes(n.to),
        ).map((n) => (
          <Route key={n.to} path={n.to} element={<PlaceholderPage to={n.to} />} />
        ))}
        <Route path="/gallery" element={deferred(Gallery)} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  )
}
