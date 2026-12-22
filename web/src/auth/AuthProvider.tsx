// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { createContext, useCallback, useEffect, useMemo, useState, type ReactNode } from 'react'
import { apiFetch, isApiStatus, publicFetch, redirectToLogin } from '../api/client'
import { Button, ErrorState, LoadingState } from '../components'
import { useI18n } from '../i18n/useI18n'
import { ProductIdentity } from '../brand/ProductIdentity'
import { useBrandState } from '../brand/BrandProvider'
import styles from './AuthProvider.module.css'

/**
 * AuthProvider resolves the REAL signed-in identity from the session (SEC-001):
 * it fetches `/v1/me` — the server resolves the tenant from the session cookie,
 * never the browser — and exposes it through {@link useAuth}. `signOut` hits the
 * real logout endpoint. There is NO demo/stub identity: an unauthenticated
 * caller is sent to the SSO login, and the backend enforces every `/v1` call
 * regardless of what the UI shows.
 */
export interface Tenant {
  id: string
  name: string
  slug: string
  time_zone?: string | null
  locale?: string | null
}

export interface User {
  id: string
  name: string
  email: string
  time_zone?: string | null
  locale?: string | null
}

export interface AuthContextValue {
  user: User
  tenant: Tenant
  tenants: Tenant[]
  permissions: string[]
  hasScopedGrants?: boolean
  rmmInventorySync?: boolean
  /** The licensed surfaces the server serves; undefined when it did not say. */
  licensedSurfaces?: string[]
  switchTenant: (id: string) => void
  signOut: () => void
}

// eslint-disable-next-line react-refresh/only-export-components
export const AuthContext = createContext<AuthContextValue | null>(null)

/** The `/v1/me` response (the server's authenticated view of the caller). */
interface Me {
  tenant_id: string
  tenant_name?: string
  tenant_slug?: string
  user_id: string
  email: string
  display_name: string
  permissions?: string[]
  has_scoped_grants?: boolean
  rmm_inventory_sync?: boolean
  licensed_surfaces?: string[]
  tenant_time_zone?: string | null
  tenant_locale?: string | null
  time_zone?: string | null
  locale?: string | null
}

const LOGOUT_PATH = '/auth/logout'

// UX-005/UX-006: the SSO redirect is the shared client.redirectToLogin so the
// global query onError and this bootstrap take the SAME path.
const toLogin = redirectToLogin

export function AuthProvider({ children }: { children: ReactNode }) {
  const { t } = useI18n()
  const { customerDomain: customerSignIn, loaded: brandLoaded, bindTenant } = useBrandState()
  const [me, setMe] = useState<Me | null>(null)
  const [status, setStatus] = useState<
    'loading' | 'ready' | 'unauthenticated' | 'unavailable' | 'signing-out'
  >('loading')
  const [identityAttempt, setIdentityAttempt] = useState(0)

  useEffect(() => {
    let alive = true
    setMe(null)
    setStatus('loading')
    apiFetch<Me>('/me')
      .then((m) => {
        if (alive) {
          bindTenant?.(m.tenant_id)
          setMe(m)
          setStatus('ready')
        }
      })
      .catch(async (err: unknown) => {
        if (!alive) return
        // A network or 5xx failure cannot prove the caller is unauthenticated.
        // Some session stores also fail closed as 401 when their dependency is
        // unavailable, so corroborate a 401 with the public local readiness
        // endpoint before starting SSO. This never grants access: either branch
        // keeps the protected tree unmounted.
        if (!isApiStatus(err, 401)) {
          setStatus('unavailable')
          return
        }
        try {
          const readiness = await publicFetch('/readyz', {
            headers: { Accept: 'application/json' },
          })
          if (alive) setStatus(readiness.ok ? 'unauthenticated' : 'unavailable')
        } catch {
          if (alive) setStatus('unavailable')
        }
      })
    return () => {
      alive = false
      bindTenant?.(null)
    }
  }, [bindTenant, identityAttempt])

  useEffect(() => {
    function onPageShow(event: PageTransitionEvent) {
      // A full-page SSO navigation can leave an authenticated React tree in
      // the browser's back/forward cache. Never trust that in-memory identity
      // after a history restore: reload so /v1/me re-establishes the real
      // server session boundary before any protected route paints again.
      if (event.persisted) window.location.reload()
    }
    window.addEventListener('pageshow', onPageShow)
    return () => window.removeEventListener('pageshow', onPageShow)
  }, [])

  const signOut = useCallback(() => {
    // POST the real logout (revokes the session + clears the cookie), then send
    // the browser to the SSO login regardless of the result. Clear the client
    // identity FIRST so the page captured for browser Back contains only the
    // redirecting status, never the protected shell or tenant data. Replace the
    // current history entry for the same reason. /auth/logout is outside the
    // /v1 API base, so it remains a direct same-origin fetch.
    setMe(null)
    bindTenant?.(null)
    setStatus('signing-out')
    void publicFetch(LOGOUT_PATH, { method: 'POST' }).finally(() => {
      if (customerSignIn) setStatus('unauthenticated')
      else toLogin({ replace: true })
    })
  }, [bindTenant, customerSignIn])

  const value = useMemo<AuthContextValue | null>(() => {
    if (!me) return null
    // A tenant user belongs to exactly ONE tenant; the server resolves it from
    // the session. Cross-tenant switching is a provider-plane operator feature,
    // not exposed in the tenant UI — so the list holds the single tenant and
    // switchTenant is a no-op (the always-visible indicator stays correct).
    const tenant: Tenant = {
      id: me.tenant_id,
      name: me.tenant_name || me.tenant_id,
      slug: me.tenant_slug || me.tenant_id,
      time_zone: me.tenant_time_zone,
      locale: me.tenant_locale,
    }
    const user: User = {
      id: me.user_id,
      name: me.display_name || me.email,
      email: me.email,
      time_zone: me.time_zone,
      locale: me.locale,
    }
    return {
      user,
      tenant,
      tenants: [tenant],
      permissions: me.permissions ?? [],
      hasScopedGrants: me.has_scoped_grants === true,
      rmmInventorySync: me.rmm_inventory_sync === true,
      licensedSurfaces: me.licensed_surfaces,
      switchTenant: () => {},
      signOut,
    }
  }, [me, signOut])

  // The SSO redirect is a navigation side effect — it belongs in an effect,
  // not the render body (renders may run more than once; the redirect must not).
  useEffect(() => {
    if (status === 'unauthenticated' && brandLoaded && !customerSignIn) toLogin()
  }, [status, brandLoaded, customerSignIn])

  if (status === 'loading') {
    return <AuthBoot messageKey="auth.boot.signingIn" />
  }
  if (status === 'unavailable') {
    return (
      <AuthUnavailable
        onRetry={() => setIdentityAttempt((attempt) => attempt + 1)}
        onSignIn={() => toLogin({ replace: true, useHostTenant: customerSignIn })}
      />
    )
  }
  if (status === 'unauthenticated' && customerSignIn) {
    return (
      <main className={styles.boot}>
        <ProductIdentity />
        <Button variant="primary" onClick={() => toLogin({ useHostTenant: true })}>
          {t('auth.signIn')}
        </Button>
      </main>
    )
  }
  if (status === 'unauthenticated' || status === 'signing-out' || !value) {
    return <AuthBoot messageKey="auth.boot.redirecting" />
  }
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

function AuthUnavailable({ onRetry, onSignIn }: { onRetry: () => void; onSignIn: () => void }) {
  const { t } = useI18n()
  return (
    <div className={styles.boot}>
      <ProductIdentity />
      <ErrorState
        headingLevel={2}
        title={t('auth.unavailable.title')}
        description={t('auth.unavailable.description')}
        action={
          <div className={styles.actions}>
            <Button variant="primary" onClick={onRetry}>
              {t('auth.unavailable.retry')}
            </Button>
            <Button onClick={onSignIn}>{t('auth.unavailable.signIn')}</Button>
          </div>
        }
      />
    </div>
  )
}

/** The only thing on screen between the SSO redirect and the first
 * authenticated paint — a visible, announced status instead of a blank page. */
function AuthBoot({ messageKey }: { messageKey: 'auth.boot.signingIn' | 'auth.boot.redirecting' }) {
  const { t } = useI18n()
  return (
    <div className={styles.boot} role="status" aria-live="polite" aria-busy="true">
      <ProductIdentity />
      <LoadingState label={t(messageKey)} />
    </div>
  )
}
