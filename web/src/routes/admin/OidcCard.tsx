// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent } from 'react'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ErrorState,
  Field,
  LoadingState,
} from '../../components'
import { useTenantIdPSettings, useUpdateTenantIdPSettings } from '../../api/identity'
import { useAuth } from '../../auth/useAuth'
import { useI18n } from '../../i18n/useI18n'

/** Signing people in through the tenant's own OpenID Connect provider. */
export function OidcCard() {
  const { t } = useI18n()
  const { permissions } = useAuth()
  const canWrite = permissions.includes('directory.write')
  const idpSettings = useTenantIdPSettings()
  const updateIdP = useUpdateTenantIdPSettings()
  const [idpIssuer, setIdpIssuer] = useState('')
  const [idpClientID, setIdpClientID] = useState('')
  const [idpClientSecret, setIdpClientSecret] = useState('')
  const [idpRedirectURL, setIdpRedirectURL] = useState('')
  const [idpScopes, setIdpScopes] = useState('openid, email, profile')
  const [idpEnabled, setIdpEnabled] = useState(true)
  const [idpError, setIdpError] = useState('')
  const [idpSaved, setIdpSaved] = useState(false)
  // Fill the form while rendering, not in an effect: an effect leaves a moment in
  // which the form shows empty fields, and what is typed then mixes with what
  // arrives.
  const [idpFilledFrom, setIdpFilledFrom] = useState<typeof idpSettings.data>()
  if (idpSettings.data && idpSettings.data !== idpFilledFrom) {
    const settings = idpSettings.data
    // The server's own provider is not this tenant's: filled in here, it looks half set up.
    const mine = settings.source === 'tenant'
    setIdpFilledFrom(settings)
    setIdpIssuer((mine && settings.issuer) || '')
    setIdpClientID((mine && settings.client_id) || '')
    setIdpRedirectURL(settings.redirect_url ?? '')
    setIdpScopes((settings.scopes ?? ['openid', 'email', 'profile']).join(', '))
    setIdpEnabled(settings.enabled ?? true)
  }

  const submitIdP = async (e: FormEvent) => {
    e.preventDefault()
    if (!canWrite) return
    setIdpError('')
    setIdpSaved(false)
    try {
      await updateIdP.mutateAsync({
        issuer: idpIssuer,
        client_id: idpClientID,
        ...(idpClientSecret ? { client_secret: idpClientSecret } : {}),
        redirect_url: idpRedirectURL,
        scopes: idpScopes
          .split(',')
          .map((scope) => scope.trim())
          .filter(Boolean),
        enabled: idpEnabled,
        flags: idpSettings.data?.flags ?? {},
      })
      setIdpClientSecret('')
      setIdpSaved(true)
    } catch (err) {
      setIdpError((err as Error).message)
    }
  }

  const mine = idpSettings.data?.source === 'tenant'
  const own = mine && idpSettings.data?.enabled
  return (
    <Card>
      <CardHeader
        title={t('oidc.title')}
        description={t('oidc.description')}
        actions={
          idpSettings.data ? (
            <Badge tone={own ? 'success' : 'neutral'}>{t(own ? 'oidc.own' : 'oidc.shared')}</Badge>
          ) : undefined
        }
      />
      <CardBody>
        {idpSettings.isPending ? (
          <LoadingState label="Loading tenant OIDC settings…" />
        ) : idpSettings.isError ? (
          <ErrorState description="Could not load tenant OIDC settings." />
        ) : (
          <form
            className="grid gap-4 sm:grid-cols-2"
            onSubmit={(e) => {
              void submitIdP(e)
            }}
          >
            <Field
              label="OIDC issuer"
              type="url"
              required
              value={idpIssuer}
              onChange={(e) => setIdpIssuer(e.target.value)}
              placeholder="https://idp.example/realms/network"
              hint={
                !mine && idpSettings.data?.issuer
                  ? t('oidc.now', { issuer: idpSettings.data.issuer })
                  : undefined
              }
            />
            <Field
              label="OIDC client ID"
              required
              value={idpClientID}
              onChange={(e) => setIdpClientID(e.target.value)}
              placeholder="probectl"
            />
            <Field
              label="OIDC client secret"
              type="password"
              autoComplete="new-password"
              value={idpClientSecret}
              onChange={(e) => setIdpClientSecret(e.target.value)}
              placeholder={
                mine && idpSettings.data?.client_secret_configured
                  ? 'Leave blank to preserve'
                  : 'Required'
              }
              hint="Write-only: the API envelope-encrypts this value and never returns it."
            />
            <Field
              label="OIDC redirect URL"
              type="url"
              required
              value={idpRedirectURL}
              onChange={(e) => setIdpRedirectURL(e.target.value)}
              placeholder="https://probectl.example/auth/callback"
            />
            <Field
              label="OIDC scopes"
              required
              value={idpScopes}
              onChange={(e) => setIdpScopes(e.target.value)}
              hint="Comma-separated; openid is required."
            />
            <div className="flex flex-col items-start gap-4 sm:col-span-2">
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={idpEnabled}
                  onChange={(e) => setIdpEnabled(e.target.checked)}
                />
                {t('oidc.use')}
              </label>
              <Button type="submit" variant="primary" disabled={!canWrite || updateIdP.isPending}>
                Save OIDC settings
              </Button>
            </div>
          </form>
        )}
        {idpSaved ? <p role="status">Tenant OIDC settings saved.</p> : null}
        {idpError ? <p role="alert">{idpError}</p> : null}
      </CardBody>
    </Card>
  )
}
