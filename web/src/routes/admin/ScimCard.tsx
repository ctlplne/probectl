// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent } from 'react'
import styles from '../pages.module.css'
import {
  Button,
  Card,
  CardBody,
  CardHeader,
  Column,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Field,
  LoadingState,
  Select,
  StatusDot,
  Table,
} from '../../components'
import {
  useCreateScimToken,
  useDirectoryRoles,
  useRevokeScimToken,
  useScimTokens,
  type ScimToken,
} from '../../api/identity'
import { TimeField } from '../../time/TimeField'
import { DateTime } from '../../time/DateTime'
import { useAuth } from '../../auth/useAuth'
import { useI18n } from '../../i18n/useI18n'

type DirectorySurface = {
  name: string
  endpoint: string
  owner: string
}

const directorySurfaces: DirectorySurface[] = [
  {
    name: 'Users',
    endpoint: '/scim/v2/Users',
    owner: 'SCIM IdP push',
  },
  {
    name: 'Groups and roles',
    endpoint: '/scim/v2/Groups',
    owner: 'SCIM group sync',
  },
]

/** Letting the company directory add and remove people by itself (SCIM). */
export function ScimCard() {
  const { t } = useI18n()
  const { permissions } = useAuth()
  const canWrite = permissions.includes('directory.write')
  const roles = useDirectoryRoles()
  const scimTokens = useScimTokens()
  const createToken = useCreateScimToken()
  const revokeToken = useRevokeScimToken()
  const [tokenName, setTokenName] = useState('okta')
  const [tokenExpiry, setTokenExpiry] = useState('')
  const [tokenReach, setTokenReach] = useState<'everyday' | 'most' | 'all'>('everyday')
  const [createdToken, setCreatedToken] = useState('')
  const [tokenError, setTokenError] = useState('')
  // Revoking cannot be undone: it asks first.
  const [revoking, setRevoking] = useState<ScimToken | null>(null)

  const tokenColumns: Column<ScimToken>[] = [
    { key: 'name', header: 'Token', render: (t) => <strong>{t.name}</strong> },
    {
      key: 'status',
      header: 'Status',
      render: (t) =>
        t.revoked_at ? (
          <StatusDot tone="neutral" label="Revoked" />
        ) : t.expires_at && new Date(t.expires_at).getTime() <= Date.now() ? (
          <StatusDot tone="neutral" label="Expired" />
        ) : (
          <StatusDot tone="success" label="Live" />
        ),
    },
    {
      key: 'roles',
      header: 'Manages',
      render: (t) =>
        t.roles
          ? t.roles.map((slug) => roles.data?.find((r) => r.slug === slug)?.name ?? slug).join(', ')
          : 'Every role',
    },
    { key: 'created', header: 'Created', render: (t) => <DateTime value={t.created_at} /> },
    { key: 'expires', header: 'Expires', render: (t) => <DateTime value={t.expires_at} /> },
    { key: 'last', header: 'Last used', render: (t) => <DateTime value={t.last_used_at} /> },
    {
      key: 'action',
      header: 'Action',
      render: (t) =>
        t.revoked_at ? (
          '—'
        ) : (
          <Button type="button" variant="ghost" disabled={!canWrite} onClick={() => setRevoking(t)}>
            Revoke
          </Button>
        ),
    },
  ]

  const surfaceColumns: Column<DirectorySurface>[] = [
    { key: 'name', header: 'Surface', render: (s) => <strong>{s.name}</strong> },
    { key: 'endpoint', header: 'Endpoint', render: (s) => <code>{s.endpoint}</code> },
    { key: 'owner', header: 'Owner', render: (s) => s.owner },
    {
      key: 'status',
      header: 'Status',
      render: () =>
        scimTokens.isPending ? (
          <StatusDot label="Checking SCIM tokens" />
        ) : scimTokens.isError ? (
          <StatusDot tone="warning" label="SCIM token status unavailable" />
        ) : scimTokens.data?.some((token) => !token.revoked_at) ? (
          <StatusDot tone="success" label="SCIM token configured" />
        ) : (
          <StatusDot tone="warning" label="Needs SCIM token" />
        ),
    },
  ]

  const submitToken = async (e: FormEvent) => {
    e.preventDefault()
    if (!canWrite) return
    setTokenError('')
    setCreatedToken('')
    let expiresAt: string | undefined
    if (tokenExpiry) {
      if (Date.parse(tokenExpiry) <= Date.now()) {
        setTokenError('SCIM token expiry must be a future date and time.')
        return
      }
      expiresAt = tokenExpiry
    }
    const manages =
      tokenReach === 'everyday'
        ? ['viewer', 'editor']
        : (roles.data ?? []).map((r) => r.slug).filter((slug) => slug !== 'admin')
    try {
      const out = await createToken.mutateAsync({
        name: tokenName || 'scim',
        ...(expiresAt ? { expires_at: expiresAt } : {}),
        ...(tokenReach === 'all' ? {} : { roles: manages }),
      })
      setCreatedToken(out.token)
      setTokenExpiry('')
    } catch (err) {
      setTokenError((err as Error).message)
    }
  }

  return (
    <Card>
      <CardHeader title={t('scim.title')} description={t('scim.description')} />
      <CardBody className="flex flex-col gap-4">
        <Table
          caption="Identity surfaces"
          columns={surfaceColumns}
          rows={directorySurfaces}
          rowKey={(s) => s.endpoint}
        />
        <form
          className={styles.actions}
          onSubmit={(e) => {
            void submitToken(e)
          }}
        >
          <Field
            label="SCIM token name"
            value={tokenName}
            onChange={(e) => setTokenName(e.target.value)}
            placeholder="okta"
          />
          <TimeField
            label="SCIM token expiry"
            hint="Optional. The identity provider must rotate the token before this date and time."
            value={tokenExpiry}
            onChange={setTokenExpiry}
          />
          <Select
            label="SCIM token manages"
            hint="It can add and remove people in these roles only, and cannot change anyone who holds another role."
            value={tokenReach}
            onChange={(e) => setTokenReach(e.target.value as typeof tokenReach)}
            options={[
              { value: 'everyday', label: 'Viewer and Editor' },
              { value: 'most', label: 'Every role there is now, except Administrator' },
              { value: 'all', label: 'Every role, and creating groups' },
            ]}
          />
          <Button
            type="submit"
            variant="primary"
            disabled={
              !canWrite || createToken.isPending || (tokenReach === 'most' && !roles.data?.length)
            }
          >
            Create SCIM token
          </Button>
        </form>
        {tokenReach === 'most' && roles.isError ? (
          <ErrorState description="Could not load the roles. Reload the page, or choose Viewer and Editor." />
        ) : null}
        {createdToken ? (
          <p role="status" className={styles.editionsLede}>
            One-time SCIM token: <code>{createdToken}</code>{' '}
            {/* WEB-22: a one-time secret — let the operator clear it from the DOM. */}
            <Button type="button" variant="ghost" size="sm" onClick={() => setCreatedToken('')}>
              Dismiss
            </Button>
          </p>
        ) : null}
        {tokenError || revokeToken.isError ? (
          <p role="alert" className={styles.editionsLede}>
            {tokenError || revokeToken.error?.message}
          </p>
        ) : null}

        {scimTokens.isPending ? (
          <LoadingState label="Loading SCIM tokens…" />
        ) : scimTokens.isError ? (
          <ErrorState description="Could not load SCIM tokens." />
        ) : (
          <Table
            caption="SCIM bearer tokens"
            columns={tokenColumns}
            rows={scimTokens.data ?? []}
            rowKey={(t) => t.id}
            empty={
              <EmptyState
                icon="admin"
                title="No SCIM tokens"
                description="Create a token, paste it into the IdP once, then let the IdP push users and groups."
              />
            }
          />
        )}
        <ConfirmDialog
          open={revoking !== null}
          title={revoking ? `Revoke SCIM token ${revoking.name}` : ''}
          confirmLabel="Revoke token"
          pending={revokeToken.isPending}
          onClose={() => setRevoking(null)}
          onConfirm={() => {
            if (!revoking || !canWrite) return
            revokeToken.mutate(revoking.id)
            setRevoking(null)
          }}
        >
          {revoking ? (
            <>
              This revokes SCIM token <strong>{revoking.name}</strong>. Provisioning clients using
              it will stop syncing. This cannot be undone.
            </>
          ) : null}
        </ConfirmDialog>
      </CardBody>
    </Card>
  )
}
