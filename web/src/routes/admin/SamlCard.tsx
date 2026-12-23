// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent } from 'react'
import styles from './SamlCard.module.css'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ConfirmDialog,
  Field,
  LoadingState,
  TextArea,
} from '../../components'
import { CommandBlock } from '../../components/CommandBlock'
import { useAuth } from '../../auth/useAuth'
import { useI18n } from '../../i18n/useI18n'
import { DateTime } from '../../time/DateTime'
import {
  useRemoveTenantSAMLSettings,
  useSaveTenantSAMLSettings,
  useTenantSAMLSettings,
  type TenantSAMLSettings,
} from '../../api/saml'
import { isThisComputer } from '../enrollment'
import { AdminQueryError } from './AdminQueryError'

/**
 * SAML sign-in (blind test G2): a tenant admin pastes the identity
 * provider's metadata; users then sign in SP-initiated from the normal
 * sign-in link. Every assertion must itself be signed by a certificate in
 * that metadata, be addressed to this tenant and be used once.
 */
export function SamlCard() {
  const { permissions } = useAuth()
  const canRead = permissions.includes('directory.read')
  const canWrite = permissions.includes('directory.write')
  const settings = useTenantSAMLSettings(canRead)
  const { t } = useI18n()
  if (!canRead) return null
  return (
    <Card>
      <CardHeader title={t('saml.title')} description={t('saml.description')} />
      <CardBody className={styles.stack}>
        {settings.isLoading ? (
          <LoadingState label="Loading SAML settings…" />
        ) : settings.isError ? (
          <AdminQueryError
            error={settings.error}
            description="SAML settings could not be loaded."
          />
        ) : settings.data ? (
          <SamlSettingsForm
            key={settings.data.updated_at ?? 'new'}
            settings={settings.data}
            canWrite={canWrite}
          />
        ) : null}
      </CardBody>
    </Card>
  )
}

function SamlSettingsForm({
  settings,
  canWrite,
}: {
  settings: TenantSAMLSettings
  canWrite: boolean
}) {
  const save = useSaveTenantSAMLSettings()
  const remove = useRemoveTenantSAMLSettings()
  const [metadata, setMetadata] = useState(settings.idp_metadata_xml ?? '')
  const [emailAttribute, setEmailAttribute] = useState(settings.email_attribute ?? '')
  const [nameAttribute, setNameAttribute] = useState(settings.name_attribute ?? '')
  const [enabled, setEnabled] = useState(settings.configured ? settings.enabled : true)
  const [confirming, setConfirming] = useState(false)
  const [address, setAddress] = useState(settings.base_url || window.location.origin)
  const { t } = useI18n()
  const here = `${address.trim().replace(/\/+$/, '')}${settings.sp_path}`

  const submit = (event: FormEvent) => {
    event.preventDefault()
    save.mutate({
      idp_metadata_xml: metadata.trim(),
      email_attribute: emailAttribute.trim(),
      name_attribute: nameAttribute.trim(),
      enabled,
      ...(settings.base_url_fixed ? {} : { base_url: address.trim().replace(/\/+$/, '') }),
    })
  }

  return (
    <>
      <section className={styles.register} aria-label="Register at your identity provider">
        <h3 className={styles.heading}>{t('saml.step.register')}</h3>
        {settings.base_url_fixed ? null : (
          <Field
            label={t('saml.address')}
            hint={t(isThisComputer(address) ? 'saml.address.local' : 'saml.address.hint')}
            type="url"
            pattern="https://[^/]+/?"
            form="saml-settings"
            required
            value={address}
            disabled={!canWrite}
            onChange={(e) => setAddress(e.target.value)}
          />
        )}
        <CommandBlock label={t('saml.entity')} heading code={`${here}/metadata`} />
        <CommandBlock label={t('saml.acs')} heading code={`${here}/acs`} />
        {settings.sp_entity_id === `${here}/metadata` ? (
          <a href={settings.sp_entity_id} target="_blank" rel="noreferrer">
            {t('saml.metadata.download')}
          </a>
        ) : null}
      </section>
      {settings.configured ? (
        <p className={styles.status}>
          <Badge tone={settings.enabled ? 'success' : 'neutral'}>
            {settings.enabled ? 'On' : 'Off'}
          </Badge>
          <span>
            Identity provider <code>{settings.idp_entity_id}</code>, saved{' '}
            <DateTime value={settings.updated_at} />
          </span>
        </p>
      ) : null}
      <form
        id="saml-settings"
        className={styles.stack}
        onSubmit={submit}
        aria-label="SAML identity provider"
      >
        <h3 className={styles.heading}>{t('saml.step.paste')}</h3>
        <TextArea
          label="Identity provider metadata (XML)"
          hint="Paste the metadata your IdP publishes. It must have an HTTPS sign-on service (HTTP-Redirect) and a signing certificate."
          rows={8}
          value={metadata}
          disabled={!canWrite}
          onChange={(e) => {
            setMetadata(e.target.value)
            save.reset()
          }}
        />
        <div className={styles.grid}>
          <Field
            label="Email attribute (optional)"
            hint="Leave empty to use the usual email attributes, then an email NameID."
            value={emailAttribute}
            maxLength={256}
            disabled={!canWrite}
            onChange={(e) => setEmailAttribute(e.target.value)}
          />
          <Field
            label="Display name attribute (optional)"
            value={nameAttribute}
            maxLength={256}
            disabled={!canWrite}
            onChange={(e) => setNameAttribute(e.target.value)}
          />
        </div>
        <label className={styles.check}>
          <input
            type="checkbox"
            checked={enabled}
            disabled={!canWrite}
            onChange={(e) => setEnabled(e.target.checked)}
          />
          Sign this tenant in with SAML
        </label>
        {save.isError ? (
          <p className={styles.error} role="alert">
            {save.error instanceof Error ? save.error.message : 'Could not save the SAML settings.'}
          </p>
        ) : null}
        {save.isSuccess ? (
          <p className={styles.saved} role="status">
            {t(settings.enabled ? 'saml.saved.on' : 'saml.saved.off')}
          </p>
        ) : null}
        {canWrite ? (
          <div className={styles.actions}>
            <Button type="submit" variant="primary" disabled={save.isPending || !metadata.trim()}>
              {save.isPending ? 'Saving…' : 'Save SAML settings'}
            </Button>
            {settings.configured ? (
              <Button variant="secondary" onClick={() => setConfirming(true)}>
                Remove
              </Button>
            ) : null}
          </div>
        ) : null}
      </form>
      <ConfirmDialog
        open={confirming}
        title="Remove SAML sign-in?"
        confirmLabel="Remove"
        busyLabel="Removing…"
        confirmVariant="danger"
        pending={remove.isPending}
        onConfirm={() =>
          remove.mutate(undefined, {
            onSuccess: () => setConfirming(false),
            onError: () => setConfirming(false),
          })
        }
        onClose={() => setConfirming(false)}
      >
        <p>Users of this tenant will sign in through the OIDC provider again.</p>
        {remove.isError ? (
          <p className={styles.error} role="alert">
            {remove.error instanceof Error ? remove.error.message : 'Could not remove it.'}
          </p>
        ) : null}
      </ConfirmDialog>
    </>
  )
}
