// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useTenantIdPSettings } from '../../api/identity'
import { useTenantSAMLSettings } from '../../api/saml'
import { useAuth } from '../../auth/useAuth'
import { Button } from '../../components'
import { CommandBlock } from '../../components/CommandBlock'
import { useI18n } from '../../i18n/useI18n'

const hostOf = (address?: string) => {
  try {
    return address ? new URL(address).host : ''
  } catch {
    return address ?? ''
  }
}

/**
 * What to tell somebody who was just added: where to sign in, and with which login.
 * probectl keeps no passwords, so that login has to know the person too.
 */
export function SignInMessage({ email, onDone }: { email: string; onDone: () => void }) {
  const { t } = useI18n()
  const { tenant } = useAuth()
  // api-error-covered: saml — the message then names the OpenID Connect login
  const saml = useTenantSAMLSettings()
  // api-error-covered: oidc — the message then leaves out where the login is
  const oidc = useTenantIdPSettings()
  if (saml.isLoading || oidc.isLoading) return null
  const viaSAML = saml.data?.enabled === true
  if (!viaSAML && oidc.data && !oidc.data.configured)
    return (
      <p role="status" className="text-data text-status-warning">
        {t('people.message.nologin', { email })}
      </p>
    )
  const login = hostOf(viaSAML ? saml.data?.idp_entity_id : oidc.data?.issuer)
  return (
    <section aria-label={t('people.message.title', { email })} className="flex flex-col gap-2 pb-4">
      <p role="status">{t('people.message.title', { email })}</p>
      <CommandBlock
        prose
        label={t('people.message.label')}
        code={t('people.message.text', {
          tenant: tenant?.name ?? '',
          url: `${window.location.origin}/auth/login?tenant=${tenant?.id ?? ''}`,
          email,
        })}
      />
      <p className="text-caption text-muted-foreground">
        {login ? t('people.message.login', { login }) : t('people.message.login.unknown')}
      </p>
      <div>
        <Button size="sm" onClick={onDone}>
          {t('admin.agentDialog.done')}
        </Button>
      </div>
    </section>
  )
}
