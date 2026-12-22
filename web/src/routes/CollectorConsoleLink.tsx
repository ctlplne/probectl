// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState } from 'react'
import { useCreateAPIToken } from '../api/apiTokens'
import { useAuth } from '../auth/useAuth'
import { Button } from '../components'
import { CommandBlock } from '../components/CommandBlock'
import { useI18n } from '../i18n/useI18n'
import { defaultControlPlaneURL } from './enrollment'

const YEAR_HOURS = 8760

/** How each kind of collector is told to take its work from the console. */
const LINKS = {
  flow: {
    scope: 'flow.senders.collect',
    file: '/etc/probectl/flow-senders-token',
    settings: (url: string, file: string) =>
      [`PROBECTL_FLOW_SENDERS_API_URL=${url}`, `PROBECTL_FLOW_SENDERS_TOKEN_FILE=${file}`].join(
        '\n',
      ),
  },
  device: {
    scope: 'device.discovery.collect',
    file: '/etc/probectl/discovery-token',
    settings: (url: string, file: string) =>
      ['discovery:', '  enabled: true', `  api_url: ${url}`, `  token_file: ${file}`].join('\n'),
  },
} as const

/**
 * A collector takes its work from the console once it knows this server's address
 * and has a token that opens nothing else. The token is shown once and forgotten
 * with this.
 */
export function CollectorConsoleLink({
  plane,
  collector,
}: {
  plane: keyof typeof LINKS
  collector: string
}) {
  const { t } = useI18n()
  const { permissions } = useAuth()
  const create = useCreateAPIToken()
  const [token, setToken] = useState('')
  const link = LINKS[plane]
  const canCreate = permissions.includes('security.keys')
  return (
    <div className="flex flex-col gap-3 rounded-panel border border-border p-3" role="note">
      <p className="text-data">{t(`collectorLink.${plane}.why`, { name: collector })}</p>
      <CommandBlock
        label={t('collectorLink.settings')}
        code={link.settings(defaultControlPlaneURL(), link.file)}
      />
      {token ? (
        <>
          <p className="text-caption text-muted-foreground">
            {t('collectorLink.tokenHint', { file: link.file })}
          </p>
          <CommandBlock label={t('collectorLink.token')} code={token} />
        </>
      ) : (
        <Button
          size="sm"
          variant="secondary"
          disabled={!canCreate || create.isPending}
          onClick={() =>
            create.mutate(
              {
                name: t('collectorLink.tokenName', { name: collector }).slice(0, 120),
                scopes: [link.scope],
                expires_in_hours: YEAR_HOURS,
              },
              { onSuccess: (made) => setToken(made.token) },
            )
          }
        >
          {t('collectorLink.make')}
        </Button>
      )}
      {create.isError ? (
        <p role="alert" className="text-caption text-destructive">
          {create.error.message}
        </p>
      ) : null}
      {canCreate ? null : (
        <p className="text-caption text-muted-foreground">
          {t('onboarding.permission.required', { permission: 'security.keys' })}
        </p>
      )}
    </div>
  )
}
