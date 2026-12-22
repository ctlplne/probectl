// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState } from 'react'
import styles from './EgressAllowlistCard.module.css'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ConfirmDialog,
  LoadingState,
} from '../../components'
import { useAuth } from '../../auth/useAuth'
import { useAIConsent, useSetAIConsent } from '../../api/aiConsent'
import { AdminQueryError } from './AdminQueryError'

/**
 * The tenant's answer to "may AI outside probectl receive our data?" (G7-2). It
 * covers a remote model and every MCP client, and it is off until an admin says
 * yes here. Without this card the free edition could mint an MCP token but
 * never use it (DPR-1100).
 */
export function AIConsentCard() {
  const { permissions } = useAuth()
  const canRead = permissions.includes('governance.read')
  const canWrite = permissions.includes('governance.write')
  const consent = useAIConsent(canRead)
  const save = useSetAIConsent()
  const [confirming, setConfirming] = useState(false)
  if (!canRead) return null
  const allowed = consent.data?.ai_remote_egress === true

  return (
    <Card>
      <CardHeader
        title="AI outside probectl"
        description="The built-in assistant and a model on this server send nothing out, so they always work. A remote AI model, or an AI client connected over MCP, receives data from this tenant and stays blocked until you allow it."
      />
      <CardBody>
        {consent.isLoading ? (
          <LoadingState label="Loading the AI setting…" />
        ) : consent.isError ? (
          <AdminQueryError
            error={consent.error}
            description="The AI setting could not be loaded."
          />
        ) : (
          <div className={styles.stack}>
            <p>
              <Badge tone={allowed ? 'warning' : 'neutral'}>
                {allowed ? 'Allowed' : 'Not allowed'}
              </Badge>{' '}
              {allowed
                ? 'Remote AI and MCP clients can receive data from this tenant. Secrets are always masked first, and every call is in the audit log.'
                : 'No data from this tenant goes to a remote AI model or an MCP client.'}
            </p>
            {canWrite ? (
              <div>
                <Button disabled={save.isPending} onClick={() => setConfirming(true)}>
                  {allowed ? 'Stop outside AI' : 'Allow outside AI'}
                </Button>
              </div>
            ) : (
              <p>Only an admin of this tenant can change this.</p>
            )}
          </div>
        )}
      </CardBody>
      <ConfirmDialog
        open={confirming}
        title={allowed ? 'Stop AI outside probectl' : 'Allow AI outside probectl'}
        confirmLabel={allowed ? 'Stop' : 'Allow'}
        confirmVariant={allowed ? 'danger' : 'primary'}
        pending={save.isPending}
        onClose={() => {
          save.reset()
          setConfirming(false)
        }}
        onConfirm={() => save.mutate(!allowed, { onSuccess: () => setConfirming(false) })}
      >
        {allowed
          ? 'The next call from a remote model or an MCP client will be refused. Data already sent cannot be called back.'
          : 'A remote model or an MCP client can then receive test results, incidents, routes and device details from this tenant. You can stop it here at any time, but data already sent cannot be called back.'}
        {save.isError ? (
          <p role="alert" className="text-destructive">
            {save.error.message}
          </p>
        ) : null}
      </ConfirmDialog>
    </Card>
  )
}
