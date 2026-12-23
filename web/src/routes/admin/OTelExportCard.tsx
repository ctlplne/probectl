// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent } from 'react'
import {
  useDeleteOTLPExport,
  useOTLPExport,
  useSaveOTLPExport,
  useTestOTLPExport,
  type OTLPExport,
} from '../../api/otlp'
import { useAuth } from '../../auth/useAuth'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ConfirmDialog,
  Field,
  LoadingState,
  type BadgeTone,
} from '../../components'
import type { MessageKey } from '../../i18n/messages'
import { useI18n } from '../../i18n/useI18n'
import { DateTime } from '../../time/DateTime'
import { AdminQueryError } from './AdminQueryError'

function stateOf(settings: OTLPExport): [BadgeTone, MessageKey] {
  if (!settings.enabled) return ['neutral', 'otelOut.off']
  if (settings.failed_at) return ['danger', 'otelOut.failing']
  return settings.last_sent_at ? ['success', 'otelOut.sending'] : ['neutral', 'otelOut.waiting']
}

/** Sends the tenant's test results to its own OpenTelemetry receiver. */
export function OTelExportCard() {
  const { t } = useI18n()
  const { permissions } = useAuth()
  const canRead = permissions.includes('metrics.read')
  const settings = useOTLPExport(canRead)
  if (!canRead) return null
  const state = settings.data?.configured ? stateOf(settings.data) : undefined
  return (
    <Card>
      <CardHeader
        title={t('otelOut.title')}
        description={t('otelOut.description')}
        actions={state ? <Badge tone={state[0]}>{t(state[1])}</Badge> : undefined}
      />
      <CardBody>
        {settings.isPending ? (
          <LoadingState />
        ) : settings.isError ? (
          <AdminQueryError error={settings.error} description={t('otelOut.error')} />
        ) : (
          <ExportForm
            key={settings.data.updated_at ?? 'new'}
            settings={settings.data}
            canWrite={permissions.includes('metrics.write')}
          />
        )}
      </CardBody>
    </Card>
  )
}

function ExportForm({ settings, canWrite }: { settings: OTLPExport; canWrite: boolean }) {
  const { t } = useI18n()
  const save = useSaveOTLPExport()
  const test = useTestOTLPExport()
  const remove = useDeleteOTLPExport()
  const [endpoint, setEndpoint] = useState(settings.endpoint ?? '')
  const [header, setHeader] = useState(settings.header ?? '')
  const [secret, setSecret] = useState('')
  const [enabled, setEnabled] = useState(settings.configured ? settings.enabled : true)
  const [removing, setRemoving] = useState(false)

  // A destination that nobody tried is a destination that may not work: saving tries it.
  function submit(event: FormEvent) {
    event.preventDefault()
    save.mutate(
      {
        endpoint: endpoint.trim(),
        header: header.trim(),
        ...(secret.trim() ? { secret: secret.trim() } : {}),
        enabled,
      },
      { onSuccess: () => enabled && test.mutate() },
    )
  }
  const failed = save.error ?? test.error ?? remove.error
  return (
    <form className="flex flex-col gap-4" onSubmit={submit} aria-label={t('otelOut.title')}>
      {settings.configured ? (
        <p className="text-data text-muted-foreground">
          {settings.last_sent_at ? (
            <>
              {t('otelOut.last')} <DateTime value={settings.last_sent_at} />
            </>
          ) : (
            t('otelOut.never')
          )}
          {settings.failed_at ? (
            <span className="block text-destructive">
              {t('otelOut.problem', { problem: settings.problem ?? '' })}
            </span>
          ) : null}
        </p>
      ) : null}
      <Field
        label={t('otelOut.endpoint')}
        hint={t('otelOut.endpoint.hint')}
        type="url"
        required
        pattern="https://.+"
        placeholder="https://collector.example.com:4318"
        value={endpoint}
        disabled={!canWrite}
        onChange={(event) => setEndpoint(event.target.value)}
      />
      <div className="grid gap-4 sm:grid-cols-2">
        <Field
          label={t('otelOut.header')}
          hint={t('otelOut.header.hint')}
          placeholder="Authorization"
          value={header}
          disabled={!canWrite}
          onChange={(event) => setHeader(event.target.value)}
        />
        <Field
          label={t('otelOut.secret')}
          hint={t(settings.has_secret ? 'otelOut.secret.kept' : 'otelOut.secret.hint')}
          type="password"
          autoComplete="new-password"
          placeholder={settings.has_secret ? '••••••••' : 'Bearer …'}
          value={secret}
          disabled={!canWrite}
          onChange={(event) => setSecret(event.target.value)}
        />
      </div>
      <label className="flex items-center gap-2">
        <input
          type="checkbox"
          checked={enabled}
          disabled={!canWrite}
          onChange={(event) => setEnabled(event.target.checked)}
        />
        {t('otelOut.enabled')}
      </label>
      {failed ? (
        <p role="alert" className="text-data text-destructive">
          {failed.message}
        </p>
      ) : test.isSuccess ? (
        <p role="status" className="text-data text-status-success">
          {t('otelOut.tested')}
        </p>
      ) : null}
      {canWrite ? (
        <div className="flex flex-wrap gap-2">
          <Button type="submit" variant="primary" disabled={save.isPending || test.isPending}>
            {t(save.isPending || test.isPending ? 'otelOut.saving' : 'otelOut.save')}
          </Button>
          {settings.configured ? (
            <>
              <Button disabled={test.isPending} onClick={() => test.mutate()}>
                {t('otelOut.test')}
              </Button>
              <Button variant="ghost" onClick={() => setRemoving(true)}>
                {t('otelOut.remove')}
              </Button>
            </>
          ) : null}
        </div>
      ) : null}
      <ConfirmDialog
        open={removing}
        title={t('otelOut.remove.title')}
        confirmLabel={t('otelOut.remove')}
        pending={remove.isPending}
        onClose={() => setRemoving(false)}
        onConfirm={() => remove.mutate(undefined, { onSettled: () => setRemoving(false) })}
      >
        <p>{t('otelOut.remove.body')}</p>
      </ConfirmDialog>
    </form>
  )
}
