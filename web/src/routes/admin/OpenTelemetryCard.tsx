// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent } from 'react'
import styles from './EgressAllowlistCard.module.css'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Field,
  LoadingState,
  Table,
  type Column,
} from '../../components'
import {
  useCreateOTLPToken,
  useLatestSpans,
  useOTLPTokens,
  useRevokeOTLPToken,
  type OTLPSpan,
  type OTLPToken,
} from '../../api/otlp'
import { useAuth } from '../../auth/useAuth'
import { useI18n } from '../../i18n/useI18n'
import { formatUnit } from '../../i18n/number'
import { DateTime } from '../../time/DateTime'
import { AdminQueryError } from './AdminQueryError'

/** OpenTelemetryCard connects the tenant's own apps and collectors: it says where
 *  the server listens, makes and revokes their tokens, and shows what arrives. */
export function OpenTelemetryCard() {
  const { permissions } = useAuth()
  const canRead = permissions.includes('metrics.read')
  const canWrite = permissions.includes('metrics.write')
  const tokens = useOTLPTokens(canRead)
  const port = tokens.data?.receiver.http_port
  const grpcPort = tokens.data?.receiver.grpc_port
  const listening = port !== undefined || grpcPort !== undefined
  const spans = useLatestSpans(canRead && listening)
  const create = useCreateOTLPToken()
  const revoke = useRevokeOTLPToken()
  const [name, setName] = useState('')
  const [revoking, setRevoking] = useState<OTLPToken | null>(null)
  const { locale } = useI18n()
  if (!canRead) return null

  function submit(event: FormEvent) {
    event.preventDefault()
    if (name.trim() === '' || create.isPending) return
    create.mutate(name.trim(), { onSuccess: () => setName('') })
  }
  const live = (tokens.data?.items ?? []).filter((token) => !token.revoked_at)
  const columns: Column<OTLPToken>[] = [
    { key: 'name', header: 'Token', render: (row) => <strong>{row.name}</strong> },
    { key: 'created', header: 'Made', render: (row) => <DateTime value={row.created_at} /> },
    {
      key: 'used',
      header: 'Last used',
      render: (row) => (row.last_used_at ? <DateTime value={row.last_used_at} /> : 'Not used yet'),
    },
    ...(canWrite
      ? [
          {
            key: 'actions',
            header: 'Actions',
            render: (row: OTLPToken) => (
              <Button
                size="sm"
                variant="ghost"
                aria-label={`Revoke ${row.name}`}
                onClick={() => setRevoking(row)}
              >
                Revoke
              </Button>
            ),
          },
        ]
      : []),
  ]
  const spanColumns: Column<OTLPSpan>[] = [
    { key: 'start', header: 'Started', render: (row) => <DateTime value={row.start} /> },
    { key: 'service', header: 'Service', render: (row) => row.service },
    { key: 'name', header: 'Operation', render: (row) => row.name },
    {
      key: 'duration',
      header: 'Took',
      numeric: true,
      render: (row) => formatUnit(row.duration / 1e6, 'ms', locale, { maximumFractionDigits: 1 }),
    },
    {
      key: 'status',
      header: 'Status',
      render: (row) => (
        <Badge tone={row.status_code === 'error' ? 'danger' : 'neutral'}>{row.status_code}</Badge>
      ),
    },
  ]
  const endpoint = `https://${window.location.hostname}:${port ?? grpcPort}`
  return (
    <Card>
      <CardHeader
        title="OpenTelemetry"
        description="Let your own apps and collectors send traces, metrics and logs to this tenant."
      />
      <CardBody>
        {tokens.isPending ? (
          <LoadingState label="Loading OpenTelemetry…" />
        ) : tokens.isError ? (
          <AdminQueryError error={tokens.error} description="The tokens could not be loaded." />
        ) : (
          <div className={styles.stack}>
            <p>
              <Badge tone={listening ? 'success' : 'neutral'}>
                {listening ? 'Listening' : 'Not listening'}
              </Badge>{' '}
              {listening
                ? [
                    port !== undefined && `OTLP over HTTP on port ${port}`,
                    grpcPort !== undefined && `OTLP over gRPC on port ${grpcPort}`,
                  ]
                    .filter(Boolean)
                    .join(', ')
                : 'This server takes no OpenTelemetry data yet. Whoever runs it turns that on with PROBECTL_OTLP_HTTP_ADDR; a token made now works from then on.'}
            </p>
            {canWrite ? (
              <form className={styles.formGrid} onSubmit={submit}>
                <Field
                  label="New token for"
                  hint="Name the app or collector that will send, for example checkout."
                  value={name}
                  onChange={(event) => setName(event.target.value)}
                />
                <Button
                  variant="primary"
                  type="submit"
                  disabled={name.trim() === '' || create.isPending}
                >
                  {create.isPending ? 'Making…' : 'Make token'}
                </Button>
              </form>
            ) : null}
            {create.isError ? (
              <ErrorState
                description={
                  create.error instanceof Error ? create.error.message : 'No token was made.'
                }
              />
            ) : null}
            {create.data ? (
              <div role="status">
                <p>
                  The token for <strong>{create.data.name}</strong> is shown once. Start the app
                  with these settings, and give it this server&apos;s certificate authority with
                  OTEL_EXPORTER_OTLP_CERTIFICATE if its certificate is not publicly trusted:
                </p>
                <pre tabIndex={0} aria-label="OpenTelemetry settings">
                  {[
                    `OTEL_EXPORTER_OTLP_ENDPOINT=${endpoint}`,
                    `OTEL_EXPORTER_OTLP_PROTOCOL=${port === undefined ? 'grpc' : 'http/protobuf'}`,
                    `OTEL_EXPORTER_OTLP_HEADERS="authorization=Bearer ${create.data.token}"`,
                  ].join('\n')}
                </pre>
              </div>
            ) : null}
            <Table
              caption="OpenTelemetry tokens"
              columns={columns}
              rows={live}
              rowKey={(row) => row.id}
              empty={
                <EmptyState
                  title="No token yet"
                  description="Every sender needs its own, so that you can revoke one without the others."
                />
              }
            />
            {spans.isError ? (
              <AdminQueryError
                error={spans.error}
                description="The newest spans could not be read."
              />
            ) : null}
            {listening && spans.data ? (
              <Table
                caption="Newest spans"
                columns={spanColumns}
                rows={spans.data.spans}
                rowKey={(row) => `${row.trace_id}/${row.span_id}`}
                empty={
                  <EmptyState
                    title="Nothing has arrived yet"
                    description="The newest spans show here within seconds of being sent."
                  />
                }
              />
            ) : null}
          </div>
        )}
      </CardBody>
      <ConfirmDialog
        open={revoking !== null}
        title={`Revoke the token for ${revoking?.name ?? ''}`}
        confirmLabel="Revoke token"
        busyLabel="Revoking…"
        confirmVariant="danger"
        pending={revoke.isPending}
        onConfirm={() =>
          revoking && revoke.mutate(revoking.id, { onSuccess: () => setRevoking(null) })
        }
        onClose={() => {
          revoke.reset()
          setRevoking(null)
        }}
      >
        Its next request is refused. What it already sent stays.
        {revoke.isError ? (
          <ErrorState
            description={
              revoke.error instanceof Error ? revoke.error.message : 'The token still works.'
            }
          />
        ) : null}
      </ConfirmDialog>
    </Card>
  )
}
