// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent } from 'react'
import { useDeviceCollectors, useStreamDevice, type MonitoredDevice } from '../api/deviceDiscovery'
import { useI18n } from '../i18n/useI18n'
import { CollectorCredential } from '../routes/CollectorCredential'
import { Button } from './Button'
import { CommandBlock } from './CommandBlock'
import { Field } from './Input'
import { Modal } from './Modal'
import { Select } from './Select'
import { ErrorState, LoadingState } from './States'
import { useToast } from './Toast'

/** Where devices listen for gNMI, unless someone moved it. The first is the port that IANA keeps
 * for it. */
const PORTS = [
  { port: 9339 },
  { port: 57400, makes: 'Cisco IOS XR, Nokia' },
  { port: 6030, makes: 'Arista EOS' },
  { port: 32767, makes: 'Juniper Junos' },
]
const OTHER = 'other'

/** A device that a collector reads, and how it is switched. */
export interface StreamableDevice {
  address: string
  collectorID: string
  name: string
  /** As the console keeps it, once it was added or streamed here. */
  own?: MonitoredDevice
}

/**
 * Turning on streaming telemetry for a device that is monitored already: which
 * credential, which port, and what the collector will then ask the device for.
 */
export function DeviceStreamingDialog({
  device,
  onClose,
}: {
  device: StreamableDevice | undefined
  onClose: () => void
}) {
  const { t } = useI18n()
  return (
    <Modal
      open={device !== undefined}
      onClose={onClose}
      title={t('device.stream.title', { name: device?.name ?? '' })}
    >
      {device ? <StreamForm device={device} onClose={onClose} /> : null}
    </Modal>
  )
}

/** For a collector that takes no work from the console: the lines that stream the device. */
function OwnFile({ device }: { device: StreamableDevice }) {
  const { t } = useI18n()
  return (
    <div className="flex flex-col gap-4">
      <p className="text-data">{t('device.stream.own', { device: device.name })}</p>
      <CommandBlock
        label={t('device.stream.own.lines')}
        code={[
          `  - address: "${device.address}"`,
          `    port: ${PORTS[0].port}`,
          '    transport: gnmi',
          '    credential: gnmi',
        ].join('\n')}
      />
      <p className="text-caption text-muted-foreground">{t('device.stream.tls')}</p>
    </div>
  )
}

function StreamForm({ device, onClose }: { device: StreamableDevice; onClose: () => void }) {
  const { t } = useI18n()
  const { push } = useToast()
  const stream = useStreamDevice()
  const collectors = useDeviceCollectors()
  const { name, own } = device
  const collector = collectors.data?.find((one) => one.id === device.collectorID)
  const known = (collector?.credentials ?? [])
    .filter((one) => one.transports.includes('gnmi'))
    .map((one) => one.name)
  const [picked, setPicked] = useState(own?.stream?.credential ?? '')
  const credential = known.length > 0 && !known.includes(picked) ? known[0] : picked
  const [port, setPort] = useState(String(own?.stream?.port ?? PORTS[0].port))
  const [other, setOther] = useState(!PORTS.some((one) => String(one.port) === port))

  if (collectors.data && !own && !collector?.linked) return <OwnFile device={device} />

  function submit(event: FormEvent) {
    event.preventDefault()
    stream.mutate(
      {
        jobID: own?.job_id,
        collectorID: device.collectorID,
        address: device.address,
        credential: credential.trim(),
        port: Number(port),
      },
      {
        onSuccess: () => {
          push({
            tone: 'success',
            title: t('device.stream.started', { name }),
            message: t('device.stream.startedHint'),
          })
          onClose()
        },
      },
    )
  }
  return (
    <form className="flex flex-col gap-4" onSubmit={submit}>
      <p className="text-data">{t('device.stream.what')}</p>
      <details className="text-caption">
        <summary>{t('device.stream.paths')}</summary>
        <ul className="list-disc pl-5" dir="ltr">
          <li>/interfaces/interface/state/counters</li>
          <li>/interfaces/interface/state/oper-status</li>
        </ul>
      </details>
      {known.length > 0 ? (
        <Select
          label={t('device.discovery.credentialPick')}
          hint={t('device.discovery.credentialPickHint')}
          value={credential}
          onChange={(event) => setPicked(event.target.value)}
          options={known.map((value) => ({ value, label: value }))}
        />
      ) : collectors.isError ? (
        <ErrorState description={t('device.discovery.error')} />
      ) : collectors.isPending ? (
        <LoadingState />
      ) : (
        <CollectorCredential
          kind="gnmi"
          collector={collector?.name || collector?.hostname || device.collectorID.slice(0, 8)}
        />
      )}
      <Select
        label={t('device.stream.port')}
        value={other ? OTHER : port}
        onChange={(event) => {
          setOther(event.target.value === OTHER)
          if (event.target.value !== OTHER) setPort(event.target.value)
        }}
        options={[
          ...PORTS.map((one) => ({
            value: String(one.port),
            label: one.makes
              ? t('device.stream.port.makes', { port: one.port, makes: one.makes })
              : t('device.stream.port.usual', { port: one.port }),
          })),
          { value: OTHER, label: t('device.stream.port.other') },
        ]}
      />
      {other ? (
        <Field
          label={t('device.stream.port.number')}
          type="number"
          min={1}
          max={65535}
          value={port}
          onChange={(event) => setPort(event.target.value)}
          required
        />
      ) : null}
      <p className="text-caption text-muted-foreground">{t('device.stream.tls')}</p>
      {stream.isError ? (
        <p role="alert" className="text-caption text-destructive">
          {stream.error.message}
        </p>
      ) : null}
      <Button type="submit" variant="primary" disabled={stream.isPending || !credential.trim()}>
        {t('device.stream.start')}
      </Button>
    </form>
  )
}
