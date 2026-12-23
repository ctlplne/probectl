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

/** Where the makes that stream listen, unless someone moved it. The first is the port that
 * IANA keeps for gNMI. */
const USUAL_PORTS = [
  { make: '', port: 9339 },
  { make: 'Cisco IOS XE', port: 9339 },
  { make: 'Cisco IOS XR', port: 57400 },
  { make: 'Nokia SR Linux, SR OS', port: 57400 },
  { make: 'Arista EOS', port: 6030 },
  { make: 'Juniper Junos', port: 32767 },
] as const

/**
 * Turning on streaming telemetry for a device that is monitored already: which
 * credential, which port, and what the collector will then ask the device for.
 * A device that was not added in the console is changed where it was added.
 */
export function DeviceStreamingDialog({
  address,
  device,
  name,
  onClose,
}: {
  /** The device's address, while the dialog is open. */
  address: string | undefined
  /** The device as the console knows it, when it was added here. */
  device: MonitoredDevice | undefined
  name: string
  onClose: () => void
}) {
  const { t } = useI18n()
  return (
    <Modal
      open={address !== undefined}
      onClose={onClose}
      title={t('device.stream.title', { name })}
    >
      {device ? (
        <StreamForm device={device} name={name} onClose={onClose} />
      ) : address ? (
        <OwnFile address={address} name={name} />
      ) : null}
    </Modal>
  )
}

/** A device of the collector's own file: the lines that stream it. */
function OwnFile({ address, name }: { address: string; name: string }) {
  const { t } = useI18n()
  return (
    <div className="flex flex-col gap-4">
      <p className="text-data">{t('device.stream.own', { device: name })}</p>
      <CommandBlock
        label={t('device.stream.own.lines')}
        code={[
          `  - address: "${address}"`,
          `    port: ${USUAL_PORTS[0].port}`,
          '    transport: gnmi',
          '    credential: gnmi',
        ].join('\n')}
      />
      <p className="text-caption text-muted-foreground">{t('device.stream.tls')}</p>
      <p className="text-caption text-muted-foreground">{t('device.stream.own.scan')}</p>
    </div>
  )
}

function StreamForm({
  device,
  name,
  onClose,
}: {
  device: MonitoredDevice
  name: string
  onClose: () => void
}) {
  const { t } = useI18n()
  const { push } = useToast()
  const stream = useStreamDevice()
  const collectors = useDeviceCollectors()
  const collector = collectors.data?.find((one) => one.id === device.collector_id)
  const known = (collector?.credentials ?? [])
    .filter((one) => one.transports.includes('gnmi'))
    .map((one) => one.name)
  const [picked, setPicked] = useState(device.stream?.credential ?? '')
  const credential = known.length > 0 && !known.includes(picked) ? known[0] : picked
  const [make, setMake] = useState(0)
  const [port, setPort] = useState(String(device.stream?.port ?? USUAL_PORTS[0].port))

  function submit(event: FormEvent) {
    event.preventDefault()
    stream.mutate(
      {
        jobID: device.job_id,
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
      <ul className="list-disc pl-5 text-caption" dir="ltr">
        <li>/interfaces/interface/state/counters</li>
        <li>/interfaces/interface/state/oper-status</li>
      </ul>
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
          collector={collector?.name || collector?.hostname || device.collector_id.slice(0, 8)}
        />
      )}
      <Select
        label={t('device.stream.make')}
        value={String(make)}
        onChange={(event) => {
          setMake(Number(event.target.value))
          setPort(String(USUAL_PORTS[Number(event.target.value)].port))
        }}
        options={USUAL_PORTS.map((one, index) => ({
          value: String(index),
          label: `${one.make || t('device.stream.standard')} (${one.port})`,
        }))}
      />
      <Field
        label={t('device.stream.port')}
        type="number"
        min={1}
        max={65535}
        value={port}
        onChange={(event) => setPort(event.target.value)}
        required
      />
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
