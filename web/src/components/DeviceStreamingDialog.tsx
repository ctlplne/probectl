// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent } from 'react'
import { useDeviceCollectors, useStreamDevice, type MonitoredDevice } from '../api/deviceDiscovery'
import { useI18n } from '../i18n/useI18n'
import { Button } from './Button'
import { Field } from './Input'
import { Modal } from './Modal'
import { Select } from './Select'

/** Where the makes that stream listen, unless someone moved it. */
const USUAL_PORTS = [
  { make: 'Cisco IOS XE, IANA', port: 9339 },
  { make: 'Cisco IOS XR', port: 57400 },
  { make: 'Nokia SR Linux, SR OS', port: 57400 },
  { make: 'Arista EOS', port: 6030 },
  { make: 'Juniper Junos', port: 32767 },
] as const

/**
 * Turning on streaming telemetry for a device that is monitored already: which
 * credential, which port, and what the collector will then ask the device for.
 */
export function DeviceStreamingDialog({
  device,
  name,
  onClose,
}: {
  device: MonitoredDevice | undefined
  name: string
  onClose: () => void
}) {
  const { t } = useI18n()
  return (
    <Modal open={device !== undefined} onClose={onClose} title={t('device.stream.title', { name })}>
      {device ? <StreamForm device={device} onClose={onClose} /> : null}
    </Modal>
  )
}

function StreamForm({ device, onClose }: { device: MonitoredDevice; onClose: () => void }) {
  const { t } = useI18n()
  const stream = useStreamDevice()
  const collectors = useDeviceCollectors()
  // api-error-covered: collectors — the credential's name can still be typed
  const known = (collectors.data?.find((one) => one.id === device.collector_id)?.credentials ?? [])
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
      { onSuccess: onClose },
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
      ) : (
        <Field
          label={t('device.stream.credential')}
          hint={t('device.stream.credentialHint')}
          value={picked}
          maxLength={128}
          onChange={(event) => setPicked(event.target.value)}
          required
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
          label: `${one.make} (${one.port})`,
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
