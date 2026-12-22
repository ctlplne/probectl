// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMemo, type ReactNode } from 'react'
import { useDeviceMetrics, type DeviceMetricSummary } from '../api/planes'
import { useI18n } from '../i18n/useI18n'
import { formatDecimal, formatNumber } from '../i18n/number'
import { DateTime } from '../time/DateTime'
import { Badge } from './Badge'
import { Card, CardBody, CardHeader } from './Card'
import {
  deviceReadings,
  type ComponentRow,
  type DeviceRow,
  type InterfaceRow,
} from './deviceReadings'
import { Table, type Column } from './Table'

// What a device reports beyond its health and its interfaces: temperatures,
// optics and a vendor's own objects, exactly as read. DeviceHealthCards has the
// rest, and says when nothing has been read at all.

export function DeviceMetricsCard() {
  const { locale, t } = useI18n()
  const metrics = useDeviceMetrics(Number.MAX_SAFE_INTEGER)
  const items = metrics.data?.items
  const { interfaces, components } = useMemo(() => deviceReadings(items ?? []), [items])
  const vendorReadings = useMemo(() => (items ?? []).filter((m) => m.snmp_profile), [items])
  const bounded =
    metrics.data !== undefined &&
    metrics.data.effective_limit > 0 &&
    metrics.data.items.length >= metrics.data.effective_limit

  const none = <span className="text-muted-foreground">{t('device.metrics.value.none')}</span>
  // A host name such as lab-edge-1 must not break at its hyphens in a wide table.
  const deviceCell = (r: DeviceRow) => (
    <span className="whitespace-nowrap">
      <strong>{r.deviceName || r.device}</strong>
      {r.deviceName ? <div className="text-caption text-muted-foreground">{r.device}</div> : null}
    </span>
  )
  const temperature = (r: InterfaceRow): string | null =>
    r.values.sensor_temperature_celsius === undefined
      ? null
      : `${formatDecimal(r.values.sensor_temperature_celsius, locale)} °C`
  const sensors = interfaces.filter((r) => temperature(r) !== null)

  const sensorColumns: Column<InterfaceRow>[] = [
    { key: 'device', header: t('device.metrics.column.device'), render: deviceCell },
    {
      key: 'sensor',
      header: t('device.metrics.column.sensor'),
      render: (r) => r.ifName || String(r.ifIndex),
    },
    {
      key: 'temperature',
      header: t('device.metrics.column.temperature'),
      numeric: true,
      render: (r) => temperature(r),
    },
  ]

  const componentValue = (row: ComponentRow, metric: string, unit: string): ReactNode =>
    row.values[metric] === undefined ? (
      none
    ) : (
      <span dir="ltr">
        {formatNumber(row.values[metric], locale, { maximumSignificantDigits: 17 })} {unit}
      </span>
    )
  const componentColumns: Column<ComponentRow>[] = [
    { key: 'device', header: t('device.metrics.column.device'), render: deviceCell },
    {
      key: 'component',
      header: t('device.metrics.column.component'),
      render: (row) => <code>{row.component}</code>,
    },
    {
      key: 'channel',
      header: t('device.metrics.column.channel'),
      render: (row) => row.physicalChannel ?? t('device.metrics.value.aggregate'),
    },
    {
      key: 'input',
      header: t('device.metrics.column.opticalInput'),
      render: (row) => componentValue(row, 'optical_input_power_dbm', 'dBm'),
    },
    {
      key: 'output',
      header: t('device.metrics.column.opticalOutput'),
      render: (row) => componentValue(row, 'optical_output_power_dbm', 'dBm'),
    },
    {
      key: 'bias',
      header: t('device.metrics.column.opticalBias'),
      render: (row) => componentValue(row, 'optical_laser_bias_milliamperes', 'mA'),
    },
    {
      key: 'voltage',
      header: t('device.metrics.column.opticalVoltage'),
      render: (row) => componentValue(row, 'optical_supply_voltage_volts', 'V'),
    },
    {
      key: 'temperature',
      header: t('device.metrics.column.temperature'),
      render: (row) => componentValue(row, 'sensor_temperature_celsius', '°C'),
    },
    {
      key: 'observed',
      header: t('device.metrics.column.observed'),
      render: (row) => <DateTime value={row.lastSeen} />,
    },
  ]
  const vendorColumns: Column<DeviceMetricSummary>[] = [
    {
      key: 'device',
      header: t('device.metrics.column.device'),
      render: (r) => (
        <span>
          <strong>{r.device_name || r.device}</strong>
          {r.device_name ? (
            <div className="text-caption text-muted-foreground">{r.device}</div>
          ) : null}
        </span>
      ),
    },
    {
      key: 'profile',
      header: t('device.metrics.vendor.profile'),
      render: (r) => (
        <div>
          <span>{r.snmp_profile}</span>
          <div className="text-caption text-muted-foreground">
            <code dir="ltr">{r.snmp_system_object_id}</code>
          </div>
        </div>
      ),
    },
    {
      key: 'object',
      header: t('device.metrics.vendor.object'),
      render: (r) => (
        <div>
          <code dir="ltr">{r.snmp_mib_object}</code>
          <div className="text-caption text-muted-foreground">
            <code dir="ltr">{r.snmp_oid}</code>
          </div>
        </div>
      ),
    },
    {
      key: 'component',
      header: t('device.metrics.column.component'),
      render: (r) => r.if_name || r.component || r.if_index || none,
    },
    {
      key: 'value',
      header: t('device.metrics.vendor.value'),
      numeric: true,
      render: (r) => (
        <span dir="ltr">
          {formatDecimal(r.value, locale, { maximumFractionDigits: 6 })}{' '}
          {r.snmp_unit === '1' ? '' : r.snmp_unit}
        </span>
      ),
    },
    {
      key: 'observed',
      header: t('device.metrics.column.observed'),
      render: (r) => <DateTime value={r.last_seen} />,
    },
  ]

  // The Devices card says so when nothing has been read, or could not be.
  if (metrics.isError) return null
  if (vendorReadings.length === 0 && sensors.length === 0 && components.length === 0) return null

  return (
    <Card>
      <CardHeader
        title={t('device.metrics.title')}
        description={t('device.metrics.description')}
        actions={bounded ? <Badge tone="warning">{t('device.metrics.truncated')}</Badge> : null}
      />
      <CardBody>
        <div className="grid gap-4">
          {vendorReadings.length > 0 ? (
            <Table
              caption={t('device.metrics.vendor.caption')}
              columns={vendorColumns}
              rows={vendorReadings}
              maxRows={vendorReadings.length}
              rowKey={(r) => r.id}
            />
          ) : null}
          {sensors.length > 0 ? (
            <Table
              caption={t('device.metrics.sensors.caption')}
              columns={sensorColumns}
              rows={sensors}
              maxRows={sensors.length}
              rowKey={(r) => r.key}
            />
          ) : null}
          {components.length > 0 ? (
            <>
              <p>{t('device.metrics.components.description')}</p>
              <Table
                caption={t('device.metrics.components.caption')}
                columns={componentColumns}
                rows={components}
                maxRows={components.length}
                rowKey={(row) => row.key}
              />
            </>
          ) : null}
          <p className="text-caption text-muted-foreground">{t('device.metrics.series')}</p>
        </div>
      </CardBody>
    </Card>
  )
}
