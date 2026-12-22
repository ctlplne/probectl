// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState, type FormEvent } from 'react'
import styles from './cost.module.css'
import {
  Button,
  Card,
  CardBody,
  CardHeader,
  ErrorState,
  Field,
  Table,
  type Column,
} from '../components'
import { useBillCheck, type CostBillCheck, type CostBillClass } from '../api/cost'
import { useI18n } from '../i18n/useI18n'
import { formatInteger, formatNumber } from '../i18n/number'
import { DateTime } from '../time/DateTime'

/** The server reads at most this much of a bill. */
const MAX_BILL_BYTES = 32 * 1024 * 1024

const PROVIDERS: Record<string, string> = { aws: 'AWS', azure: 'Azure', gcp: 'Google Cloud' }
const CLASSES: Record<string, string> = {
  internet_egress: 'To the internet',
  inter_region: 'Between regions',
  inter_az: 'Between zones',
}

function readText(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => resolve(typeof reader.result === 'string' ? reader.result : '')
    reader.onerror = () => reject(new Error('The file could not be read.'))
    reader.readAsText(file)
  })
}

async function readBill(file: File): Promise<string> {
  const text =
    file.size > MAX_BILL_BYTES
      ? null
      : file.name.endsWith('.gz')
        ? await new Response(file.stream().pipeThrough(new DecompressionStream('gzip'))).text()
        : await readText(file)
  if (text === null || text.length > MAX_BILL_BYTES)
    throw new Error('This export holds more than 32 MiB. Export its network lines alone.')
  return text
}

/** CostBillCard sets a cloud provider's bill for network traffic beside what
 *  this tenant's own flows carried in the same month. The file is compared
 *  once and kept nowhere. */
export function CostBillCard() {
  const check = useBillCheck()
  const [file, setFile] = useState<File | null>(null)
  function submit(event: FormEvent) {
    event.preventDefault()
    if (!file || check.isPending) return
    check.mutate(() => readBill(file))
  }
  return (
    <Card>
      <CardHeader
        title="Check against a cloud bill"
        description="Compare the network lines of your provider's cost export with this tenant's own stored flows of the same month. The file is read once and not kept."
      />
      <CardBody>
        <form className={styles.mapsForm} onSubmit={submit}>
          <Field
            label="Cost export"
            type="file"
            hint="An AWS Cost and Usage Report or an Azure cost export as CSV, or Google Cloud's billing export as one JSON object per line. Up to 32 MiB; .gz is unpacked."
            accept=".csv,.json,.jsonl,.ndjson,.gz"
            onChange={(event) => setFile(event.target.files?.[0] ?? null)}
          />
          <div>
            <Button variant="primary" type="submit" disabled={!file || check.isPending}>
              {check.isPending ? 'Comparing…' : 'Compare'}
            </Button>
          </div>
        </form>
        {check.isError ? (
          <ErrorState
            description={check.error instanceof Error ? check.error.message : 'Not compared.'}
          />
        ) : null}
        {check.data ? <BillResult check={check.data} /> : null}
      </CardBody>
    </Card>
  )
}

function BillResult({ check }: { check: CostBillCheck }) {
  const { locale } = useI18n()
  const amount = (value: number, signDisplay?: 'exceptZero') =>
    formatNumber(value, locale, {
      minimumFractionDigits: 1,
      maximumFractionDigits: 1,
      signDisplay,
    })
  const money = (value: number | undefined, currency: string, signDisplay?: 'exceptZero') => {
    if (value === undefined) return '—'
    return currency
      ? formatNumber(value, locale, { style: 'currency', currency, signDisplay })
      : formatNumber(value, locale, {
          minimumFractionDigits: 2,
          maximumFractionDigits: 2,
          signDisplay,
        })
  }
  const columns: Column<CostBillClass>[] = [
    { key: 'class', header: 'Traffic', render: (row) => CLASSES[row.class] ?? row.class },
    { key: 'billed', header: 'Billed GB', numeric: true, render: (row) => amount(row.billed_gb) },
    {
      key: 'measured',
      header: 'Measured GB',
      numeric: true,
      render: (row) => amount(row.measured_gb),
    },
    {
      key: 'gap',
      header: 'Difference',
      numeric: true,
      render: (row) => amount(row.difference_gb, 'exceptZero'),
    },
    {
      key: 'billedCost',
      header: 'Billed',
      numeric: true,
      render: (row) => money(row.billed_cost, check.currency),
    },
    {
      key: 'measuredCost',
      header: 'Measured',
      numeric: true,
      render: (row) => money(row.measured_cost, 'USD'),
    },
    {
      key: 'costGap',
      header: 'Difference in cost',
      numeric: true,
      render: (row) => money(row.difference_cost, 'USD', 'exceptZero'),
    },
  ]
  return (
    <div className={styles.mapsForm}>
      <p className={styles.mapsMeta}>
        {PROVIDERS[check.provider] ?? check.provider} bill for {check.month}:{' '}
        {formatInteger(check.lines, locale)} usage lines,{' '}
        {formatInteger(check.network_lines, locale)} of them for network traffic.
        {check.other_month_lines > 0
          ? ` ${formatInteger(check.other_month_lines, locale)} lines of another month are left out.`
          : ''}{' '}
        {check.measured_from && check.measured_until ? (
          <>
            Measured from the flows stored between <DateTime value={check.measured_from} /> and{' '}
            <DateTime value={check.measured_until} />.
          </>
        ) : (
          'No flows of that month are stored, so there is nothing to compare it with.'
        )}
      </p>
      {check.zones_mapped ? null : (
        <div className={styles.notice} role="note" aria-label="bill zones unmapped">
          No zone rules apply to this tenant, so its flows cannot be sorted into these kinds of
          traffic. Set the rules in Cost maps above and compare again.
        </div>
      )}
      <Table
        caption="Billed and measured network traffic"
        columns={columns}
        rows={check.classes}
        rowKey={(row) => row.class}
      />
      {check.classes.some((row) => row.both_ends_billed) ? (
        <p className={styles.mapsMeta}>
          {PROVIDERS[check.provider]} bills a transfer between zones at both ends, so its gigabytes
          are twice the traffic.
        </p>
      ) : null}
      {check.unmatched.length > 0 ? (
        <Table
          caption="Network lines that are not compared"
          columns={[
            { key: 'name', header: 'Line', render: (line) => line.name },
            { key: 'gb', header: 'GB', numeric: true, render: (line) => amount(line.gb) },
            {
              key: 'cost',
              header: 'Billed',
              numeric: true,
              render: (line) => money(line.cost, check.currency),
            },
          ]}
          rows={check.unmatched}
          rowKey={(line) => line.name}
        />
      ) : null}
    </div>
  )
}
