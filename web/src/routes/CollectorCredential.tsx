// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { CommandBlock } from '../components/CommandBlock'
import { useI18n } from '../i18n/useI18n'

const LINES = {
  snmpv2c: ['PROBECTL_DEVICE_CRED_SNMP_COMMUNITY=<community>'],
  snmpv3: [
    'PROBECTL_DEVICE_CRED_SNMP_USERNAME=<user>',
    'PROBECTL_DEVICE_CRED_SNMP_AUTH_PASS=<authentication password>',
    'PROBECTL_DEVICE_CRED_SNMP_PRIV_PASS=<encryption password>',
  ],
  gnmi: [
    'PROBECTL_DEVICE_CRED_GNMI_USERNAME=<user>',
    'PROBECTL_DEVICE_CRED_GNMI_PASSWORD=<password>',
  ],
} as const

/** How to give a collector the login of a device. It goes to the computer where the collector
 *  runs, and never through this server. */
export function CollectorCredential({
  kind,
  collector,
}: {
  kind: keyof typeof LINES
  collector: string
}) {
  const { t } = useI18n()
  return (
    <div className="flex flex-col gap-3 rounded-panel border border-border p-3" role="note">
      <p className="text-data">{t('collectorCredential.why', { name: collector })}</p>
      <CommandBlock label={t('collectorCredential.lines')} code={LINES[kind].join('\n')} />
      <p className="text-caption text-muted-foreground">
        {t('collectorCredential.after', { name: kind === 'gnmi' ? 'gnmi' : 'snmp' })}
      </p>
    </div>
  )
}
