// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState } from 'react'
import { useI18n } from '../i18n/useI18n'
import { Button } from './Button'
import { Icon } from './Icon'

/** Lines to run or paste somewhere else, with a button that copies them all. */
export function CommandBlock({ label, code }: { label: string; code: string }) {
  const { t } = useI18n()
  const [copied, setCopied] = useState('')
  return (
    <div className="flex flex-col items-start gap-2">
      <pre
        className="w-full overflow-x-auto rounded-panel border border-border bg-muted p-3 font-mono text-caption"
        dir="ltr"
        tabIndex={0}
        aria-label={label}
      >
        {code}
      </pre>
      <Button
        size="sm"
        variant="secondary"
        onClick={() => void navigator.clipboard?.writeText(`${code}\n`).then(() => setCopied(code))}
      >
        <Icon name="check" /> {t(copied === code ? 'command.copied' : 'command.copy')}
      </Button>
    </div>
  )
}
