// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState } from 'react'
import { useI18n } from '../i18n/useI18n'
import { cn } from '../lib/cn'
import { Button } from './Button'
import { Icon } from './Icon'

/** Lines to run or paste somewhere else, with a button that copies them all. A long line wraps
 *  on the page, and is copied as the one line it is. */
export function CommandBlock({
  label,
  code,
  prose = false,
  heading = false,
}: {
  label: string
  code: string
  prose?: boolean
  /** Shows the label above the block, for more than one block in a row. */
  heading?: boolean
}) {
  const { t } = useI18n()
  const [copied, setCopied] = useState('')
  return (
    <div className="flex flex-col items-start gap-2">
      {heading ? <span className="text-label font-medium">{label}</span> : null}
      <pre
        className={cn(
          'w-full whitespace-pre-wrap rounded-panel border border-border bg-muted p-3 text-caption wrap-anywhere',
          prose ? 'font-sans' : 'font-mono',
        )}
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
        {copied === code ? <Icon name="check" /> : null}
        {t(copied === code ? 'command.copied' : 'command.copy')}
      </Button>
    </div>
  )
}
