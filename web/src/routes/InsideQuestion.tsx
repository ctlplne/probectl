// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect, useRef } from 'react'
import { Button } from '../components'
import { useI18n } from '../i18n/useI18n'

/** Agents ask nothing inside a network unless an administrator allows it for that test. */
export function InsideQuestion({
  address,
  mayAllow,
  onAnswer,
}: {
  address: string
  mayAllow: boolean
  onAnswer: (yes: boolean) => void
}) {
  const { t } = useI18n()
  const question = useRef<HTMLParagraphElement>(null)
  // The buttons that had the focus are gone; the question comes before its answers.
  useEffect(() => question.current?.focus(), [])
  return (
    <div className="flex flex-1 flex-col gap-3">
      <p ref={question} role="alert" tabIndex={-1} className="text-data">
        {t(mayAllow ? 'targets.inside.ask' : 'targets.inside.admin', { address })}
      </p>
      <div className="flex justify-end gap-2">
        <Button variant="ghost" onClick={() => onAnswer(false)}>
          {t('targets.inside.back')}
        </Button>
        <Button variant="primary" onClick={() => onAnswer(true)}>
          {t(mayAllow ? 'targets.inside.yes' : 'targets.inside.anyway')}
        </Button>
      </div>
    </div>
  )
}
