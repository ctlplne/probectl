// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useI18n } from '../i18n/useI18n'

/** What to do in the first minutes after somebody else announced one's addresses. */
export function RouteSteps({
  prefix,
  watched,
  network,
  carriers,
  signed,
}: {
  /** What is announced: the watched prefix or a part of it. */
  prefix: string
  watched: string
  /** Who announces it. */
  network: string
  /** The networks that passed it on, the nearest first. */
  carriers: string[]
  /** Whom the signed route origins allow, such as "AS64510 up to /24". */
  signed?: string
}) {
  const { t } = useI18n()
  return (
    <details>
      <summary>{t('route.steps.title')}</summary>
      <ol className="flex list-decimal flex-col gap-2 ps-6 pt-2">
        <li>{t('route.steps.yours', { network })}</li>
        <li>
          {carriers.length > 0
            ? t('route.steps.filter', { prefix, network, carriers: carriers.join(', ') })
            : t('route.steps.providers', { prefix, network })}
        </li>
        <li>{t('route.steps.contact', { network })}</li>
        {prefix !== watched ? (
          <li>
            {t('route.steps.smaller', { prefix, watched })}{' '}
            {t(signed ? 'route.steps.signed' : 'route.steps.unsigned', {
              signed: signed ?? '',
              length: `/${prefix.split('/')[1]}`,
            })}
          </li>
        ) : null}
        <li>{t('route.steps.refuse')}</li>
      </ol>
    </details>
  )
}
