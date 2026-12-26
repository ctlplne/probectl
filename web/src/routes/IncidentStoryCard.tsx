// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { ChangeCandidate, Incident } from '../api/incidents'
import { useAuth } from '../auth/useAuth'
import { ButtonLink } from '../components/ButtonLink'
import { formatDuration } from '../i18n/number'
import { useI18n } from '../i18n/useI18n'
import { useTime } from '../time/useTime'
import { announcementIn, routeHref, storyOf, trafficHref } from './incidentStory'
import { RouteSteps } from './RouteSteps'

const NAMED = 3

/** What happened, in two or three plain sentences, before any of the evidence. */
export function IncidentStory({
  incident,
  changes,
}: {
  incident: Incident
  changes: ChangeCandidate[]
}) {
  const { t, locale } = useI18n()
  const { format } = useTime()
  const { permissions } = useAuth()
  const story = storyOf(incident, changes)
  const traffic = permissions.includes('flow.read') ? trafficHref(incident) : undefined
  const route = permissions.includes('events.read') ? routeHref(incident) : undefined
  const announced = announcementIn(incident)
  const lasted = formatDuration(story.seconds, locale)
  const more = story.also.length - NAMED
  return (
    <div className="flex flex-col gap-2 pb-4 text-body">
      {story.what ? <p className="text-title">{asSentence(story.what)}</p> : null}
      <p>
        {t(
          story.state === 'seen' && story.seconds < 1
            ? 'incidents.story.once'
            : `incidents.story.${story.state}`,
          {
            from: format(incident.started_at).text,
            to: format(incident.last_seen_at).text,
            lasted,
          },
        )}{' '}
        {incident.status === 'open'
          ? story.state === 'stopped'
            ? t('incidents.story.closesSoon')
            : ''
          : incident.resolution
            ? t(`incidents.story.resolution.${incident.resolution}`)
            : ''}
      </p>
      {story.also.length > 0 ? (
        <p>
          {t('incidents.story.also', {
            list: [
              ...story.also.slice(0, NAMED),
              ...(more > 0 ? [t('incidents.story.more', { count: more })] : []),
            ].join('; '),
          })}
        </p>
      ) : null}
      {story.change ? (
        <p>
          {t('incidents.story.change', {
            change: story.change.title,
            before: formatDuration(story.change.seconds, locale),
          })}
        </p>
      ) : null}
      {route || traffic ? (
        <p className="flex flex-wrap gap-2">
          {route ? (
            <ButtonLink to={route} size="sm">
              {t('incidents.story.route')}
            </ButtonLink>
          ) : null}
          {traffic ? (
            <ButtonLink to={traffic} size="sm">
              {t('incidents.story.traffic')}
            </ButtonLink>
          ) : null}
        </p>
      ) : null}
      {announced ? <RouteSteps {...announced} network={announced.origin} /> : null}
    </div>
  )
}

function asSentence(text: string): string {
  const upper = text.charAt(0).toUpperCase() + text.slice(1)
  return /[.!?…]$/.test(upper) ? upper : `${upper}.`
}
