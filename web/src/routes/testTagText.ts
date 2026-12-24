// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { TagResolutionItem } from '../api/tags'

/** What the search of the list finds a tag by, such as service:shop. */
export const tagText = ({ key, value }: Pick<TagResolutionItem, 'key' | 'value'>) =>
  `${key}:${value}`

/** The same for the eye: a value may be as long as a page. */
export const shortTagText = (tag: Pick<TagResolutionItem, 'key' | 'value'>) => {
  const text = tagText(tag)
  return text.length > 48 ? `${text.slice(0, 47)}…` : text
}

/** The tags that people gave the test. Those from rules and imports are not theirs to change. */
export const ownTags = (tags: TagResolutionItem[] = []): Record<string, string> =>
  Object.fromEntries(tags.filter((t) => t.source === 'manual').map((t) => [t.key, t.value]))
