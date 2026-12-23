// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { ar } from '../i18n/messages.ar'
import { es } from '../i18n/messages.es'
import { messages as fetched, pseudoLocalized, type Catalog, type Locale } from '../i18n/messages'

/** Every language at once. The console fetches them one by one; a test compares them. */
export const messages: Record<Locale, Catalog> = {
  en: fetched.en,
  es,
  ar: { ...fetched.en, ...ar },
  'en-xa': pseudoLocalized(),
}
