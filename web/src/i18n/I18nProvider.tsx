// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react'
import { DEFAULT_LOCALE, loadMessages, messages, type Locale } from './messages'
import { directionForLocale, documentLocale, resolveLocale, translate } from './core'
import { I18nContext, type I18nContextValue } from './context'

export function I18nProvider({
  children,
  initialLocale,
}: {
  children: ReactNode
  initialLocale?: string
}) {
  const initialRawLocale = initialLocale ?? browserLocale()
  const [wanted, setWanted] = useState<Locale>(() => resolveLocale(initialRawLocale))
  const [htmlLocale, setHTMLLocale] = useState(() => documentLocale(initialRawLocale))
  // The language on the page. It changes once the texts of the wanted one are there: until then
  // the page keeps its language, and a first visit keeps its empty page for a moment.
  const [shown, setShown] = useState<Locale | undefined>(() =>
    messages[wanted] ? wanted : undefined,
  )
  const locale = messages[wanted] ? wanted : shown

  const setResolvedLocale = useCallback((next: Locale) => {
    setWanted(next)
    setHTMLLocale(documentLocale(next))
  }, [])

  useEffect(() => {
    let current = true
    // Without its texts a language reads in English, which is better than no page.
    void loadMessages(wanted)
      .catch(() => undefined)
      .then(() => {
        if (current) setShown(wanted)
      })
    return () => {
      current = false
    }
  }, [wanted])

  useEffect(() => {
    if (locale !== wanted) return
    document.documentElement.lang = htmlLocale
    document.documentElement.dir = directionForLocale(htmlLocale)
  }, [htmlLocale, locale, wanted])

  const value = useMemo<I18nContextValue>(
    () => ({
      locale: locale ?? DEFAULT_LOCALE,
      setLocale: setResolvedLocale,
      t: (key, vars) => translate(locale ?? DEFAULT_LOCALE, key, vars),
    }),
    [locale, setResolvedLocale],
  )

  if (!locale) return null
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>
}

function browserLocale() {
  return document.documentElement.dataset.locale || navigator.language || DEFAULT_LOCALE
}
