// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import { QueryClientProvider } from '@tanstack/react-query'
import { ApiError, apiFetch, isApiStatus, publicFetch } from '../api/client'
import { makeQueryClient } from '../api/queryClient'
import { AuthContext } from '../auth/AuthProvider'
import { identityOf, type Me } from '../auth/identity'
import { ProductIdentity } from '../brand/ProductIdentity'
import { Button, Field, LoadingState } from '../components'
import { useI18n } from '../i18n/useI18n'
import { usePageTitle } from '../lib/pageTitle'
import { TimeProvider } from '../time/TimeProvider'
import { BoardScreen } from './BoardScreen'
import styles from './Screen.module.css'

const ASK_AGAIN = 30_000

/**
 * A screen in a hallway. Nobody signs in there as themselves: it takes a code once, and has a credential of its
 * own from then on, which shows one board. It asks twice a minute who it is, so it knows when the server is gone
 * and what it shows is old, and when somebody has switched it off.
 */
export function ScreenApp() {
  const { t } = useI18n()
  const [me, setMe] = useState<Me | null>()
  const [seen, setSeen] = useState<number>()
  const [lost, setLost] = useState(false)

  const ask = useCallback(
    () =>
      apiFetch<Me>('/me').then(
        (answer) => {
          setMe((known) => (JSON.stringify(known) === JSON.stringify(answer) ? known : answer))
          setSeen(Date.now())
          setLost(false)
        },
        (error: unknown) => {
          if (isApiStatus(error, 401)) setMe(null)
          else setLost(true)
        },
      ),
    [],
  )
  useEffect(() => {
    void ask()
    const again = window.setInterval(() => void ask(), ASK_AGAIN)
    return () => window.clearInterval(again)
  }, [ask])

  // The pages for people lead to the sign-in of the company when they are refused. A screen asks who it is.
  const [client] = useState(() => makeQueryClient((error) => isApiStatus(error, 401) && void ask()))
  const identity = useMemo(
    () => (me?.screen ? { ...identityOf(me), signOut: () => undefined } : undefined),
    [me],
  )

  if (identity && me?.screen) {
    return (
      <AuthContext.Provider value={identity}>
        <TimeProvider>
          <QueryClientProvider client={client}>
            <BoardScreen id={me.screen.dashboard_id} lostSince={lost ? seen : undefined} />
          </QueryClientProvider>
        </TimeProvider>
      </AuthContext.Provider>
    )
  }
  if (me === null) return <ScreenCode onSignedIn={() => void ask()} />
  if (me) return <SomebodyIsHere me={me} onSignedOut={() => setMe(null)} />
  return (
    <main className={styles.door}>
      <ProductIdentity />
      {lost ? <p role="alert">{t('screen.unreachable')}</p> : <LoadingState />}
    </main>
  )
}

/** Where somebody types the code, once. */
function ScreenCode({ onSignedIn }: { onSignedIn: () => void }) {
  const { t } = useI18n()
  const form = useRef<HTMLFormElement>(null)
  const field = () => form.current?.querySelector('input')
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  usePageTitle(t('screen.title'))
  useEffect(() => form.current?.querySelector('input')?.focus(), [])

  async function signIn(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      const answer = await publicFetch('/auth/screen', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code }),
      })
      if (!answer.ok) throw new ApiError(answer.status, '')
      onSignedIn()
    } catch (reason) {
      setError(
        t(
          isApiStatus(reason, 401)
            ? 'screen.code.wrong'
            : isApiStatus(reason, 429)
              ? 'screen.code.tooMany'
              : 'screen.unreachable',
        ),
      )
      field()?.select()
    } finally {
      setBusy(false)
    }
  }
  return (
    <main className={styles.door}>
      <ProductIdentity />
      <h1>{t('screen.code.heading')}</h1>
      <p>{t('screen.code.how')}</p>
      <form ref={form} onSubmit={(event) => void signIn(event)}>
        <Field
          label={t('screen.code.label')}
          value={code}
          placeholder="XXXX-XXXX"
          autoComplete="off"
          autoCapitalize="characters"
          spellCheck={false}
          error={error || undefined}
          onChange={(event) => setCode(event.target.value)}
        />
        <Button type="submit" variant="primary" disabled={busy || code.trim() === ''}>
          {t('screen.code.submit')}
        </Button>
      </form>
    </main>
  )
}

/** Somebody signed in here as themselves. A screen must not keep that. */
function SomebodyIsHere({ me, onSignedOut }: { me: Me; onSignedOut: () => void }) {
  const { t } = useI18n()
  const [failed, setFailed] = useState(false)
  usePageTitle(t('screen.title'))
  return (
    <main className={styles.door}>
      <ProductIdentity />
      <h1>{t('screen.person.heading', { name: me.display_name || me.email })}</h1>
      <p>{t('screen.person.why')}</p>
      <Button
        variant="primary"
        onClick={() => {
          publicFetch('/auth/logout', { method: 'POST' }).then(
            (answer) => (answer.ok ? onSignedOut() : setFailed(true)),
            () => setFailed(true),
          )
        }}
      >
        {t('screen.person.signOut')}
      </Button>
      {failed ? <p role="alert">{t('screen.unreachable')}</p> : null}
    </main>
  )
}
