// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

/** One step of a browser test, as the agent's browser runs it. */
export interface BrowserStep {
  name: string
  action: 'goto' | 'fill' | 'click' | 'assert_text' | 'assert_status'
  url?: string
  selector?: string
  field?: string
  value?: string
  status?: number
}

export interface ChromeRecording {
  title: string
  startURL: string
  steps: BrowserStep[]
  /** What the recording holds that a test does not repeat, in words. */
  skipped: string[]
  /** What the recording waited for without saying what it should show. */
  waitedFor: string[]
}

export class RecordingError extends Error {}

interface RecordedStep {
  type?: unknown
  url?: unknown
  value?: unknown
  key?: unknown
  selectors?: unknown
  properties?: unknown
}

/** Recorded by Chrome, and of no use to a test: the page scrolls and waits by itself. */
const HARMLESS = new Set(['setViewport', 'scroll', 'keyUp', 'waitForElement', 'close'])
const MAX_STEPS = 100

/**
 * parseChromeRecording reads what the Recorder panel of Chrome's developer tools
 * exports as JSON, and keeps what a visitor did: open a page, type, click, press
 * Enter. Anything else is named in skipped, so that nobody thinks it is tested.
 */
export function parseChromeRecording(text: string): ChromeRecording {
  let recording: { title?: unknown; steps?: unknown }
  try {
    recording = JSON.parse(text) as typeof recording
  } catch {
    throw new RecordingError('This is not a recording. In Chrome, export it as a JSON file.')
  }
  if (!Array.isArray(recording?.steps))
    throw new RecordingError('This file has no steps. In Chrome, export the recording as JSON.')
  const steps: BrowserStep[] = []
  const skipped = new Set<string>()
  const waitedFor = new Set<string>()
  let startURL = ''
  for (const raw of recording.steps as RecordedStep[]) {
    const type = textOf(raw?.type)
    const selector = selectorOf(raw?.selectors)
    if (type === 'navigate' && typeof raw.url === 'string') {
      if (!/^https?:\/\//.test(raw.url)) continue // about:blank, before the visit begins
      startURL ||= raw.url
      steps.push({ name: `Open ${hostOf(raw.url)}`, action: 'goto', url: raw.url })
    } else if ((type === 'click' || type === 'doubleClick') && selector) {
      steps.push({ name: `Click ${labelOf(raw.selectors)}`, action: 'click', selector })
    } else if (type === 'change' && selector) {
      const last = steps.at(-1)
      const step: BrowserStep = {
        name: `Fill in ${labelOf(raw.selectors)}`,
        action: 'fill',
        selector,
        value: textOf(raw.value),
      }
      // Chrome records each pause in the typing; only the last one has it all.
      if (last?.action === 'fill' && last.selector === selector) steps[steps.length - 1] = step
      else steps.push(step)
    } else if (type === 'keyDown' && raw.key === 'Enter') {
      steps.push({ name: 'Press Enter', action: 'click' })
    } else if (type === 'keyDown' && raw.key === 'Tab') {
      continue
    } else if (type === 'waitForElement' && assertedWords(raw.properties)) {
      // Chrome's "Add assertion": the recording says what the page must show.
      const words = assertedWords(raw.properties)
      steps.push({ name: `Check for "${words}"`, action: 'assert_text', value: words })
    } else if (type === 'waitForElement' && raw.selectors) {
      waitedFor.add(labelOf(raw.selectors))
    } else if (!HARMLESS.has(type)) {
      skipped.add(type || 'a step without a type')
    }
  }
  if (!startURL) throw new RecordingError('The recording never opens a page.')
  if (steps.length > MAX_STEPS)
    throw new RecordingError(`The recording has ${steps.length} steps; a test takes ${MAX_STEPS}.`)
  return {
    title: typeof recording.title === 'string' ? recording.title : '',
    startURL,
    steps,
    skipped: [...skipped],
    waitedFor: [...waitedFor],
  }
}

/** Whether what a step types looks like a secret, and is kept off the screen. */
export function typesASecret(step: BrowserStep): boolean {
  return (
    step.action === 'fill' &&
    /pass|pwd|secret|token|otp|pin\b|cvc|cvv|card/i.test(`${step.selector} ${step.name}`)
  )
}

/** The words that an assertion in a recording expects the element to hold. */
function assertedWords(properties: unknown): string {
  if (!properties || typeof properties !== 'object') return ''
  const { innerText, textContent } = properties as Record<string, unknown>
  return (textOf(innerText) || textOf(textContent)).trim()
}

const hostOf = (url: string) => new URL(url).host
const textOf = (value: unknown) => (typeof value === 'string' ? value : '')

/** The ways Chrome found an element: one list per way, one entry per frame it is in. */
function waysOf(selectors: unknown): string[][] {
  if (!Array.isArray(selectors)) return []
  return selectors
    .map((way: unknown) => (Array.isArray(way) ? way : [way]).map(String))
    .filter((way) => way.length > 0)
}

const isCSS = (selector: string) => !/^(aria|text|xpath|pierce)\//.test(selector)

/**
 * selectorOf picks the way that lasts: an ID or a name survives a redesign, a
 * position on the page does not, and visible words change with the language.
 */
function selectorOf(selectors: unknown): string | undefined {
  const ways = waysOf(selectors)
  const css = ways.filter((way) => way.every(isCSS))
  const best =
    css.find((way) => /[#[]/.test(way.at(-1) ?? '')) ??
    css[0] ??
    ways.find((way) => way.every((part) => part.startsWith('xpath/'))) ??
    ways.find((way) => way.every((part) => /^(aria|text)\//.test(part)))
  return best
    ?.map((part) =>
      part.startsWith('xpath/')
        ? `xpath=${part.slice('xpath/'.length)}`
        : /^(aria|text)\//.test(part)
          ? `text=${part.replace(/^(aria|text)\//, '')}`
          : part,
    )
    .join(' >> ')
}

/** What a person calls the element: the words Chrome read off it, else its selector. */
function labelOf(selectors: unknown): string {
  const ways = waysOf(selectors)
  const words = ways.find((way) => /^(aria|text)\//.test(way.at(-1) ?? ''))?.at(-1)
  return (words?.replace(/^(aria|text)\//, '') ?? selectorOf(selectors) ?? '').slice(0, 60)
}
