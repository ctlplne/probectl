// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// The path snapshot as a file: one HTML document that carries its own styles
// and the light theme's token values, runs no script and fetches nothing, so
// it opens the same on any machine, offline, and prints to PDF.

const CLASS_IN_SELECTOR = /\.((?:\\.|[\w-])+)/g

/** Whether a selector names any of the classes the snapshot uses. */
function usesClass(selector: string, used: ReadonlySet<string>) {
  for (const m of selector.matchAll(CLASS_IN_SELECTOR))
    if (used.has(m[1].replace(/\\(.)/g, '$1'))) return true
  return false
}

interface Collected {
  tokens: Map<string, string>
  rules: string[]
}

function collect(list: CSSRuleList, used: ReadonlySet<string>, out: Collected, nested: boolean) {
  for (const rule of Array.from(list)) {
    if ('selectorText' in rule) {
      const style = rule as CSSStyleRule
      const selector = style.selectorText.trim()
      if (selector === ':root' && !nested) {
        // The light theme's values: dark ones sit on [data-theme='dark'].
        for (let i = 0; i < style.style.length; i++) {
          const name = style.style[i]
          if (name.startsWith('--') || name === 'color-scheme')
            out.tokens.set(name, style.style.getPropertyValue(name).trim())
        }
      } else if (selector === ':root' || usesClass(selector, used)) {
        out.rules.push(style.cssText)
      }
    } else if ('media' in rule && 'cssRules' in rule) {
      const media = (rule as CSSMediaRule).media.mediaText
      // The file keeps the light theme whatever the reader's system prefers.
      if (/prefers-color-scheme/i.test(media)) continue
      const inner: Collected = { tokens: out.tokens, rules: [] }
      collect((rule as CSSMediaRule).cssRules, used, inner, true)
      if (inner.rules.length > 0) out.rules.push(`@media ${media} {\n${inner.rules.join('\n')}\n}`)
    } else if ('cssRules' in rule) {
      collect((rule as CSSGroupingRule).cssRules, used, out, nested)
    }
  }
}

/**
 * The styles a snapshot's markup needs, taken from the page's own sheets:
 * the light theme's token values, then every rule that names a class the
 * markup uses (media rules kept around theirs). Fonts are left out: the file
 * fetches nothing, so it falls back to the system fonts the tokens name.
 * With current, the values are those of the theme that the reader has on, for a
 * snapshot that holds pictures drawn in it.
 */
export function snapshotStyles(doc: Document, markup: string, current = false): string {
  const used = new Set<string>()
  for (const m of markup.matchAll(/\bclass="([^"]*)"/g))
    for (const name of m[1].split(/\s+/)) if (name) used.add(name)
  const out: Collected = { tokens: new Map(), rules: [] }
  for (const sheet of Array.from(doc.styleSheets)) {
    let rules: CSSRuleList
    try {
      rules = sheet.cssRules
    } catch {
      continue // a sheet the page may not read
    }
    collect(rules, used, out, false)
  }
  if (current) {
    const now = getComputedStyle(doc.documentElement)
    for (const name of out.tokens.keys()) {
      const value = now.getPropertyValue(name).trim()
      if (value) out.tokens.set(name, value)
    }
  }
  const tokens = Array.from(out.tokens, ([name, value]) => `  ${name}: ${value};`).join('\n')
  return `:root {\n${tokens}\n}\n${out.rules.join('\n')}`
}

/**
 * The snapshot markup made for reading, not using: nothing in it claims to be
 * a control, since the file has no script to answer one.
 */
export function readOnlyMarkup(root: HTMLElement): string {
  root.querySelectorAll('[tabindex]').forEach((el) => el.removeAttribute('tabindex'))
  root.querySelectorAll('[aria-pressed]').forEach((el) => el.removeAttribute('aria-pressed'))
  root.querySelectorAll('[role="button"]').forEach((el) => el.setAttribute('role', 'img'))
  return root.innerHTML
}

const ESCAPES: Readonly<Record<string, string>> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
}

export function escapeHTML(text: string) {
  return text.replace(/[&<>"']/g, (c) => ESCAPES[c])
}

/**
 * The whole file. Its Content-Security-Policy lets it apply its own styles
 * and nothing else: no script runs and nothing is fetched, even if a router's
 * name in it was written to try.
 */
export function snapshotDocument({
  title,
  styles,
  markup,
}: {
  title: string
  styles: string
  markup: string
}): string {
  return `<!doctype html>
<html lang="en" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<meta name="generator" content="probectl">
<title>${escapeHTML(title)}</title>
<style>
body { margin: 0; }
${styles.replace(/<\/style/gi, '<\\/style')}
</style>
</head>
<body>
${markup}
</body>
</html>
`
}

/** A time as a provider reads it: UTC, to the second. */
export function utcTime(value: string | Date): string {
  const date = typeof value === 'string' ? new Date(value) : value
  if (Number.isNaN(date.getTime())) return String(value)
  return `${date.toISOString().slice(0, 19).replace('T', ' ')} UTC`
}
