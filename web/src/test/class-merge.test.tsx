// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

/**
 * cn() merges Tailwind classes, and a merge that guesses wrong DELETES styling
 * silently — no error, no failing token test, just an element missing a class.
 *
 * That is not hypothetical: the six semantic type rungs (text-caption, text-data,
 * …) look exactly like text-COLOUR utilities to tailwind-merge, so it grouped
 * them together and dropped the colour. Every primary and danger button rendered
 * its label in the inherited body colour — 2.41:1 in light, 1.53:1 in dark — while
 * the palette tests stayed green, because the tokens were never the problem.
 */
import { describe, expect, test } from 'vitest'
import { render, screen } from '@testing-library/react'
import { cn } from '../lib/cn'
import { Button } from '../components/Button'
import { TextArea } from '../components/TextArea'

const TYPE_RUNGS = ['caption', 'data', 'body', 'title', 'heading', 'display']

describe('class merging', () => {
  test('a type rung never displaces a text colour', () => {
    for (const rung of TYPE_RUNGS) {
      const merged = cn('text-primary-foreground', `text-${rung}`).split(' ')
      expect(merged, `text-${rung} swallowed the text colour`).toContain('text-primary-foreground')
      expect(merged).toContain(`text-${rung}`)
    }
  })

  test('text colours still merge with each other', () => {
    expect(cn('text-foreground', 'text-muted-foreground')).toBe('text-muted-foreground')
  })

  test('type rungs still merge with each other', () => {
    expect(cn('text-body', 'text-caption')).toBe('text-caption')
    expect(cn('text-caption', 'text-sm')).toBe('text-sm')
  })

  test('an explicit caller colour still wins over the component default', () => {
    expect(cn('text-primary-foreground', 'text-destructive')).toBe('text-destructive')
  })

  // The project's own size, radius, depth, motion and layer tokens are names
  // tailwind-merge has never heard of, so it used to keep BOTH sides of an
  // override and let stylesheet order pick: every TextArea kept h-control next
  // to its h-auto and rendered one line tall whatever its rows said.
  test.each([
    ['h-control', 'h-auto'],
    ['h-control-sm', 'h-9'],
    ['h-row', 'h-full'],
    ['h-topbar', 'h-auto'],
    ['min-h-touch', 'min-h-0'],
    ['min-w-touch', 'min-w-0'],
    ['w-sidebar', 'w-full'],
    ['max-w-content', 'max-w-none'],
    ['z-sticky', 'z-modal'],
    ['z-overlay', 'z-10'],
    ['duration-fast', 'duration-slow'],
    ['ease-standard', 'ease-emphasized'],
    ['rounded-control', 'rounded-none'],
    ['rounded-panel', 'rounded-pill'],
    ['shadow-elevation1', 'shadow-none'],
    ['tracking-snug', 'tracking-wide'],
    ['animate-panel-in', 'animate-none'],
    ['p-panel-padding', 'p-0'],
    ['gap-comfortable', 'gap-2'],
    ['px-cell-inline', 'px-3'],
  ])('a caller override replaces the %s token', (token, override) => {
    expect(cn(token, override)).toBe(override)
    expect(cn(override, token)).toBe(token)
  })

  test('tokens in different groups never displace each other', () => {
    const merged = cn(
      'h-control min-w-touch min-h-touch rounded-control shadow-elevation1 duration-fast ease-standard z-sticky',
    )
    expect(merged.split(' ')).toHaveLength(8)
  })

  test('a text area grows to its rows instead of keeping the one-line control height', () => {
    render(<TextArea label="Ranges" rows={3} />)
    const shell = screen.getByLabelText('Ranges').parentElement?.className.split(' ') ?? []
    expect(shell).toContain('h-auto')
    expect(shell).not.toContain('h-control')
  })

  // The end-to-end proof: the class the contrast depends on reaches the DOM.
  test.each([
    ['primary', 'text-primary-foreground', 'bg-primary'],
    ['danger', 'text-destructive-foreground', 'bg-destructive'],
  ] as const)('a %s button carries its paired foreground AND its type rung', (variant, fg, bg) => {
    render(
      <Button variant={variant} size="md">
        Run
      </Button>,
    )
    const classes = screen.getByRole('button', { name: 'Run' }).className.split(' ')
    expect(classes, `${variant} button lost ${fg}`).toContain(fg)
    expect(classes).toContain(bg)
    expect(classes).toContain('text-data')
  })
})
