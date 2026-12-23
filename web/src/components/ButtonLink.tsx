// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { Link, type LinkProps } from 'react-router-dom'
import { cn } from '../lib/cn'
import { button, type ButtonSize, type ButtonVariant } from './buttonClass'

/** A link that is the thing to do next: it looks like a button, and still opens in a new tab. */
export function ButtonLink({
  variant = 'secondary',
  size = 'md',
  className,
  ...rest
}: LinkProps & { variant?: ButtonVariant; size?: ButtonSize }) {
  return <Link className={cn(button({ variant, size }), className)} {...rest} />
}
