// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

/** Where an agent waits for the router on its own computer. */
export const ROUTES_LISTEN = '127.0.0.1:1790'

const [ADDRESS, PORT] = ROUTES_LISTEN.split(':')
const TARGET = "sudo vtysh -c 'configure terminal' -c 'router bgp' -c 'bmp targets probectl' \\"

/**
 * What tells FRRouting to connect to the agent beside it. It only makes the router talk: no route changes. An older
 * version does not know the first command, and must not stop at it before the rest is saved, so there are two. What
 * the router chose comes first, because FRRouting 10.3 tells only half of it later.
 */
export const FRR_CHOICES = [
  TARGET,
  "  -c 'bmp monitor ipv4 unicast loc-rib' -c 'bmp monitor ipv6 unicast loc-rib'",
].join('\n')

export const FRR_CONNECT = [
  TARGET,
  "  -c 'bmp monitor ipv4 unicast post-policy' -c 'bmp monitor ipv6 unicast post-policy' \\",
  `  -c 'bmp connect ${ADDRESS} port ${PORT} min-retry 1000 max-retry 30000' \\`,
  "  -c 'end' -c 'write memory'",
].join('\n')
