// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import '@testing-library/jest-dom'
import { expect, afterEach, beforeEach, vi } from 'vitest'
import { cleanup, configure } from '@testing-library/react'
import { toHaveNoViolations } from 'jest-axe'
import { messages } from '../i18n/messages'
import { messages as allMessages } from './allMessages'
import { defaultFetch } from './fetchStub'

expect.extend(toHaveNoViolations)

// A test in another language starts with its texts, as a second visit does.
Object.assign(messages, allMessages)

// Testing Library otherwise gives every findBy*/waitFor query only one second,
// even though Vitest's finite hang detector below the suite is 15 seconds. A
// fully instrumented coverage run can spend more than one second scheduling a
// healthy render on a loaded runner. Keep async UI queries bounded, but give
// them enough headroom to observe that render without turning retries into the
// test oracle. On a computer that is busy with other work, PROBECTL_TEST_WAIT_MS gives them more.
configure({ asyncUtilTimeout: Number(process.env.PROBECTL_TEST_WAIT_MS ?? 5_000) })

// Every test gets a working fetch (the read-only default); CRUD tests override
// it with their own stateful stub via vi.stubGlobal.
beforeEach(() => {
  vi.stubGlobal('fetch', defaultFetch())
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})
