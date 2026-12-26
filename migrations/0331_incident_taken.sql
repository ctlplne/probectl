-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Nobody could say "I am on it": two people looked for the same cause, or nobody did because each thought that the other
-- was. taken_by is the user who has the incident, or empty.
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS taken_by text NOT NULL DEFAULT '';
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS taken_at timestamptz;
