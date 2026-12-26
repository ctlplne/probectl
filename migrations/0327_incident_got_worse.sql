-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- A channel that was told of a slow page heard nothing when the page began to fail,
-- because each incident was told once. severity is what the channel was told last, so
-- that it hears again of an incident that got worse. It stays empty for messages from
-- before this column, which count as told.
ALTER TABLE incident_messages ADD COLUMN IF NOT EXISTS severity text NOT NULL DEFAULT ''
    CHECK (severity IN ('', 'critical', 'warning', 'info'));
