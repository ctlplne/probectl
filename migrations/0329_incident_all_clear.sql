-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Whoever is on call was told that all is well again eleven minutes after it was, because the message waited until the
-- incident closed. 'cleared' says that a channel was told while the incident waits for what may still belong to it.
-- returned says that the trouble came back after that, so that the next all-clear waits until the incident is closed.
ALTER TABLE incident_messages DROP CONSTRAINT IF EXISTS incident_messages_state_check;
ALTER TABLE incident_messages ADD CONSTRAINT incident_messages_state_check
    CHECK (state IN ('known', 'opening', 'opened', 'cleared', 'closed', 'failed')) NOT VALID;
ALTER TABLE incident_messages VALIDATE CONSTRAINT incident_messages_state_check;
ALTER TABLE incident_messages ADD COLUMN IF NOT EXISTS returned boolean NOT NULL DEFAULT false;
