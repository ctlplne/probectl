-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Until v0.7.16 each edit of an alert rule cut its threshold down to a whole number. The default rule "Packets lost"
-- asked for 0 or more from then on, which is true of every test. Nothing else makes such a rule, so it gets its
-- threshold back. Other rules may have lost a part of theirs, and only the people who wrote them know which.
UPDATE alert_rules SET threshold = 0.05, updated_at = now()
WHERE name = 'Packets lost' AND metric = 'probectl_probe_recent_loss_ratio' AND type = 'threshold' AND comparison = 'gte' AND threshold = 0;
