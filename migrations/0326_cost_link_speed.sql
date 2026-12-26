-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- What a line lets through is often less than what its port could do: a provider hands over
-- 20 Mbps on a port of 10 Gbps, and the router only knows the port. 0 means the port's speed.
ALTER TABLE cost_links ADD COLUMN IF NOT EXISTS speed_mbps double precision NOT NULL DEFAULT 0 CHECK (speed_mbps >= 0 AND speed_mbps <= 1e9);
