-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Feedback on an answer now ages out with the answers (PROBECTL_AI_ANSWER_RETENTION
-- and the tenant's ai_answer_retention_days). Row-level security keeps the
-- delete inside the tenant. A silo's own table already allows it.
GRANT DELETE ON ai_feedback TO probectl_app;
