-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- An operator can also configure a SolarWinds Orion server as a live import
-- source (docs/nms-import.md). A live Orion plan reads its nodes, groups and
-- alert rules through the stages and cursors that a PRTG plan already uses, so
-- only the rule on which sources may hold a fetch configuration widens.

-- lock-ok: replaces an existing check with an additive superset in one
-- transaction. The new NOT VALID check avoids an existing row scan.
ALTER TABLE nms_import_sources
    DROP CONSTRAINT IF EXISTS nms_import_sources_fetch_shape_check;
ALTER TABLE nms_import_sources
    ADD CONSTRAINT nms_import_sources_fetch_shape_check CHECK (
        config_version >= 0 AND (
            (https_origin IS NULL AND credential_ref IS NULL AND NOT fetch_enabled)
            OR (
                source_kind IN ('librenms', 'prtg', 'orion') AND https_origin IS NOT NULL
                AND credential_ref IS NOT NULL AND config_version > 0
                AND octet_length(https_origin) BETWEEN 9 AND 1024
                AND https_origin LIKE 'https://%'
                AND https_origin !~ '[@?#[:space:]]'
                AND octet_length(credential_ref) BETWEEN 1 AND 512
                AND credential_ref ~ '^(vault|cyberark|aws|azure|gcp):'
            )
        )
    ) NOT VALID;
