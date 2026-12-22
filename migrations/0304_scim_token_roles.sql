-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- A directory-sync token can be limited to the roles it names. NULL, which every
-- token made before this has, means every role. An empty list is refused, so
-- that "no roles" can never be mistaken for "every role".
ALTER TABLE scim_tokens ADD COLUMN IF NOT EXISTS roles text[];
DO $scim_roles$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.scim_tokens'::regclass AND conname = 'scim_tokens_roles_named') THEN
        ALTER TABLE public.scim_tokens ADD CONSTRAINT scim_tokens_roles_named CHECK (roles IS NULL OR cardinality(roles) > 0);
    END IF;
END
$scim_roles$;
