-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- The API login has no membership in probectl_audit_pruner. Keep this
-- separate login assume-only for app/provider RLS reads and the prune definer.
-- Read the secret from the environment, never from psql argv.
\getenv audit_password POSTGRES_AUDIT_MAINTENANCE_PASSWORD
SELECT 'CREATE ROLE probectl_audit_maintenance LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB'
 WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'probectl_audit_maintenance')\gexec
ALTER ROLE probectl_audit_maintenance WITH PASSWORD :'audit_password';
GRANT probectl_app TO probectl_audit_maintenance WITH INHERIT FALSE, SET TRUE;
GRANT probectl_provider TO probectl_audit_maintenance WITH INHERIT FALSE, SET TRUE;
GRANT probectl_audit_pruner TO probectl_audit_maintenance WITH INHERIT FALSE, SET TRUE;
