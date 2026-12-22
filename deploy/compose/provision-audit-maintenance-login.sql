-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- The API login has no membership in probectl_audit_pruner, and this separate
-- login has no other: it can prune audit records and reach nothing else.
-- Read the secret from the environment, never from psql argv.
\getenv audit_password POSTGRES_AUDIT_MAINTENANCE_PASSWORD
SELECT 'CREATE ROLE probectl_audit_maintenance LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB'
 WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'probectl_audit_maintenance')\gexec
ALTER ROLE probectl_audit_maintenance WITH PASSWORD :'audit_password';
GRANT probectl_audit_pruner TO probectl_audit_maintenance WITH INHERIT FALSE, SET TRUE;
-- Releases before 0.7.11 granted these two as well.
SELECT format('REVOKE %I FROM probectl_audit_maintenance', r.rolname) FROM pg_auth_members m
  JOIN pg_roles r ON r.oid = m.roleid
 WHERE m.member = 'probectl_audit_maintenance'::regrole AND r.rolname IN ('probectl_app', 'probectl_provider')\gexec
