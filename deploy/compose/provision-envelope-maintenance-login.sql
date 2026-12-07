-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Only the one-shot envelope-rewrap command receives this login password.
-- The request-serving login must have no key_rewrap/definer membership.
-- Read the secret from the environment, never from psql argv.
\getenv envelope_password POSTGRES_ENVELOPE_MAINTENANCE_PASSWORD
SELECT 'CREATE ROLE probectl_envelope_maintenance LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB'
 WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'probectl_envelope_maintenance')\gexec
ALTER ROLE probectl_envelope_maintenance WITH PASSWORD :'envelope_password';
GRANT probectl_key_rewrap TO probectl_envelope_maintenance WITH INHERIT FALSE, SET TRUE;
