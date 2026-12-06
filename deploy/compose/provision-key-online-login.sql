-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Only the online key pool receives this password. Its memberships are
-- assume-only; the ordinary probectl_runtime login has no key role grant.
-- psql reads the secret from its environment; it never appears in argv.
\getenv key_password POSTGRES_KEY_PASSWORD
SELECT 'CREATE ROLE probectl_key_online_login LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB'
 WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'probectl_key_online_login')\gexec
ALTER ROLE probectl_key_online_login WITH NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB PASSWORD :'key_password';
GRANT probectl_app TO probectl_key_online_login WITH INHERIT FALSE, SET TRUE;
GRANT probectl_key_online TO probectl_key_online_login WITH INHERIT FALSE, SET TRUE;
