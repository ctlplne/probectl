-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- G7-1/G7-5: migration 0070's hash-only SCIM authenticator predated the
-- credential-locator plus tenant-scoped expiry check. Current binaries never
-- call it. Revoke its ambient app privilege, and guard the body too so a
-- privileged maintenance caller cannot revive an expired credential.
CREATE OR REPLACE FUNCTION public.pretenant_authenticate_scim_token(p_token_hash bytea)
RETURNS TABLE(tenant_id uuid)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
    UPDATE public.scim_tokens AS t
       SET last_used_at = now()
     WHERE t.token_hash = p_token_hash
       AND t.revoked_at IS NULL
       AND (t.expires_at IS NULL OR t.expires_at > now())
     RETURNING t.tenant_id
$$;
ALTER FUNCTION public.pretenant_authenticate_scim_token(bytea)
    OWNER TO probectl_pretenant_auth;
REVOKE ALL ON FUNCTION public.pretenant_authenticate_scim_token(bytea)
    FROM PUBLIC, probectl_app, probectl_provider;
