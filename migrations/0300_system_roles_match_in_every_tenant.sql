-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Administrator, Editor and Viewer hold the same permissions in every tenant.
-- Three gaps had opened between the default tenant and the others:
--   * 0116 gave governance.write to the default tenant's administrators only;
--   * 0015 and 0022 gave ai.query to viewers and editors, and metrics.write to
--     editors, in the default tenant only, so a viewer elsewhere could not run
--     the traffic explorer;
--   * 0116, 0132, 0134, 0142 and 0157 skipped tenants that keep their role
--     tables in their own schema.
-- The rules are those of store.Roles.EnsureSystemRoles, which seeds new
-- tenants. Nothing is taken away.
DO $system_roles$
DECLARE
    tenant record;
    schema_name text;
BEGIN
    FOR tenant IN SELECT id FROM public.tenants
        WHERE status IN ('active','suspended') AND audit_write_fenced_at IS NULL
        ORDER BY id
    LOOP
        FOREACH schema_name IN ARRAY ARRAY['public','t_' || replace(lower(tenant.id::text),'-','')]
        LOOP
            IF to_regclass(format('%I.roles',schema_name)) IS NULL
                OR to_regclass(format('%I.role_permissions',schema_name)) IS NULL THEN
                CONTINUE;
            END IF;
            EXECUTE format('INSERT INTO %I.role_permissions(tenant_id,role_id,permission_key)
                SELECT r.tenant_id,r.id,p.key FROM %I.roles r CROSS JOIN public.permissions p
                WHERE r.tenant_id=$1 AND r.is_system AND p.key<>''ir.investigate'' AND (
                    r.slug=''admin''
                    OR (r.slug IN (''viewer'',''editor'') AND (p.key=''ai.query'' OR (p.key LIKE ''%%.read''
                        AND p.key NOT IN (''diagnostics.read'',''fairness.read'',''flow.agreements.read''))))
                    OR (r.slug=''editor'' AND p.key IN (''test.write'',''alert.write'',''incident.write'',''metrics.write'')))
                ON CONFLICT(role_id,permission_key) DO NOTHING',schema_name,schema_name)
                USING tenant.id;
        END LOOP;
    END LOOP;
END
$system_roles$;
