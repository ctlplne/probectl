-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- The initial tag CHECK contains 40 native fields. The API rejects another
-- 40 introduced since then, but direct app-role SQL could persist them. Add
-- the missing names in a second CHECK without rewriting existing rows. NOT
-- VALID enforces all future INSERT/UPDATE writes; existing rows still need
-- a separate inventory before this constraint can be validated online.
DO $tag_native_keys$
DECLARE target record;
BEGIN
    FOR target IN
        SELECT 'public'::text AS schema_name
        UNION ALL
        SELECT nspname FROM pg_namespace WHERE nspname ~ '^t_[0-9a-f]{32}$'
    LOOP
        IF to_regclass(format('%I.tenant_tag_definitions', target.schema_name)) IS NULL THEN
            CONTINUE;
        END IF;
        IF EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conrelid=to_regclass(format('%I.tenant_tag_definitions', target.schema_name))
                     AND conname='tenant_tag_definitions_reserved_v2_check') THEN
            CONTINUE;
        END IF;
        EXECUTE format($ddl$
            ALTER TABLE %I.tenant_tag_definitions
            ADD CONSTRAINT tenant_tag_definitions_reserved_v2_check
            CHECK (key NOT IN (
                'dst_bgp_as_paths','dst_bgp_first_transit_as','dst_bgp_next_hop_as',
                'dst_bgp_origin_as','dst_bgp_prefix','dst_bgp_provenance','dst_bgp_rpki',
                'dst_k8s_cluster','dst_k8s_namespace','dst_k8s_pod','dst_k8s_pod_uid',
                'dst_k8s_service','dst_k8s_service_uid','dst_k8s_workload',
                'dst_k8s_workload_uid','dst_service','dst_service_provider',
                'dst_service_region','dst_service_status','in_if_role','out_if_role',
                'src_bgp_as_paths','src_bgp_first_transit_as','src_bgp_next_hop_as',
                'src_bgp_origin_as','src_bgp_prefix','src_bgp_provenance','src_bgp_rpki',
                'src_k8s_cluster','src_k8s_namespace','src_k8s_pod','src_k8s_pod_uid',
                'src_k8s_service','src_k8s_service_uid','src_k8s_workload',
                'src_k8s_workload_uid','src_service','src_service_provider',
                'src_service_region','src_service_status'
            )) NOT VALID
        $ddl$, target.schema_name);
    END LOOP;
END
$tag_native_keys$;
