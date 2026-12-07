-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- G7-1/G7-8: a proposal's initiating account is immutable. A composite FK
-- would make SCIM's existing user deletion fail, while SET NULL would erase
-- the proposer identity required by approved routing-transfer receipts. The
-- trigger checks the physical tenant's users at insert and at an approval
-- transition, while preserving historical proposal rows after user deletion.
-- Legacy proposals with a NULL proposer remain unapprovable. An old row with
-- an orphaned or foreign proposer cannot be approved after this migration.
CREATE OR REPLACE FUNCTION public.probectl_remediation_proposer_fence()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public
AS $remediation_proposer_fence$
DECLARE
    v_valid boolean;
    v_check boolean := TG_OP = 'INSERT';
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
            RAISE EXCEPTION 'remediation proposal tenant is immutable'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.proposed_user_id IS DISTINCT FROM OLD.proposed_user_id THEN
            RAISE EXCEPTION 'remediation proposer is immutable'
                USING ERRCODE = '23514';
        END IF;
        v_check := NEW.state IN ('approved', 'applied')
                   AND NEW.state IS DISTINCT FROM OLD.state;
    END IF;
    IF NEW.state IN ('approved', 'applied') AND NEW.proposed_user_id IS NULL THEN
        RAISE EXCEPTION 'remediation approval requires a proposer'
            USING ERRCODE = '23503';
    END IF;
    IF v_check AND NEW.proposed_user_id IS NOT NULL THEN
        -- TG_TABLE_SCHEMA is database-owned. Resolve users in that same
        -- physical silo; the invoker still passes its tenant RLS policy.
        EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.users WHERE tenant_id=$1 AND id=$2 AND status=''active'')',
                       TG_TABLE_SCHEMA)
            INTO v_valid USING NEW.tenant_id, NEW.proposed_user_id;
        IF NOT v_valid THEN
            RAISE EXCEPTION 'remediation proposer is unavailable in tenant'
                USING ERRCODE = '23503';
        END IF;
    END IF;
    RETURN NEW;
END
$remediation_proposer_fence$;
REVOKE ALL ON FUNCTION public.probectl_remediation_proposer_fence()
    FROM PUBLIC, probectl_app, probectl_provider;

-- The pooled table and every existing physical silo need the same guard.
-- ee/silo installs it on new silos and on catch-up after this migration.
DO $install_remediation_proposer_fence$
DECLARE target record;
BEGIN
    FOR target IN
        SELECT 'public'::text AS schema_name
        UNION ALL
        SELECT nspname FROM pg_namespace WHERE nspname ~ '^t_[0-9a-f]{32}$'
    LOOP
        IF to_regclass(format('%I.remediation_proposals', target.schema_name)) IS NULL THEN
            CONTINUE;
        END IF;
        IF NOT EXISTS (SELECT 1 FROM pg_trigger
            WHERE tgrelid = to_regclass(format('%I.remediation_proposals', target.schema_name))
              AND tgname = 'remediation_proposer_fence' AND NOT tgisinternal) THEN
            EXECUTE format('CREATE TRIGGER remediation_proposer_fence
                BEFORE INSERT OR UPDATE OF tenant_id, proposed_user_id, state
                ON %I.remediation_proposals FOR EACH ROW
                EXECUTE FUNCTION public.probectl_remediation_proposer_fence()',
                target.schema_name);
        END IF;
        EXECUTE format('ALTER TABLE %I.remediation_proposals ENABLE ALWAYS TRIGGER remediation_proposer_fence',
                       target.schema_name);
    END LOOP;
END
$install_remediation_proposer_fence$;
