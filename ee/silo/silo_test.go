// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package silo

import (
	"strings"
	"testing"
)

func TestNaming(t *testing.T) {
	id := "3FA2BC10-1234-5678-9ABC-DEF012345678"
	if s := SchemaName(id); s != "t_3fa2bc10123456789abcdef012345678" {
		t.Fatalf("schema: %s", s)
	}
	if d := CHDatabase(id); d != "probectl_t_3fa2bc10123456789abcdef012345678" {
		t.Fatalf("ch db: %s", d)
	}
	if n := BusNamespace("acme"); n != "t-acme" {
		t.Fatalf("bus ns: %s", n)
	}
	if p := ObjectPrefix(id); p != "silo/3fa2bc10-1234-5678-9abc-def012345678" {
		t.Fatalf("object prefix: %s", p)
	}
}

func TestParseDataPlanes(t *testing.T) {
	planes, err := ParseDataPlanes("eu=https://ch-eu:8123; us = http://ch-us:8123 ")
	if err != nil || len(planes) != 2 || planes["eu"].CHURL != "https://ch-eu:8123" || planes["us"].CHURL != "http://ch-us:8123" {
		t.Fatalf("parse: %+v %v", planes, err)
	}
	if got := PlaneNames(planes); strings.Join(got, ",") != "eu,us" {
		t.Fatalf("names: %v", got)
	}
	if p, err := ParseDataPlanes(""); err != nil || len(p) != 0 {
		t.Fatalf("empty: %v %v", p, err)
	}
	for _, bad := range []string{"justname", "eu=", "=url", "eu=ftp://x", "eu=https://a;eu=https://b"} {
		if _, err := ParseDataPlanes(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestCloudTopologySiloCascadePlannedOnProvisionAndCatchUp(t *testing.T) {
	const table = "cloud_topology_inventories"
	const schema = "t_3fa2bc10123456789abcdef012345678"
	tables := []string{table}
	for _, plan := range [][]string{
		ProvisionPlan(schema, tables),
		CatchUpPlan(schema, Catalog{TenantTables: tables, SchemaTables: tables}),
	} {
		statements := strings.Join(plan, "\n")
		for _, want := range []string{
			`ALTER TABLE "` + schema + `"."` + table + `" ADD CONSTRAINT cloud_topology_inventories_tenant_id_fkey`,
			`FOREIGN KEY (tenant_id) REFERENCES public.tenants (id) ON DELETE CASCADE`,
		} {
			if !strings.Contains(statements, want) {
				t.Fatalf("cloud inventory plan is missing %q", want)
			}
		}
	}
}

func TestSyslogReplaySiloKeepsInsertOnlyAppGrant(t *testing.T) {
	const schema = "t_3fa2bc10123456789abcdef012345678"
	const table = `"` + schema + `"."device_syslog_replay"`
	for _, plan := range [][]string{
		ProvisionPlan(schema, []string{"device_syslog_replay"}),
		CatchUpPlan(schema, Catalog{TenantTables: []string{"device_syslog_replay"}, SchemaTables: []string{"device_syslog_replay"}}),
	} {
		joined := strings.Join(plan, "\n")
		for _, want := range []string{
			"REVOKE ALL ON " + table + " FROM probectl_app, probectl_provider",
			"GRANT INSERT ON " + table + " TO probectl_app",
			"GRANT USAGE ON SCHEMA \"" + schema + "\" TO probectl_syslog_replay_eraser",
			"GRANT SELECT, DELETE ON " + table + " TO probectl_syslog_replay_eraser",
			"CREATE POLICY tenant_schema_isolation ON " + table + " AS RESTRICTIVE",
		} {
			if !strings.Contains(joined, want) {
				t.Fatalf("silo replay plan missing %q", want)
			}
		}
		if strings.Contains(joined, "GRANT SELECT, INSERT, UPDATE, DELETE ON "+table) {
			t.Fatal("silo replay ledger grants mutable access to app role")
		}
	}
}

func TestRemediationProposerFencePlannedForProvisionAndCatchUp(t *testing.T) {
	const schema = "t_3fa2bc10123456789abcdef012345678"
	const table = `"` + schema + `"."remediation_proposals"`
	for _, plan := range [][]string{
		ProvisionPlan(schema, []string{"remediation_proposals", "users"}),
		CatchUpPlan(schema, Catalog{TenantTables: []string{"remediation_proposals", "users"}, SchemaTables: []string{"remediation_proposals", "users"}}),
	} {
		joined := strings.Join(plan, "\n")
		for _, want := range []string{
			"BEFORE INSERT OR UPDATE OF tenant_id, proposed_user_id, state",
			"ON " + table + " FOR EACH ROW",
			"ALTER TABLE " + table + " ENABLE ALWAYS TRIGGER remediation_proposer_fence",
		} {
			if strings.Count(joined, want) != 1 {
				t.Fatalf("silo remediation plan wants one %q", want)
			}
		}
	}
	if got := remediationProposerPlan(schema, []string{"users"}); len(got) != 0 {
		t.Fatal("proposer fence planned without the proposal table")
	}
}

// TestProvisionPlan pins the schema-provisioning recipe: schema + grants,
// then per tenant-owned table LIKE-copy + recreated RLS (defense-in-depth on
// top of physical separation) + DML grants — and the provider-owned deny
// list excluded.
func TestProvisionPlan(t *testing.T) {
	plan := ProvisionPlan("t_abc", []string{
		"tests", "agents", "audit_events", "audit_subject_erasures",
		"ir_attribution_records", "ir_attribution_heads",
		"ir_key_shred_records", "ir_key_shred_heads",
		"break_glass_grants", "tenant_retention",
		"credential_locators", "agent_identity_revocations",
	})
	joined := strings.Join(plan, "\n")

	for _, want := range []string{
		`CREATE SCHEMA IF NOT EXISTS "t_abc"`,
		`GRANT USAGE ON SCHEMA "t_abc" TO probectl_app`,
		`GRANT USAGE ON SCHEMA "t_abc" TO probectl_provider`,
		`CREATE TABLE IF NOT EXISTS "t_abc"."agents" (LIKE public."agents" INCLUDING ALL)`,
		`CREATE TABLE IF NOT EXISTS "t_abc"."tests" (LIKE public."tests" INCLUDING ALL)`,
		`ALTER TABLE "t_abc"."tests" ENABLE ROW LEVEL SECURITY`,
		`ALTER TABLE "t_abc"."tests" FORCE ROW LEVEL SECURITY`,
		`CREATE POLICY tenant_isolation ON "t_abc"."tests"`,
		`GRANT SELECT, INSERT, UPDATE, DELETE ON "t_abc"."tests" TO probectl_app`,
		`REVOKE ALL ON "t_abc"."audit_events" FROM probectl_app`,
		`GRANT SELECT, INSERT ON "t_abc"."audit_events" TO probectl_app`,
		`GRANT SELECT, INSERT ON "t_abc"."audit_events" TO probectl_audit_pruner`,
		// AUD-04: the provider gets NO direct grant on audit_events.
		`REVOKE ALL ON "t_abc"."audit_events" FROM probectl_provider`,
		`REVOKE ALL ON "t_abc"."audit_subject_erasures" FROM probectl_app`,
		`GRANT SELECT, INSERT ON "t_abc"."audit_subject_erasures" TO probectl_app`,
		`GRANT SELECT, INSERT, DELETE ON "t_abc"."audit_subject_erasures" TO probectl_provider`,
		`CREATE TABLE IF NOT EXISTS "t_abc"."ir_attribution_records" (LIKE public."ir_attribution_records" INCLUDING ALL)`,
		`REVOKE ALL ON "t_abc"."ir_attribution_records" FROM probectl_app`,
		`REVOKE ALL ON "t_abc"."ir_attribution_records" FROM probectl_provider`,
		`GRANT SELECT, INSERT ON "t_abc"."ir_attribution_records" TO probectl_provider`,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("plan missing %q", want)
		}
	}
	for _, providerOwned := range []string{
		"break_glass_grants", "tenant_retention",
		"credential_locators", "agent_identity_revocations",
		"ir_attribution_heads", "ir_key_shred_records", "ir_key_shred_heads",
	} {
		if strings.Contains(joined, providerOwned) {
			t.Errorf("provider-owned table %s must never enter a tenant silo", providerOwned)
		}
	}
	// AUD-04: the provider role must get no direct grant on audit_events.
	if strings.Contains(joined, `ON "t_abc"."audit_events" TO probectl_provider`) {
		t.Errorf("provider must hold no direct grant on silo audit_events:\n%s", joined)
	}
	// Order: schema first, grants before any table.
	if !strings.HasPrefix(plan[0], "CREATE SCHEMA") {
		t.Error("schema must be created first")
	}
	assertAuditWriteFencePlan(t, joined, "audit_events", "probectl_app, probectl_audit_pruner")
	assertAuditWriteFencePlan(
		t,
		joined,
		"audit_subject_erasures",
		"probectl_app, probectl_provider",
	)
	assertNoAuditWriteFencePlan(t, joined, "tests")
	assertTenantWriteFencePlan(t, joined, "tests")
}

func TestProspectCollectionDeadlineIsInstalledForSiloCreationAndCatchUp(t *testing.T) {
	const schema = "t_11111111111141118111111111111111"
	tables := []string{"prospect_engagements"}
	for _, plan := range [][]string{ProvisionPlan(schema, tables), CatchUpPlan(schema, Catalog{TenantTables: tables, SchemaTables: tables})} {
		joined := strings.Join(plan, "\n")
		for _, statement := range []string{
			`CREATE TRIGGER prospect_collection_deadline AFTER INSERT OR UPDATE OF ends_at, converted_at ON "` + schema + `"."prospect_engagements"`,
			`FOR EACH ROW EXECUTE FUNCTION public.probectl_project_prospect_collection_deadline()`,
			`ALTER TABLE "` + schema + `"."prospect_engagements" ENABLE ALWAYS TRIGGER prospect_collection_deadline`,
		} {
			if !strings.Contains(joined, statement) {
				t.Fatal("silo plan is missing the collection deadline projection", statement)
			}
		}
	}
}

func TestEntityRegistryForeignKeysFollowAllSiloCopies(t *testing.T) {
	tables := []string{"tests", "entity_contexts", "entity_path_test_contexts", "entity_agent_contexts", "entity_source_contexts", "entities", "entity_evidence", "entity_links", "incidents", "incident_signals", "incident_correlation_overrides", "entity_fault_receipts", "nms_import_sources", "nms_import_plans", "nms_import_pages", "nms_import_rows", "nms_import_provenance", "nms_import_capture_steps", "nms_import_groups", "nms_import_group_members", "nms_import_poll_proposals", "alert_rules", "nms_import_alert_bindings"}
	for name, plan := range map[string][]string{
		"provision": ProvisionPlan("t_abc", tables),
		"catch-up":  CatchUpPlan("t_abc", Catalog{TenantTables: tables}),
	} {
		t.Run(name, func(t *testing.T) {
			joined := strings.Join(plan, "\n")
			lastCopy := -1
			for _, table := range tables {
				copyAt := strings.Index(joined, `CREATE TABLE IF NOT EXISTS "t_abc"."`+table+`"`)
				if copyAt < 0 {
					t.Fatalf("registry silo plan missing %s table", table)
				}
				if copyAt > lastCopy {
					lastCopy = copyAt
				}
			}
			firstFK := strings.Index(joined, `ADD CONSTRAINT "fx2_context_tenant_fk"`)
			if lastCopy < 0 || firstFK < lastCopy {
				t.Fatalf("registry foreign keys precede silo table copies: %s", joined)
			}
			indexAt := strings.Index(joined, `CREATE UNIQUE INDEX IF NOT EXISTS "fx2_tests_tenant_id_id_uidx" ON "t_abc"."tests"`)
			if indexAt < lastCopy || indexAt > firstFK {
				t.Fatalf("path test FK target index must follow silo copies and precede foreign keys")
			}
			incidentIndexAt := strings.Index(joined, `CREATE UNIQUE INDEX IF NOT EXISTS "fx2_incidents_tenant_id_id_uidx" ON "t_abc"."incidents"`)
			if incidentIndexAt < lastCopy || incidentIndexAt > firstFK {
				t.Fatal("signal FK target index must follow silo copies and precede foreign keys")
			}
			signalIndexAt := strings.Index(joined, `CREATE UNIQUE INDEX IF NOT EXISTS "fx2_incident_signals_tenant_id_id_uidx" ON "t_abc"."incident_signals"`)
			if signalIndexAt < lastCopy || signalIndexAt > firstFK {
				t.Fatal("override signal FK target index must follow silo copies and precede foreign keys")
			}
			alertIndexAt := strings.Index(joined, `CREATE UNIQUE INDEX IF NOT EXISTS "fx2b_alert_rules_tenant_id_id_uidx" ON "t_abc"."alert_rules"`)
			if alertIndexAt < lastCopy || alertIndexAt > firstFK {
				t.Fatal("imported alert FK target index must follow silo copies and precede foreign keys")
			}
			wants := []string{
				`ADD CONSTRAINT "fx2_context_tenant_fk" FOREIGN KEY (tenant_id) REFERENCES public.tenants (id)`,
				`ADD CONSTRAINT "fx2_path_test_fk" FOREIGN KEY (tenant_id, test_id) REFERENCES "t_abc"."tests" (tenant_id, id)`,
				`ADD CONSTRAINT "fx2_path_context_fk" FOREIGN KEY (tenant_id, context_id) REFERENCES "t_abc"."entity_contexts" (tenant_id, id)`,
				`ADD CONSTRAINT "fx2_agent_context_fk" FOREIGN KEY (tenant_id, context_id) REFERENCES "t_abc"."entity_contexts" (tenant_id, id)`,
				`ADD CONSTRAINT "fx2_source_context_fk" FOREIGN KEY (tenant_id, context_id) REFERENCES "t_abc"."entity_contexts" (tenant_id, id)`,
				`ADD CONSTRAINT "fx2_source_agent_context_fk" FOREIGN KEY (tenant_id, agent_id, context_id) REFERENCES "t_abc"."entity_agent_contexts" (tenant_id, agent_id, context_id) ON UPDATE CASCADE`,
				`ADD CONSTRAINT "fx2_source_anchor_fk" FOREIGN KEY (tenant_id, context_id, anchor_entity_id) REFERENCES "t_abc"."entities" (tenant_id, context_id, id) ON DELETE SET NULL (anchor_entity_id)`,
				`ADD CONSTRAINT "fx2_entity_context_fk" FOREIGN KEY (tenant_id, context_id) REFERENCES "t_abc"."entity_contexts" (tenant_id, id)`,
				`ADD CONSTRAINT "fx2_interface_parent_fk" FOREIGN KEY (tenant_id, context_id, parent_entity_id) REFERENCES "t_abc"."entities" (tenant_id, context_id, id)`,
				`ADD CONSTRAINT "fx2_evidence_entity_fk" FOREIGN KEY (tenant_id, context_id, entity_id) REFERENCES "t_abc"."entities" (tenant_id, context_id, id)`,
				`ADD CONSTRAINT "fx2_evidence_support_fk" FOREIGN KEY (tenant_id, context_id, support_evidence_id) REFERENCES "t_abc"."entity_evidence" (tenant_id, context_id, id)`,
				`ADD CONSTRAINT "fx2_link_from_fk" FOREIGN KEY (tenant_id, context_id, from_entity_id)`,
				`ADD CONSTRAINT "fx2_link_to_fk" FOREIGN KEY (tenant_id, context_id, to_entity_id)`,
				`ADD CONSTRAINT "fx2_link_evidence_fk" FOREIGN KEY (tenant_id, context_id, evidence_id)`,
				`ADD CONSTRAINT "fx2_incident_entity_fk" FOREIGN KEY (tenant_id, entity_context_id, entity_id) REFERENCES "t_abc"."entities" (tenant_id, context_id, id) ON DELETE SET NULL (entity_id)`,
				`ADD CONSTRAINT "fx2_signal_entity_fk" FOREIGN KEY (tenant_id, entity_context_id, entity_id) REFERENCES "t_abc"."entities" (tenant_id, context_id, id) ON DELETE SET NULL (entity_id)`,
				`ADD CONSTRAINT "fx2_signal_incident_fk" FOREIGN KEY (tenant_id, incident_id) REFERENCES "t_abc"."incidents" (tenant_id, id)`,
				`ADD CONSTRAINT "fx2_override_entity_fk" FOREIGN KEY (tenant_id, entity_context_id, entity_id) REFERENCES "t_abc"."entities" (tenant_id, context_id, id) ON DELETE SET NULL (entity_id)`,
				`ADD CONSTRAINT "fx2_override_source_fk" FOREIGN KEY (tenant_id, source_incident_id) REFERENCES "t_abc"."incidents" (tenant_id, id)`,
				`ADD CONSTRAINT "fx2_override_detached_fk" FOREIGN KEY (tenant_id, detached_incident_id) REFERENCES "t_abc"."incidents" (tenant_id, id)`,
				`ADD CONSTRAINT "fx2_override_signal_fk" FOREIGN KEY (tenant_id, source_signal_id) REFERENCES "t_abc"."incident_signals" (tenant_id, id)`,
				`ADD CONSTRAINT "fx2_fault_receipt_tenant_fk" FOREIGN KEY (tenant_id) REFERENCES public.tenants (id)`,
				`ADD CONSTRAINT "fx2_fault_receipt_incident_fk" FOREIGN KEY (tenant_id, incident_id) REFERENCES "t_abc"."incidents" (tenant_id, id)`,
				`ADD CONSTRAINT "fx2b_source_context_fk" FOREIGN KEY (tenant_id, context_id) REFERENCES "t_abc"."entity_contexts" (tenant_id, id)`,
				`ADD CONSTRAINT "fx2b_plan_source_fk" FOREIGN KEY (tenant_id, context_id, source_id) REFERENCES "t_abc"."nms_import_sources" (tenant_id, context_id, id)`,
				`ADD CONSTRAINT "fx2b_page_plan_fk" FOREIGN KEY (tenant_id, context_id, plan_id) REFERENCES "t_abc"."nms_import_plans" (tenant_id, context_id, id)`,
				`ADD CONSTRAINT "fx2b_capture_step_plan_fk" FOREIGN KEY (tenant_id, context_id, plan_id) REFERENCES "t_abc"."nms_import_plans" (tenant_id, context_id, id)`,
				`ADD CONSTRAINT "fx2b_row_plan_fk" FOREIGN KEY (tenant_id, context_id, plan_id) REFERENCES "t_abc"."nms_import_plans" (tenant_id, context_id, id)`,
				`ADD CONSTRAINT "fx2b_row_entity_fk" FOREIGN KEY (tenant_id, context_id, target_entity_id) REFERENCES "t_abc"."entities" (tenant_id, context_id, id) ON DELETE SET NULL (target_entity_id)`,
				`ADD CONSTRAINT "fx2b_provenance_source_fk" FOREIGN KEY (tenant_id, context_id, source_id) REFERENCES "t_abc"."nms_import_sources" (tenant_id, context_id, id)`,
				`ADD CONSTRAINT "fx2b_provenance_plan_source_fk" FOREIGN KEY (tenant_id, context_id, plan_id, source_id) REFERENCES "t_abc"."nms_import_plans" (tenant_id, context_id, id, source_id) ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED`,
				`ADD CONSTRAINT "fx2b_provenance_row_fk" FOREIGN KEY (tenant_id, context_id, plan_id, object_kind, external_id) REFERENCES "t_abc"."nms_import_rows" (tenant_id, context_id, plan_id, object_kind, external_id) ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED`,
				`ADD CONSTRAINT "fx2b_provenance_entity_fk" FOREIGN KEY (tenant_id, context_id, entity_id) REFERENCES "t_abc"."entities" (tenant_id, context_id, id) ON DELETE CASCADE`,
				`ADD CONSTRAINT "fx2b_group_source_fk" FOREIGN KEY (tenant_id, context_id, source_id) REFERENCES "t_abc"."nms_import_sources" (tenant_id, context_id, id)`,
				`ADD CONSTRAINT "fx2b_group_plan_fk" FOREIGN KEY (tenant_id, context_id, plan_id, source_id) REFERENCES "t_abc"."nms_import_plans" (tenant_id, context_id, id, source_id) ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED`,
				`ADD CONSTRAINT "fx2b_group_revision_plan_fk" FOREIGN KEY (tenant_id, context_id, revision_plan_id, source_id) REFERENCES "t_abc"."nms_import_plans" (tenant_id, context_id, id, source_id) ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED`,
				`ADD CONSTRAINT "fx2b_group_row_fk" FOREIGN KEY (tenant_id, context_id, plan_id, object_kind, external_id) REFERENCES "t_abc"."nms_import_rows" (tenant_id, context_id, plan_id, object_kind, external_id) ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED`,
				`ADD CONSTRAINT "fx2b_member_group_fk" FOREIGN KEY (tenant_id, context_id, source_id, group_external_id) REFERENCES "t_abc"."nms_import_groups" (tenant_id, context_id, source_id, external_id)`,
				`ADD CONSTRAINT "fx2b_member_device_fk" FOREIGN KEY (tenant_id, context_id, source_id, member_kind, member_external_id) REFERENCES "t_abc"."nms_import_provenance" (tenant_id, context_id, source_id, object_kind, external_id)`,
				`ADD CONSTRAINT "fx2b_member_plan_fk" FOREIGN KEY (tenant_id, context_id, plan_id, source_id) REFERENCES "t_abc"."nms_import_plans" (tenant_id, context_id, id, source_id) ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED`,
				`ADD CONSTRAINT "fx2b_member_row_fk" FOREIGN KEY (tenant_id, context_id, plan_id, object_kind, row_external_id) REFERENCES "t_abc"."nms_import_rows" (tenant_id, context_id, plan_id, object_kind, external_id) ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED`,
				`ADD CONSTRAINT "fx2b_poll_host_fk" FOREIGN KEY (tenant_id, context_id, source_id, host_kind, host_external_id) REFERENCES "t_abc"."nms_import_provenance" (tenant_id, context_id, source_id, object_kind, external_id) ON DELETE CASCADE`,
				`ADD CONSTRAINT "fx2b_poll_plan_fk" FOREIGN KEY (tenant_id, context_id, plan_id, source_id) REFERENCES "t_abc"."nms_import_plans" (tenant_id, context_id, id, source_id) ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED`,
				`ADD CONSTRAINT "fx2b_poll_row_fk" FOREIGN KEY (tenant_id, context_id, plan_id, object_kind, item_external_id) REFERENCES "t_abc"."nms_import_rows" (tenant_id, context_id, plan_id, object_kind, external_id) ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED`,
				`ADD CONSTRAINT "fx2b_alert_device_fk" FOREIGN KEY (tenant_id, context_id, source_id, device_kind, device_external_id) REFERENCES "t_abc"."nms_import_provenance" (tenant_id, context_id, source_id, object_kind, external_id) ON DELETE CASCADE`,
				`ADD CONSTRAINT "fx2b_alert_plan_fk" FOREIGN KEY (tenant_id, context_id, plan_id, source_id) REFERENCES "t_abc"."nms_import_plans" (tenant_id, context_id, id, source_id) ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED`,
				`ADD CONSTRAINT "fx2b_alert_row_fk" FOREIGN KEY (tenant_id, context_id, plan_id, row_kind, rule_external_id) REFERENCES "t_abc"."nms_import_rows" (tenant_id, context_id, plan_id, object_kind, external_id) ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED`,
				`ADD CONSTRAINT "fx2b_alert_native_fk" FOREIGN KEY (tenant_id, alert_rule_id) REFERENCES "t_abc"."alert_rules" (tenant_id, id) ON DELETE CASCADE`,
				`ALTER TABLE "t_abc"."nms_import_sources" ADD CONSTRAINT nms_import_sources_source_kind_check`,
				`ADD CONSTRAINT nms_import_rows_target_fingerprint_check`,
				`ADD CONSTRAINT nms_import_rows_action_check`,
				`ADD CONSTRAINT nms_import_rows_target_group_revision_check`,
				`ADD CONSTRAINT nms_import_pages_resource_kind_check`,
				`ADD CONSTRAINT nms_import_groups_revision_check`,
				`DROP CONSTRAINT nms_import_rows_parent_external_id_check`,
				`ADD CONSTRAINT nms_import_rows_parent_source_key_check`,
				`ADD CONSTRAINT nms_import_plans_apply_verified_hash_check`,
				`ADD CONSTRAINT nms_import_sources_fetch_shape_check CHECK`,
				`ADD CONSTRAINT nms_import_plans_capture_cursor_check CHECK`,
				`ADD CONSTRAINT nms_import_capture_steps_resource_kind_check CHECK`,
				`ADD CONSTRAINT nms_import_capture_steps_membership_cursor_check`,
				`ADD CONSTRAINT "fx2_incidents_entity_pair_ck" CHECK (entity_id IS NULL OR entity_context_id IS NOT NULL)`,
				`ADD CONSTRAINT "fx2_incident_signals_entity_pair_ck" CHECK (entity_id IS NULL OR entity_context_id IS NOT NULL)`,
				`ADD CONSTRAINT "fx2_incident_correlation_overrides_entity_pair_ck" CHECK (entity_id IS NULL OR entity_context_id IS NOT NULL)`,
				`ADD CONSTRAINT "fx2_incidents_identity_lookup_ck" CHECK (entity_context_id IS NULL OR identity_lookup_attempted)`,
				`ADD CONSTRAINT "fx2_incident_signals_identity_lookup_ck" CHECK (entity_context_id IS NULL OR identity_lookup_attempted)`,
				`ADD CONSTRAINT "fx2_incident_correlation_overrides_identity_lookup_ck" CHECK (entity_context_id IS NULL OR identity_lookup_attempted)`,
				`ADD CONSTRAINT "entity_evidence_snmp_system_description_check" CHECK`,
				`ADD CONSTRAINT "entity_evidence_snmp_system_name_check" CHECK`,
				`ADD CONSTRAINT "entity_evidence_agent_addresses_check" CHECK`,
				`ADD CONSTRAINT "entity_evidence_snmp_prefix_snapshot_check" CHECK`,
				`ADD CONSTRAINT "entities_network_prefix_kind_check"`,
				`FOREACH check_name IN ARRAY ARRAY['entity_source_contexts_source_kind_check','fx5_public_source_shape'] LOOP`,
			}
			for _, want := range wants {
				if !strings.Contains(joined, want) {
					t.Fatalf("registry silo plan missing %s", want)
				}
			}
			// Count emitted ADD CONSTRAINT statements. The public source loop
			// above explicitly binds both named checks to its one SQL statement.
			if got := strings.Count(joined, ` ADD CONSTRAINT `); got != len(wants)-1 {
				t.Fatalf("registry and import silo plan has %d constraint additions; want %d", got, len(wants)-1)
			}
			if !strings.Contains(joined, `CREATE TRIGGER entity_path_retarget AFTER UPDATE OF target ON "t_abc"."tests"`) ||
				!strings.Contains(joined, `ALTER TABLE "t_abc"."tests" ENABLE ALWAYS TRIGGER entity_path_retarget`) {
				t.Fatal("path retarget invalidation trigger was not installed in the silo")
			}
		})
	}
	if joined := strings.Join(ProvisionPlan("t_abc", []string{"agents", "tests"}), "\n"); strings.Contains(joined, "fx2_") {
		t.Fatal("old product versions cannot plan FX-2 foreign keys")
	}
}

// TestCatchUpPlan pins the drift recipe: a missing table gets the full
// per-table provision; a missing column gets an expand-only ADD COLUMN.
func TestCatchUpPlan(t *testing.T) {
	cat := Catalog{
		TenantTables: []string{"tests", "agents", "new_table"},
		SchemaTables: []string{"tests", "agents"},
		Columns: map[string][]Column{
			"tests":  {{Name: "id", DataType: "uuid"}, {Name: "tenant_id", DataType: "uuid"}, {Name: "added_later", DataType: "text", NotNull: true, Default: "''::text"}},
			"agents": {{Name: "id", DataType: "uuid"}},
		},
		SchemaColumns: map[string][]Column{
			"tests":  {{Name: "id", DataType: "uuid"}, {Name: "tenant_id", DataType: "uuid"}},
			"agents": {{Name: "id", DataType: "uuid"}},
		},
	}
	plan := CatchUpPlan("t_abc", cat)
	joined := strings.Join(plan, "\n")
	for _, want := range []string{
		`CREATE TABLE IF NOT EXISTS "t_abc"."new_table" (LIKE public."new_table" INCLUDING ALL)`,
		`CREATE POLICY tenant_isolation ON "t_abc"."new_table"`,
		`CREATE POLICY tenant_schema_isolation ON "t_abc"."new_table" AS RESTRICTIVE`,
		`ALTER TABLE "t_abc"."tests" ADD COLUMN IF NOT EXISTS "added_later" text DEFAULT ''::text NOT NULL`,
		`CREATE POLICY tenant_schema_isolation ON "t_abc"."tests" AS RESTRICTIVE`,
		`CREATE POLICY tenant_schema_isolation ON "t_abc"."agents" AS RESTRICTIVE`,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("catch-up missing %q in:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, `"t_abc"."agents" ADD COLUMN`) {
		t.Error("an in-sync table must produce no DDL")
	}

	// Drift summary mirrors the same diff.
	d := DiffDrift(cat)
	if d.empty() || len(d.MissingTables) != 1 || d.MissingTables[0] != "new_table" ||
		len(d.MissingColumns) != 1 || d.MissingColumns[0] != "tests.added_later" {
		t.Fatalf("drift: %+v", d)
	}

	// Fully caught up still repairs every table's boundary; structural drift is
	// empty, but policy drift is a startup-critical property rather than a
	// one-time provisioning assumption.
	cat.SchemaTables = []string{"tests", "agents", "new_table"}
	cat.SchemaColumns["new_table"] = cat.Columns["new_table"]
	cat.SchemaColumns["tests"] = cat.Columns["tests"]
	caughtUp := strings.Join(CatchUpPlan("t_abc", cat), "\n")
	for _, table := range []string{"agents", "new_table", "tests"} {
		if !strings.Contains(
			caughtUp,
			`CREATE POLICY tenant_schema_isolation ON "t_abc"."`+table+`" AS RESTRICTIVE`,
		) {
			t.Fatalf("caught-up plan did not repair %s boundary:\n%s", table, caughtUp)
		}
		assertNoAuditWriteFencePlan(t, caughtUp, table)
		assertTenantWriteFencePlan(t, caughtUp, table)
	}
	if strings.Contains(caughtUp, "CREATE TABLE") ||
		strings.Contains(caughtUp, "ADD COLUMN") {
		t.Fatalf("caught-up plan contains structural DDL:\n%s", caughtUp)
	}
	genericGuardAt := strings.Index(
		caughtUp,
		`CREATE POLICY tenant_schema_isolation ON "t_abc"."tests" AS RESTRICTIVE`,
	)
	genericGrantAt := strings.Index(
		caughtUp,
		`GRANT SELECT, INSERT, UPDATE, DELETE ON "t_abc"."tests" TO probectl_app`,
	)
	if genericGuardAt < 0 || genericGrantAt < 0 || genericGuardAt > genericGrantAt {
		t.Fatalf("generic table boundary must be repaired before grants:\n%s", caughtUp)
	}
	if !DiffDrift(cat).empty() {
		t.Fatal("caught-up drift must be empty")
	}

	cat.TenantTables = append(cat.TenantTables, "audit_events")
	cat.SchemaTables = append(cat.SchemaTables, "audit_events")
	cat.Columns["audit_events"] = []Column{{Name: "tenant_id", DataType: "uuid"}}
	cat.SchemaColumns["audit_events"] = cat.Columns["audit_events"]
	repair := strings.Join(CatchUpPlan("t_abc", cat), "\n")
	for _, want := range []string{
		`GRANT USAGE ON SCHEMA "t_abc" TO probectl_provider`,
		`ALTER TABLE "t_abc"."audit_events" ENABLE ROW LEVEL SECURITY`,
		`ALTER TABLE "t_abc"."audit_events" FORCE ROW LEVEL SECURITY`,
		`DROP POLICY IF EXISTS tenant_isolation ON "t_abc"."audit_events"`,
		`CREATE POLICY tenant_isolation ON "t_abc"."audit_events"`,
		`DROP POLICY IF EXISTS tenant_schema_isolation ON "t_abc"."audit_events"`,
		`CREATE POLICY tenant_schema_isolation ON "t_abc"."audit_events" AS RESTRICTIVE`,
		`REVOKE ALL ON "t_abc"."audit_events" FROM probectl_app`,
		`GRANT SELECT, INSERT ON "t_abc"."audit_events" TO probectl_app`,
		`GRANT SELECT, INSERT ON "t_abc"."audit_events" TO probectl_audit_pruner`,
		// AUD-04: the provider gets NO direct grant on audit_events.
		`REVOKE ALL ON "t_abc"."audit_events" FROM probectl_provider`,
	} {
		if !strings.Contains(repair, want) {
			t.Errorf("caught-up audit permission repair missing %q in:\n%s", want, repair)
		}
	}
	if strings.Contains(repair, `ON "t_abc"."audit_events" TO probectl_provider`) {
		t.Errorf("caught-up provider must hold no direct grant on audit_events:\n%s", repair)
	}
	policyAt := strings.Index(repair, `CREATE POLICY tenant_schema_isolation ON "t_abc"."audit_events" AS RESTRICTIVE`)
	grantAt := strings.Index(repair, `GRANT SELECT, INSERT ON "t_abc"."audit_events" TO probectl_app`)
	if policyAt < 0 || grantAt < 0 || policyAt > grantAt {
		t.Fatalf("audit boundary must be repaired before grants:\n%s", repair)
	}
	assertAuditWriteFencePlan(t, repair, "audit_events", "probectl_app, probectl_audit_pruner")

	cat.TenantTables = append(cat.TenantTables, "audit_subject_erasures")
	cat.SchemaTables = append(cat.SchemaTables, "audit_subject_erasures")
	cat.Columns["audit_subject_erasures"] = []Column{
		{Name: "tenant_id", DataType: "uuid"},
		{Name: "subject_hash", DataType: "text"},
	}
	cat.SchemaColumns["audit_subject_erasures"] = cat.Columns["audit_subject_erasures"]
	markerRepair := strings.Join(CatchUpPlan("t_abc", cat), "\n")
	for _, want := range []string{
		`ALTER TABLE "t_abc"."audit_subject_erasures" ENABLE ROW LEVEL SECURITY`,
		`ALTER TABLE "t_abc"."audit_subject_erasures" FORCE ROW LEVEL SECURITY`,
		`CREATE POLICY tenant_isolation ON "t_abc"."audit_subject_erasures"`,
		`CREATE POLICY tenant_schema_isolation ON "t_abc"."audit_subject_erasures" AS RESTRICTIVE`,
		`GRANT SELECT, INSERT ON "t_abc"."audit_subject_erasures" TO probectl_app`,
		`GRANT SELECT, INSERT, DELETE ON "t_abc"."audit_subject_erasures" TO probectl_provider`,
	} {
		if !strings.Contains(markerRepair, want) {
			t.Errorf("subject-erasure marker repair missing %q in:\n%s", want, markerRepair)
		}
	}
	assertAuditWriteFencePlan(t, markerRepair, "audit_events", "probectl_app, probectl_audit_pruner")
	assertAuditWriteFencePlan(
		t,
		markerRepair,
		"audit_subject_erasures",
		"probectl_app, probectl_provider",
	)
	for _, table := range []string{"agents", "new_table", "tests"} {
		assertNoAuditWriteFencePlan(t, markerRepair, table)
		assertTenantWriteFencePlan(t, markerRepair, table)
	}
}

func assertAuditWriteFencePlan(t *testing.T, plan, table, roles string) {
	t.Helper()
	quotedTable := `"t_abc"."` + table + `"`
	for _, want := range []string{
		`CREATE POLICY tenant_audit_write_eligibility ON ` + quotedTable + ` AS RESTRICTIVE
  FOR INSERT TO ` + roles + `
  WITH CHECK (public.probectl_tenant_audit_writes_allowed())`,
		`CREATE TRIGGER tenant_audit_write_fence
  BEFORE INSERT ON ` + quotedTable + `
  FOR EACH ROW
  EXECUTE FUNCTION public.probectl_enforce_tenant_audit_write_fence()`,
		`ALTER TABLE ` + quotedTable + ` ENABLE ALWAYS TRIGGER tenant_audit_write_fence`,
	} {
		if !strings.Contains(plan, want) {
			t.Errorf("%s audit write-fence plan missing %q in:\n%s", table, want, plan)
		}
	}
}

func assertNoAuditWriteFencePlan(t *testing.T, plan, table string) {
	t.Helper()
	quotedTable := `"t_abc"."` + table + `"`
	for _, forbidden := range []string{
		`tenant_audit_write_eligibility ON ` + quotedTable,
		`tenant_audit_write_fence
  BEFORE INSERT ON ` + quotedTable,
		`ALTER TABLE ` + quotedTable + ` ENABLE ALWAYS TRIGGER tenant_audit_write_fence`,
	} {
		if strings.Contains(plan, forbidden) {
			t.Fatalf("ordinary table %s received audit-only write fence %q", table, forbidden)
		}
	}
}

func assertTenantWriteFencePlan(t *testing.T, plan, table string) {
	t.Helper()
	quotedTable := `"t_abc"."` + table + `"`
	for _, want := range []string{
		`CREATE TRIGGER tenant_write_fence
  BEFORE INSERT OR UPDATE ON ` + quotedTable + `
  FOR EACH ROW
  EXECUTE FUNCTION public.probectl_enforce_tenant_write_fence()`,
		`ALTER TABLE ` + quotedTable + ` ENABLE ALWAYS TRIGGER tenant_write_fence`,
	} {
		if !strings.Contains(plan, want) {
			t.Errorf("%s tenant write-fence plan missing %q in:\n%s", table, want, plan)
		}
	}
}

func TestSiloTenantPolicyBindsCallerAndSchemaTenantRestrictively(t *testing.T) {
	const (
		schema   = "t_aaaaaaaaaaaa4aaa8aaaaaaaaaaaaaaa"
		tenantID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	)
	plan := strings.Join(
		ProvisionPlan(schema, []string{"tests"}),
		"\n",
	)
	for _, want := range []string{
		`CREATE POLICY tenant_isolation ON "` + schema + `"."tests"`,
		`CREATE POLICY tenant_schema_isolation ON "` + schema + `"."tests" AS RESTRICTIVE`,
		`FOR ALL TO PUBLIC`,
		`tenant_id = '` + tenantID + `'::uuid`,
		`tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid`,
	} {
		if !strings.Contains(plan, want) {
			t.Fatalf("schema-bound policy missing %q:\n%s", want, plan)
		}
	}
	if got := strings.Count(plan, `tenant_id = '`+tenantID+`'::uuid`); got != 4 {
		t.Fatalf("schema tenant literal occurrences = %d, want 4:\n%s", got, plan)
	}

	invalid := strings.Join(ProvisionPlan("t_not-a-tenant", []string{"tests"}), "\n")
	if !strings.Contains(
		invalid,
		`CREATE POLICY tenant_schema_isolation ON "t_not-a-tenant"."tests" AS RESTRICTIVE`,
	) || !strings.Contains(invalid, "USING (false)") ||
		!strings.Contains(invalid, "WITH CHECK (false)") {
		t.Fatalf("invalid silo schema must generate a fail-closed guard:\n%s", invalid)
	}
}

func TestTeardownPlan(t *testing.T) {
	plan := TeardownPlan("t_abc")
	if len(plan) != 1 || plan[0] != `DROP SCHEMA IF EXISTS "t_abc" CASCADE` {
		t.Fatalf("teardown: %v", plan)
	}
}
