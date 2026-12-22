// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

//go:build integration

package silo

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testsupport"
)

// The PRTG and Orion live imports widened NMS import checks in migrations 0297
// and 0313. A silo provisioned before either keeps the checks it copied, so
// catch-up must bring them to the public shape, or a siloed tenant could not
// configure or read such a source.
func TestSiloCatchUpBringsNMSImportChecksToTheLiveShape(t *testing.T) {
	pool := itPool(t)
	t.Cleanup(pool.Close)
	testsupport.LockPostgresPublicCatalog(t, pool)
	ctx := t.Context()
	prov := NewProvisioner(pool, CHPlanes{}, nil, 0, nil)
	id := mkTenant(t, pool, fmt.Sprintf("prtg-silo-%d", time.Now().UnixNano()), "siloed", "")
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := prov.Teardown(cleanup, id, "", tenancy.IsolationSiloed); err != nil {
			t.Error(err)
		}
		if _, err := pool.Exec(cleanup, `DELETE FROM tenants WHERE id=$1`, id); err != nil {
			t.Error(err)
		}
	})
	if err := prov.Provision(ctx, id, "", tenancy.IsolationSiloed); err != nil {
		t.Fatal(err)
	}
	schema := SchemaName(id)
	tables := []string{"nms_import_sources", "nms_import_plans", "nms_import_capture_steps"}
	for _, table := range tables {
		if got, want := importChecks(t, pool, schema, table), importChecks(t, pool, "public", table); got != want {
			t.Fatalf("a new silo's %s checks differ from public:\n%s\nwant\n%s", table, got, want)
		}
	}

	// Put back the checks a silo provisioned before migration 0297 holds.
	q := func(table string) string { return quoteIdent(schema) + "." + quoteIdent(table) }
	for _, statement := range []string{
		`ALTER TABLE ` + q("nms_import_sources") + ` DROP CONSTRAINT nms_import_sources_fetch_shape_check`,
		`ALTER TABLE ` + q("nms_import_sources") + ` ADD CONSTRAINT nms_import_sources_fetch_shape_check CHECK (
			config_version >= 0 AND (
				(https_origin IS NULL AND credential_ref IS NULL AND NOT fetch_enabled)
				OR (source_kind = 'librenms' AND https_origin IS NOT NULL
					AND credential_ref IS NOT NULL AND config_version > 0
					AND octet_length(https_origin) BETWEEN 9 AND 1024
					AND https_origin LIKE 'https://%'
					AND https_origin !~ '[@?#[:space:]]'
					AND octet_length(credential_ref) BETWEEN 1 AND 512
					AND credential_ref ~ '^(vault|cyberark|aws|azure|gcp):')))`,
		`ALTER TABLE ` + q("nms_import_plans") + ` DROP CONSTRAINT nms_import_plans_capture_cursor_check`,
		`ALTER TABLE ` + q("nms_import_plans") + ` ADD CONSTRAINT nms_import_plans_capture_cursor_check CHECK (
			capture_stage IN ('devices', 'locations', 'groups', 'memberships', 'rules',
				'verify_devices', 'verify_locations', 'verify_groups', 'verify_memberships',
				'verify_rules', 'complete')
			AND (capture_group_cursor = '' OR
				(capture_group_cursor ~ '^[1-9][0-9]*$' AND octet_length(capture_group_cursor) <= 20))
			AND capture_start_page >= 0 AND capture_start_row >= 0
			AND (capture_lease_hash IS NULL) = (capture_lease_until IS NULL)
			AND (capture_lease_hash IS NULL OR capture_lease_hash ~ '^[0-9a-f]{64}$'))`,
		`ALTER TABLE ` + q("nms_import_capture_steps") + ` DROP CONSTRAINT nms_import_capture_steps_resource_kind_check`,
		`ALTER TABLE ` + q("nms_import_capture_steps") + ` ADD CONSTRAINT nms_import_capture_steps_resource_kind_check
			CHECK (resource_kind IN ('devices', 'locations', 'groups', 'memberships', 'rules'))`,
		`ALTER TABLE ` + q("nms_import_capture_steps") + ` DROP CONSTRAINT nms_import_capture_steps_membership_cursor_check`,
		`ALTER TABLE ` + q("nms_import_capture_steps") + ` ADD CONSTRAINT nms_import_capture_steps_check2
			CHECK ((resource_kind = 'memberships') = (group_external_id <> ''))`,
	} {
		if _, err := pool.Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	for _, table := range tables {
		if importChecks(t, pool, schema, table) == importChecks(t, pool, "public", table) {
			t.Fatalf("restoring the old %s checks changed nothing; the test cannot see catch-up", table)
		}
	}
	for round := range 2 {
		if err := prov.CatchUpSchema(ctx, id); err != nil {
			t.Fatal("catch-up round", round, err)
		}
		for _, table := range tables {
			if got, want := importChecks(t, pool, schema, table), importChecks(t, pool, "public", table); got != want {
				t.Fatalf("after catch-up round %d, the silo's %s checks differ from public:\n%s\nwant\n%s",
					round, table, got, want)
			}
		}
	}
}

// importChecks lists a table's check constraints by name and definition. A
// NOT VALID marker is dropped: public adds a widened check NOT VALID, while
// CREATE TABLE LIKE copies it validated onto an empty silo table.
func importChecks(t *testing.T, pool *pgxpool.Pool, schema, table string) string {
	t.Helper()
	rows, err := pool.Query(t.Context(), `SELECT conname, pg_get_constraintdef(c.oid)
		FROM pg_constraint c JOIN pg_class r ON r.oid=c.conrelid
		JOIN pg_namespace n ON n.oid=r.relnamespace
		WHERE n.nspname=$1 AND r.relname=$2 AND c.contype='c'`, schema, table)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var checks []string
	for rows.Next() {
		var name, definition string
		if err := rows.Scan(&name, &definition); err != nil {
			t.Fatal(err)
		}
		checks = append(checks, name+": "+strings.TrimSuffix(definition, " NOT VALID"))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	sort.Strings(checks)
	return strings.Join(checks, "\n")
}
