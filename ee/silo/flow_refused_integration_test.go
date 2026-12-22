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
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testsupport"
)

// Migration 0299 widened four checks on the flow receipts. A silo provisioned
// before it keeps the ones it copied, so catch-up must bring them along, or a
// siloed tenant's collector could not report a sender it refused.
func TestSiloCatchUpAcceptsRefusedFlowSenders(t *testing.T) {
	pool := itPool(t)
	t.Cleanup(pool.Close)
	testsupport.LockPostgresPublicCatalog(t, pool)
	ctx := t.Context()
	prov := NewProvisioner(pool, CHPlanes{}, nil, 0, nil)
	id := mkTenant(t, pool, fmt.Sprintf("refused-silo-%d", time.Now().UnixNano()), "siloed", "")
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
	const table = "flow_ingest_quality_receipts"
	schema := SchemaName(id)
	same := func(when string) {
		t.Helper()
		if got, want := importChecks(t, pool, schema, table), importChecks(t, pool, "public", table); got != want {
			t.Fatalf("%s, the silo's checks differ from public:\n%s\nwant\n%s", when, got, want)
		}
	}
	same("newly provisioned")

	// Put back what a silo from before migration 0299 holds.
	child := quoteIdent(schema) + "." + quoteIdent(table)
	for _, statement := range []string{
		`ALTER TABLE ` + child + ` DROP CONSTRAINT flow_ingest_quality_receipts_state_check`,
		`ALTER TABLE ` + child + ` ADD CONSTRAINT flow_ingest_quality_receipts_state_check CHECK (state IN ('healthy', 'degraded', 'stale'))`,
		`ALTER TABLE ` + child + ` DROP CONSTRAINT flow_ingest_quality_receipts_matrix_check`,
		`ALTER TABLE ` + child + ` ADD CONSTRAINT flow_ingest_quality_receipts_check7 CHECK (
			state <> 'degraded' OR reason <> 'waiting_for_templates' OR emit_dropped_records = 0)`,
	} {
		if _, err := pool.Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if importChecks(t, pool, schema, table) == importChecks(t, pool, "public", table) {
		t.Fatal("restoring the old checks changed nothing; the test cannot see catch-up")
	}
	for round := range 2 {
		if err := prov.CatchUpSchema(ctx, id); err != nil {
			t.Fatal("catch-up round", round, err)
		}
		same(fmt.Sprintf("after catch-up round %d", round))
	}
}
