// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package flowstore

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/store/chmigrate"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// A flow that is delivered again after the service catalog was lost keeps the
// label its first copy had, in the raw rows and in the hourly ones.
func TestReplayedFlowKeepsTheFirstCopysLabels(t *testing.T) {
	store := explorerIntegrationStore(t)
	tenant := uuid.NewString()
	t.Cleanup(func() { cleanupExplorerFixtureTenant(t, store, tenant) })
	row := explorerFixtureRow(tenant)
	ctx := tenancy.WithTenant(t.Context(), tenancy.ID(tenant))
	for _, service := range []string{"checkout", "", "someone-else"} {
		row.SrcService = service
		if err := store.Insert(ctx, []Row{row}); err != nil {
			t.Fatal(err)
		}
	}
	for _, merged := range []bool{false, true} {
		for _, table := range []string{sharedFlowsTable, sharedFlowRollupsTable} {
			if merged {
				if err := store.exec(ctx, "", "OPTIMIZE TABLE "+table+" FINAL", nil, nil); err != nil {
					t.Fatal(err)
				}
			}
			got, err := store.query(ctx, "", "SELECT src_service FROM "+table+" FINAL WHERE tenant_id={tenant:String}", chParams{"tenant": tenant})
			if err != nil || len(got) != 1 || got[0]["src_service"] != "checkout" {
				t.Errorf("%s (merged %t) holds %v (%v), want one row labeled checkout", table, merged, got, err)
			}
		}
	}
}

// interrupted passes statements on until its budget is used up, and then fails
// one of them, before or after ClickHouse has carried it out.
type interrupted struct {
	db    chmigrate.Exec
	left  int
	after bool
}

var errInterrupted = errors.New("interrupted")

func (i *interrupted) spend(run func() error) error {
	if i.left--; i.left != -1 {
		return run()
	}
	if i.after {
		if err := run(); err != nil {
			return err
		}
	}
	return errInterrupted
}

func (i *interrupted) Exec(ctx context.Context, sql string, p chmigrate.Params) error {
	return i.spend(func() error { return i.db.Exec(ctx, sql, p) })
}

func (i *interrupted) Query(ctx context.Context, sql string, p chmigrate.Params) (rows []map[string]any, err error) {
	err = i.spend(func() (err error) { rows, err = i.db.Query(ctx, sql, p); return err })
	return rows, err
}

// The upgrade that brings the first-write rule moves the stored flows. Wherever
// it stops, the next start finishes it: no flow is lost, counted twice or left
// without its hourly row, one that arrives in between included.
func TestFirstWriteMigrationFinishesFromAnyInterruption(t *testing.T) {
	store := explorerIntegrationStore(t)
	ctx := t.Context()
	db := chExec{c: store}
	must := func(sql string) {
		t.Helper()
		if err := db.Exec(ctx, sql, nil); err != nil {
			t.Fatal(err)
		}
	}
	base := time.Now().UTC().Truncate(time.Hour)
	run := func(steps int, after bool) (finished bool) {
		t.Helper()
		name := fmt.Sprintf("probectl_fw_%d", time.Now().UnixNano())
		must("CREATE DATABASE " + name)
		defer must("DROP DATABASE " + name)
		raw, rollup := name+"."+sharedFlowsTable, name+"."+sharedFlowRollupsTable
		migrations := chMigrationsFor(raw)
		if _, err := chmigrate.Apply(ctx, db, name, migrations[:len(migrations)-1], nil); err != nil {
			t.Fatal(err)
		}
		must("ALTER TABLE " + raw + " MODIFY TTL toDateTime(ts) + INTERVAL 90 DAY DELETE")
		// The release before wrote rows without first_write.
		store := func(id string, at time.Time, service string) {
			t.Helper()
			must(fmt.Sprintf("INSERT INTO %s (tenant_id, ts, exporter, src_addr, dst_addr, bytes_scaled, row_id, src_service) VALUES ('%s', '%s', 'e', '10.0.0.1', '10.0.0.2', 7, '%s', '%s')",
				raw, "tenant-"+id[:1], at.Format("2006-01-02 15:04:05"), id, service))
		}
		store("a1", base, "checkout")
		store("b1", base.Add(-24*time.Hour), "checkout")

		_, err := chmigrate.Apply(ctx, &interrupted{db: db, left: steps, after: after}, name, migrations, nil)
		if err != nil && !errors.Is(err, errInterrupted) {
			t.Fatalf("step %d: %v", steps, err)
		}
		store("a2", base, "late") // the release before is still running
		if err != nil {
			if _, again := chmigrate.Apply(ctx, db, name, migrations, nil); again != nil {
				t.Fatalf("interrupted at step %d (after %t), then: %v", steps, after, again)
			}
		}
		written := fmt.Sprint(firstWrite(time.Now()))
		for _, id := range []string{"a1", "b1", "a2"} { // everything is delivered once more, without its label
			at := base
			if id == "b1" {
				at = base.Add(-24 * time.Hour)
			}
			must(fmt.Sprintf("INSERT INTO %s (tenant_id, ts, exporter, src_addr, dst_addr, bytes_scaled, row_id, first_write) VALUES ('tenant-%s', '%s', 'e', '10.0.0.1', '10.0.0.2', 7, '%s', %s)",
				raw, id[:1], at.Format("2006-01-02 15:04:05"), id, written))
		}
		for _, table := range []string{raw, rollup} {
			rows, err := db.Query(ctx, "SELECT arrayStringConcat(arraySort(groupArray(concat(row_id, '=', src_service))), ' ') AS got FROM "+table+" FINAL", nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := rows[0]["got"]; got != "a1=checkout a2=late b1=checkout" {
				t.Fatalf("interrupted at step %d (after %t), %s holds %q", steps, after, table, got)
			}
		}
		left, err2 := db.Query(ctx, "SELECT name FROM system.tables WHERE database = {db:String} AND (name LIKE '%\\_last' OR name LIKE '%\\_first' OR name LIKE '%\\_v10')", chmigrate.Params{"db": name})
		if err2 != nil || len(left) != 0 {
			t.Fatalf("interrupted at step %d (after %t), left behind %v (%v)", steps, after, left, err2)
		}
		return err == nil
	}
	for steps := 0; ; steps++ {
		run(steps, true)
		if run(steps, false) {
			t.Logf("the upgrade takes %d steps", steps)
			return
		}
	}
}
