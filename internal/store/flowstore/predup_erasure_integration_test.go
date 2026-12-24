// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package flowstore

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/testsupport"
)

// TestFlowPreDedupErasure is the TEN-03 regression against a real ClickHouse.
// The v2 dedup migration RENAMEs the v1 flows table to probectl_flows_pre_dedup
// and retains it with every tenant's pre-dedup rows. Erasure (DeleteTenant /
// DeleteSubject) deleted only the live flows+rollup tables, so a tenant's data
// survived in the retained copy while the deletion attestation reported
// verified_zero. After the fix both paths also erase the pre-dedup copy.
//
// Runs in the integration job (PROBECTL_FLOWSTORE_URL points at the test
// ClickHouse); SkipOrFatal fails the build when PROBECTL_TEST_REQUIRE_SERVICES=1
// but CH is unavailable, so it can never pass by silently skipping in CI.
func TestFlowPreDedupErasure(t *testing.T) {
	url := os.Getenv("PROBECTL_FLOWSTORE_URL")
	if url == "" {
		testsupport.SkipOrFatal(t, "PROBECTL_FLOWSTORE_URL not set — TEN-03 pre-dedup erasure gate runs in CI")
	}
	c, err := NewClickHouse(url, 0)
	if err != nil {
		t.Fatalf("clickhouse: %v", err)
	}
	ctx := context.Background()
	pre := sharedFlowsTable + "_pre_dedup"

	countPre := func(t *testing.T, tenant string) int64 {
		t.Helper()
		rows, err := c.query(ctx, "",
			"SELECT count() AS n FROM "+pre+" WHERE tenant_id={tenant:String}", chParams{"tenant": tenant})
		if err != nil {
			t.Fatalf("count pre-dedup: %v", err)
		}
		if len(rows) == 0 {
			return 0
		}
		return int64(chToUint64(rows[0]["n"]))
	}
	// seed inserts a residual pre-dedup flow row for the tenant, exactly as a
	// dedup-migration upgrade leaves behind (identity field agent_id carries the
	// subject so DeleteSubject can target it). It is a recent one: the copy ages
	// out like the live table, and ClickHouse may drop a row of 1970 at any time.
	seed := func(t *testing.T, tenant, subject string) {
		t.Helper()
		if err := c.exec(ctx, "",
			"INSERT INTO "+pre+" (tenant_id, agent_id, ts) VALUES ({tenant:String}, {subject:String}, {ts:DateTime64(3)})",
			chParams{"tenant": tenant, "subject": subject, "ts": chTimeParam(time.Now().Add(-time.Hour))}, nil); err != nil {
			t.Fatalf("seed pre-dedup: %v", err)
		}
	}

	t.Run("DeleteTenant", func(t *testing.T) {
		tenant := fmt.Sprintf("itest-ten03-dt-%d", time.Now().UnixNano())
		seed(t, tenant, "subj-a")
		if n := countPre(t, tenant); n != 1 {
			t.Fatalf("seed precondition: pre-dedup rows=%d, want 1", n)
		}
		if _, err := c.DeleteTenant(ctx, tenant); err != nil {
			t.Fatalf("DeleteTenant: %v", err)
		}
		if n := countPre(t, tenant); n != 0 {
			t.Errorf("TEN-03: %d pre-dedup flow row(s) survived DeleteTenant — verified_zero would be a false attestation", n)
		}
	})

	t.Run("DeleteSubject", func(t *testing.T) {
		tenant := fmt.Sprintf("itest-ten03-ds-%d", time.Now().UnixNano())
		subject := "subj-erase-me"
		seed(t, tenant, subject)
		if n := countPre(t, tenant); n != 1 {
			t.Fatalf("seed precondition: pre-dedup rows=%d, want 1", n)
		}
		if _, _, err := c.DeleteSubject(ctx, tenant, subject); err != nil {
			t.Fatalf("DeleteSubject: %v", err)
		}
		if n := countPre(t, tenant); n != 0 {
			t.Errorf("TEN-03: %d pre-dedup flow row(s) mentioning the subject survived DeleteSubject", n)
		}
	})
}

// The retained copy ages out like the live table: by the deployment's TTL, and
// by a tenant's own shorter retention.
func TestFlowPreDedupCopyFollowsRetention(t *testing.T) {
	c := explorerIntegrationStore(t)
	ctx := t.Context()
	pre := sharedFlowsTable + "_pre_dedup"
	keep, tenant := fmt.Sprintf("itest-pre-keep-%d", time.Now().UnixNano()), fmt.Sprintf("itest-pre-%d", time.Now().UnixNano())
	now := time.Now().UTC()
	for _, id := range []string{keep, tenant} {
		t.Cleanup(func() { _, _ = c.DeleteTenant(context.Background(), id) })
		for _, age := range []time.Duration{time.Hour, 72 * time.Hour} {
			if err := c.exec(ctx, "", "INSERT INTO "+pre+" (tenant_id, ts) VALUES ({tenant:String}, {ts:DateTime64(3)})",
				chParams{"tenant": id, "ts": chTimeParam(now.Add(-age))}, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := c.DeleteTenantBefore(ctx, tenant, now.Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]uint64{tenant: 1, keep: 2} {
		rows, err := c.query(ctx, "", "SELECT count() AS n FROM "+pre+" WHERE tenant_id={tenant:String}", chParams{"tenant": id})
		if err != nil || chToUint64(rows[0]["n"]) != want {
			t.Errorf("%s keeps %v rows (%v), want %d", id, rows, err, want)
		}
	}

	target := Target{Database: fmt.Sprintf("probectl_t_pre%d", now.UnixNano())}
	t.Cleanup(func() { _ = c.DropTenantDatabase(context.Background(), target) })
	if err := c.EnsureTenantDatabase(ctx, target, 45); err != nil {
		t.Fatal(err)
	}
	rows, err := c.query(ctx, "", "SELECT name FROM system.tables WHERE database={db:String} AND name IN ('probectl_flows','probectl_flows_pre_dedup') AND engine_full LIKE '%TTL toDateTime(ts) + toIntervalDay(45)%'", chParams{"db": target.Database})
	if err != nil || len(rows) != 2 {
		t.Errorf("the deployment's retention is on %v (%v), want both tables", rows, err)
	}
}
