// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package pathstore

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/testsupport"
)

// A tenant's own retention removes that tenant's old path rows, wherever they
// live, and nothing else. The setting used to be accepted and then do nothing.
func TestATenantsOwnRetentionPrunesOnlyItsOldPaths(t *testing.T) {
	base := os.Getenv("PROBECTL_PATHSTORE_URL")
	if base == "" {
		testsupport.SkipOrFatal(t, "PROBECTL_PATHSTORE_URL not set — the ClickHouse path retention test runs in CI")
	}
	c, err := newClickHouse(base)
	if err != nil {
		t.Fatalf("connect/schema: %v", err)
	}
	ctx := t.Context()
	stamp := time.Now().UnixNano()
	pooled, neighbor, siloed := fmt.Sprintf("path-keep-a-%d", stamp), fmt.Sprintf("path-keep-b-%d", stamp), fmt.Sprintf("path-keep-s-%d", stamp)
	silo := Target{Database: fmt.Sprintf("t_path_keep_%d", stamp)}
	if err := c.EnsureTenantDatabase(ctx, silo, 0); err != nil {
		t.Fatal(err)
	}
	c.WithRouter(func(_ context.Context, tenant string) (Target, error) {
		if tenant == siloed {
			return silo, nil
		}
		return Target{}, nil
	})
	t.Cleanup(func() {
		for _, tenant := range []string{pooled, neighbor, siloed} {
			_, _, _ = c.DeleteTenant(context.Background(), tenant)
		}
	})
	now := time.Now().UTC().Truncate(time.Second)
	for _, tenant := range []string{pooled, neighbor, siloed} {
		for day := range 3 {
			if err := c.Save(WithDiscoveryStartedAt(ctx, now.Add(-time.Duration(day)*24*time.Hour)), tenant, samplePath()); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Each path is two hops and one link; two of the three are too old.
	for _, tenant := range []string{pooled, siloed} {
		if deleted, err := c.PruneTenantBefore(ctx, tenant, now.Add(-12*time.Hour)); err != nil || deleted != 6 {
			t.Fatalf("prune %s = %d, %v; want 6 rows", tenant, deleted, err)
		}
	}
	for tenant, want := range map[string]int{pooled: 1, siloed: 1, neighbor: 3} {
		history, err := c.History(ctx, tenant, "8.8.8.8", HistoryQuery{From: now.Add(-7 * 24 * time.Hour), To: now.Add(time.Hour), Limit: 10})
		if err != nil || len(history) != want {
			t.Fatalf("%s keeps %d paths, %v; want %d", tenant, len(history), err, want)
		}
	}
	if _, err := c.PruneTenantBefore(ctx, "", now); err == nil {
		t.Fatal("a prune without a tenant was accepted")
	}
}
