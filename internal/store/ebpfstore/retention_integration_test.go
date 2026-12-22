// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package ebpfstore

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/testsupport"
)

// A tenant's own retention removes that tenant's old rows, wherever they live,
// and nothing else. The setting used to be accepted and then do nothing on
// ClickHouse.
func TestATenantsOwnRetentionPrunesOnlyItsOldEdges(t *testing.T) {
	rawURL := os.Getenv("PROBECTL_EBPFSTORE_URL")
	if rawURL == "" {
		testsupport.SkipOrFatal(t, "PROBECTL_EBPFSTORE_URL not set — the ClickHouse eBPF retention test runs in CI")
	}
	c, err := NewClickHouseWithClient(rawURL, 0, nil)
	if err != nil {
		t.Fatalf("clickhouse: %v", err)
	}
	ctx := t.Context()
	stamp := time.Now().UnixNano()
	pooled, neighbor, siloed := fmt.Sprintf("ebpf-keep-a-%d", stamp), fmt.Sprintf("ebpf-keep-b-%d", stamp), fmt.Sprintf("ebpf-keep-s-%d", stamp)
	silo := Target{Database: fmt.Sprintf("t_ebpf_keep_%d", stamp)}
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
			_, _ = c.DeleteTenant(context.Background(), tenant)
		}
	})
	now := time.Now().UTC().Truncate(time.Second)
	for _, tenant := range []string{pooled, neighbor, siloed} {
		var edges []Edge
		for day := range 5 {
			edges = append(edges, Edge{TenantID: tenant, AgentID: "node-1", WindowStart: now.Add(-time.Duration(day) * 24 * time.Hour),
				SrcWorkload: fmt.Sprintf("web-%d", day), DstWorkload: "db", DstPort: 5432, L7Protocol: "tcp", Bytes: 100, Packets: 1, Connections: 1})
		}
		if err := c.Insert(ctx, edges); err != nil {
			t.Fatal(err)
		}
	}
	for _, tenant := range []string{pooled, siloed} {
		if deleted, err := c.PruneTenantBefore(ctx, tenant, now.Add(-36*time.Hour)); err != nil || deleted != 3 {
			t.Fatalf("prune %s = %d, %v; want the 3 edges older than a day and a half", tenant, deleted, err)
		}
	}
	for tenant, want := range map[string]int{pooled: 2, siloed: 2, neighbor: 5} {
		if left, err := c.TopEdges(ctx, tenant, EdgeQuery{Limit: 100}); err != nil || len(left) != want {
			t.Fatalf("%s keeps %d edges, %v; want %d", tenant, len(left), err, want)
		}
	}
	if _, err := c.PruneTenantBefore(ctx, "", now); err == nil {
		t.Fatal("a prune without a tenant was accepted")
	}
}
