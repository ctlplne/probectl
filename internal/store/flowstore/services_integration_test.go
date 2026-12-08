// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package flowstore

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/flow"
	"github.com/ctlplne/probectl/internal/tenancy"
)

func TestClickHouseRetentionEligibilityUsesTenantReaderScope(t *testing.T) {
	store := explorerIntegrationStore(t)
	red, blue := uuid.NewString(), uuid.NewString()
	t.Cleanup(func() {
		cleanupExplorerFixtureTenant(t, store, red)
		cleanupExplorerFixtureTenant(t, store, blue)
	})
	now := time.Now().UTC().Truncate(time.Second)
	for _, sample := range []struct {
		tenant string
		at     time.Time
	}{{red, now.Add(-48 * time.Hour)}, {blue, now}} {
		row := explorerFixtureRow(sample.tenant)
		row.TS, row.StartTS = sample.at, sample.at.Add(-time.Second)
		if err := store.Insert(tenancy.WithTenant(t.Context(), tenancy.ID(sample.tenant)), []Row{row}); err != nil {
			t.Fatal(err)
		}
	}
	cutoff := now.Add(-24 * time.Hour)
	for _, item := range []struct {
		tenant string
		want   bool
	}{{red, true}, {blue, false}} {
		found, err := store.HasTenantBefore(tenancy.WithTenant(t.Context(), tenancy.ID(item.tenant)), item.tenant, cutoff)
		if err != nil || found != item.want {
			t.Fatalf("tenant %s retention eligibility=%t, want %t: %v", item.tenant, found, item.want, err)
		}
	}
	// ClickHouse may have TTL-pruned raw rows before the daily sweep. The
	// retained input columns still require that tenant's cache barrier.
	if err := store.exec(t.Context(), "", "DELETE FROM "+sharedFlowsTable+" WHERE tenant_id={tenant:String} SETTINGS mutations_sync=2", chParams{"tenant": red}, nil); err != nil {
		t.Fatal(err)
	}
	if found, err := store.HasTenantBefore(tenancy.WithTenant(t.Context(), tenancy.ID(red)), red, cutoff); err != nil || !found {
		t.Fatalf("retained red inputs were missed after raw TTL: found=%t err=%v", found, err)
	}
}

func TestClickHousePublishedServiceFieldsKeepRawRetainedTotalsAndTwoTenantPolicy(t *testing.T) {
	store := explorerIntegrationStore(t)
	tenants := []string{uuid.NewString(), uuid.NewString()}
	t.Cleanup(func() {
		for _, tenant := range tenants {
			cleanupExplorerFixtureTenant(t, store, tenant)
		}
	})
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	for lane, tenant := range tenants {
		row := explorerFixtureRow(tenant)
		row.TS = at
		row.StartTS = at.Add(-time.Second)
		row.SrcService, row.SrcServiceRegion, row.SrcServiceProvider, row.SrcServiceStatus = "S3", "us-east-1", "aws", "known"
		row.DstService, row.DstServiceProvider, row.DstServiceStatus = "Cloudflare", "cloudflare", "known"
		row.ServiceClassifiedAt = at.Format(time.RFC3339Nano)
		row.ServiceEvidence = `{"version":1,"source":{"original":"retained"}}`
		row.BytesScaled = uint64(100 * (lane + 1))
		ctx := tenancy.WithTenant(t.Context(), tenancy.ID(tenant))
		if err := store.Insert(ctx, []Row{row, row}); err != nil {
			t.Fatal(err)
		}
	}
	for lane, tenant := range tenants {
		ctx := tenancy.WithTenant(t.Context(), tenancy.ID(tenant))
		for _, series := range []string{"raw", "rollup"} {
			plan := flow.QueryPlan{From: at.Add(-time.Second), To: at.Add(time.Second), DataSeries: series, GroupBy: []string{"src_service", "src_service_region", "dst_service", "dst_service_region"}, Metrics: []flow.QueryMetric{{Measure: "bytes", Calculation: "total", Role: "primary"}}, View: "table"}
			result, err := store.ExplorePlan(ctx, PlanQuery{TenantID: tenant, Plan: plan})
			if err != nil || len(result.Rows) != 1 || result.Totals["bytes:total"] != fmt.Sprint(100*(lane+1)) {
				t.Fatal("raw/retained service fields crossed scope or changed original volume", series, result, err)
			}
			group := result.Rows[0].Group
			if group["src_service"] != "S3" || group["src_service_region"] != "us-east-1" || group["dst_service"] != "Cloudflare" || group["dst_service_region"] != "" {
				t.Fatal("raw/retained source labels changed", series, group)
			}
		}
	}
	// Per-tenant retention: the first tenant's hourly row survives, without
	// its capture-time labels or per-flow evidence; the sibling keeps both.
	if err := store.DeleteTenantBefore(t.Context(), tenants[0], at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for lane, tenant := range tenants {
		got, err := store.queryScoped(t.Context(), Target{}, tenant, "SELECT src_service,dst_service,dst_service_status,service_classified_at,service_evidence,toString(coverage_version) AS coverage FROM "+sharedFlowRollupsTable+" FINAL", nil)
		if err != nil || len(got) != 1 {
			t.Fatal("retention removed hourly history or changed the sibling", len(got), err)
		}
		labels := chToString(got[0]["src_service"]) + chToString(got[0]["dst_service"]) + chToString(got[0]["dst_service_status"]) + chToString(got[0]["service_classified_at"]) + chToString(got[0]["service_evidence"])
		if lane == 0 && (labels != "" || chToString(got[0]["coverage"]) != "0") {
			t.Fatal("expired service labels or evidence remained in the hourly table", got[0])
		}
		if lane == 1 && (chToString(got[0]["dst_service"]) != "Cloudflare" || chToString(got[0]["service_evidence"]) == "" || chToString(got[0]["coverage"]) != "1") {
			t.Fatal("one tenant's retention changed the sibling's labels", got[0])
		}
	}
}
