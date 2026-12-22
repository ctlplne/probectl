// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration || isolation

package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/flow"
	"github.com/ctlplne/probectl/internal/tenancy"
)

func TestFlowQualityReceiptStorageIsForcedRLSTenantIsolatedAndSecretFree(t *testing.T) {
	ctx := context.Background()
	pool := deviceNeighborIsolationPool(t)
	defer pool.Close()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenantA, err := NewTenants(pool).Create(ctx, "flow-quality-a-"+suffix, "Flow Quality A")
	if err != nil {
		t.Fatal(err)
	}
	tenantB, err := NewTenants(pool).Create(ctx, "flow-quality-b-"+suffix, "Flow Quality B")
	if err != nil {
		t.Fatal(err)
	}
	repo := NewFlowQualityReceipts(pool)
	now := time.Now().UTC().Truncate(time.Second)
	write := func(tenant, agent, exporter string, at time.Time) {
		t.Helper()
		last := at.Add(-time.Second)
		receipt := flow.EvaluateQualityState(flow.QualityReceipt{
			TenantID: tenant, AgentID: agent, ExporterAddress: exporter,
			Protocol: flow.ProtoIPFIX, WindowStartedAt: at.Add(-time.Minute),
			WindowEndedAt: at, LastPacketAt: last, LastValidRecordAt: &last,
			PacketsReceived: 5, RecordsDecoded: 10,
			TemplateState: flow.QualityTemplateReady,
			SamplingState: flow.QualitySamplingUnsampled,
		}, at)
		if err := repo.UpsertQualityReceipt(ctx, tenant, receipt); err != nil {
			t.Fatalf("upsert quality receipt: %v", err)
		}
	}
	write(tenantA.ID, "agent-a", "192.0.2.10", now)
	write(tenantB.ID, "agent-b", "198.51.100.20", now)
	write(tenantA.ID, "agent-a", "192.0.2.10", now.Add(-time.Minute))

	rowsA, truncated, err := repo.ListQualityReceipts(ctx, tenantA.ID, flow.QualityFilter{})
	if err != nil || truncated || len(rowsA) != 1 ||
		rowsA[0].ExporterAddress != "192.0.2.10" ||
		rowsA[0].WindowEndedAt.Before(now) {
		t.Fatalf("tenant A rows=%+v truncated=%v err=%v", rowsA, truncated, err)
	}
	rowsB, _, err := repo.ListQualityReceipts(ctx, tenantB.ID, flow.QualityFilter{})
	if err != nil || len(rowsB) != 1 || rowsB[0].ExporterAddress != "198.51.100.20" {
		t.Fatalf("tenant B rows=%+v err=%v", rowsB, err)
	}

	boundaryAsOf := now.Add(time.Hour)
	boundaryLast := boundaryAsOf.Add(-flow.QualityStaleAfter)
	boundary := flow.EvaluateQualityState(flow.QualityReceipt{
		TenantID: tenantA.ID, AgentID: "agent-boundary", ExporterAddress: "192.0.2.99",
		Protocol: flow.ProtoIPFIX, WindowStartedAt: boundaryAsOf.Add(-4 * time.Minute),
		WindowEndedAt: boundaryAsOf, LastPacketAt: boundaryLast, LastValidRecordAt: &boundaryLast,
		PacketsReceived: 1, RecordsDecoded: 1,
		TemplateState: flow.QualityTemplateReady,
		SamplingState: flow.QualitySamplingUnsampled,
	}, boundaryAsOf)
	if err := repo.UpsertQualityReceipt(ctx, tenantA.ID, boundary); err != nil {
		t.Fatalf("upsert boundary receipt: %v", err)
	}
	healthy, _, err := repo.ListQualityReceipts(ctx, tenantA.ID, flow.QualityFilter{
		Exporter: boundary.ExporterAddress, State: flow.QualityStateHealthy, AsOf: boundaryAsOf,
	})
	if err != nil || len(healthy) != 1 || healthy[0].State != flow.QualityStateHealthy {
		t.Fatalf("healthy boundary rows=%+v err=%v", healthy, err)
	}
	staleAsOf := boundaryAsOf.Add(time.Nanosecond)
	stale, _, err := repo.ListQualityReceipts(ctx, tenantA.ID, flow.QualityFilter{
		Exporter: boundary.ExporterAddress, State: flow.QualityStateStale, AsOf: staleAsOf,
	})
	if err != nil || len(stale) != 1 || stale[0].State != flow.QualityStateStale {
		t.Fatalf("stale boundary rows=%+v err=%v", stale, err)
	}

	// Senders tenant B's collector refused: shown to tenant B only, one row per
	// address and listener, and accepted once the operator allows them.
	refused := func(protocol, template string, packets uint64) flow.QualityReceipt {
		return flow.EvaluateQualityState(flow.QualityReceipt{
			TenantID: tenantB.ID, AgentID: "agent-b", ExporterAddress: "198.51.100.77", Protocol: protocol,
			WindowStartedAt: now.Add(-time.Minute), WindowEndedAt: now, LastPacketAt: now, PacketsReceived: packets,
			TemplateState: template, SamplingState: flow.QualitySamplingUnknown, State: flow.QualityStateRefused,
		}, now)
	}
	for _, r := range []flow.QualityReceipt{
		refused("netflow", flow.QualityTemplateUnknown, 3), refused("netflow", flow.QualityTemplateUnknown, 9),
		refused(flow.ProtoIPFIX, flow.QualityTemplateLearning, 1), refused(flow.ProtoSFlow5, flow.QualityTemplateNotApplicable, 1),
	} {
		if err := repo.UpsertQualityReceipt(ctx, tenantB.ID, r); err != nil {
			t.Fatalf("store a refused sender: %v", err)
		}
	}
	onlyRefused := flow.QualityFilter{State: flow.QualityStateRefused, AsOf: now}
	rowsB, _, err = repo.ListQualityReceipts(ctx, tenantB.ID, onlyRefused)
	if err != nil || len(rowsB) != 3 {
		t.Fatalf("tenant B refused senders = %+v, %v", rowsB, err)
	}
	for _, row := range rowsB {
		if row.Protocol == "netflow" && row.PacketsReceived != 9 || row.NextAction != flow.QualityActionAllowSender {
			t.Fatalf("refused sender = %+v", row)
		}
	}
	if rows, _, err := repo.ListQualityReceipts(ctx, tenantA.ID, onlyRefused); err != nil || len(rows) != 0 {
		t.Fatalf("tenant A sees tenant B's refused senders: %+v, %v", rows, err)
	}
	if rows, _, err := repo.ListQualityReceipts(ctx, tenantB.ID, flow.QualityFilter{
		State: flow.QualityStateRefused, AsOf: now.Add(flow.QualityStaleAfter + time.Second),
	}); err != nil || len(rows) != 0 {
		t.Fatalf("a sender that went quiet is still listed: %+v, %v", rows, err)
	}
	write(tenantB.ID, "agent-b", "198.51.100.77", now.Add(time.Second)) // allowed now
	if rows, _, err := repo.ListQualityReceipts(ctx, tenantB.ID, flow.QualityFilter{Exporter: "198.51.100.77", Protocol: flow.ProtoIPFIX}); err != nil ||
		len(rows) != 1 || rows[0].State != flow.QualityStateHealthy {
		t.Fatalf("an allowed sender = %+v, %v", rows, err)
	}

	err = tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantA.ID)), pool,
		func(ctx context.Context, sc tenancy.Scope) error {
			var count int
			if err := sc.Q.QueryRow(ctx, `SELECT count(*) FROM flow_ingest_quality_receipts`).Scan(&count); err != nil {
				return err
			}
			if count != 2 {
				t.Fatalf("predicate-free forced-RLS count=%d, want 2 tenant-A receipts", count)
			}
			tag, err := sc.Q.Exec(ctx, `DELETE FROM flow_ingest_quality_receipts WHERE tenant_id=$1`, tenantB.ID)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 0 {
				t.Fatal("tenant A deleted tenant B flow quality receipt")
			}
			var forbidden int
			if err := sc.Q.QueryRow(ctx, `
				SELECT count(*)
				  FROM information_schema.columns
				 WHERE table_schema = current_schema()
				   AND table_name = 'flow_ingest_quality_receipts'
				   AND column_name IN (
				     'raw_datagram', 'source_address', 'destination_address',
				     'credential', 'password', 'error', 'error_text',
				     'rejected_source_address'
				   )
			`).Scan(&forbidden); err != nil {
				return err
			}
			if forbidden != 0 {
				t.Fatalf("receipt table exposes %d forbidden raw/secret columns", forbidden)
			}
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
}
