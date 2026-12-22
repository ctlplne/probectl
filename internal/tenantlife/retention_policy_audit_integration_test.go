// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package tenantlife

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/objectstore"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/topology"
)

func TestRunRetentionSweepsOnLeadershipAcquisitionAndKeepsNeighbor(t *testing.T) {
	pool := itPool(t)
	t.Cleanup(pool.Close)
	now := time.Now().UTC().Truncate(time.Second)
	stamp := now.UnixNano()
	tenantA := mkTenant(t, pool, fmt.Sprintf("retention-leader-a-%d", stamp))
	tenantB := mkTenant(t, pool, fmt.Sprintf("retention-leader-b-%d", stamp))
	t.Cleanup(func() {
		for _, tenant := range []string{tenantA, tenantB} {
			if _, err := pool.Exec(context.Background(), `DELETE FROM tenants WHERE id=$1`, tenant); err != nil {
				t.Errorf("remove tenant fixture %s: %v", tenant, err)
			}
		}
	})
	flows := flowstore.NewMemory()
	if err := flows.Insert(t.Context(), []flowstore.Row{
		{TenantID: tenantA, TS: now.Add(-48 * time.Hour), SrcAddr: "192.0.2.10"},
		{TenantID: tenantA, TS: now.Add(-time.Hour), SrcAddr: "192.0.2.11"},
		{TenantID: tenantB, TS: now.Add(-48 * time.Hour), SrcAddr: "192.0.2.12"},
	}); err != nil {
		t.Fatal(err)
	}
	engine := New(pool, flows, objectstore.NewMemory(), nil, func(context.Context, string, string, string, map[string]any) error {
		return nil
	}, "", testLog()).WithClock(func() time.Time { return now })
	for _, policy := range []struct {
		tenant string
		days   int
	}{{tenantA, 1}, {tenantB, 90}} {
		if err := engine.SetRetention(tenancy.WithTenant(t.Context(), tenancy.ID(policy.tenant)), RetentionPolicy{
			TenantID: policy.tenant, FlowRetentionDays: &policy.days,
		}, "fixture-admin"); err != nil {
			t.Fatalf("set retention for %s: %v", policy.tenant, err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	done := make(chan struct{})
	go func() {
		defer close(done)
		engine.RunRetention(ctx, time.Hour)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		var a, b bytes.Buffer
		aCount, aErr := flows.ExportTenant(t.Context(), tenantA, &a)
		bCount, bErr := flows.ExportTenant(t.Context(), tenantB, &b)
		if aErr != nil || bErr != nil {
			t.Fatalf("export after retention: tenant A=%v tenant B=%v", aErr, bErr)
		}
		if aCount == 1 && bCount == 1 {
			if !bytes.Contains(a.Bytes(), []byte("192.0.2.11")) || !bytes.Contains(b.Bytes(), []byte("192.0.2.12")) {
				t.Fatalf("retention removed a fresh or neighboring row: A=%s B=%s", a.String(), b.String())
			}
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("leader did not sweep before the daily interval: A=%d B=%d", aCount, bCount)
		case <-ticker.C:
		}
	}
}

type retentionPolicyState struct {
	FlowDays      int
	PolicyRows    int64
	AuditRows     int64
	HeadSeq       int64
	HeadHash      string
	PrunedSeq     int64
	PrunedHash    string
	RetentionRows int64
}

func TestCloudInventoryRetentionWithoutLiveTopologyKeepsSiblingScope(t *testing.T) {
	pool := itPool(t)
	t.Cleanup(pool.Close)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	var tenants []string
	for _, name := range []string{"red", "blue"} {
		tenant := mkTenant(t, pool, fmt.Sprintf("it-cloud-retention-%s-%d", name, now.UnixNano()))
		tenants = append(tenants, tenant)
		t.Cleanup(func() {
			if _, err := pool.Exec(context.Background(), `DELETE FROM tenants WHERE id = $1`, tenant); err != nil {
				t.Errorf("remove tenant fixture: %v", err)
			}
		})
		err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), pool, func(ctx context.Context, sc tenancy.Scope) error {
			inventories := store.CloudTopologyInventories{}
			for i, age := range []time.Duration{48 * time.Hour, 24 * time.Hour, 30 * time.Minute} {
				inventory := topology.CloudInventory{
					Source:     topology.CloudInventorySource{Provider: "aws", Account: "111122223333", Location: fmt.Sprintf("test-region-%d", i)},
					ObservedAt: now.Add(-age),
				}
				if err := inventories.Save(ctx, sc, inventory); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("seed %s cloud inventory: %v", name, err)
		}
	}

	receipts := &capturedAudit{}
	engine := New(pool, nil, nil, nil, receipts.sink, "", testLog()).
		WithClock(func() time.Time { return now }).WithDerivedIdentityRetentionDays(1)
	if err := engine.pruneDerivedIdentityCaches(ctx, retentionSweepPolicy{tenant: tenants[0]}); err != nil {
		t.Fatal(err)
	}
	for i, tenant := range tenants {
		var rows, expired int
		err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), pool, func(ctx context.Context, sc tenancy.Scope) error {
			return sc.Q.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE observed_at < $1) FROM cloud_topology_inventories`,
				now.Add(-24*time.Hour)).Scan(&rows, &expired)
		})
		if err != nil || rows != 2+i || expired != i {
			t.Fatalf("tenant %d cloud inventory after retention: total=%d expired=%d err=%v", i, rows, expired, err)
		}
	}
	if len(receipts.data) != 2 || receipts.data[0]["store"] != "cloud_topology_inventories" ||
		receipts.data[0]["status"] != "intent" || receipts.data[1]["status"] != "enforced" || receipts.data[1]["deleted"] != int64(1) {
		t.Fatalf("missing cloud inventory retention audit: %+v", receipts.data)
	}
}

// Generated reports age out only when the operator sets a limit, and only the
// ones past it, tenant by tenant.
func TestReportRetentionRemovesOnlyOldReportsOfTheSweptTenant(t *testing.T) {
	pool := itPool(t)
	t.Cleanup(pool.Close)
	ctx, now := t.Context(), time.Now().UTC()
	var tenants []string
	for _, name := range []string{"red", "blue"} {
		tenant := mkTenant(t, pool, fmt.Sprintf("it-report-retention-%s-%d", name, now.UnixNano()))
		tenants = append(tenants, tenant)
		t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM tenants WHERE id = $1`, tenant) })
		if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), pool, func(ctx context.Context, sc tenancy.Scope) error {
			reports := store.DashboardReports{}
			if _, err := reports.CreateView(ctx, sc, store.DashboardViewInput{ID: "board", OwnerID: "alice", Name: "Board", Preset: "operator", Definition: []byte(`{}`)}); err != nil {
				return err
			}
			for _, id := range []string{"old", "new"} {
				if _, err := reports.CreateArtifact(ctx, sc, store.ReportArtifactInput{
					ID: id, DashboardID: "board", Format: "csv", MediaType: "text/csv", Filename: id + ".csv", Content: []byte("metric,value\n"),
					GeneratedBy: "alice", AbsoluteFrom: now.Add(-time.Hour), AbsoluteTo: now, RedactionState: "none",
				}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE dashboard_report_artifacts SET generated_at=$2 WHERE tenant_id=$1 AND id='old'`, tenant, now.AddDate(0, 0, -31)); err != nil {
			t.Fatal(err)
		}
	}
	left := func(tenant string) (n int) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM dashboard_report_artifacts WHERE tenant_id=$1`, tenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	receipts := &capturedAudit{}
	engine := New(pool, nil, nil, nil, receipts.sink, "", testLog()).WithClock(func() time.Time { return now })
	if err := engine.sweepReportRetention(ctx, tenants[0]); err != nil || left(tenants[0]) != 2 || len(receipts.data) != 0 {
		t.Fatalf("without a limit the sweep removed a report: %d left, %v", left(tenants[0]), err)
	}
	if err := engine.WithReportRetentionDays(30).sweepReportRetention(ctx, tenants[0]); err != nil {
		t.Fatal(err)
	}
	if left(tenants[0]) != 1 || left(tenants[1]) != 2 {
		t.Errorf("%d and %d reports left, want 1 and 2", left(tenants[0]), left(tenants[1]))
	}
	if len(receipts.data) != 2 || receipts.data[1]["status"] != "enforced" || receipts.data[1]["deleted"] != int64(1) || receipts.data[1]["retention_days"] != 30 {
		t.Errorf("retention receipts: %+v", receipts.data)
	}
}

func tenantRetentionState(t *testing.T, engine *Engine, tenantID string) retentionPolicyState {
	t.Helper()
	var got retentionPolicyState
	ctx := tenancy.WithTenant(context.Background(), tenancy.ID(tenantID))
	err := tenancy.InTenant(ctx, engine.pool, func(ctx context.Context, sc tenancy.Scope) error {
		if err := sc.Q.QueryRow(
			ctx,
			`SELECT flow_retention_days FROM tenant_retention WHERE tenant_id = $1`,
			tenantID,
		).Scan(&got.FlowDays); err != nil {
			return err
		}
		if err := sc.Q.QueryRow(
			ctx,
			`SELECT count(*) FROM tenant_retention WHERE tenant_id = $1`,
			tenantID,
		).Scan(&got.PolicyRows); err != nil {
			return err
		}
		if err := sc.Q.QueryRow(
			ctx,
			`SELECT count(*),
			        count(*) FILTER (WHERE action = 'lifecycle.retention_set')
			   FROM audit_events
			  WHERE tenant_id = $1`,
			tenantID,
		).Scan(&got.AuditRows, &got.RetentionRows); err != nil {
			return err
		}
		return sc.Q.QueryRow(
			ctx,
			`SELECT head_seq, head_hash, pruned_seq, pruned_hash
			   FROM audit_stream_heads
			  WHERE tenant_id = $1`,
			tenantID,
		).Scan(&got.HeadSeq, &got.HeadHash, &got.PrunedSeq, &got.PrunedHash)
	})
	if err != nil {
		t.Fatalf("snapshot tenant %s retention state: %v", tenantID, err)
	}
	return got
}

func requireRetentionState(
	t *testing.T,
	engine *Engine,
	tenantID string,
	want retentionPolicyState,
) {
	t.Helper()
	if got := tenantRetentionState(t, engine, tenantID); !reflect.DeepEqual(got, want) {
		t.Fatalf("tenant %s state changed:\n got  %+v\n want %+v", tenantID, got, want)
	}
}

func latestRetentionAudit(t *testing.T, engine *Engine, tenantID string) audit.Event {
	t.Helper()
	var ev audit.Event
	var dataJSON []byte
	ctx := tenancy.WithTenant(context.Background(), tenancy.ID(tenantID))
	err := tenancy.InTenant(ctx, engine.pool, func(ctx context.Context, sc tenancy.Scope) error {
		return sc.Q.QueryRow(
			ctx,
			`SELECT seq, actor, action, target, data::text, prev_hash, hash, created_at
			   FROM audit_events
			  WHERE tenant_id = $1
			    AND action = 'lifecycle.retention_set'
			  ORDER BY seq DESC
			  LIMIT 1`,
			tenantID,
		).Scan(
			&ev.Seq,
			&ev.Actor,
			&ev.Action,
			&ev.Target,
			&dataJSON,
			&ev.PrevHash,
			&ev.Hash,
			&ev.CreatedAt,
		)
	})
	if err != nil {
		t.Fatalf("read latest retention audit for tenant %s: %v", tenantID, err)
	}
	if err := json.Unmarshal(dataJSON, &ev.Data); err != nil {
		t.Fatalf("decode latest retention audit data: %v", err)
	}
	return ev
}

func TestRetentionAuditMandatoryFixedRollbackAndPooledIsolationPG(t *testing.T) {
	pool := itPool(t)
	t.Cleanup(pool.Close)
	stamp := fmt.Sprintf("%d", time.Now().UTC().UnixNano())
	tenantA := mkTenant(t, pool, "it-retention-a-"+stamp)
	tenantB := mkTenant(t, pool, "it-retention-b-"+stamp)
	t.Cleanup(func() {
		if _, err := pool.Exec(
			context.Background(),
			`DELETE FROM tenants WHERE id = $1 OR id = $2`,
			tenantA,
			tenantB,
		); err != nil {
			t.Errorf("cleanup retention-audit tenants: %v", err)
		}
	})

	engine := New(pool, nil, nil, nil, nil, "", testLog())
	oldA, oldB := 30, 60
	for _, fixture := range []struct {
		tenant string
		days   int
	}{
		{tenant: tenantA, days: oldA},
		{tenant: tenantB, days: oldB},
	} {
		ctx := tenancy.WithTenant(context.Background(), tenancy.ID(fixture.tenant))
		if err := engine.SetRetention(
			ctx,
			RetentionPolicy{
				TenantID:          fixture.tenant,
				FlowRetentionDays: &fixture.days,
				UpdatedBy:         "fixture",
			},
			"fixture",
		); err != nil {
			t.Fatalf("seed tenant retention: %v", err)
		}
	}
	baseA := tenantRetentionState(t, engine, tenantA)
	baseB := tenantRetentionState(t, engine, tenantB)

	wantAuditErr := errors.New("mandatory tenant audit unavailable")
	nextA := 14
	sawUncommittedUpsert := false
	appendCalls := 0
	engine.appendRetentionPolicyAudit = func(
		ctx context.Context,
		sc tenancy.Scope,
		actor, action, target string,
		data map[string]any,
	) (audit.Event, error) {
		appendCalls++
		if actor != "tenant-admin-a" ||
			action != retentionPolicyAuditAction ||
			target != tenantA ||
			data["flow_retention_days"] != &nextA {
			return audit.Event{}, fmt.Errorf(
				"unexpected fixed audit input actor=%q action=%q target=%q data=%+v",
				actor,
				action,
				target,
				data,
			)
		}
		var inTxDays int
		if err := sc.Q.QueryRow(
			ctx,
			`SELECT flow_retention_days
			   FROM tenant_retention
			  WHERE tenant_id = $1`,
			tenantA,
		).Scan(&inTxDays); err != nil {
			return audit.Event{}, err
		}
		sawUncommittedUpsert = inTxDays == nextA
		return audit.Event{}, wantAuditErr
	}
	err := engine.SetRetention(
		tenancy.WithTenant(context.Background(), tenancy.ID(tenantA)),
		RetentionPolicy{
			TenantID:          tenantA,
			FlowRetentionDays: &nextA,
			UpdatedBy:         "tenant:" + tenantA,
		},
		" tenant-admin-a ",
	)
	if !errors.Is(err, wantAuditErr) {
		t.Fatalf("failed audited retention update = %v, want %v", err, wantAuditErr)
	}
	if appendCalls != 1 {
		t.Fatalf("failed audit append calls = %d, want exactly 1", appendCalls)
	}
	if !sawUncommittedUpsert {
		t.Fatal("audit appender did not observe tenant A upsert in its transaction")
	}
	requireRetentionState(t, engine, tenantA, baseA)
	requireRetentionState(t, engine, tenantB, baseB)

	engine.appendRetentionPolicyAudit = audit.TenantAppend
	otelDays, ebpfDays, pathDays := 13, 12, 11
	auditDays, aiDays, objectDays, identityDays := 10, 9, 8, 7
	policy := RetentionPolicy{
		TenantID:                     tenantA,
		FlowRetentionDays:            &nextA,
		OtelRetentionDays:            &otelDays,
		EBPFRetentionDays:            &ebpfDays,
		PathRetentionDays:            &pathDays,
		AuditRetentionDays:           &auditDays,
		AIAnswerRetentionDays:        &aiDays,
		ObjectRetentionDays:          &objectDays,
		DerivedIdentityRetentionDays: &identityDays,
		UpdatedBy:                    "tenant:" + tenantA,
	}
	if err := engine.SetRetention(
		tenancy.WithTenant(context.Background(), tenancy.ID(tenantA)),
		policy,
		" tenant-admin-a ",
	); err != nil {
		t.Fatalf("successful audited retention update: %v", err)
	}
	gotA := tenantRetentionState(t, engine, tenantA)
	if gotA.FlowDays != nextA || gotA.PolicyRows != 1 {
		t.Fatalf("tenant A committed policy state = %+v", gotA)
	}
	if gotA.AuditRows != baseA.AuditRows+1 ||
		gotA.RetentionRows != baseA.RetentionRows+1 ||
		gotA.HeadSeq != baseA.HeadSeq+1 ||
		gotA.HeadHash == baseA.HeadHash ||
		gotA.PrunedSeq != baseA.PrunedSeq ||
		gotA.PrunedHash != baseA.PrunedHash {
		t.Fatalf("tenant A atomic policy/audit state = %+v, base %+v", gotA, baseA)
	}
	requireRetentionState(t, engine, tenantB, baseB)

	ev := latestRetentionAudit(t, engine, tenantA)
	wantData := map[string]any{
		"flow_retention_days":             float64(nextA),
		"otel_retention_days":             float64(otelDays),
		"ebpf_retention_days":             float64(ebpfDays),
		"path_retention_days":             float64(pathDays),
		"audit_retention_days":            float64(auditDays),
		"ai_answer_retention_days":        float64(aiDays),
		"object_retention_days":           float64(objectDays),
		"derived_identity_retention_days": float64(identityDays),
	}
	if ev.Actor != "tenant-admin-a" ||
		ev.Action != retentionPolicyAuditAction ||
		ev.Target != tenantA ||
		!reflect.DeepEqual(ev.Data, wantData) {
		t.Fatalf("fixed retention audit = %+v, want actor/action/target/data exact", ev)
	}

	for _, tenantID := range []string{tenantA, tenantB} {
		ctx := tenancy.WithTenant(context.Background(), tenancy.ID(tenantID))
		if err := tenancy.InTenant(ctx, pool, audit.TenantVerify); err != nil {
			t.Fatalf("tenant %s audit chain after rollback/success: %v", tenantID, err)
		}
	}
}

func TestRetentionTenantMismatchPooledIsolation(t *testing.T) {
	pool := itPool(t)
	t.Cleanup(pool.Close)
	stamp := fmt.Sprintf("%d", time.Now().UTC().UnixNano())
	tenantA := mkTenant(t, pool, "it-retention-mismatch-a-"+stamp)
	tenantB := mkTenant(t, pool, "it-retention-mismatch-b-"+stamp)
	t.Cleanup(func() {
		if _, err := pool.Exec(
			context.Background(),
			`DELETE FROM tenants WHERE id = $1 OR id = $2`,
			tenantA,
			tenantB,
		); err != nil {
			t.Errorf("cleanup retention mismatch tenants: %v", err)
		}
	})

	engine := New(pool, nil, nil, nil, nil, "", testLog())
	oldA, oldB := 30, 60
	for _, fixture := range []struct {
		tenant string
		days   int
	}{
		{tenant: tenantA, days: oldA},
		{tenant: tenantB, days: oldB},
	} {
		ctx := tenancy.WithTenant(context.Background(), tenancy.ID(fixture.tenant))
		if err := engine.SetRetention(
			ctx,
			RetentionPolicy{
				TenantID:          fixture.tenant,
				FlowRetentionDays: &fixture.days,
				UpdatedBy:         "fixture",
			},
			"fixture",
		); err != nil {
			t.Fatalf("seed tenant retention: %v", err)
		}
	}
	baseA := tenantRetentionState(t, engine, tenantA)
	baseB := tenantRetentionState(t, engine, tenantB)
	nextB := 14
	err := engine.SetRetention(
		tenancy.WithTenant(context.Background(), tenancy.ID(tenantA)),
		RetentionPolicy{TenantID: tenantB, FlowRetentionDays: &nextB, UpdatedBy: "tenant:" + tenantA},
		"tenant-admin-a",
	)
	if err == nil {
		t.Fatal("tenant-A context accepted a tenant-B retention policy")
	}
	requireRetentionState(t, engine, tenantA, baseA)
	requireRetentionState(t, engine, tenantB, baseB)
}

func TestTenantAuditRetentionEffectivePrunePooledIsolationPG(t *testing.T) {
	pool := itPool(t)
	t.Cleanup(pool.Close)
	ctx := context.Background()
	stamp := fmt.Sprintf("%d", time.Now().UTC().UnixNano())
	tenantA := mkTenant(t, pool, "it-audit-retention-effective-a-"+stamp)
	tenantB := mkTenant(t, pool, "it-audit-retention-effective-b-"+stamp)
	tenantStale := mkTenant(t, pool, "it-audit-retention-effective-stale-"+stamp)
	t.Cleanup(func() {
		if _, err := pool.Exec(
			context.Background(),
			`DELETE FROM tenants WHERE id = $1 OR id = $2 OR id = $3`,
			tenantA,
			tenantB,
			tenantStale,
		); err != nil {
			t.Errorf("cleanup effective retention tenants: %v", err)
		}
	})

	now := time.Now().UTC()
	// AUD-02: created_at is hash-covered, so each tenant's fixture is stamped at
	// its target age at append time rather than backdated with a raw UPDATE
	// afterward (which the prune-time TenantVerify now correctly rejects as
	// tampering). tenantA/tenantB age 40 days (inside the 365-day deployment
	// window but past their 30-day policy); tenantStale ages 400 days.
	agedAt := map[string]time.Time{
		tenantA:     now.Add(-40 * 24 * time.Hour),
		tenantB:     now.Add(-40 * 24 * time.Hour),
		tenantStale: now.Add(-400 * 24 * time.Hour),
	}
	for _, tenantID := range []string{tenantA, tenantB, tenantStale} {
		err := tenancy.InTenant(
			tenancy.WithTenant(ctx, tenancy.ID(tenantID)),
			pool,
			func(ctx context.Context, sc tenancy.Scope) error {
				if _, err := audit.AppendAtForTest(
					ctx,
					sc,
					agedAt[tenantID],
					"retention-fixture",
					"retention.old.exported",
					tenantID,
					nil,
				); err != nil {
					return err
				}
				return (store.SIEMDelivery{}).Advance(ctx, sc, 1)
			},
		)
		if err != nil {
			t.Fatalf("seed tenant %s audit stream: %v", tenantID, err)
		}
	}

	const deploymentWindow = 365 * 24 * time.Hour
	engine := New(pool, nil, nil, nil, nil, "", testLog()).
		WithAuditRetentionMaximum(deploymentWindow)
	thirtyDays := 30
	if err := engine.SetRetention(
		tenancy.WithTenant(ctx, tenancy.ID(tenantA)),
		RetentionPolicy{
			TenantID:           tenantA,
			AuditRetentionDays: &thirtyDays,
			UpdatedBy:          "tenant-a-admin",
		},
		"tenant-a-admin",
	); err != nil {
		t.Fatalf("set tenant A audit retention: %v", err)
	}
	if _, err := pool.Exec(
		ctx,
		`INSERT INTO public.tenant_retention
		    (tenant_id, audit_retention_days, updated_by)
		 VALUES ($1, $2, 'legacy-fixture')
		 ON CONFLICT (tenant_id) DO UPDATE
		    SET audit_retention_days = EXCLUDED.audit_retention_days,
		        updated_by = EXCLUDED.updated_by,
		        updated_at = now()`,
		tenantStale,
		int(maxAuditRetentionDays+1),
	); err != nil {
		t.Fatalf("seed stale oversized audit retention: %v", err)
	}

	windowA, err := engine.ProviderAuditRetentionWindowFor(ctx, tenantA)
	if err != nil || windowA != 30*24*time.Hour {
		t.Fatalf("provider policy read A = (%v, %v), want (720h, nil)", windowA, err)
	}
	windowB, err := engine.ProviderAuditRetentionWindowFor(ctx, tenantB)
	if err != nil || windowB != 0 {
		t.Fatalf("provider policy read B = (%v, %v), want inherited zero", windowB, err)
	}
	windowStale, err := engine.ProviderAuditRetentionWindowFor(ctx, tenantStale)
	if err != nil || windowStale != deploymentWindow {
		t.Fatalf(
			"provider stale policy read = (%v, %v), want deployment clamp (%v, nil)",
			windowStale,
			err,
			deploymentWindow,
		)
	}

	runner := audit.NewRetentionRunnerPG(
		pool,
		audit.RetentionPolicy{Window: deploymentWindow},
		nil,
		testLog(),
	).WithTenantRetentionWindow(engine.ProviderAuditRetentionWindowFor).
		WithTenantIDsForTest(func(context.Context) ([]string, error) {
			return []string{tenantA, tenantB, tenantStale}, nil
		}).
		WithNowForTest(func() time.Time { return now })
	summary, err := runner.Tick(ctx)
	if err != nil {
		t.Fatalf("run effective tenant audit retention: %v", err)
	}
	if summary.TenantPruned != 2 || summary.TenantsChecked != 3 ||
		summary.ProviderPruned != 0 {
		t.Fatalf("effective tenant retention summary = %+v, want A plus stale/global prune", summary)
	}

	for _, tc := range []struct {
		tenant          string
		wantOld         int64
		wantPruneEvents int64
	}{
		{tenant: tenantA, wantOld: 0, wantPruneEvents: 1},
		{tenant: tenantB, wantOld: 1, wantPruneEvents: 0},
		{tenant: tenantStale, wantOld: 0, wantPruneEvents: 1},
	} {
		err := tenancy.InTenant(
			tenancy.WithTenant(ctx, tenancy.ID(tc.tenant)),
			pool,
			func(ctx context.Context, sc tenancy.Scope) error {
				var oldRows, pruneEvents int64
				if err := sc.Q.QueryRow(
					ctx,
					`SELECT count(*) FROM audit_events
					  WHERE tenant_id = $1 AND action = 'retention.old.exported'`,
					tc.tenant,
				).Scan(&oldRows); err != nil {
					return err
				}
				if err := sc.Q.QueryRow(
					ctx,
					`SELECT count(*) FROM audit_events
					  WHERE tenant_id = $1 AND action = $2`,
					tc.tenant,
					audit.RetentionPruneAction,
				).Scan(&pruneEvents); err != nil {
					return err
				}
				if oldRows != tc.wantOld || pruneEvents != tc.wantPruneEvents {
					return fmt.Errorf(
						"tenant %s old/prune rows = %d/%d, want %d/%d",
						tc.tenant,
						oldRows,
						pruneEvents,
						tc.wantOld,
						tc.wantPruneEvents,
					)
				}
				return audit.TenantVerify(ctx, sc)
			},
		)
		if err != nil {
			t.Fatal(err)
		}
	}

	var receiptWindow string
	err = tenancy.InTenant(
		tenancy.WithTenant(ctx, tenancy.ID(tenantA)),
		pool,
		func(ctx context.Context, sc tenancy.Scope) error {
			return sc.Q.QueryRow(
				ctx,
				`SELECT data->>'retention_window'
				   FROM audit_events
				  WHERE tenant_id = $1 AND action = $2`,
				tenantA,
				audit.RetentionPruneAction,
			).Scan(&receiptWindow)
		},
	)
	if err != nil {
		t.Fatalf("read tenant A effective retention receipt: %v", err)
	}
	if receiptWindow != (30 * 24 * time.Hour).String() {
		t.Fatalf("tenant A receipt window = %q, want %q", receiptWindow, (30 * 24 * time.Hour).String())
	}

	err = tenancy.InTenant(
		tenancy.WithTenant(ctx, tenancy.ID(tenantStale)),
		pool,
		func(ctx context.Context, sc tenancy.Scope) error {
			return sc.Q.QueryRow(
				ctx,
				`SELECT data->>'retention_window'
				   FROM audit_events
				  WHERE tenant_id = $1 AND action = $2`,
				tenantStale,
				audit.RetentionPruneAction,
			).Scan(&receiptWindow)
		},
	)
	if err != nil {
		t.Fatalf("read stale-policy effective retention receipt: %v", err)
	}
	if receiptWindow != deploymentWindow.String() {
		t.Fatalf(
			"stale-policy receipt window = %q, want deployment clamp %q",
			receiptWindow,
			deploymentWindow.String(),
		)
	}
}

func TestTenantAuditRetentionEffectivePruneWithGlobalKeepForeverPG(t *testing.T) {
	pool := itPool(t)
	t.Cleanup(pool.Close)
	ctx := context.Background()
	stamp := fmt.Sprintf("%d", time.Now().UTC().UnixNano())
	tenantID := mkTenant(t, pool, "it-audit-retention-keep-forever-"+stamp)
	t.Cleanup(func() {
		if _, err := pool.Exec(context.Background(), `DELETE FROM tenants WHERE id = $1`, tenantID); err != nil {
			t.Errorf("cleanup keep-forever retention tenant: %v", err)
		}
	})

	now := time.Now().UTC()
	// AUD-02: stamp the fixture 40 days old at append time instead of backdating
	// a hash-covered created_at (which the prune-time TenantVerify rejects).
	err := tenancy.InTenant(
		tenancy.WithTenant(ctx, tenancy.ID(tenantID)),
		pool,
		func(ctx context.Context, sc tenancy.Scope) error {
			if _, err := audit.AppendAtForTest(
				ctx,
				sc,
				now.Add(-40*24*time.Hour),
				"retention-fixture",
				"retention.old.exported",
				tenantID,
				nil,
			); err != nil {
				return err
			}
			return (store.SIEMDelivery{}).Advance(ctx, sc, 1)
		},
	)
	if err != nil {
		t.Fatalf("seed keep-forever tenant audit: %v", err)
	}

	engine := New(pool, nil, nil, nil, nil, "", testLog()).
		WithAuditRetentionMaximum(0)
	thirtyDays := 30
	if err := engine.SetRetention(
		tenancy.WithTenant(ctx, tenancy.ID(tenantID)),
		RetentionPolicy{
			TenantID:           tenantID,
			AuditRetentionDays: &thirtyDays,
			UpdatedBy:          "tenant-admin",
		},
		"tenant-admin",
	); err != nil {
		t.Fatalf("set finite tenant policy under global keep-forever: %v", err)
	}

	providerWatermarkCalled := false
	runner := audit.NewRetentionRunnerPG(
		pool,
		audit.RetentionPolicy{},
		func(context.Context) (int64, error) {
			providerWatermarkCalled = true
			return 1, nil
		},
		testLog(),
	).WithTenantRetentionWindow(engine.ProviderAuditRetentionWindowFor).
		WithTenantIDsForTest(func(context.Context) ([]string, error) {
			return []string{tenantID}, nil
		}).
		WithNowForTest(func() time.Time { return now })
	summary, err := runner.Tick(ctx)
	if err != nil {
		t.Fatalf("run keep-forever tenant override: %v", err)
	}
	if providerWatermarkCalled {
		t.Fatal("global keep-forever runner consulted provider WORM watermark")
	}
	if summary.ProviderPruned != 0 || summary.TenantPruned != 1 ||
		summary.TenantsChecked != 1 {
		t.Fatalf("keep-forever tenant override summary = %+v, want tenant-only prune", summary)
	}

	err = tenancy.InTenant(
		tenancy.WithTenant(ctx, tenancy.ID(tenantID)),
		pool,
		func(ctx context.Context, sc tenancy.Scope) error {
			var oldRows int64
			var receiptWindow string
			if err := sc.Q.QueryRow(
				ctx,
				`SELECT count(*) FROM audit_events
				  WHERE tenant_id = $1 AND action = 'retention.old.exported'`,
				tenantID,
			).Scan(&oldRows); err != nil {
				return err
			}
			if oldRows != 0 {
				return fmt.Errorf("keep-forever tenant old rows = %d, want pruned", oldRows)
			}
			if err := sc.Q.QueryRow(
				ctx,
				`SELECT data->>'retention_window'
				   FROM audit_events
				  WHERE tenant_id = $1 AND action = $2`,
				tenantID,
				audit.RetentionPruneAction,
			).Scan(&receiptWindow); err != nil {
				return err
			}
			if receiptWindow != (30 * 24 * time.Hour).String() {
				return fmt.Errorf(
					"keep-forever tenant receipt window = %q, want %q",
					receiptWindow,
					(30 * 24 * time.Hour).String(),
				)
			}
			return audit.TenantVerify(ctx, sc)
		},
	)
	if err != nil {
		t.Fatal(err)
	}
}
