// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Two tenants hold the same dashboard, schedule and report ids, so a delete that
// forgot its tenant would show at once.
func TestDashboardsSchedulesAndReportsAreDeletedForTheirOwnersOnly(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	reports := DashboardReports{}
	now := time.Now().UTC().Truncate(time.Second)
	var tenants []string
	for _, name := range []string{"a", "b"} {
		tenant, err := NewTenants(pool).Create(ctx, fmt.Sprintf("dashboard-delete-%s-%d", name, now.UnixNano()), "Dashboard delete")
		if err != nil {
			t.Fatal(err)
		}
		tenants = append(tenants, tenant.ID)
	}
	artifact := func(ctx context.Context, sc tenancy.Scope, id, view, by string, schedule *string) {
		t.Helper()
		if _, err := reports.CreateArtifact(ctx, sc, ReportArtifactInput{
			ID: id, DashboardID: view, ScheduleID: schedule, Format: "csv", MediaType: "text/csv", Filename: id + ".csv",
			Content: []byte("metric,value\n"), GeneratedBy: by, AbsoluteFrom: now.Add(-time.Hour), AbsoluteTo: now,
			Provenance: []string{"API"}, RedactionState: "none", CoverageLimitations: []string{},
		}); err != nil {
			t.Fatal(err)
		}
	}
	weekly, daily := "alice-weekly", "bob-daily"
	for _, tenant := range tenants {
		inTenant(ctx, t, pool, tenant, func(ctx context.Context, sc tenancy.Scope) error {
			for _, view := range []string{"board", "assessment"} {
				if _, err := reports.CreateView(ctx, sc, DashboardViewInput{ID: view, OwnerID: "alice", Name: view, Preset: "operator", Shared: true, Definition: []byte(`{}`)}); err != nil {
					t.Fatal(err)
				}
			}
			for id, owner := range map[string]string{weekly: "alice", daily: "bob"} {
				if _, err := reports.CreateSchedule(ctx, sc, ReportScheduleInput{ID: id, DashboardID: "board", OwnerID: owner, Name: id,
					Format: "csv", Cadence: "daily", DestinationID: "tenant-report-inbox", NextRunAt: now.Add(time.Hour)}); err != nil {
					t.Fatal(err)
				}
			}
			artifact(ctx, sc, "mailed", "board", "scheduler", &weekly)
			artifact(ctx, sc, "waiting", "board", "scheduler", &weekly)
			artifact(ctx, sc, "bobs", "board", "scheduler", &daily)
			artifact(ctx, sc, "adhoc", "board", "carol", nil)
			artifact(ctx, sc, "assessment", "assessment", "scheduler", nil)
			for id, state := range map[string]string{"mailed": "sent", "waiting": "pending"} {
				if _, err := sc.Q.Exec(ctx, `UPDATE dashboard_report_artifacts SET email_destination_id='team', email_state=$3,
					email_next_attempt_at=CASE WHEN $3='pending' THEN now() END, email_delivered_at=CASE WHEN $3='sent' THEN now() END
					WHERE tenant_id=$1 AND id=$2`, sc.Tenant.String(), id, state); err != nil {
					t.Fatal(err)
				}
			}
			for i := range reportPruneBatch + 3 {
				artifact(ctx, sc, fmt.Sprintf("old-%d", i), "board", "scheduler", nil)
			}
			artifact(ctx, sc, "old-assessment", "assessment", "scheduler", nil)
			_, err := sc.Q.Exec(ctx, `INSERT INTO prospect_engagements (tenant_id,revision,tenant_slug,owner_id,assessment_view_id,assessment_view_revision,preparer,starts_at,ends_at,assessment_artifact_id)
				VALUES ($1,1,'slug',gen_random_uuid(),'assessment',now(),'preparer',now(),now()+interval '1 day','old-assessment')`, sc.Tenant.String())
			return err
		})
		// The app may not change when a report was made; the owner of the table can.
		if _, err := pool.Exec(ctx, `UPDATE dashboard_report_artifacts SET generated_at=$2 WHERE tenant_id=$1 AND id LIKE 'old-%'`, tenant, now.AddDate(0, 0, -40)); err != nil {
			t.Fatal(err)
		}
	}
	wantKind := func(err error, kind apierror.Kind, what string) {
		t.Helper()
		if domain, ok := apierror.As(err); !ok || domain.Kind != kind {
			t.Errorf("%s: %v, want kind %v", what, err, kind)
		}
	}
	count := func(tenant string) (views, schedules, artifacts int) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM dashboard_views WHERE tenant_id=$1),
			(SELECT count(*) FROM dashboard_report_schedules WHERE tenant_id=$1),
			(SELECT count(*) FROM dashboard_report_artifacts WHERE tenant_id=$1)`, tenant).Scan(&views, &schedules, &artifacts); err != nil {
			t.Fatal(err)
		}
		return views, schedules, artifacts
	}

	inTenant(ctx, t, pool, tenants[0], func(ctx context.Context, sc tenancy.Scope) error {
		_, _, err := reports.DeleteView(ctx, sc, "board", "bob")
		wantKind(err, apierror.KindNotFound, "another user's dashboard")
		wantKind(reports.DeleteSchedule(ctx, sc, weekly, "bob"), apierror.KindNotFound, "another user's schedule")
		wantKind(reports.DeleteArtifact(ctx, sc, "mailed", "carol"), apierror.KindNotFound, "another user's report")
		wantKind(reports.DeleteArtifact(ctx, sc, "old-assessment", "alice"), apierror.KindConflict, "an open prospect's assessment")
		_, _, err = reports.DeleteView(ctx, sc, "assessment", "alice")
		wantKind(err, apierror.KindConflict, "an open prospect's dashboard")

		if err := reports.DeleteArtifact(ctx, sc, "adhoc", "carol"); err != nil {
			t.Errorf("delete a report the user generated: %v", err)
		}
		if err := reports.DeleteArtifact(ctx, sc, "bobs", "bob"); err != nil {
			t.Errorf("delete a report of the user's schedule: %v", err)
		}
		if err := reports.DeleteSchedule(ctx, sc, weekly, "alice"); err != nil {
			t.Fatal(err)
		}
		var kept, withdrawn, sent int
		if err := sc.Q.QueryRow(ctx, `SELECT count(*) FILTER (WHERE schedule_id IS NULL), count(*) FILTER (WHERE email_state='withdrawn' AND email_next_attempt_at IS NULL),
			count(*) FILTER (WHERE email_state='sent') FROM dashboard_report_artifacts WHERE tenant_id=$1 AND id IN ('mailed','waiting')`, sc.Tenant.String()).Scan(&kept, &withdrawn, &sent); err != nil {
			return err
		}
		if kept != 2 || withdrawn != 1 || sent != 1 {
			t.Errorf("after deleting the schedule: %d kept, %d withdrawn, %d sent; want 2, 1, 1", kept, withdrawn, sent)
		}

		for i, want := range []struct {
			deleted int64
			more    bool
		}{{reportPruneBatch, true}, {3, false}, {0, false}} {
			deleted, more, err := reports.PruneArtifactsBefore(ctx, sc, now.AddDate(0, 0, -30))
			if err != nil || deleted != want.deleted || more != want.more {
				t.Errorf("prune %d: %d deleted, more %v, %v; want %d, %v", i, deleted, more, err, want.deleted, want.more)
			}
		}

		schedules, artifacts, err := reports.DeleteView(ctx, sc, "board", "alice")
		if err != nil || schedules != 1 || artifacts != 2 {
			t.Errorf("delete the dashboard: %d schedules, %d reports, %v; want 1 and 2", schedules, artifacts, err)
		}
		if _, err := sc.Q.Exec(ctx, `UPDATE prospect_engagements SET converted_at=now() WHERE tenant_id=$1`, sc.Tenant.String()); err != nil {
			return err
		}
		if _, _, err := reports.DeleteView(ctx, sc, "assessment", "alice"); err != nil {
			t.Errorf("delete the dashboard of a converted prospect: %v", err)
		}
		return nil
	})
	if views, schedules, artifacts := count(tenants[0]); views+schedules+artifacts != 0 {
		t.Errorf("tenant A still has %d dashboards, %d schedules and %d reports", views, schedules, artifacts)
	}
	if views, schedules, artifacts := count(tenants[1]); views != 2 || schedules != 2 || artifacts != 5+reportPruneBatch+3+1 {
		t.Errorf("tenant B has %d dashboards, %d schedules and %d reports left; its rows must not change", views, schedules, artifacts)
	}
}
