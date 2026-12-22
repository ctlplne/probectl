// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"time"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// A prospect engagement that is still open mails its assessment when it ends, so
// that dashboard and that report stay until it is converted or gone.
const openProspectConflict = "a prospect engagement still uses this; convert or end the engagement first"

// DeleteView removes a dashboard for its owner, with every schedule and report
// made from it: neither means anything without the dashboard, including another
// user's schedule on a shared one.
func (DashboardReports) DeleteView(ctx context.Context, s tenancy.Scope, id, ownerID string) (schedules, artifacts int64, err error) {
	var inUse bool
	if err := s.Q.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM prospect_engagements p
		                WHERE p.tenant_id = v.tenant_id AND p.assessment_view_id = v.id AND p.converted_at IS NULL)
		  FROM dashboard_views v
		 WHERE v.tenant_id = $1 AND v.id = $2 AND v.owner_id = $3
		   FOR UPDATE OF v`, s.Tenant.String(), id, ownerID).Scan(&inUse); err != nil {
		return 0, 0, notFound("dashboard view", err)
	}
	if inUse {
		return 0, 0, apierror.Conflict(openProspectConflict)
	}
	// Reports first: they refer to the schedules.
	for _, step := range []struct {
		sql   string
		count *int64
	}{
		{`DELETE FROM dashboard_report_artifacts WHERE tenant_id = $1 AND dashboard_id = $2`, &artifacts},
		{`DELETE FROM dashboard_report_schedules WHERE tenant_id = $1 AND dashboard_id = $2`, &schedules},
		{`DELETE FROM dashboard_views WHERE tenant_id = $1 AND id = $2`, new(int64)},
	} {
		tag, err := s.Q.Exec(ctx, step.sql, s.Tenant.String(), id)
		if err != nil {
			return 0, 0, err
		}
		*step.count = tag.RowsAffected()
	}
	return schedules, artifacts, nil
}

// DeleteSchedule removes a schedule for its owner. Reports it already made stay
// in the inbox; one still waiting to be mailed is not sent.
func (DashboardReports) DeleteSchedule(ctx context.Context, s tenancy.Scope, id, ownerID string) error {
	var found bool
	if err := s.Q.QueryRow(ctx, `
		SELECT true FROM dashboard_report_schedules
		 WHERE tenant_id = $1 AND id = $2 AND owner_id = $3 FOR UPDATE`,
		s.Tenant.String(), id, ownerID).Scan(&found); err != nil {
		return notFound("dashboard report schedule", err)
	}
	if _, err := s.Q.Exec(ctx, `
		UPDATE dashboard_report_artifacts
		   SET schedule_id = NULL,
		       email_next_attempt_at = CASE WHEN email_state = 'pending' THEN NULL ELSE email_next_attempt_at END,
		       email_state = CASE WHEN email_state = 'pending' THEN 'withdrawn' ELSE email_state END
		 WHERE tenant_id = $1 AND schedule_id = $2`, s.Tenant.String(), id); err != nil {
		return err
	}
	_, err := s.Q.Exec(ctx, `DELETE FROM dashboard_report_schedules WHERE tenant_id = $1 AND id = $2`, s.Tenant.String(), id)
	return err
}

// DeleteArtifact removes one report for a user who owns its dashboard or its
// schedule, or who generated it. Anyone else gets not-found.
func (DashboardReports) DeleteArtifact(ctx context.Context, s tenancy.Scope, id, userID string) error {
	var inUse bool
	if err := s.Q.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM prospect_engagements p
		                WHERE p.tenant_id = a.tenant_id AND p.assessment_artifact_id = a.id AND p.converted_at IS NULL)
		  FROM dashboard_report_artifacts a
		  JOIN dashboard_views v ON v.tenant_id = a.tenant_id AND v.id = a.dashboard_id
		  LEFT JOIN dashboard_report_schedules j ON j.tenant_id = a.tenant_id AND j.id = a.schedule_id
		 WHERE a.tenant_id = $1 AND a.id = $2 AND (v.owner_id = $3 OR j.owner_id = $3 OR a.generated_by = $3)
		   FOR UPDATE OF a`, s.Tenant.String(), id, userID).Scan(&inUse); err != nil {
		return notFound("dashboard report artifact", err)
	}
	if inUse {
		return apierror.Conflict(openProspectConflict)
	}
	_, err := s.Q.Exec(ctx, `DELETE FROM dashboard_report_artifacts WHERE tenant_id = $1 AND id = $2`, s.Tenant.String(), id)
	return err
}

// reportPruneBatch keeps one transaction of a retention sweep short: a report
// body can be large, and its chunks go with it.
const reportPruneBatch = 50

// PruneArtifactsBefore removes the oldest reports made before the cutoff, one
// batch a call; more is true while there may be others.
func (DashboardReports) PruneArtifactsBefore(ctx context.Context, s tenancy.Scope, cutoff time.Time) (deleted int64, more bool, err error) {
	tag, err := s.Q.Exec(ctx, `
		DELETE FROM dashboard_report_artifacts
		 WHERE tenant_id = $1 AND id IN (
			SELECT a.id FROM dashboard_report_artifacts a
			 WHERE a.tenant_id = $1 AND a.generated_at < $2
			   AND NOT EXISTS (SELECT 1 FROM prospect_engagements p
			                    WHERE p.tenant_id = a.tenant_id AND p.assessment_artifact_id = a.id AND p.converted_at IS NULL)
			 ORDER BY a.generated_at, a.id LIMIT $3)`, s.Tenant.String(), cutoff, reportPruneBatch)
	if err != nil {
		return 0, false, err
	}
	return tag.RowsAffected(), tag.RowsAffected() == reportPruneBatch, nil
}
