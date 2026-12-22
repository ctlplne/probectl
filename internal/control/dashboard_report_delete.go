// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"net/http"

	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// deleteDashboardRecord runs one delete and its audit record in one tenant
// transaction. remove returns what the record should say about it.
func (s *Server) deleteDashboardRecord(w http.ResponseWriter, r *http.Request, event string,
	remove func(ctx context.Context, sc tenancy.Scope, id, user string) (map[string]any, error)) error {
	id := r.PathValue("id")
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		detail, err := remove(ctx, sc, id, dashboardActorID(r))
		if err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, event, id, detail)
	}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) handleDeleteDashboard(w http.ResponseWriter, r *http.Request) error {
	return s.deleteDashboardRecord(w, r, "dashboard.delete", func(ctx context.Context, sc tenancy.Scope, id, user string) (map[string]any, error) {
		schedules, reports, err := (store.DashboardReports{}).DeleteView(ctx, sc, id, user)
		return map[string]any{"schedules_deleted": schedules, "reports_deleted": reports}, err
	})
}

func (s *Server) handleDeleteReportSchedule(w http.ResponseWriter, r *http.Request) error {
	return s.deleteDashboardRecord(w, r, "dashboard.report_schedule_delete", func(ctx context.Context, sc tenancy.Scope, id, user string) (map[string]any, error) {
		return nil, (store.DashboardReports{}).DeleteSchedule(ctx, sc, id, user)
	})
}

func (s *Server) handleDeleteReportArtifact(w http.ResponseWriter, r *http.Request) error {
	return s.deleteDashboardRecord(w, r, "dashboard.report_artifact_delete", func(ctx context.Context, sc tenancy.Scope, id, user string) (map[string]any, error) {
		return nil, (store.DashboardReports{}).DeleteArtifact(ctx, sc, id, user)
	})
}
