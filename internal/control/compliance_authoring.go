// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/compliance"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Tenant-declared segmentation policies (docs/compliance.md). A tenant creates,
// reads, edits and deletes its own policies. They judge only that tenant's
// traffic, so every deployment profile accepts them. Reads need threat.read, like
// the verdicts. Writes need alert.write, because a policy raises violation
// signals. Each write is audited in the same transaction and reaches this
// replica's validator at once; every other replica loads it on its refresh.

// maxSegmentationPolicyBody is the size of the largest policy file.
const maxSegmentationPolicyBody = 1 << 20

type segmentationPolicyRequest struct {
	Policy compliance.Policy `json:"policy"`
	// Revision is the revision the caller read; an edit of an older one is
	// refused. Ignored on create.
	Revision int `json:"revision,omitempty"`
}

func (s *Server) segmentationPolicyRoutes() []apiRoute {
	return []apiRoute{
		{http.MethodGet, "/v1/compliance/policies", s.handleListSegmentationPolicies, permThreatRead},
		{http.MethodPost, "/v1/compliance/policies", s.handleCreateSegmentationPolicy, permAlertWrite},
		{http.MethodGet, "/v1/compliance/policies/{name}", s.handleGetSegmentationPolicy, permThreatRead},
		{http.MethodPut, "/v1/compliance/policies/{name}", s.handleUpdateSegmentationPolicy, permAlertWrite},
		{http.MethodDelete, "/v1/compliance/policies/{name}", s.handleDeleteSegmentationPolicy, permAlertWrite},
	}
}

// segmentationPolicyTenant is the caller's tenant where policies can be declared.
func (s *Server) segmentationPolicyTenant(r *http.Request) (string, error) {
	tenant, err := s.principalTenant(r)
	if err != nil {
		return "", err
	}
	if s.complianceEngine == nil {
		return "", apierror.Conflict("segmentation checks are turned off on this deployment (PROBECTL_COMPLIANCE_ENABLED=false)")
	}
	if s.pool == nil {
		return "", apierror.Unavailable("declaring a segmentation policy needs the control-plane database")
	}
	return tenant, nil
}

func parseSegmentationPolicy(r *http.Request) (segmentationPolicyRequest, error) {
	var req segmentationPolicyRequest
	if err := decodeJSONLimit(r, maxSegmentationPolicyBody, &req); err != nil {
		return req, err
	}
	policy, err := compliance.ValidateAuthored(req.Policy)
	if err != nil {
		return req, apierror.Validation(err.Error())
	}
	req.Policy = policy
	return req, nil
}

// handleListSegmentationPolicies serves GET /v1/compliance/policies: the caller's
// tenant's own policies.
func (s *Server) handleListSegmentationPolicies(w http.ResponseWriter, r *http.Request) error {
	items := []store.SegmentationPolicy{}
	if s.pool != nil {
		if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) (err error) {
			items, err = (store.SegmentationPolicies{}).List(ctx, sc)
			return err
		}); err != nil {
			return err
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

// handleGetSegmentationPolicy serves GET /v1/compliance/policies/{name}.
func (s *Server) handleGetSegmentationPolicy(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil {
		return apierror.NotFound("segmentation policy not found")
	}
	var policy *store.SegmentationPolicy
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) (err error) {
		policy, err = (store.SegmentationPolicies{}).Get(ctx, sc, r.PathValue("name"))
		return err
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, policy)
	return nil
}

// handleCreateSegmentationPolicy serves POST /v1/compliance/policies.
func (s *Server) handleCreateSegmentationPolicy(w http.ResponseWriter, r *http.Request) error {
	tenant, err := s.segmentationPolicyTenant(r)
	if err != nil {
		return err
	}
	req, err := parseSegmentationPolicy(r)
	if err != nil {
		return err
	}
	if s.complianceEngine.DeploymentPolicies(tenant)[req.Policy.Name] {
		return apierror.Conflict("a policy of the deployment already uses the name " + req.Policy.Name)
	}
	var created *store.SegmentationPolicy
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		if created, err = (store.SegmentationPolicies{}).Create(ctx, sc, req.Policy); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "segmentation.create", req.Policy.Name, segmentationAuditData(created))
	}); err != nil {
		return err
	}
	s.reloadSegmentationPolicies(r.Context(), tenant)
	w.Header().Set("Location", "/v1/compliance/policies/"+req.Policy.Name)
	writeJSON(w, http.StatusCreated, created)
	return nil
}

// handleUpdateSegmentationPolicy serves PUT /v1/compliance/policies/{name}.
func (s *Server) handleUpdateSegmentationPolicy(w http.ResponseWriter, r *http.Request) error {
	tenant, err := s.segmentationPolicyTenant(r)
	if err != nil {
		return err
	}
	req, err := parseSegmentationPolicy(r)
	if err != nil {
		return err
	}
	if name := r.PathValue("name"); req.Policy.Name != name {
		return apierror.Validation("the policy's name must stay " + name + "; create a new policy to rename one")
	}
	if req.Revision < 1 {
		return apierror.Validation("revision is required: send the revision you read")
	}
	var updated *store.SegmentationPolicy
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		if updated, err = (store.SegmentationPolicies{}).Update(ctx, sc, req.Policy, req.Revision); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "segmentation.update", req.Policy.Name, segmentationAuditData(updated))
	}); err != nil {
		return err
	}
	s.reloadSegmentationPolicies(r.Context(), tenant)
	writeJSON(w, http.StatusOK, updated)
	return nil
}

// handleDeleteSegmentationPolicy serves DELETE /v1/compliance/policies/{name}.
func (s *Server) handleDeleteSegmentationPolicy(w http.ResponseWriter, r *http.Request) error {
	tenant, err := s.segmentationPolicyTenant(r)
	if err != nil {
		return err
	}
	name := r.PathValue("name")
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		if err := (store.SegmentationPolicies{}).Delete(ctx, sc, name); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "segmentation.delete", name, nil)
	}); err != nil {
		return err
	}
	s.reloadSegmentationPolicies(r.Context(), tenant)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// segmentationAuditData holds the policy as it was stored: an auditor asks what was
// forbidden at the time.
func segmentationAuditData(p *store.SegmentationPolicy) map[string]any {
	return map[string]any{"revision": p.Revision, "zones": p.Policy.Zones, "rules": p.Policy.Rules}
}

// reloadSegmentationPolicies brings this replica's validator to the tenant's stored
// policies. A failure leaves the previous set until the next refresh.
func (s *Server) reloadSegmentationPolicies(ctx context.Context, tenant string) {
	policies, err := loadSegmentationPolicies(ctx, s.pool, tenant, s.log)
	if err != nil {
		s.log.Warn("compliance: reloading the tenant's policies failed; the next refresh retries", "tenant_id", tenant, "error", err)
		return
	}
	s.complianceEngine.SetTenantPolicies(tenant, policies)
}

// loadSegmentationPolicies reads the tenant's own policies under its row-level
// security scope. A stored policy that no longer validates is skipped and logged,
// so that one never hides the tenant's others.
func loadSegmentationPolicies(ctx context.Context, pool *pgxpool.Pool, tenant string, log *slog.Logger) ([]compliance.Policy, error) {
	var rows []store.SegmentationPolicy
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), pool, func(ctx context.Context, sc tenancy.Scope) (err error) {
		rows, err = (store.SegmentationPolicies{}).List(ctx, sc)
		return err
	}); err != nil {
		return nil, err
	}
	policies := make([]compliance.Policy, 0, len(rows))
	for _, row := range rows {
		policy, err := compliance.ValidateAuthored(row.Policy)
		if err != nil {
			log.Warn("compliance: a stored policy no longer validates; it is not checked", "tenant_id", tenant, "policy", row.Name, "error", err)
			continue
		}
		policies = append(policies, policy)
	}
	return policies, nil
}
