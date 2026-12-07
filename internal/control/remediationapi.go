// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"errors"
	"net/http"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/license"
	"github.com/ctlplne/probectl/internal/remediation"
)

// Guarded agentic remediation (S-EE5, F44 — guardrail-critical, ee-backed via
// `remediation`). The AI PROPOSES; a human APPROVES; probectl NEVER executes.
// Approval here is a recorded, audited, human-only sign-off — there is no
// executor. Hidden (404) when the feature is unlicensed.

// WithRemediation attaches the remediation Service (the ee attach seam). nil =
// the feature is not licensed and the surface 404s (hidden-unlicensed).
func (s *Server) WithRemediation(svc remediation.Service) *Server {
	if svc != nil {
		s.remediation = svc
	}
	return s
}

// RemediationService returns the installed remediation service (or nil) — the
// MCP server reads it to wire the proposal-only tool.
func (s *Server) RemediationService() remediation.Service { return s.remediation }

func (s *Server) remediationSvc() (remediation.Service, error) {
	if s.remediation == nil {
		return nil, apierror.NotFound("not found") // hidden-unlicensed
	}
	return s.remediation, nil
}

func (s *Server) handleRemediationList(w http.ResponseWriter, r *http.Request) error {
	svc, err := s.remediationSvc()
	if err != nil {
		return err
	}
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	items, err := svc.List(r.Context(), tid)
	if err != nil {
		return apierror.Internal("list remediations").Wrap(err)
	}
	if items == nil {
		items = []remediation.Proposal{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "approvals_enabled": svc.ApprovalsEnabled()})
	return nil
}

func (s *Server) handleRemediationGet(w http.ResponseWriter, r *http.Request) error {
	svc, err := s.remediationSvc()
	if err != nil {
		return err
	}
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	p, err := svc.Get(r.Context(), tid, r.PathValue("id"))
	if err != nil {
		return mapRemediationErr(err)
	}
	writeJSON(w, http.StatusOK, p)
	return nil
}

// handleRemediationPropose files a PROPOSED proposal. Even via this
// authenticated API, the result is always state=proposed awaiting a human
// decision — there is no path that approves on creation.
func (s *Server) handleRemediationPropose(w http.ResponseWriter, r *http.Request) error {
	svc, err := s.remediationSvc()
	if err != nil {
		return err
	}
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	p := auth.PrincipalFrom(r.Context())
	if p == nil {
		return apierror.Unauthorized("authentication required")
	}
	var in struct {
		Kind       string `json:"kind"`
		Title      string `json:"title"`
		Rationale  string `json:"rationale"`
		Target     string `json:"target"`
		IncidentID string `json:"incident_id"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	out, err := svc.Propose(r.Context(), tid, "user:"+p.Email, remediation.ProposeInput{
		Kind: remediation.Kind(in.Kind), Title: in.Title, Rationale: in.Rationale,
		Target: in.Target, IncidentID: in.IncidentID,
	})
	if err != nil {
		return mapRemediationErr(err)
	}
	writeJSON(w, http.StatusCreated, out)
	return nil
}

// handleRemediationApprove records a human's authorization. This is the ONLY
// path that can move a proposal to approved, and it requires the
// authenticated caller to hold remediation.approve (enforced by the route
// table) — ingested data can never reach it. probectl executes NOTHING.
func (s *Server) handleRemediationApprove(w http.ResponseWriter, r *http.Request) error {
	return s.decideRemediation(w, r, true)
}

func (s *Server) handleRemediationReject(w http.ResponseWriter, r *http.Request) error {
	return s.decideRemediation(w, r, false)
}

func (s *Server) decideRemediation(w http.ResponseWriter, r *http.Request, approve bool) error {
	svc, err := s.remediationSvc()
	if err != nil {
		return err
	}
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	p := auth.PrincipalFrom(r.Context())
	if p == nil {
		return apierror.Unauthorized("authentication required")
	}
	// AUTHZ-20 / G7-8: approval is a deliberate human authorization. Refuse an
	// API/MCP bearer token so an automated or AI client holding a user's token
	// cannot stand in for the approver (four-eyes is also enforced downstream).
	// Rejection is unaffected — a user may always decline through any path.
	if approve && p.ViaBearerToken {
		return apierror.Forbidden("remediation approval requires an interactive session, not an API/MCP bearer token")
	}
	var in struct {
		Note              string `json:"note"`
		ReviewFingerprint string `json:"review_fingerprint"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSON(r, &in); err != nil {
			return err
		}
	}
	id := r.PathValue("id")
	var out remediation.Proposal
	switch {
	case approve && in.ReviewFingerprint != "":
		reviews, ok := svc.(remediation.RTBHReviews)
		if !ok {
			return apierror.NotFound("traffic review is unavailable")
		}
		ctx, err := s.routingReviewApprovalContext(r)
		if err != nil {
			return err
		}
		approved, err := reviews.ApproveRTBH(ctx, tid, "user:"+p.Email, id, in.ReviewFingerprint, in.Note, s.pathAlertRequestCredential(r, p))
		if err != nil {
			return mapRemediationErr(err)
		}
		writeJSON(w, http.StatusOK, approved)
		return nil
	case approve:
		out, err = svc.Approve(r.Context(), tid, "user:"+p.Email, id, in.Note)
	default:
		out, err = svc.Reject(r.Context(), tid, "user:"+p.Email, id, in.Note)
	}
	if err != nil {
		return mapRemediationErr(err)
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// mapRemediationErr maps the domain errors to HTTP statuses. The fail-closed
// approval errors (disabled / over-limit / unknown radius) are 409 Conflict —
// the request was well-formed but the state/policy forbids it.
func mapRemediationErr(err error) error {
	if _, typed := apierror.As(err); typed {
		return err
	}
	if errors.Is(err, license.ErrReadOnly) {
		return apierror.Forbidden(err.Error()).WithCode(string(apierror.CodeLicenseReadOnly))
	}
	var re remediation.Error
	if errors.As(err, &re) {
		switch re.Code {
		case "not_found":
			return apierror.NotFound(re.Message)
		case "validation":
			return apierror.Validation(re.Message)
		case "approvals_disabled", "blast_radius_exceeded", "blast_radius_unknown", "blast_radius_stale", "not_proposed", "proposer_identity_unavailable", "review_changed":
			return apierror.Conflict(re.Message).WithCode(re.Code)
		case "self_approval", "actor_unavailable":
			// Four-eyes refusal (AUTHZ-20 / G7-8): forbidden, not a conflict.
			return apierror.Forbidden(re.Message).WithCode(re.Code)
		}
		return apierror.BadRequest(re.Message).WithCode(re.Code)
	}
	return apierror.Internal("remediation").Wrap(err)
}
