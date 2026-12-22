// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"net/http"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/govern"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// The tenant's consent to send its data to an AI outside probectl: a remote
// model, or a client of the MCP server. The egress gate (internal/ai) asks for
// it on every edition and refuses without it, but only the Enterprise
// governance policy could record it, so MCP could not be used in the free
// edition without editing the database (DPR-1100). This is the core way to give
// it and take it back. It relaxes nothing: consent starts off, only a tenant
// admin (governance.write) can change it, the tenant comes from the signed-in
// principal, each change is on the tenant's audit chain with the answer it
// replaced, and the gate still redacts and records every call that leaves.

// aiConsentAuditAction is the tenant-chain audit action for a change.
const aiConsentAuditAction = "ai.consent_set"

// aiConsentStore is the store the handlers need (govern.PolicyStore; a fake
// drives the unit tests).
type aiConsentStore interface {
	TenantAIConsent(ctx context.Context, tenantID string) (bool, error)
	SetTenantAIConsent(ctx context.Context, tenantID string, allowed bool, by string, auditTx func(ctx context.Context, sc tenancy.Scope, prior bool) error) error
}

// remoteEgressRefused is what every AI route answers when the configured model
// is remote and the tenant has not consented: the cause, and where to change it.
func remoteEgressRefused() error {
	return apierror.Forbidden("remote AI model egress is disabled for this tenant; " + ai.ConsentHint + ", or use the built-in or a local model")
}

type aiConsentView struct {
	AIRemoteEgress bool `json:"ai_remote_egress"`
}

func (s *Server) aiConsents() (aiConsentStore, error) {
	if s.aiconsents != nil {
		return s.aiconsents, nil
	}
	if s.pool == nil {
		return nil, apierror.Unavailable("the AI consent setting needs the control-plane database")
	}
	return govern.NewPolicyStore(s.pool), nil
}

// handleAIConsentGet serves GET /v1/ai/consent.
func (s *Server) handleAIConsentGet(w http.ResponseWriter, r *http.Request) error {
	st, err := s.aiConsents()
	if err != nil {
		return err
	}
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	allowed, err := st.TenantAIConsent(r.Context(), tid)
	if err != nil {
		return apierror.Internal("AI consent read failed").Wrap(err)
	}
	writeJSON(w, http.StatusOK, aiConsentView{AIRemoteEgress: allowed})
	return nil
}

// handleAIConsentPut serves PUT /v1/ai/consent.
func (s *Server) handleAIConsentPut(w http.ResponseWriter, r *http.Request) error {
	st, err := s.aiConsents()
	if err != nil {
		return err
	}
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	var in struct {
		AIRemoteEgress *bool `json:"ai_remote_egress"`
	}
	if err := decodeJSON(r, &in); err != nil {
		return err
	}
	if in.AIRemoteEgress == nil {
		// An empty body is not an answer, so it must not change one.
		return apierror.Validation("ai_remote_egress is required: true to allow, false to stop")
	}
	allowed, actor := *in.AIRemoteEgress, auditActor(r)
	receipt := func(ctx context.Context, sc tenancy.Scope, prior bool) error {
		_, e := audit.TenantAppend(ctx, sc, actor, aiConsentAuditAction, tid, s.withRequestContext(r, map[string]any{
			"ai_remote_egress": allowed, "prior_ai_remote_egress": prior,
		}, "success"))
		return e
	}
	if err := st.SetTenantAIConsent(r.Context(), tid, allowed, actor, receipt); err != nil {
		return apierror.Internal("AI consent update failed").Wrap(err)
	}
	writeJSON(w, http.StatusOK, aiConsentView{AIRemoteEgress: allowed})
	return nil
}
