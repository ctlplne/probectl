// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/remediation"
)

// fakeRemed is a configurable in-test implementation of the CORE
// remediation.Service interface (the control plane never imports ee/). It lets
// the handler tests drive each policy outcome.
type fakeRemed struct {
	approvals  bool
	proposeOut remediation.Proposal
	proposeErr error
	approveErr error
	listOut    []remediation.Proposal
	getOut     remediation.Proposal
	getErr     error
	lastBy     string // records the proposer/approver the handler passed
	lastInput  remediation.ProposeInput
	approveN   int
	rejectN    int
}

func (f *fakeRemed) Propose(_ context.Context, tenantID, by string, in remediation.ProposeInput) (remediation.Proposal, error) {
	f.lastBy = by
	f.lastInput = in
	if f.proposeErr != nil {
		return remediation.Proposal{}, f.proposeErr
	}
	out := f.proposeOut
	out.TenantID = tenantID
	out.Kind = in.Kind
	out.Title = in.Title
	out.Rationale = in.Rationale
	out.Target = in.Target
	out.IncidentID = in.IncidentID
	out.ProposedBy = by
	out.State = remediation.StateProposed // the handler can never make it anything else
	return out, nil
}
func (f *fakeRemed) List(context.Context, string) ([]remediation.Proposal, error) {
	return f.listOut, nil
}
func (f *fakeRemed) Get(context.Context, string, string) (remediation.Proposal, error) {
	return f.getOut, f.getErr
}
func (f *fakeRemed) Approve(_ context.Context, _, approver, _, _ string) (remediation.Proposal, error) {
	f.lastBy = approver
	f.approveN++
	if f.approveErr != nil {
		return remediation.Proposal{}, f.approveErr
	}
	return remediation.Proposal{State: remediation.StateApproved, DecidedBy: approver}, nil
}
func (f *fakeRemed) Reject(_ context.Context, _, decider, _, _ string) (remediation.Proposal, error) {
	f.lastBy = decider
	f.rejectN++
	return remediation.Proposal{State: remediation.StateRejected, DecidedBy: decider}, nil
}
func (f *fakeRemed) ApprovalsEnabled() bool { return f.approvals }

// TestRemediationHiddenUnlicensed: with no service installed, every route 404s
// (hidden-unlicensed — no lockware).
func TestRemediationHiddenUnlicensed(t *testing.T) {
	srv := testServer(nil)
	for _, tc := range []struct {
		method, path string
	}{
		{http.MethodGet, "/v1/remediation/proposals"},
		{http.MethodPost, "/v1/remediation/proposals"},
		{http.MethodGet, "/v1/remediation/proposals/abc"},
		{http.MethodPost, "/v1/remediation/proposals/abc/approve"},
		{http.MethodPost, "/v1/remediation/proposals/abc/reject"},
	} {
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, httptest.NewRequest(tc.method, tc.path, strings.NewReader("{}")))
		if rr.Code != http.StatusNotFound {
			t.Fatalf("%s %s: status %d, want 404 (hidden)", tc.method, tc.path, rr.Code)
		}
	}
}

// TestRemediationProposeAlwaysProposed: the propose handler records the
// authenticated user as the proposer and returns a PROPOSED proposal (201).
func TestRemediationProposeAlwaysProposed(t *testing.T) {
	f := &fakeRemed{approvals: true}
	srv := testServer(nil)
	srv.WithRemediation(f)

	body := `{"kind":"open_ticket","title":"investigate detection","target":"203.0.113.66","incident_id":"inc-42","rationale":"Detection det-2 ioc.botnet confidence 90 from feodo"}`
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/remediation/proposals", strings.NewReader(body)))
	if rr.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", rr.Code, rr.Body.String())
	}
	var out remediation.Proposal
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.State != remediation.StateProposed {
		t.Fatalf("state=%q, want proposed", out.State)
	}
	// The proposer is the authenticated human (dev principal), never client input.
	if !strings.HasPrefix(f.lastBy, "user:") {
		t.Fatalf("proposer=%q, want a user: prefix from the authenticated principal", f.lastBy)
	}
	if f.lastInput.IncidentID != "inc-42" ||
		!strings.Contains(f.lastInput.Rationale, "det-2") ||
		f.lastInput.Target != "203.0.113.66" {
		t.Fatalf("proposal input lost detection evidence: %+v", f.lastInput)
	}
}

func TestRemediationProposeWithIncidentContextIsObserveOnly(t *testing.T) {
	f := &fakeRemed{approvals: true}
	srv := testServer(nil)
	srv.WithRemediation(f)

	body := `{"kind":"open_ticket","title":"review RCA","target":"192.0.2.10","incident_id":"inc-1","rationale":"Root cause cites evidence E1 and E2. Human review only; probectl must not execute changes."}`
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/remediation/proposals", strings.NewReader(body)))
	if rr.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", rr.Code, rr.Body.String())
	}
	var out remediation.Proposal
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.State != remediation.StateProposed {
		t.Fatalf("state=%q, want proposed", out.State)
	}
	if out.IncidentID != "inc-1" || out.Target != "192.0.2.10" {
		t.Fatalf("incident context not preserved in proposal: %+v", out)
	}
	if f.approveN != 0 || f.rejectN != 0 {
		t.Fatalf("propose path made a decision: approve=%d reject=%d", f.approveN, f.rejectN)
	}
	if !strings.HasPrefix(f.lastBy, "user:") {
		t.Fatalf("proposer=%q, want authenticated user", f.lastBy)
	}
}

// TestRemediationApproveAdvisoryOnly: when approvals are disabled, Approve maps
// to 409 Conflict with the approvals_disabled code (advisory-only).
func TestRemediationApproveAdvisoryOnly(t *testing.T) {
	f := &fakeRemed{approvals: false, approveErr: remediation.ErrApprovalsDisabled}
	srv := testServer(nil)
	srv.WithRemediation(f)

	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/remediation/proposals/abc/approve", strings.NewReader(`{"note":"go"}`)))
	if rr.Code != http.StatusConflict {
		t.Fatalf("status %d: %s, want 409", rr.Code, rr.Body.String())
	}
	var e struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &e)
	if e.Error.Code != "approvals_disabled" {
		t.Fatalf("code=%q, want approvals_disabled; body=%s", e.Error.Code, rr.Body.String())
	}
}

// TestRemediationApproveRejectsBearerToken: AUTHZ-20 / G7-8. Approval is a
// deliberate human authorization, so an API/MCP bearer-token principal is
// refused (403) BEFORE the service is called; an interactive session reaches it.
func TestRemediationApproveRejectsBearerToken(t *testing.T) {
	f := &fakeRemed{approvals: true}
	srv := testServer(nil)
	srv.WithRemediation(f)

	req := httptest.NewRequest(http.MethodPost, "/v1/remediation/proposals/abc/approve", strings.NewReader(`{"note":"go"}`))
	req.Header.Set(testViaBearerHeader, "true")
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("bearer approve status=%d, want 403; body=%s", rr.Code, rr.Body.String())
	}
	if f.approveN != 0 {
		t.Fatalf("bearer approve reached the service (approveN=%d); the gate must refuse before Approve", f.approveN)
	}

	// An interactive session principal (no bearer header) reaches the service.
	rr2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr2, httptest.NewRequest(http.MethodPost, "/v1/remediation/proposals/abc/approve", strings.NewReader(`{"note":"go"}`)))
	if rr2.Code != http.StatusOK {
		t.Fatalf("session approve status=%d, want 200; body=%s", rr2.Code, rr2.Body.String())
	}
	if f.approveN != 1 {
		t.Fatalf("session approve did not reach the service (approveN=%d)", f.approveN)
	}

	// Rejection is unaffected: a bearer principal may still decline.
	rr3 := httptest.NewRecorder()
	rej := httptest.NewRequest(http.MethodPost, "/v1/remediation/proposals/abc/reject", strings.NewReader(`{"note":"no"}`))
	rej.Header.Set(testViaBearerHeader, "true")
	srv.Handler().ServeHTTP(rr3, rej)
	if rr3.Code != http.StatusOK {
		t.Fatalf("bearer reject status=%d, want 200 (reject is not gated); body=%s", rr3.Code, rr3.Body.String())
	}
}

// TestRemediationApproveSelfApprovalForbidden: the four-eyes domain refusal
// (ErrSelfApproval) maps to 403 with the self_approval code.
func TestRemediationApproveSelfApprovalForbidden(t *testing.T) {
	f := &fakeRemed{approvals: true, approveErr: remediation.ErrSelfApproval}
	srv := testServer(nil)
	srv.WithRemediation(f)

	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/remediation/proposals/abc/approve", strings.NewReader(`{"note":"go"}`)))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("self-approval status=%d, want 403; body=%s", rr.Code, rr.Body.String())
	}
	var e struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &e)
	if e.Error.Code != "self_approval" {
		t.Fatalf("code=%q, want self_approval; body=%s", e.Error.Code, rr.Body.String())
	}
}

// TestRemediationApproveBlastRadius: an over-limit proposal maps to 409 with the
// blast_radius_exceeded code.
func TestRemediationApproveBlastRadius(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		code string
	}{
		{"over limit", remediation.ErrBlastRadiusExceeded, "blast_radius_exceeded"},
		{"stale", remediation.ErrStaleBlastRadius, "blast_radius_stale"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeRemed{approvals: true, approveErr: tc.err}
			srv := testServer(nil)
			srv.WithRemediation(f)
			rr := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/remediation/proposals/abc/approve", strings.NewReader(`{}`)))
			if rr.Code != http.StatusConflict {
				t.Fatalf("status %d, want 409: %s", rr.Code, rr.Body.String())
			}
			var e struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			_ = json.Unmarshal(rr.Body.Bytes(), &e)
			if e.Error.Code != tc.code {
				t.Fatalf("code=%q, want %s", e.Error.Code, tc.code)
			}
		})
	}
}

func TestRemediationDecisionRejectsMalformedOptionalBody(t *testing.T) {
	f := &fakeRemed{approvals: true}
	srv := testServer(nil)
	srv.WithRemediation(f)

	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/remediation/proposals/abc/approve", strings.NewReader(`{"note":`)))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("malformed optional note body returned %d, want 400: %s", rr.Code, rr.Body.String())
	}
	if f.lastBy != "" {
		t.Fatalf("malformed decision body still reached service as %q", f.lastBy)
	}
}

// TestRemediationListExposesApprovalsFlag: the list response carries the
// advisory-only master switch so the UI can disable/relabel Approve.
func TestRemediationListExposesApprovalsFlag(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		f := &fakeRemed{approvals: enabled, listOut: []remediation.Proposal{{ID: "rem-1", State: remediation.StateProposed}}}
		srv := testServer(nil)
		srv.WithRemediation(f)

		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/v1/remediation/proposals", nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rr.Code, rr.Body.String())
		}
		var got struct {
			Items            []remediation.Proposal `json:"items"`
			ApprovalsEnabled bool                   `json:"approvals_enabled"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.ApprovalsEnabled != enabled {
			t.Fatalf("approvals_enabled=%v, want %v", got.ApprovalsEnabled, enabled)
		}
		if len(got.Items) != 1 {
			t.Fatalf("items=%d, want 1", len(got.Items))
		}
	}
}
