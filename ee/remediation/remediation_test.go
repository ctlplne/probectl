// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package remediation

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/auth"
	rem "github.com/ctlplne/probectl/internal/remediation"
	"github.com/ctlplne/probectl/internal/tenancy"
)

const (
	testTenant     = "00000000-0000-0000-0000-000000000001"
	testTenantB    = "00000000-0000-0000-0000-000000000002"
	testProposerID = "15a99acb-c212-45c3-99ee-551a1398d6d9"
	testReviewerID = "d3a72692-00dc-4ba7-902d-0b792564bef3"
)

type proposalRow struct {
	dryRun []byte
}

func (r proposalRow) Scan(dest ...any) error {
	if len(dest) != 15 {
		return errors.New("unexpected remediation row shape")
	}
	created := time.Unix(1700000000, 0).UTC()
	*dest[0].(*string) = "rem-1"
	*dest[1].(*string) = testTenant
	*dest[2].(*rem.Kind) = rem.KindOpenTicket
	*dest[3].(*string) = "open ticket"
	*dest[4].(*string) = "investigate"
	*dest[5].(*string) = "node:1"
	*dest[6].(*string) = "inc-1"
	*dest[7].(*[]byte) = r.dryRun
	*dest[8].(*rem.State) = rem.StateProposed
	*dest[9].(*string) = "ai:propose_remediation"
	*dest[10].(*string) = ""
	*dest[11].(*string) = ""
	*dest[12].(*time.Time) = created
	*dest[13].(**time.Time) = nil
	*dest[14].(*string) = ""
	return nil
}

func TestScanProposalRejectsCorruptDryRunJSON(t *testing.T) {
	if _, err := scanProposal(proposalRow{dryRun: []byte(`{"blast_radius":`)}); err == nil {
		t.Fatal("corrupt persisted dry_run JSON must return an error, not a zero-value dry-run")
	}
}

// recAudit records every audit call so tests can assert the decision trail.
type recAudit struct {
	mu    sync.Mutex
	calls []auditCall
}

type auditCall struct {
	tenant, actor, action, target string
	data                          map[string]any
}

func (r *recAudit) fn() Audit {
	return func(_ context.Context, tenant, actor, action, target string, data map[string]any) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.calls = append(r.calls, auditCall{tenant, actor, action, target, data})
		return nil
	}
}

func (r *recAudit) actions() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.calls))
	for _, c := range r.calls {
		out = append(out, c.action)
	}
	return out
}

func (r *recAudit) has(action string) bool {
	for _, a := range r.actions() {
		if a == action {
			return true
		}
	}
	return false
}

// fakeEstimator returns a fixed dry-run and counts calls. It is READ-ONLY — it
// proves the "dry-run executes nothing" property: the only thing Propose can do
// with a target is ask the estimator to simulate it.
type fakeEstimator struct {
	dry   rem.DryRun
	calls int
}

func (f *fakeEstimator) Estimate(_ context.Context, _, _ string) rem.DryRun {
	f.calls++
	return f.dry
}

var fixedNow = time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

func newSvc(approvals bool, maxBR int, est rem.Estimator, audit Audit) *Service {
	return New(NewMemStore(), est, audit, Config{ApprovalsEnabled: approvals, MaxBlastRadius: maxBR}).
		withNow(func() time.Time { return fixedNow })
}

func remediationTestActor(ctx context.Context, tenant, userID string) context.Context {
	return auth.WithPrincipal(ctx, &auth.Principal{TenantID: tenant, UserID: userID})
}

func mustPropose(t *testing.T, s *Service, by string) rem.Proposal {
	t.Helper()
	p, err := s.Propose(remediationTestActor(context.Background(), testTenant, testProposerID), testTenant, by, rem.ProposeInput{
		Kind: rem.KindRerouteSuggestion, Title: "reroute around failing hop",
		Rationale: "incident X", Target: "hop:10.0.0.1",
	})
	if err != nil {
		t.Fatalf("propose: %v", err)
	}
	return p
}

// TestPropose_AlwaysProposed proves Propose never approves on creation —
// regardless of the approvals master switch, and regardless of who proposes
// (including the AI/ingested-data path). This is the core "no auto-approve"
// guarantee.
func TestPropose_AlwaysProposed(t *testing.T) {
	for _, approvals := range []bool{false, true} {
		est := &fakeEstimator{dry: rem.DryRun{BlastRadius: 3}}
		aud := &recAudit{}
		s := newSvc(approvals, 50, est, aud.fn())

		// The AI/ingested-data proposer name — a prompt-injection path.
		p := mustPropose(t, s, "ai:propose_remediation")
		if p.State != rem.StateProposed {
			t.Fatalf("approvals=%v: state=%q, want proposed", approvals, p.State)
		}
		if est.calls != 1 {
			t.Fatalf("approvals=%v: estimator called %d times, want 1 (read-only dry-run)", approvals, est.calls)
		}
		if !aud.has("remediation.propose") {
			t.Fatalf("approvals=%v: propose not audited; actions=%v", approvals, aud.actions())
		}
	}
}

// TestInjectionCannotApprove is the explicit prompt-injection guardrail: the
// MCP/propose path (ingested data) can ONLY create a proposed proposal, and the
// ONLY way to approve is the separate Approve call — which, with approvals off
// (the default), fails closed. So ingested data can never cause an approval.
func TestInjectionCannotApprove(t *testing.T) {
	est := &fakeEstimator{dry: rem.DryRun{BlastRadius: 1}}
	aud := &recAudit{}
	s := newSvc(false /* advisory-only default */, 50, est, aud.fn())

	p := mustPropose(t, s, "ai:propose_remediation")
	if p.State != rem.StateProposed {
		t.Fatalf("injection produced state %q, want proposed", p.State)
	}
	// The only path to approval is Approve — and it's disabled by default.
	if _, err := s.Approve(remediationTestActor(context.Background(), testTenant, testProposerID), testTenant, "ai:propose_remediation", p.ID, ""); !errors.Is(err, rem.ErrApprovalsDisabled) {
		t.Fatalf("approve via injection: err=%v, want ErrApprovalsDisabled", err)
	}
	got, _ := s.Get(context.Background(), testTenant, p.ID)
	if got.State != rem.StateProposed {
		t.Fatalf("after blocked approve, state=%q, want proposed", got.State)
	}
}

// TestAdvisoryOnly_Default proves approvals are OFF by default and Approve fails
// closed without ever transitioning the proposal.
func TestAdvisoryOnly_Default(t *testing.T) {
	est := &fakeEstimator{dry: rem.DryRun{BlastRadius: 1}}
	aud := &recAudit{}
	s := newSvc(false, 50, est, aud.fn())
	if s.ApprovalsEnabled() {
		t.Fatal("ApprovalsEnabled() = true, want false by default")
	}
	p := mustPropose(t, s, "user:admin@example.com")
	if _, err := s.Approve(remediationTestActor(context.Background(), testTenant, testReviewerID), testTenant, "user:admin@example.com", p.ID, "go"); !errors.Is(err, rem.ErrApprovalsDisabled) {
		t.Fatalf("approve: err=%v, want ErrApprovalsDisabled", err)
	}
}

// TestApprove_RequiresHumanAndAudits proves the happy path: with approvals
// enabled, an authenticated human approver moves a proposal to approved, the
// approver is recorded, and the decision is audited.
func TestApprove_RequiresHumanAndAudits(t *testing.T) {
	est := &fakeEstimator{dry: rem.DryRun{BlastRadius: 5}}
	aud := &recAudit{}
	s := newSvc(true, 50, est, aud.fn())

	p := mustPropose(t, s, "ai:propose_remediation")
	out, err := s.Approve(remediationTestActor(context.Background(), testTenant, testReviewerID), testTenant, "user:admin@example.com", p.ID, "approved by NOC")
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if out.State != rem.StateApproved {
		t.Fatalf("state=%q, want approved", out.State)
	}
	if out.DecidedBy != "user:admin@example.com" {
		t.Fatalf("decided_by=%q, want the human approver", out.DecidedBy)
	}
	if out.DecidedAt == nil {
		t.Fatal("decided_at not set")
	}
	if !aud.has("remediation.approve") {
		t.Fatalf("approve not audited; actions=%v", aud.actions())
	}
}

// TestApprove_SelfApprovalBlocked proves four-eyes (AUTHZ-20, docs/guardrails.md
// G7-8): the proposer can never approve their own proposal, even with a
// within-limit blast radius; the blocked attempt is audited, the state is
// unchanged, and a DIFFERENT authorizer can then approve.
func TestApprove_SelfApprovalBlocked(t *testing.T) {
	est := &fakeEstimator{dry: rem.DryRun{BlastRadius: 5}}
	aud := &recAudit{}
	s := newSvc(true, 50, est, aud.fn())

	p := mustPropose(t, s, "user:alice@example.com")

	// The same human approving their own proposal is refused (four-eyes) and the
	// attempt is audited. Before the four-eyes check this succeeded.
	if _, err := s.Approve(remediationTestActor(context.Background(), testTenant, testProposerID), testTenant, "user:alice@example.com", p.ID, "self"); !errors.Is(err, rem.ErrSelfApproval) {
		t.Fatalf("self-approval: err=%v, want ErrSelfApproval", err)
	}
	if !aud.has("remediation.approve_blocked") {
		t.Fatalf("blocked self-approval not audited; actions=%v", aud.actions())
	}
	if got, _ := s.Get(context.Background(), testTenant, p.ID); got.State != rem.StateProposed {
		t.Fatalf("after blocked self-approval, state=%q, want proposed", got.State)
	}

	// A DIFFERENT authorizer can approve the same proposal — proving the test is
	// not vacuously rejecting every approval.
	out, err := s.Approve(remediationTestActor(context.Background(), testTenant, testReviewerID), testTenant, "user:bob@example.com", p.ID, "four-eyes ok")
	if err != nil {
		t.Fatalf("distinct approver: %v", err)
	}
	if out.State != rem.StateApproved || out.DecidedBy != "user:bob@example.com" {
		t.Fatalf("distinct approver result: %+v", out)
	}
}

func TestRemediationApprovalKeepsStableActorAcrossDisplayChanges(t *testing.T) {
	for _, source := range []string{"user:original@example.test", "ai:propose_remediation"} {
		t.Run(source, func(t *testing.T) {
			audit := &recAudit{}
			svc := newSvc(true, 50, &fakeEstimator{dry: rem.DryRun{BlastRadius: 3}}, audit.fn())
			bound := remediationTestActor(t.Context(), testTenant, testProposerID)
			item, err := svc.Propose(bound, testTenant, source, rem.ProposeInput{Kind: rem.KindOpenTicket, Title: "Review a proposed ticket"})
			if err != nil || item.ProposedUserID != testProposerID {
				t.Fatal("proposal did not retain its initiating account", err)
			}
			wire, err := json.Marshal(item)
			if err != nil || strings.Contains(string(wire), testProposerID) {
				t.Fatal("public proposal disclosed the private account binding", err)
			}
			if _, err := svc.Approve(bound, testTenant, "user:current@example.test", item.ID, "review"); !errors.Is(err, rem.ErrSelfApproval) {
				t.Fatal("a different display label altered the independence decision", err)
			}
			peer := remediationTestActor(t.Context(), testTenant, testReviewerID)
			approved, err := svc.Approve(peer, testTenant, "user:reviewer@example.test", item.ID, "reviewed")
			if err != nil || approved.State != rem.StateApproved || !audit.has("remediation.approve_blocked") {
				t.Fatal("a distinct account did not approve the reviewed proposal", err)
			}
		})
	}
}

func TestRemediationLegacyProposalRequiresKnownInitiatingActor(t *testing.T) {
	memory := NewMemStore()
	legacy, err := memory.insert(t.Context(), testTenant, rem.Proposal{State: rem.StateProposed, ProposedBy: "user:prior@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	audit := &recAudit{}
	svc := New(memory, nil, audit.fn(), Config{ApprovalsEnabled: true})
	ctx := remediationTestActor(t.Context(), testTenant, testReviewerID)
	if _, err := svc.Approve(ctx, testTenant, "user:reviewer@example.test", legacy.ID, "review"); !errors.Is(err, rem.ErrProposerIdentityUnavailable) {
		t.Fatal("approval did not require proof of the legacy proposer identity", err)
	}
	result, err := svc.Reject(ctx, testTenant, "user:reviewer@example.test", legacy.ID, "recreate")
	if err != nil || result.State != rem.StateRejected || !audit.has("remediation.approve_blocked") {
		t.Fatal("legacy review did not retain the audited decline path", err)
	}
}

// TestApprove_TargetlessProposalBlocked proves AUD-18: a proposal with no
// target is not simulatable, so its blast radius is UNKNOWN and approval is
// blocked (fail closed). Omitting the target must not leave the blast radius at
// the zero value and silently bypass the unknown-blast-radius rule.
func TestApprove_TargetlessProposalBlocked(t *testing.T) {
	est := &fakeEstimator{dry: rem.DryRun{BlastRadius: 5}} // never consulted: no target
	aud := &recAudit{}
	s := newSvc(true, 50, est, aud.fn())

	p, err := s.Propose(remediationTestActor(context.Background(), testTenant, testProposerID), testTenant, "ai:propose_remediation", rem.ProposeInput{
		Kind: rem.KindRerouteSuggestion, Title: "no target supplied", Rationale: "incident", Target: "",
	})
	if err != nil {
		t.Fatalf("propose: %v", err)
	}
	if p.DryRun.BlastRadius >= 0 {
		t.Fatalf("target-less proposal blast radius = %d, want unknown (< 0)", p.DryRun.BlastRadius)
	}
	if _, err := s.Approve(remediationTestActor(context.Background(), testTenant, testReviewerID), testTenant, "user:admin@example.com", p.ID, ""); !errors.Is(err, rem.ErrUnknownBlastRadius) {
		t.Fatalf("approve target-less proposal: err=%v, want ErrUnknownBlastRadius", err)
	}
	if !aud.has("remediation.approve_blocked") {
		t.Fatalf("blocked approval not audited; actions=%v", aud.actions())
	}
	if got, _ := s.Get(context.Background(), testTenant, p.ID); got.State != rem.StateProposed {
		t.Fatalf("after blocked approval, state=%q, want proposed", got.State)
	}
}

// TestApprove_BlastRadiusOverLimit_Blocked proves an over-limit proposal cannot
// be approved (fail closed), the attempt is audited as blocked, and the state
// is unchanged.
func TestApprove_BlastRadiusOverLimit_Blocked(t *testing.T) {
	est := &fakeEstimator{dry: rem.DryRun{BlastRadius: 200}}
	aud := &recAudit{}
	s := newSvc(true, 50, est, aud.fn())

	p := mustPropose(t, s, "ai:propose_remediation")
	if _, err := s.Approve(remediationTestActor(context.Background(), testTenant, testReviewerID), testTenant, "user:admin@example.com", p.ID, ""); !errors.Is(err, rem.ErrBlastRadiusExceeded) {
		t.Fatalf("approve: err=%v, want ErrBlastRadiusExceeded", err)
	}
	if !aud.has("remediation.approve_blocked") {
		t.Fatalf("blocked approval not audited; actions=%v", aud.actions())
	}
	got, _ := s.Get(context.Background(), testTenant, p.ID)
	if got.State != rem.StateProposed {
		t.Fatalf("after blocked approve, state=%q, want proposed", got.State)
	}
}

// TestApprove_UnknownBlastRadius_Blocked proves that when topology is
// unavailable (blast radius unknown), approval is blocked — fail closed.
func TestApprove_UnknownBlastRadius_Blocked(t *testing.T) {
	est := &fakeEstimator{dry: rem.DryRun{BlastRadius: -1, Note: noteUnknown}}
	aud := &recAudit{}
	s := newSvc(true, 50, est, aud.fn())

	p := mustPropose(t, s, "ai:propose_remediation")
	if _, err := s.Approve(remediationTestActor(context.Background(), testTenant, testReviewerID), testTenant, "user:admin@example.com", p.ID, ""); !errors.Is(err, rem.ErrUnknownBlastRadius) {
		t.Fatalf("approve: err=%v, want ErrUnknownBlastRadius", err)
	}
	got, _ := s.Get(context.Background(), testTenant, p.ID)
	if got.State != rem.StateProposed {
		t.Fatalf("state=%q, want proposed (fail closed)", got.State)
	}
}

// Stored dry runs can predate a fix or become stale while awaiting a reviewer.
// The current read-only estimate must still guard the approval boundary.
func TestApprove_RechecksNetworkBlastRadius(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fresh rem.DryRun
		want  error
	}{
		{"unknown", rem.DryRun{BlastRadius: -1, Note: noteUnknown}, rem.ErrUnknownBlastRadius},
		{"over limit", rem.DryRun{BlastRadius: 100}, rem.ErrBlastRadiusExceeded},
		{"changed within limit", rem.DryRun{BlastRadius: 2}, rem.ErrStaleBlastRadius},
	} {
		t.Run(tc.name, func(t *testing.T) {
			est := &fakeEstimator{dry: rem.DryRun{BlastRadius: 1}}
			audit := &recAudit{}
			svc := newSvc(true, 50, est, audit.fn())
			proposal := mustPropose(t, svc, "user:proposer@example.test")
			est.dry = tc.fresh
			if _, err := svc.Approve(remediationTestActor(t.Context(), testTenant, testReviewerID), testTenant,
				"user:reviewer@example.test", proposal.ID, "reviewed"); !errors.Is(err, tc.want) {
				t.Fatalf("stale proposal approval = %v, want %v", err, tc.want)
			}
			if est.calls != 2 || !audit.has("remediation.approve_blocked") {
				t.Fatalf("approval skipped re-estimation or its blocked audit: calls=%d actions=%v", est.calls, audit.actions())
			}
			stored, err := svc.Get(t.Context(), testTenant, proposal.ID)
			if err != nil || stored.State != rem.StateProposed {
				t.Fatalf("stale proposal changed state: %+v, %v", stored, err)
			}
		})
	}
}

// TestReject_Audits proves Reject records a human's decline and audits it, and
// that a decided proposal cannot be decided again.
func TestReject_Audits(t *testing.T) {
	est := &fakeEstimator{dry: rem.DryRun{BlastRadius: 2}}
	aud := &recAudit{}
	s := newSvc(true, 50, est, aud.fn())

	p := mustPropose(t, s, "ai:propose_remediation")
	out, err := s.Reject(context.Background(), testTenant, "user:admin@example.com", p.ID, "not now")
	if err != nil {
		t.Fatalf("reject: %v", err)
	}
	if out.State != rem.StateRejected {
		t.Fatalf("state=%q, want rejected", out.State)
	}
	if !aud.has("remediation.reject") {
		t.Fatalf("reject not audited; actions=%v", aud.actions())
	}
	// A rejected proposal cannot then be approved.
	if _, err := s.Approve(remediationTestActor(context.Background(), testTenant, testReviewerID), testTenant, "user:admin@example.com", p.ID, ""); !errors.Is(err, rem.ErrNotProposed) {
		t.Fatalf("approve after reject: err=%v, want ErrNotProposed", err)
	}
}

// TestMandatoryAuditFailureRollsBackMutation is the guardrail-7/8 regression:
// a remediation proposal or decision and its tenant audit event are one
// all-or-nothing unit. A broken mandatory audit stream must fail the request
// and must not publish the staged mutation for either the caller's tenant or
// an unrelated tenant.
func TestMandatoryAuditFailureRollsBackMutation(t *testing.T) {
	auditFailure := errors.New("injected mandatory remediation audit failure")
	failingAudit := Audit(func(context.Context, string, string, string, string, map[string]any) error {
		return auditFailure
	})
	goodAudit := (&recAudit{}).fn()
	est := &fakeEstimator{dry: rem.DryRun{BlastRadius: 2}}

	t.Run("propose", func(t *testing.T) {
		store := NewMemStore()
		svc := New(store, est, failingAudit, Config{ApprovalsEnabled: true, MaxBlastRadius: 50}).
			withNow(func() time.Time { return fixedNow })

		tenantB := rem.Proposal{
			Kind: rem.KindOpenTicket, Title: "tenant B baseline",
			DryRun: rem.DryRun{BlastRadius: 1}, State: rem.StateProposed,
			ProposedBy: "user:b@example.com", CreatedAt: fixedNow,
		}
		if _, err := store.insert(context.Background(), testTenantB, tenantB); err != nil {
			t.Fatalf("seed tenant B: %v", err)
		}

		if _, err := svc.Propose(remediationTestActor(context.Background(), testTenant, testProposerID), testTenant, "user:a@example.com", rem.ProposeInput{
			Kind: rem.KindOpenTicket, Title: "tenant A proposal",
		}); !errors.Is(err, auditFailure) {
			t.Fatalf("Propose with failed mandatory audit = %v, want %v", err, auditFailure)
		}
		assertTenantProposalCounts(t, store, 0, 1)
	})

	for _, tc := range []struct {
		name   string
		decide func(*Service, string) (rem.Proposal, error)
	}{
		{
			name: "approve",
			decide: func(svc *Service, id string) (rem.Proposal, error) {
				return svc.Approve(remediationTestActor(context.Background(), testTenant, testReviewerID), testTenant, "user:admin@example.com", id, "approved")
			},
		},
		{
			name: "reject",
			decide: func(svc *Service, id string) (rem.Proposal, error) {
				return svc.Reject(context.Background(), testTenant, "user:admin@example.com", id, "rejected")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := NewMemStore()
			svc := New(store, est, goodAudit, Config{ApprovalsEnabled: true, MaxBlastRadius: 50}).
				withNow(func() time.Time { return fixedNow })
			proposalA, err := svc.Propose(remediationTestActor(context.Background(), testTenant, testProposerID), testTenant, "ai:propose_remediation", rem.ProposeInput{
				Kind: rem.KindOpenTicket, Title: "tenant A baseline",
			})
			if err != nil {
				t.Fatalf("seed tenant A: %v", err)
			}
			if _, err := svc.Propose(remediationTestActor(context.Background(), testTenantB, testProposerID), testTenantB, "ai:propose_remediation", rem.ProposeInput{
				Kind: rem.KindOpenTicket, Title: "tenant B baseline",
			}); err != nil {
				t.Fatalf("seed tenant B: %v", err)
			}
			svc.audit = failingAudit

			if _, err := tc.decide(svc, proposalA.ID); !errors.Is(err, auditFailure) {
				t.Fatalf("%s with failed mandatory audit = %v, want %v", tc.name, err, auditFailure)
			}
			gotA, err := store.Get(context.Background(), testTenant, proposalA.ID)
			if err != nil {
				t.Fatalf("get tenant A: %v", err)
			}
			if gotA.State != rem.StateProposed {
				t.Fatalf("%s audit failure published tenant A state %q, want proposed", tc.name, gotA.State)
			}
			gotB, err := store.List(context.Background(), testTenantB)
			if err != nil {
				t.Fatalf("list tenant B: %v", err)
			}
			if len(gotB) != 1 || gotB[0].State != rem.StateProposed {
				t.Fatalf("tenant A %s audit failure changed tenant B: %+v", tc.name, gotB)
			}
		})
	}
}

func assertTenantProposalCounts(t *testing.T, store Store, wantA, wantB int) {
	t.Helper()
	gotA, err := store.List(context.Background(), testTenant)
	if err != nil {
		t.Fatalf("list tenant A: %v", err)
	}
	gotB, err := store.List(context.Background(), testTenantB)
	if err != nil {
		t.Fatalf("list tenant B: %v", err)
	}
	if len(gotA) != wantA || len(gotB) != wantB {
		t.Fatalf("tenant proposal counts = A:%d B:%d, want A:%d B:%d", len(gotA), len(gotB), wantA, wantB)
	}
}

// TestNoExecutor is the structural "probectl never executes" proof: the Service
// exposes NO method that could carry out a network action. If anyone ever adds
// an Apply/Execute/Run/Perform/Act/Remediate method, this test fails loudly.
func TestNoExecutor(t *testing.T) {
	banned := map[string]bool{
		"Apply": true, "Execute": true, "Run": true, "Perform": true,
		"Act": true, "Remediate": true, "Dispatch": true, "Enact": true,
	}
	st := reflect.TypeOf(&Service{})
	for i := 0; i < st.NumMethod(); i++ {
		if banned[st.Method(i).Name] {
			t.Fatalf("Service exposes a forbidden executor method %q — probectl must NEVER execute remediations (guardrail 8)", st.Method(i).Name)
		}
	}
	// And the State type has no "executed" state.
	for _, s := range []rem.State{rem.StateProposed, rem.StateApproved, rem.StateRejected, rem.StateApplied} {
		if s == "executed" {
			t.Fatal("an 'executed' state exists — probectl must never execute")
		}
	}
}

// TestProposeValidation rejects unknown kinds and empty titles before anything
// is stored.
func TestProposeValidation(t *testing.T) {
	s := newSvc(true, 50, &fakeEstimator{}, (&recAudit{}).fn())
	if _, err := s.Propose(remediationTestActor(context.Background(), testTenant, testProposerID), testTenant, "u", rem.ProposeInput{Kind: "nonsense", Title: "x"}); err == nil {
		t.Fatal("want validation error for unknown kind")
	}
	if _, err := s.Propose(remediationTestActor(context.Background(), testTenant, testProposerID), testTenant, "u", rem.ProposeInput{Kind: rem.KindOpenTicket, Title: "   "}); err == nil {
		t.Fatal("want validation error for empty title")
	}
}

// TestTenantBoundaryFailsClosedBeforePersistence proves every PostgreSQL
// remediation path rejects a missing or mismatched tenant before it can touch
// the database. This is deliberately a unit test with a nil pool: reaching the
// pool would panic and expose a broken tenant-first boundary.
func TestTenantBoundaryFailsClosedBeforePersistence(t *testing.T) {
	ctx := context.Background()
	if _, err := remediationTenantContext(ctx, ""); !errors.Is(err, tenancy.ErrNoTenant) {
		t.Fatalf("empty tenant context: err=%v, want ErrNoTenant", err)
	}

	tenantBCtx := tenancy.WithTenant(ctx, tenancy.ID(testTenantB))
	if _, err := remediationTenantContext(tenantBCtx, testTenant); err == nil {
		t.Fatal("mismatched request and remediation tenants must fail closed")
	}

	store := NewPGStore(nil)
	audit := NewTenantAudit(nil)
	proposal := rem.Proposal{DryRun: rem.DryRun{BlastRadius: 1}}
	checks := []struct {
		name string
		call func() error
	}{
		{"insert", func() error { _, err := store.insert(ctx, "", proposal); return err }},
		{"insert audited", func() error {
			_, err := store.InsertAudited(ctx, "", proposal, audit, AuditEvent{})
			return err
		}},
		{"list", func() error { _, err := store.List(ctx, ""); return err }},
		{"get", func() error { _, err := store.Get(ctx, "", "rem-1"); return err }},
		{"decide", func() error {
			_, err := store.decide(ctx, "", "rem-1", rem.StateRejected, "user", "no", fixedNow)
			return err
		}},
		{"decide audited", func() error {
			_, err := store.DecideAudited(ctx, "", "rem-1", rem.StateRejected, "user", "no", fixedNow, audit, AuditEvent{})
			return err
		}},
	}
	for _, check := range checks {
		t.Run(check.name, func(t *testing.T) {
			if err := check.call(); !errors.Is(err, tenancy.ErrNoTenant) {
				t.Fatalf("err=%v, want ErrNoTenant", err)
			}
		})
	}

	if err := audit.Append(ctx, "", "user", "remediation.test", "rem-1", nil); !errors.Is(err, tenancy.ErrNoTenant) {
		t.Fatalf("tenant audit with empty tenant: err=%v, want ErrNoTenant", err)
	}
	if err := audit.Append(ctx, testTenant, "user", "remediation.test", "rem-1", nil); !errors.Is(err, errAuditUnavailable) {
		t.Fatalf("tenant audit with nil pool: err=%v, want mandatory-audit failure", err)
	}
}

func TestServiceDefaultsAndList(t *testing.T) {
	if err := (Audit)(nil).Append(context.Background(), testTenant, "user", "test", "", nil); !errors.Is(err, errAuditUnavailable) {
		t.Fatalf("nil audit: err=%v, want mandatory-audit failure", err)
	}

	audit := (&recAudit{}).fn()
	svc := New(NewMemStore(), nil, audit, Config{})
	if svc.maxBlastRadius != 50 {
		t.Fatalf("default max blast radius=%d, want 50", svc.maxBlastRadius)
	}
	if _, err := svc.Propose(remediationTestActor(context.Background(), testTenant, testProposerID), testTenant, "user", rem.ProposeInput{
		Kind: rem.KindOpenTicket, Title: "ticket without topology target",
	}); err != nil {
		t.Fatalf("propose without estimator: %v", err)
	}
	proposals, err := svc.List(context.Background(), testTenant)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(proposals) != 1 || proposals[0].DryRun.Note != "no target to simulate" {
		t.Fatalf("proposals=%+v, want one safe no-target dry-run", proposals)
	}
}
