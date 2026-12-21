// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ai

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/ctlplne/probectl/internal/auth"
)

// EgressGate is THE gate for external-AI egress (AIRCA-001/005): every
// surface that sends tenant data to an external AI — the RCA analyzer's
// remote model, the MCP server's tool results (the MCP caller IS an external
// AI client), and the test-authoring model — draws consent, redaction, and
// audit from one instance, constructed once in the control plane. No surface
// carries its own copy of the policy, so no surface can drift or bypass.
//
// Provider selection stays as decided elsewhere (config: builtin air-gapped
// is the default — stricter than a local Ollama; remote requires the
// operator's config-time acknowledgment). The gate adds the PER-TENANT
// consent (tenant_governance.ai_remote_egress, default deny), the C8
// redaction policy, and the audit emission.
type EgressGate struct {
	policy EgressPolicy
	audit  EgressAudit
	redact RedactionPolicy
}

// NewEgressGate builds the gate. A nil policy means NO consent source:
// every remote egress is denied (fail closed).
func NewEgressGate(policy EgressPolicy, audit EgressAudit, redact RedactionPolicy) *EgressGate {
	return &EgressGate{policy: policy, audit: audit, redact: redact}
}

// denialReason checks the tenant's egress consent and returns a bounded audit
// category. It deliberately discards policy error text so datastore details and
// policy content can never enter an immutable egress record.
func (g *EgressGate) denialReason(ctx context.Context, tenantID string) (string, error) {
	if tenantID == "" {
		return "", ErrNoTenant
	}
	if g == nil || g.policy == nil {
		return "policy_unavailable", nil
	}
	allowed, err := g.policy(ctx, tenantID)
	if err != nil {
		return "policy_error", nil
	}
	if !allowed {
		return "consent_missing", nil
	}
	return "", nil
}

// AuthorizeAttempt checks consent for a known-tenant remote attempt and durably
// records any denial before returning it. A failed/missing audit sink supersedes
// the policy denial with ErrEgressAuditUnavailable, ensuring callers never
// mistake an unrecorded decision for a completed gate.
//
// This is the ONLY consent entry point. A record-free variant used to exist
// beside it, and the MCP surface used it — so MCP denials were absent from the
// egress stream while RCA and author denials were in it (S-063994f7). Deleting
// the variant is what makes "every refused egress attempt is durably recorded"
// a property of the type rather than a convention callers must remember.
func (g *EgressGate) AuthorizeAttempt(ctx context.Context, ev EgressEvent) error {
	reason, err := g.denialReason(ctx, ev.TenantID)
	if err != nil {
		return err
	}
	if reason == "" {
		return nil
	}
	ev.Denied = true
	ev.DenialReason = reason
	if err := g.Emit(ctx, ev); err != nil {
		return err
	}
	return ErrEgressDenied
}

// RedactForTenant applies the gate's redaction policy with tenant-scoped
// keyed tokens. Use this for every real egress surface; Redact remains only
// as the tenantless test/helper wrapper.
func (g *EgressGate) RedactForTenant(s, tenantID string) string {
	if g == nil {
		return redactTextForTenant(s, DefaultRedaction, tenantID)
	}
	return redactTextForTenant(s, g.redact, tenantID)
}

// redactRecordingTargets is RedactForTenant that also returns, for this one
// prompt, the host or address each host and IP token it issued stands for
// (FX-48, F45).
func (g *EgressGate) redactRecordingTargets(s, tenantID string) (string, map[string]string) {
	policy := DefaultRedaction
	if g != nil {
		policy = g.redact
	}
	targets := map[string]string{}
	out := redactTextRecording(s, policy, tenantID, func(class, value, token string) {
		if class == "host" || class == "ip" {
			targets[token] = value
		}
	})
	return out, targets
}

// restoreTargets puts back, in a remote model's reply to one authoring
// prompt, the hosts and addresses that prompt's redaction replaced with
// tokens: a proposal must name the target the caller typed, which the model
// never saw. Every other token (a secret, an email, a card number) stays
// masked, and a token the prompt did not issue is left as it is.
func restoreTargets(reply string, targets map[string]string) string {
	if len(targets) == 0 {
		return reply
	}
	pairs := make([]string, 0, 2*len(targets))
	for token, value := range targets {
		pairs = append(pairs, token, value)
	}
	return strings.NewReplacer(pairs...).Replace(reply)
}

// SignedExportRedaction supplies the same policy for structured evidence that
// must be redacted before signing, while the output can still be inspected.
func (g *EgressGate) SignedExportRedaction() RedactionPolicy {
	policy := DefaultRedaction
	if g != nil {
		policy = g.redact
	}
	policy.CustomPatterns = slices.Clone(policy.CustomPatterns)
	policy.TokenKey = slices.Clone(policy.TokenKey)
	return policy
}

// Policy exposes the consent source so the Analyzer's existing egress seam
// can draw from the same instance.
func (g *EgressGate) Policy() EgressPolicy {
	if g == nil {
		return nil
	}
	return g.policy
}

// AuditHook exposes the audit sink for the same reason.
func (g *EgressGate) AuditHook() EgressAudit {
	if g == nil {
		return nil
	}
	return g.audit
}

// Emit durably records one egress event. Missing or failed storage is a
// fail-closed error that callers must handle before dispatch/output.
func (g *EgressGate) Emit(ctx context.Context, ev EgressEvent) error {
	if g == nil {
		return ErrEgressAuditUnavailable
	}
	return emitEgressAudit(ctx, g.audit, ev)
}

// WithEgressGate wires the Analyzer's consent + audit from the shared gate —
// the construction-site guarantee that RCA and every other surface enforce
// the SAME policy.
func WithEgressGate(g *EgressGate) AnalyzerOption {
	return func(a *Analyzer) {
		a.egressPolicy = g.Policy()
		a.egressAudit = g.AuditHook()
	}
}

// RemoteCompleter is the chat seam a GatedCompleter wraps (satisfied by
// *HTTPModel). RemoteEgresser (when implemented) tells the gate whether
// calls leave the host.
type RemoteCompleter interface {
	Complete(ctx context.Context, system, user string) (string, error)
	Name() string
}

// GatedCompleter routes the generic chat seam (test authoring, AIRCA-005)
// through the egress gate: per-tenant consent (from the request principal on
// ctx), redaction of the outbound prompt, and an audit event per call.
// Local/loopback models pass through untouched — the same exemption as RCA.
type GatedCompleter struct {
	inner RemoteCompleter
	gate  *EgressGate
}

// NewGatedCompleter wraps a model's chat seam with the gate.
func NewGatedCompleter(inner RemoteCompleter, gate *EgressGate) *GatedCompleter {
	return &GatedCompleter{inner: inner, gate: gate}
}

// Name identifies the underlying model.
func (c *GatedCompleter) Name() string { return c.inner.Name() }

// Complete enforces the gate, then delegates. The tenant comes from the
// authenticated principal on ctx — absent principal = no egress (fail
// closed), exactly like an unauthenticated API call.
func (c *GatedCompleter) Complete(ctx context.Context, system, user string) (string, error) {
	return c.complete(ctx, system, user, "author")
}

// complete is shared by trusted author/planner construction only. The surface
// is a fixed call-site label, never read from model output or user metadata.
func (c *GatedCompleter) complete(ctx context.Context, system, user, surface string) (string, error) {
	return c.completeUsing(ctx, system, user, surface, c.inner.Complete)
}

func (c *GatedCompleter) completeWithBudget(ctx context.Context, system, user, surface string, budget CompletionBudget) (string, error) {
	if err := budget.Validate(); err != nil {
		return "", err
	}
	inner, ok := c.inner.(BudgetedRemoteCompleter)
	if !ok {
		return "", ErrFlowQuestionModelUnavailable
	}
	return c.completeUsing(ctx, system, user, surface, func(ctx context.Context, system, user string) (string, error) {
		return inner.CompleteWithBudget(ctx, system, user, budget)
	})
}

func (c *GatedCompleter) completeUsing(ctx context.Context, system, user, surface string, call func(context.Context, string, string) (string, error)) (string, error) {
	rm, ok := c.inner.(RemoteEgresser)
	if !ok || !rm.RemoteEgress() {
		return call(ctx, system, user) // local model: exempt
	}
	p := auth.PrincipalFrom(ctx)
	if p == nil || p.TenantID == "" {
		return "", fmt.Errorf("ai: authoring egress without an authenticated tenant: %w", ErrNoTenant)
	}
	ev := EgressEvent{
		TenantID: p.TenantID,
		Endpoint: rm.Endpoint(),
		Model:    c.inner.Name(),
		Surface:  surface,
	}
	if err := c.gate.AuthorizeAttempt(ctx, ev); err != nil {
		return "", err
	}
	if err := c.gate.Emit(ctx, ev); err != nil {
		return "", err
	}
	// The adapter redacts again on its own remote path (defense in depth);
	// masking is stable so double application cannot leak or churn tokens.
	// An authoring prompt keeps which tokens stand for its targets, so the
	// proposal names them again; what leaves is the same masked prompt.
	prompt, targets := c.gate.RedactForTenant(user, p.TenantID), map[string]string(nil)
	if surface == "author" {
		prompt, targets = c.gate.redactRecordingTargets(user, p.TenantID)
	}
	out, err := call(ctx, system, prompt)
	if err != nil {
		return "", err
	}
	return restoreTargets(out, targets), nil
}
