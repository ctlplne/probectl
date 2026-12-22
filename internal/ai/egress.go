// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ai

import (
	"context"
	"errors"
	"net/url"
	"sort"
	"strings"
)

// Remote-model egress controls (U-013). A REMOTE model means tenant telemetry
// leaves the operator's network: that requires (1) the operator's explicit
// config-time acknowledgment (enforced by internal/config — the server
// refuses to start without it), (2) the TENANT's policy opting in
// (tenant_governance.ai_remote_egress, default false), and (3) an audit
// event for every call that leaves. The local/air-gapped path (builtin, or a
// loopback Ollama/vLLM) is exempt from all three.

// RemoteEgresser is implemented by adapters whose Synthesize sends data off
// the local host. The built-in model does not implement it; HTTPModel
// reports true only for non-loopback endpoints.
type RemoteEgresser interface {
	RemoteEgress() bool
	Endpoint() string
}

// EgressEvent describes one external-AI egress for the audit trail: WHAT
// leaves (data categories, never the content), WHERE to, for WHOM, and from
// WHICH surface.
type EgressEvent struct {
	TenantID      string
	Endpoint      string
	Model         string
	EvidenceCount int
	Planes        []string // sorted, de-duplicated evidence planes (data categories)
	// Surface is the egress path: "rca" (remote synthesis model), "author"
	// (test-authoring model), "flow_question" (native flow plan proposal), or
	// "mcp" (tool results to an external AI client). One shared gate; the
	// audit identifies the surface (AIRCA-001).
	Surface string
	// Denied is true when the gate refused the attempted external call before
	// any tenant evidence left the deployment. DenialReason is a bounded
	// machine-readable category; it never contains policy errors or telemetry.
	Denied       bool
	DenialReason string
}

// EgressPolicy reports whether tenantID's data may be sent to a remote
// model. The control plane backs it with tenant_governance.ai_remote_egress.
type EgressPolicy func(ctx context.Context, tenantID string) (bool, error)

// EgressAudit durably records every remote-model call in the tenant's
// tamper-evident audit stream. Returning an error blocks the external dispatch:
// an audit log line is not a substitute for the immutable tenant record.
type EgressAudit func(ctx context.Context, ev EgressEvent) error

// withEgressPolicy sets the per-tenant remote-egress gate.
func withEgressPolicy(p EgressPolicy) AnalyzerOption {
	return func(a *Analyzer) { a.egressPolicy = p }
}

// WithEgressAudit sets the egress audit hook.
func WithEgressAudit(h EgressAudit) AnalyzerOption {
	return func(a *Analyzer) { a.egressAudit = h }
}

// ConsentHint tells a refused caller who can allow it, and where. A provider
// operator cannot: the answer belongs to the tenant.
const ConsentHint = "a tenant admin can allow it under Admin, Data & retention, or with `probectl ai set-consent`"

// ErrEgressDenied is returned when the model is remote and the tenant has not
// opted in to remote-model egress. An MCP client reads this text as its tool
// result.
var ErrEgressDenied = errors.New(
	"this tenant has not allowed AI outside probectl to receive its data; " + ConsentHint +
		". The built-in assistant and a model on the same host need no consent")

// ErrEgressAuditUnavailable means an external-AI attempt could not be recorded
// durably. Callers must fail closed before any tenant data crosses the boundary.
var ErrEgressAuditUnavailable = errors.New("ai: durable egress audit is unavailable")

// SanitizeEndpointProvenance returns the bounded endpoint identity that may be
// written to logs or immutable audit records. Request URLs can carry userinfo,
// query credentials, or fragments; provenance needs none of those values.
func SanitizeEndpointProvenance(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "mcp-client" {
		return endpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "redacted-endpoint"
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return strings.TrimRight(u.String(), "/")
}

func emitEgressAudit(ctx context.Context, audit EgressAudit, ev EgressEvent) error {
	if audit == nil {
		return ErrEgressAuditUnavailable
	}
	ev.Endpoint = SanitizeEndpointProvenance(ev.Endpoint)
	if err := audit(ctx, ev); err != nil {
		return errors.Join(ErrEgressAuditUnavailable, err)
	}
	return nil
}

// checkEgress gates a remote model behind the tenant policy (fail closed:
// remote + no policy wired = denied) and returns the audit event to emit on
// success. A local model returns (nil, nil).
func (a *Analyzer) checkEgress(ctx context.Context, tenantID string, in SynthesisInput) (*EgressEvent, error) {
	rm, ok := a.model.(RemoteEgresser)
	if !ok || !rm.RemoteEgress() {
		return nil, nil // air-gapped builtin or loopback local model: no egress
	}
	planeSet := map[string]bool{}
	for _, e := range in.Evidence {
		planeSet[planeLabel(e)] = true
	}
	planes := make([]string, 0, len(planeSet))
	for p := range planeSet {
		planes = append(planes, p)
	}
	sort.Strings(planes)
	event := &EgressEvent{
		TenantID:      tenantID,
		Endpoint:      rm.Endpoint(),
		Model:         a.model.Name(),
		EvidenceCount: len(in.Evidence),
		Planes:        planes,
		Surface:       "rca",
	}
	deny := func(reason string) (*EgressEvent, error) {
		event.Denied = true
		event.DenialReason = reason
		if err := emitEgressAudit(ctx, a.egressAudit, *event); err != nil {
			return nil, err
		}
		return nil, ErrEgressDenied
	}
	if a.egressPolicy == nil {
		return deny("policy_unavailable")
	}
	allowed, err := a.egressPolicy(ctx, tenantID)
	if err != nil {
		// Policy lookup failures are indistinguishable from no consent. Fail
		// closed and keep the internal datastore error out of the response.
		return deny("policy_error")
	}
	if !allowed {
		return deny("consent_missing")
	}
	return event, nil
}
