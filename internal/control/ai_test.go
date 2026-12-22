// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/ai/mcp"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/usage"
)

type aiMeterRecorder struct {
	counts map[string]int64
	fail   bool
}

func (r *aiMeterRecorder) RecordEvent(_ context.Context, tenantID, _ string, deltas []usage.Delta) error {
	if r.fail {
		return errors.New("metering database unavailable")
	}
	for _, d := range deltas {
		if d.Meter == usage.MeterAICalls {
			r.counts[tenantID] += d.Value
		}
	}
	return nil
}

func TestAIAskMetersOnlyAnsweredQuestionsByTenant(t *testing.T) {
	const tenantA = "00000000-0000-0000-0000-0000000000a1"
	const tenantB = "00000000-0000-0000-0000-0000000000b2"
	meter := &aiMeterRecorder{counts: make(map[string]int64)}
	usage.SetRecorder(meter)
	t.Cleanup(func() { usage.SetRecorder(nil) })
	srv := testServer(nil)
	auditFails := false
	srv.routeAudit = func(*http.Request, string, string, map[string]any) error {
		if auditFails {
			return errors.New("injected audit failure")
		}
		return nil
	}
	h := srv.Handler()
	request := func(tenant string, body any) int {
		t.Helper()
		req := aiTestReq(http.MethodPost, "/v1/ai/ask", body)
		req.Header.Set("X-Probectl-Tenant", tenant)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if got := request(tenantA, map[string]any{"question": " "}); got != http.StatusUnprocessableEntity {
		t.Fatalf("empty question status = %d, want 422", got)
	}
	if got := request(tenantB, map[string]any{"question": "why?", "subject": map[string]string{"tenant_id": tenantA}}); got != http.StatusUnprocessableEntity {
		t.Fatalf("foreign tenant subject status = %d, want 422", got)
	}
	if meter.counts[tenantA] != 0 || meter.counts[tenantB] != 0 {
		t.Fatalf("rejected questions were metered: %+v", meter.counts)
	}
	for _, tenant := range []string{tenantA, tenantB} {
		if got := request(tenant, map[string]any{"question": "why is api.example.com slow?"}); got != http.StatusOK {
			t.Fatalf("tenant %s answer status = %d, want 200", tenant, got)
		}
	}
	if meter.counts[tenantA] != 1 || meter.counts[tenantB] != 1 {
		t.Fatalf("answered questions must count once per tenant: %+v", meter.counts)
	}
	auditFails = true
	if got := request(tenantA, map[string]any{"question": "why is api.example.com slow?"}); got != http.StatusServiceUnavailable {
		t.Fatalf("audit refusal status = %d, want 503", got)
	}
	if meter.counts[tenantA] != 1 || meter.counts[tenantB] != 1 {
		t.Fatalf("unaudited answer was metered: %+v", meter.counts)
	}
	auditFails = false
	meter.fail = true
	if got := request(tenantA, map[string]any{"question": "why is api.example.com slow?"}); got != http.StatusServiceUnavailable {
		t.Fatalf("metering refusal status = %d, want 503", got)
	}
	if meter.counts[tenantA] != 1 || meter.counts[tenantB] != 1 {
		t.Fatalf("unmetered answer was served or counted: %+v", meter.counts)
	}
}

func aiTestReq(method, path string, body any) *http.Request {
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(method, path, bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	return r
}

func TestRemoteAuditorsFailClosedWithoutStore(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := egressAuditor(nil, log)(t.Context(), ai.EgressEvent{
		TenantID: "tenant-a",
		Surface:  "rca",
	}); !errors.Is(err, ai.ErrEgressAuditUnavailable) {
		t.Fatalf("egress auditor error = %v, want %v", err, ai.ErrEgressAuditUnavailable)
	}
	if err := mcpCallAuditor(nil, log)(t.Context(), mcp.CallEvent{
		TenantID: "tenant-a",
		UserID:   "user-a",
		Tool:     "list_tests",
		Allowed:  true,
	}); !errors.Is(err, errMCPCallAuditUnavailable) {
		t.Fatalf("MCP call auditor error = %v, want %v", err, errMCPCallAuditUnavailable)
	}
}

func TestRemoteEgressLogSanitizesEndpointProvenance(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	err := egressAuditor(nil, log)(t.Context(), ai.EgressEvent{
		TenantID: "tenant-a",
		Endpoint: "https://log-user:log-secret@api.example/v1?api_key=query-secret#fragment-secret",
		Model:    "openai:test",
		Surface:  "rca",
	})
	if !errors.Is(err, ai.ErrEgressAuditUnavailable) {
		t.Fatalf("egress auditor error = %v, want unavailable store", err)
	}
	got := logs.String()
	if !strings.Contains(got, "https://api.example/v1") {
		t.Fatalf("log omitted sanitized endpoint provenance: %s", got)
	}
	for _, secret := range []string{"log-user", "log-secret", "query-secret", "fragment-secret"} {
		if strings.Contains(got, secret) {
			t.Fatalf("egress log disclosed endpoint credential %q: %s", secret, got)
		}
	}
}

func TestAuthorEgressPolicyStoreFailureIsDistinctFromMissingConsent(t *testing.T) {
	allowed, err := tenantEgressPolicy(nil)(t.Context(), "tenant-a")
	if allowed || !errors.Is(err, errTenantEgressPolicyUnavailable) {
		t.Fatalf("policy without store = (%t, %v), want unavailable error", allowed, err)
	}

	var events []ai.EgressEvent
	gate := ai.NewEgressGate(
		tenantEgressPolicy(nil),
		func(_ context.Context, ev ai.EgressEvent) error {
			events = append(events, ev)
			return nil
		},
		ai.DefaultRedaction,
	)
	err = gate.AuthorizeAttempt(t.Context(), ai.EgressEvent{
		TenantID: "tenant-a",
		Endpoint: "https://ai.example.test/v1",
		Model:    "test-remote",
		Surface:  "author",
	})
	if !errors.Is(err, ai.ErrEgressDenied) {
		t.Fatalf("policy-store fault gate error = %v, want denied after audit", err)
	}
	if len(events) != 1 || !events[0].Denied || events[0].DenialReason != "policy_error" {
		t.Fatalf("policy-store fault receipt = %+v, want bounded policy_error", events)
	}
}

// With no datastore the assistant still answers (the built-in air-gapped model)
// and, finding no evidence, returns an honest insufficient-evidence answer rather
// than a fabricated cause.
func TestHandleAIAskValidationAndAirGappedDefault(t *testing.T) {
	h := testServer(nil).Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, aiTestReq(http.MethodPost, "/v1/ai/ask", map[string]any{"question": "  "}))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("empty question: status = %d, want 422", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, aiTestReq(http.MethodPost, "/v1/ai/ask", map[string]any{"question": "why is api.example.com slow?"}))
	if rec.Code != http.StatusOK {
		t.Fatalf("ask: status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var ans struct {
		Model                string                 `json:"model"`
		InsufficientEvidence bool                   `json:"insufficient_evidence"`
		ID                   string                 `json:"id"`
		Reasoning            ai.ReasoningProvenance `json:"reasoning"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &ans); err != nil {
		t.Fatal(err)
	}
	if ans.Model != "builtin" {
		t.Errorf("default model = %q, want builtin (air-gapped)", ans.Model)
	}
	if ans.Reasoning.Execution != ai.ReasoningBuiltin || ans.Reasoning.Adapter != "builtin" {
		t.Errorf("server reasoning receipt = %+v, want builtin local/air-gapped", ans.Reasoning)
	}
	if !ans.InsufficientEvidence || ans.ID == "" {
		t.Errorf("no-evidence answer should be insufficient with an id, got %+v", ans)
	}
}

func TestBuildEngineSecondaryPermissionABAC(t *testing.T) {
	const tenantID = "00000000-0000-0000-0000-0000000000a1"
	principal := &auth.Principal{
		TenantID:    tenantID,
		Permissions: map[string]bool{ai.PermMetricsRead: true},
		Attributes:  map[string]string{"department": "contractor"},
	}
	engine := buildEngineWithPolicyLoader(
		&config.Config{AIMaxEvidence: 10},
		nil,
		func(_ context.Context, loadedTenant string) ([]auth.Policy, error) {
			if loadedTenant != tenantID {
				t.Fatalf("policy tenant = %q, want %q", loadedTenant, tenantID)
			}
			return []auth.Policy{{
				Effect:     auth.PolicyDeny,
				Permission: ai.PermMetricsRead,
				Subject:    map[string]string{"department": "contractor"},
				Priority:   100,
				Enabled:    true,
			}}, nil
		},
	)
	if _, err := engine.Query(context.Background(), principal, ai.Query{Domain: ai.DomainMetrics}); !errors.Is(err, ai.ErrForbidden) {
		t.Fatalf("ABAC-denied production engine query = %v, want ErrForbidden", err)
	}

	policyErr := errors.New("policy store unavailable")
	engine = buildEngineWithPolicyLoader(
		&config.Config{AIMaxEvidence: 10},
		nil,
		func(context.Context, string) ([]auth.Policy, error) { return nil, policyErr },
	)
	if _, err := engine.Query(context.Background(), principal, ai.Query{Domain: ai.DomainMetrics}); !errors.Is(err, policyErr) {
		t.Fatalf("policy-load failure = %v, want fail-closed error", err)
	}
}

type aiTestRemoteModel struct {
	calls int
}

func (m *aiTestRemoteModel) Name() string       { return "test-remote" }
func (m *aiTestRemoteModel) RemoteEgress() bool { return true }
func (m *aiTestRemoteModel) Endpoint() string   { return "https://ai.example.test/v1/chat" }
func (m *aiTestRemoteModel) Synthesize(context.Context, ai.SynthesisInput) (ai.Synthesis, error) {
	m.calls++
	return ai.Synthesis{InsufficientEvidence: true}, nil
}

func TestAIAskRemoteEgressDeniedReturnsForbidden(t *testing.T) {
	srv := testServer(nil)
	model := &aiTestRemoteModel{}
	srv.analyzer = ai.NewAnalyzer(
		ai.NewEngine(),
		ai.WithModel(model),
		ai.WithEgressAudit(func(context.Context, ai.EgressEvent) error { return nil }),
	)
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, aiTestReq(http.MethodPost, "/v1/ai/ask", map[string]any{
		"question": "why is checkout slow?",
	}))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("ask status = %d, want 403; body=%s", rec.Code, rec.Body.String())
	}
	if model.calls != 0 {
		t.Fatalf("remote model was called %d times despite egress denial", model.calls)
	}
	var body errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Error.Code != "forbidden" || !strings.Contains(body.Error.Message, "a tenant admin can allow it under Admin, Data & retention") {
		t.Fatalf("error body = %+v, want consent-oriented forbidden", body.Error)
	}
}

func TestAIAskRejectsScopeInjectionAndInvalidRange(t *testing.T) {
	h := testServer(nil).Handler()
	for name, body := range map[string]map[string]any{
		"tenant subject":   {"question": "what happened?", "subject": map[string]string{"tenant_id": "other"}},
		"evidence subject": {"question": "what happened?", "subject": map[string]string{"evidence_id": "foreign"}},
		"reversed range":   {"question": "what happened?", "range": map[string]string{"start": "2026-01-02T00:00:00Z", "end": "2026-01-01T00:00:00Z"}},
	} {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, aiTestReq(http.MethodPost, "/v1/ai/ask", body))
			if rec.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422; body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestAIRemoteEgressAuditDataIncludesSurface(t *testing.T) {
	for _, surface := range []string{"rca", "author", "mcp"} {
		data := aiRemoteEgressAuditData(ai.EgressEvent{
			TenantID:      "tenant-a",
			Endpoint:      "https://ai.example.test/v1/chat",
			Model:         "test-remote",
			Surface:       surface,
			EvidenceCount: 2,
			Planes:        []string{"bgp", "flow"},
		})
		if data["surface"] != surface {
			t.Fatalf("ai.remote_egress audit payload for %s missing surface: %#v", surface, data)
		}
		if data["model"] != "test-remote" || data["evidence_count"] != 2 {
			t.Fatalf("ai.remote_egress audit payload lost model/evidence context: %#v", data)
		}
		if data["allowed"] != true {
			t.Fatalf("successful egress audit must say allowed: %#v", data)
		}
	}
	denied := aiRemoteEgressAuditData(ai.EgressEvent{Denied: true, DenialReason: "consent_missing"})
	if denied["allowed"] != false || denied["denial_reason"] != "consent_missing" {
		t.Fatalf("denied egress audit data = %#v", denied)
	}
}

func TestHandleAIFeedbackValidationAndPersistenceGuard(t *testing.T) {
	h := testServer(nil).Handler()

	// Invalid rating → 422 (validation runs before the persistence check).
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, aiTestReq(http.MethodPost, "/v1/ai/feedback", map[string]any{"answer_id": "a", "rating": "sideways"}))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("bad rating: status = %d, want 422", rec.Code)
	}

	// Valid feedback but no datastore → 503.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, aiTestReq(http.MethodPost, "/v1/ai/feedback", map[string]any{"answer_id": "ans_1", "rating": "up"}))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("feedback without persistence: status = %d, want 503", rec.Code)
	}
}

func TestAIAuditAndPersistenceMinimizeSensitiveText(t *testing.T) {
	srv := testServer(nil)
	srv.cfg.AIRedactIPs = true
	srv.cfg.AIRedactPII = true

	question := "why is alice@example.com losing traffic from 10.0.0.1 with password=hunter22?"
	data := srv.aiAskAuditData(question, &auth.Principal{TenantID: "tenant-a"})
	if got := data["question"].(string); strings.Contains(got, "alice@example.com") ||
		strings.Contains(got, "10.0.0.1") || strings.Contains(got, "hunter22") {
		t.Fatalf("audit question was not minimized: %q", got)
	}
	if data["question_redacted"] != true {
		t.Fatalf("audit data must mark question as redacted: %#v", data)
	}

	req := aiTestReq(http.MethodPost, "/v1/ai/ask", nil)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Principal{TenantID: "tenant-a"}))
	persisted := srv.aiAnswerForPersistence(req, ai.Answer{
		ID:         "ans-1",
		Tenant:     "tenant-a",
		Question:   question,
		RootCause:  "alice@example.com hit 10.0.0.1 after token=rawsecret123 changed",
		Confidence: ai.ConfidenceHigh,
		Findings: []ai.Finding{{
			Statement: "10.0.0.1 is the failing target for alice@example.com",
			Citations: []ai.Citation{{EvidenceID: "E1"}},
		}},
		Evidence: []ai.Evidence{{
			ID:      "E1",
			Title:   "flow from 10.0.0.1",
			Summary: "api_key=rawsecret123",
			Fields:  ai.Row{"target": "10.0.0.1", "owner": "alice@example.com"},
		}},
		Model: "builtin",
	})
	b, err := json.Marshal(persisted)
	if err != nil {
		t.Fatal(err)
	}
	raw := string(b)
	for _, leaked := range []string{"alice@example.com", "10.0.0.1", "hunter22", "rawsecret123"} {
		if strings.Contains(raw, leaked) {
			t.Fatalf("persisted AI answer leaked %q: %s", leaked, raw)
		}
	}
}

// rtaLocalEvidence is a minimal EntitiesSource that always yields one incident
// so the RCA engine has something to cite (RTA-11 test seam).
type rtaLocalEvidence struct{}

func (rtaLocalEvidence) QueryEntities(_ context.Context, _ string, _ map[string]string, _ int) ([]ai.Row, error) {
	return []ai.Row{{"id": "inc-1", "kind": "incident", "plane": "network", "title": "checkout latency", "severity": "high"}}, nil
}

// TestAIAskLoopbackLocalModelNeedsNoConsentAndDegradesWhenDown closes RTA-11:
// with a loopback Ollama-shaped local model, POST /v1/ai/ask answers WITHOUT
// requiring tenant remote-egress consent (the air-gap exemption — a remote
// model on this path is 403, proven by TestAIAskRemoteEgressDeniedReturnsForbidden)
// and the answer carries resolved citations; killing the local model degrades
// to the air-gapped builtin (still 200, flagged degraded) via the resilient
// wrapper the production buildModel installs. Fail-before is demonstrable by
// treating the loopback endpoint as remote (consent gate → 403) or dropping the
// ResilientModel builtin fallback (down → 503 instead of degraded).
func TestAIAskLoopbackLocalModelNeedsNoConsentAndDegradesWhenDown(t *testing.T) {
	var down atomic.Bool
	var calls atomic.Int32
	idRe := regexp.MustCompile(`E[0-9a-f]+-1\b`) // the first real, per-session evidence id in the prompt
	ollama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		calls.Add(1)
		body, _ := io.ReadAll(r.Body)
		id := idRe.FindString(string(body))
		ans := `{"root_cause":"checkout DB link flap","confidence":"high","insufficient_evidence":false,"root_cause_citations":["` + id + `"],"findings":[{"statement":"interface flapping","citations":["` + id + `"]}]}`
		_ = json.NewEncoder(w).Encode(map[string]any{"message": map[string]string{"content": ans}})
	}))
	defer ollama.Close()

	m, err := ai.NewHTTPModel(ai.HTTPModelConfig{Kind: ai.KindOllama, Endpoint: ollama.URL, Model: "llama3.1"})
	if err != nil {
		t.Fatal(err)
	}
	srv := testServer(nil)
	srv.analyzer = ai.NewAnalyzer(
		ai.NewEngine(ai.WithEntities(rtaLocalEvidence{})),
		ai.WithModel(ai.NewResilientModel(m, ai.NewBuiltinModel(), 5*time.Second)),
		ai.WithEgressAudit(func(context.Context, ai.EgressEvent) error { return nil }),
	)
	h := srv.Handler()

	type answer struct {
		Degraded bool `json:"degraded"`
		Findings []struct {
			Citations []struct {
				EvidenceID string `json:"evidence_id"`
			} `json:"citations"`
		} `json:"findings"`
	}
	ask := func(q string) (*httptest.ResponseRecorder, answer) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, aiTestReq(http.MethodPost, "/v1/ai/ask", map[string]any{"question": q}))
		var out answer
		if rec.Code == http.StatusOK {
			if derr := json.Unmarshal(rec.Body.Bytes(), &out); derr != nil {
				t.Fatalf("decode answer: %v; body=%s", derr, rec.Body.String())
			}
		}
		return rec, out
	}

	rec, up := ask("why is checkout slow?")
	if rec.Code != http.StatusOK {
		t.Fatalf("RTA-11: loopback ask status = %d, want 200 (loopback needs no consent); body=%s", rec.Code, rec.Body.String())
	}
	if calls.Load() == 0 {
		t.Fatalf("RTA-11: the loopback local model was never called")
	}
	if up.Degraded {
		t.Fatalf("RTA-11: a healthy loopback answer must not be flagged degraded")
	}
	cited := false
	for _, f := range up.Findings {
		if len(f.Citations) > 0 {
			cited = true
		}
	}
	if !cited {
		t.Fatalf("RTA-11: loopback answer must carry resolved citations; body=%s", rec.Body.String())
	}

	down.Store(true)
	rec2, deg := ask("what is causing checkout latency right now?")
	if rec2.Code != http.StatusOK {
		t.Fatalf("RTA-11: killing the local model must still answer (builtin fallback), got %d; body=%s", rec2.Code, rec2.Body.String())
	}
	if !deg.Degraded {
		t.Fatalf("RTA-11: killing the local model must yield a DEGRADED builtin answer; body=%s", rec2.Body.String())
	}
}
