// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"
)

// fixtureSource returns fixed rows per domain — a "recorded" multi-plane scenario
// for the golden-set RCA tests.
type fixtureSource struct {
	metrics, events, entities, topology []Row
}

func (f fixtureSource) QueryMetrics(_ context.Context, _ string, _ map[string]string, _ TimeRange, _ int) ([]Row, error) {
	return f.metrics, nil
}
func (f fixtureSource) QueryEvents(_ context.Context, _ string, _ map[string]string, _ TimeRange, _ int) ([]Row, error) {
	return f.events, nil
}
func (f fixtureSource) QueryEntities(_ context.Context, _ string, _ map[string]string, _ int) ([]Row, error) {
	return f.entities, nil
}
func (f fixtureSource) QueryTopology(_ context.Context, _ string, _ Query) ([]Row, error) {
	return f.topology, nil
}

func engineWith(fs fixtureSource) *Engine {
	return NewEngine(WithMetrics(fs), WithEvents(fs), WithEntities(fs), WithTopology(fs))
}

func allReadPerms() []string {
	return []string{PermMetricsRead, PermEventsRead, PermEntitiesRead, PermTopologyRead}
}

func citationsResolve(a Answer) bool {
	ids := map[string]bool{}
	for _, e := range a.Evidence {
		ids[e.ID] = true
	}
	for _, f := range a.Findings {
		if len(f.Citations) == 0 {
			return false
		}
		for _, c := range f.Citations {
			if !ids[c.EvidenceID] {
				return false
			}
		}
	}
	return true
}

// Golden-set: a recorded scenario where a BGP-plane incident is the cause and a
// latency metric is the symptom. The built-in synthesizer must name the routing
// signal as the root cause (cause-likely plane), corroborate with the metric, and
// every finding must cite real evidence.
func TestAnalyzeGoldenRootCauseClassAndCitations(t *testing.T) {
	now := time.Now()
	fs := fixtureSource{
		entities: []Row{{
			"id": "inc-1", "kind": "incident", "plane": "bgp", "severity": "critical",
			"title": "Possible prefix hijack for 10.0.0.0/24", "summary": "AS64500 originated a more-specific",
			"occurred_at": now.Add(-5 * time.Minute),
		}},
		metrics: []Row{{
			"metric": "http_latency_ms", "plane": "metrics", "severity": "warning",
			"title": "p95 latency 950ms", "summary": "elevated since 5m ago",
		}},
	}
	a := NewAnalyzer(engineWith(fs))
	ans, err := a.Analyze(context.Background(), principal("tenant-a", allReadPerms()...), Question{Text: "why is api.example.com slow?"})
	if err != nil {
		t.Fatal(err)
	}
	if ans.InsufficientEvidence {
		t.Fatal("expected a confident answer, got insufficient evidence")
	}
	if ans.Model != "builtin" {
		t.Errorf("model = %q, want builtin", ans.Model)
	}
	if !strings.Contains(strings.ToLower(ans.RootCause), "hijack") {
		t.Errorf("root cause should name the routing signal, got %q", ans.RootCause)
	}
	if ans.Confidence != ConfidenceHigh {
		t.Errorf("confidence = %q, want high (cause-likely plane + corroboration)", ans.Confidence)
	}
	if len(ans.Evidence) != 2 {
		t.Errorf("evidence count = %d, want 2", len(ans.Evidence))
	}
	if !citationsResolve(ans) {
		t.Errorf("every finding must cite real evidence; findings=%+v evidence=%+v", ans.Findings, ans.Evidence)
	}
}

func TestAnalyzeRemoteModelCannotCallSinglePlaneEvidenceCorroborated(t *testing.T) {
	fs := fixtureSource{entities: []Row{{
		"id": "inc-bgp", "kind": "incident", "plane": "bgp", "severity": "critical",
		"title": "prefix hijack for 10.0.0.0/24", "occurred_at": time.Now(),
	}}}
	model := citingModel{build: func(in SynthesisInput) Synthesis {
		return Synthesis{
			RootCause:          "prefix hijack for 10.0.0.0/24",
			RootCauseCitations: []Citation{{EvidenceID: in.Evidence[0].ID}},
			Confidence:         ConfidenceHigh,
			Findings:           []Finding{{Statement: "prefix hijack", Citations: []Citation{{EvidenceID: in.Evidence[0].ID}}}},
		}
	}}
	ans, err := NewAnalyzer(engineWith(fs), WithModel(model)).Analyze(t.Context(),
		principal("tenant-a", PermEntitiesRead), Question{Text: "why did the prefix fail?"})
	if err != nil {
		t.Fatal(err)
	}
	if ans.Confidence != ConfidenceMedium || !ans.RootCauseGrounded {
		t.Fatalf("one grounded BGP plane cannot claim high corroboration: %+v", ans)
	}
	for _, want := range []string{"change", "path", "threat", "events"} {
		if !slices.Contains(ans.SilentPlanes, want) {
			t.Errorf("silent planes %v omitted %q", ans.SilentPlanes, want)
		}
	}
	if slices.Contains(ans.SilentPlanes, "bgp") || !strings.Contains(ans.RootCause, "unverified rather than clean") {
		t.Fatalf("single-plane headline or silence is misleading: %+v", ans)
	}
}

func TestAnalyzeRoutingAliasDoesNotCreateSecondPlane(t *testing.T) {
	fs := fixtureSource{
		entities: []Row{{"id": "inc-bgp", "kind": "incident", "plane": "bgp", "severity": "critical", "title": "prefix hijack"}},
		events:   []Row{{"id": "route-1", "kind": "route_change", "plane": "routing", "severity": "critical", "title": "route origin change"}},
	}
	model := citingModel{build: func(in SynthesisInput) Synthesis {
		return Synthesis{RootCause: in.Evidence[0].Title, RootCauseCitations: []Citation{{EvidenceID: in.Evidence[0].ID}},
			Confidence: ConfidenceHigh, Findings: []Finding{{Statement: in.Evidence[0].Title, Citations: []Citation{{EvidenceID: in.Evidence[0].ID}}}}}
	}}
	ans, err := NewAnalyzer(engineWith(fs), WithModel(model)).Analyze(t.Context(),
		principal("tenant-a", PermEventsRead, PermEntitiesRead), Question{Text: "did a route change cause this prefix hijack?"})
	if err != nil {
		t.Fatal(err)
	}
	if ans.Confidence != ConfidenceMedium || slices.Contains(ans.SilentPlanes, "bgp") {
		t.Fatalf("routing alias counted as independent corroboration: %+v", ans)
	}
}

// citingModel builds its synthesis FROM the input (so it can cite the real,
// per-session-random evidence ids — U-037 test double).
type citingModel struct {
	build func(SynthesisInput) Synthesis
}

func (citingModel) Name() string { return "mock" }
func (m citingModel) Synthesize(_ context.Context, in SynthesisInput) (Synthesis, error) {
	return m.build(in), nil
}

// A hallucinated citation (to evidence that was never gathered) must be dropped,
// and a finding left with no resolving citation must be removed entirely — the
// adapter-agnostic citation-integrity guarantee.
func TestAnalyzeDropsHallucinatedCitations(t *testing.T) {
	fs := fixtureSource{entities: []Row{{"id": "inc-1", "kind": "incident", "plane": "network", "severity": "warning", "title": "real signal"}}}
	// Cite the REAL first evidence id (per-session random, U-037) plus a
	// hallucinated one that can never exist.
	model := citingModel{build: func(in SynthesisInput) Synthesis {
		return Synthesis{
			RootCause:  "something",
			Confidence: ConfidenceHigh,
			Findings: []Finding{
				{Statement: "grounded + hallucinated", Citations: []Citation{{EvidenceID: in.Evidence[0].ID}, {EvidenceID: "E999"}}},
				{Statement: "fully hallucinated", Citations: []Citation{{EvidenceID: "E999"}}},
			},
		}
	}}
	a := NewAnalyzer(engineWith(fs), WithModel(model))
	ans, err := a.Analyze(context.Background(), principal("t", PermEntitiesRead), Question{Text: "what broke?"})
	if err != nil {
		t.Fatal(err)
	}
	if len(ans.Findings) != 1 {
		t.Fatalf("ungrounded finding should be dropped; got %d findings: %+v", len(ans.Findings), ans.Findings)
	}
	if len(ans.Findings[0].Citations) != 1 || ans.Findings[0].Citations[0].EvidenceID != ans.Evidence[0].ID {
		t.Errorf("dangling citation should be dropped, kept=%+v", ans.Findings[0].Citations)
	}
	if !citationsResolve(ans) {
		t.Error("no citation may reference non-existent evidence after grounding")
	}
}

// RBAC scoping: a caller without events.read must never get event-plane evidence,
// even though the source would return it — proving the answer is scoped by the
// caller's permissions at the S23 boundary, not by the model.
func TestAnalyzeRBACScopesEvidence(t *testing.T) {
	fs := fixtureSource{
		entities: []Row{{"id": "inc-1", "kind": "incident", "plane": "network", "severity": "warning", "title": "incident"}},
		events:   []Row{{"id": "ev-1", "kind": "change", "plane": "change", "severity": "info", "title": "SECRET-CHANGE"}},
	}
	q := Question{Text: "did a config change or route change cause this?"} // plans events too

	// Without events.read: the event evidence must be absent.
	a := NewAnalyzer(engineWith(fs))
	ans, err := a.Analyze(context.Background(), principal("t", PermEntitiesRead, PermMetricsRead, PermTopologyRead), q)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ans.Evidence {
		if e.Domain == DomainEvents || strings.Contains(e.Title, "SECRET") {
			t.Fatalf("caller without events.read leaked event evidence: %+v", e)
		}
	}

	// With events.read: the same query now includes it (proves the source WOULD
	// have returned it — the exclusion above was RBAC, not absence).
	ans2, err := a.Analyze(context.Background(), principal("t", allReadPerms()...), q)
	if err != nil {
		t.Fatal(err)
	}
	var sawEvent bool
	for _, e := range ans2.Evidence {
		if e.Domain == DomainEvents {
			sawEvent = true
		}
	}
	if !sawEvent {
		t.Error("caller with events.read should receive event evidence")
	}
}

func TestAnalyzeReturnsReadOnlyInvestigationPlanWithRBACOutcomes(t *testing.T) {
	fs := fixtureSource{
		entities: []Row{{"id": "inc-1", "kind": "incident", "plane": "network", "severity": "warning", "title": "checkout incident"}},
		events:   []Row{{"id": "ev-1", "kind": "change", "plane": "change", "title": "checkout deploy"}},
		metrics:  []Row{{"metric": "latency", "plane": "metrics", "title": "checkout latency"}},
		topology: []Row{{"node": "service:checkout", "plane": "topology", "title": "checkout neighbor"}},
	}
	a := NewAnalyzer(engineWith(fs))
	ans, err := a.Analyze(context.Background(), principal("tenant-a", PermEntitiesRead), Question{
		Text:    "why is checkout slow after the deploy?",
		Subject: map[string]string{"target": "checkout"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(ans.InvestigationPlan) == 0 || len(ans.InvestigationPlan) > MaxInvestigationSteps {
		t.Fatalf("plan length = %d", len(ans.InvestigationPlan))
	}
	statusByDomain := map[Domain]string{}
	for _, step := range ans.InvestigationPlan {
		if !step.ReadOnly {
			t.Fatalf("plan step is not read-only: %+v", step)
		}
		statusByDomain[step.Domain] = step.Status
	}
	if statusByDomain[DomainEntities] != InvestigationQueried {
		t.Fatalf("entities step status = %q, want queried; plan=%+v", statusByDomain[DomainEntities], ans.InvestigationPlan)
	}
	for _, d := range []Domain{DomainMetrics, DomainEvents, DomainTopology} {
		if statusByDomain[d] != InvestigationBlocked {
			t.Fatalf("%s step status = %q, want blocked by RBAC; plan=%+v", d, statusByDomain[d], ans.InvestigationPlan)
		}
	}
}

func TestAnalyzeInvestigationPlanShowsMissingSource(t *testing.T) {
	src := fixtureSource{entities: []Row{{"id": "inc-1", "kind": "incident", "plane": "network", "title": "checkout incident"}}}
	a := NewAnalyzer(NewEngine(WithEntities(src)))
	ans, err := a.Analyze(context.Background(), principal("tenant-a", allReadPerms()...), Question{
		Text:    "why is checkout slow after a route change?",
		Subject: map[string]string{"target": "checkout"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var sawMissing bool
	for _, step := range ans.InvestigationPlan {
		if step.Domain == DomainEvents && step.Status == InvestigationSkipped && strings.Contains(step.Reason, "source") {
			sawMissing = true
		}
	}
	if !sawMissing {
		t.Fatalf("missing events source was not surfaced in plan: %+v", ans.InvestigationPlan)
	}
}

// No evidence → an honest "insufficient evidence" answer, never a fabricated
// cause; and a tenantless principal fails closed.
// failingSource stands for one store being down.
type failingSource struct{ fixtureSource }

func (failingSource) QueryMetrics(context.Context, string, map[string]string, TimeRange, int) ([]Row, error) {
	return nil, errors.New("metrics store: connection refused")
}

func (failingSource) QueryEntities(context.Context, string, map[string]string, int) ([]Row, error) {
	return nil, errors.New("incident store: connection refused")
}

// One store being down used to turn every question into a 503, even when the
// others held the answer. Only when nothing could be read is there no answer.
func TestAnalyzeAnswersWithoutASourceThatIsDown(t *testing.T) {
	seen := fixtureSource{events: []Row{{
		"id": "bgp-1", "kind": "bgp.possible_hijack", "plane": "bgp", "severity": "critical",
		"title": "Possible prefix hijack for 10.0.0.0/24", "occurred_at": time.Now().Add(-5 * time.Minute),
	}}}
	p := principal("t1", allReadPerms()...)
	ask := Question{Text: "why is 10.0.0.0/24 slow and is the bgp route ok?"}
	down := failingSource{seen}
	var log bytes.Buffer
	ans, err := NewAnalyzer(NewEngine(WithMetrics(down), WithEvents(seen), WithEntities(seen), WithTopology(seen)),
		WithLogger(slog.New(slog.NewTextHandler(&log, nil)))).Analyze(t.Context(), p, ask)
	if err != nil {
		t.Fatalf("one store down stopped the answer: %v", err)
	}
	if len(ans.Evidence) == 0 || !strings.Contains(ans.RootCause, "hijack") {
		t.Fatalf("the answer lost what the other stores hold: %+v", ans)
	}
	said := false
	for _, step := range ans.InvestigationPlan {
		if step.Domain == DomainMetrics {
			said = step.Status == InvestigationSkipped && strings.Contains(step.Reason, "could not be read")
		}
		if strings.Contains(step.Reason, "connection refused") {
			t.Fatalf("the answer repeats the store's error: %+v", step)
		}
	}
	if !said || !strings.Contains(log.String(), "metrics store: connection refused") || !strings.Contains(log.String(), "tenant_id=t1") {
		t.Fatalf("nobody is told the metrics were left out: %+v\n%s", ans.InvestigationPlan, log.String())
	}
	if _, err := NewAnalyzer(NewEngine(WithMetrics(down), WithEntities(down))).Analyze(t.Context(), p, ask); err == nil {
		t.Fatal("no store could be read, yet there is an answer")
	}
}

func TestAnalyzeInsufficientAndNoTenant(t *testing.T) {
	a := NewAnalyzer(engineWith(fixtureSource{}))
	ans, err := a.Analyze(context.Background(), principal("t", allReadPerms()...), Question{Text: "why is everything down?"})
	if err != nil {
		t.Fatal(err)
	}
	if !ans.InsufficientEvidence || ans.Confidence != ConfidenceLow {
		t.Errorf("no evidence should yield low-confidence insufficient answer, got %+v", ans)
	}
	if len(ans.Findings) != 0 {
		t.Errorf("insufficient answer must make no claims, got %+v", ans.Findings)
	}
	encoded, err := json.Marshal(ans)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"evidence":[]`) || !strings.Contains(string(encoded), `"findings":[]`) {
		t.Fatalf("insufficient answer collections must encode as arrays, got %s", encoded)
	}
	if _, err := a.Analyze(context.Background(), principal(""), Question{Text: "x"}); err != ErrNoTenant {
		t.Errorf("tenantless principal must fail closed, got %v", err)
	}
}

func TestAnalyzeLatestIncidentDoesNotFallbackToUnrelatedEvidence(t *testing.T) {
	fs := fixtureSource{events: []Row{{"id": "unrelated", "plane": "change", "title": "Unrelated deployment"}}}
	for _, perms := range [][]string{allReadPerms(), {PermEventsRead, PermMetricsRead}} {
		ans, err := NewAnalyzer(engineWith(fs)).Analyze(context.Background(), principal("tenant-a", perms...), Question{Text: "What caused the latest incident?"})
		if err != nil {
			t.Fatal(err)
		}
		if !ans.InsufficientEvidence || len(ans.Evidence) != 0 {
			t.Fatalf("missing or forbidden incident must not broaden: %+v", ans)
		}
	}
}
