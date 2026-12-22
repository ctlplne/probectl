// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/change"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/logging"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/topology"
)

// aiAnswer mirrors the /v1/ai/ask response for assertions.
type aiAnswer struct {
	ID                   string `json:"id"`
	RootCause            string `json:"root_cause"`
	InsufficientEvidence bool   `json:"insufficient_evidence"`
	Evidence             []struct {
		ID     string `json:"id"`
		Domain string `json:"domain"`
		Plane  string `json:"plane"`
		Title  string `json:"title"`
	} `json:"evidence"`
	Findings []struct {
		Citations []struct {
			EvidenceID string `json:"evidence_id"`
		} `json:"citations"`
	} `json:"findings"`
}

func TestAIIncidentEvidenceReportsSourceTruncation(t *testing.T) {
	db := changeDB(t)
	owned := freshTenant(t, db, "ai-limit-owned")
	foreign := freshTenant(t, db, "ai-limit-foreign")
	correlator := BuildCorrelator(db.Pool(), 5*time.Minute, quietLog())
	for _, tc := range []struct{ tenant, title, target string }{
		{owned, "owned first", "one.example"},
		{owned, "owned second", "two.example"},
		{foreign, "foreign", "foreign.example"},
	} {
		if _, err := correlator.Ingest(t.Context(), incident.Signal{TenantID: tc.tenant,
			Plane: "network", Kind: "alert.firing", Severity: incident.SeverityWarning,
			Title: tc.title, Target: tc.target, OccurredAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
	}
	engine := ai.NewEngine(ai.WithEntities(incidentEntitiesSource{pool: db.Pool()}))
	result, err := engine.Query(t.Context(), &auth.Principal{TenantID: owned,
		Permissions: map[string]bool{ai.PermEntitiesRead: true}}, ai.Query{Domain: ai.DomainEntities, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Rows) != 1 || !result.Truncated {
		t.Fatalf("one returned incident concealed more authorized evidence: %+v", result)
	}
	for _, row := range result.Rows {
		if row["target"] == "foreign.example" || result.Tenant != owned {
			t.Fatalf("foreign incident crossed the tenant source: %+v", result)
		}
	}
}

// A question about one host or one incident is answered from every incident the
// tenant has. The match used to run over the newest 500 only, so an older one
// was missed and nothing said so.
func TestAIFindsAnIncidentBehindManyNewerOnes(t *testing.T) {
	db := changeDB(t)
	owned, foreign := freshTenant(t, db, "ai-old-owned"), freshTenant(t, db, "ai-old-foreign")
	now := time.Now().UTC()
	var old string
	for _, tenant := range []string{owned, foreign} {
		if err := tenancy.InTenant(tenancy.WithTenant(t.Context(), tenancy.ID(tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
			made, err := (store.Incidents{}).Create(ctx, sc, incident.Incident{Severity: incident.SeverityCritical, Title: "hijack seen by " + tenant,
				Target: "198.51.100.0/24", Prefix: "198.51.100.0/24", StartedAt: now.Add(-72 * time.Hour), LastSeenAt: now.Add(-72 * time.Hour)})
			if err != nil {
				return err
			}
			if tenant == owned {
				old = made.ID
			}
			_, err = sc.Q.Exec(ctx, `INSERT INTO incidents (tenant_id, severity, severity_rank, title, target, prefix, started_at, last_seen_at)
				SELECT $1, 'warning', $2, 'newer '||n, 'host-'||n||'.example', '', $3::timestamptz, $3::timestamptz + n * interval '1 second'
				  FROM generate_series(1, 600) AS n`, tenant, incident.SeverityRank(incident.SeverityWarning), now.Add(-time.Hour))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	engine := ai.NewEngine(ai.WithEntities(incidentEntitiesSource{pool: db.Pool()}))
	reader := &auth.Principal{TenantID: owned, Permissions: map[string]bool{ai.PermEntitiesRead: true}}
	for _, selector := range []map[string]string{{"target": "198.51.100.7"}, {"prefix": "198.51.100.0/25"}, {"incident_id": old}} {
		result, err := engine.Query(t.Context(), reader, ai.Query{Domain: ai.DomainEntities, Selector: selector, Limit: 20})
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Rows) != 1 || result.Truncated || result.Rows[0]["id"] != old {
			t.Fatalf("%v found %+v, want only the tenant's own incident %s", selector, result, old)
		}
	}
	if result, err := engine.Query(t.Context(), reader, ai.Query{Domain: ai.DomainEntities, Limit: 20}); err != nil || len(result.Rows) != 20 || !result.Truncated {
		t.Fatalf("an unfiltered read = %d rows, truncated %v, %v; want 20 and a note that there are more", len(result.Rows), result.Truncated, err)
	}
}

// AIRCA-002: production RCA must gather direct evidence from the promised
// cross-plane source set, not only from incidents and change rows. This seeds
// metrics, flow summaries, BGP-style events, and topology outside any incident,
// then proves /v1/ai/ask cites all four for the asking tenant and none for a
// different tenant.
func TestAIAskUsesDirectCrossPlaneEvidenceSources(t *testing.T) {
	db := changeDB(t)
	tenant := freshTenant(t, db, "airca")
	other := freshTenant(t, db, "airca-other")
	now := time.Now().UTC().Truncate(time.Second)

	metrics := tsdb.NewMemory()
	if err := metrics.Write(context.Background(), []tsdb.Series{
		{Metric: "probectl_probe_loss_ratio", Labels: map[string]string{
			"tenant_id": tenant, "prefix": "192.0.2.0/24", "target": "edge.example.com", "unit": "ratio",
		}, Value: 0.42, TimeMillis: now.Add(-2 * time.Minute).UnixMilli()},
		{Metric: "probectl_probe_loss_ratio", Labels: map[string]string{
			"tenant_id": other, "prefix": "192.0.2.0/24", "target": "should-not-leak.example.com",
		}, Value: 0.99, TimeMillis: now.Add(-2 * time.Minute).UnixMilli()},
	}); err != nil {
		t.Fatal(err)
	}

	flows := flowstore.NewMemory()
	if err := flows.Insert(context.Background(), []flowstore.Row{
		{TenantID: tenant, Exporter: "rr-edge", TS: now.Add(-90 * time.Second),
			SrcAddr: "198.51.100.10", DstAddr: "192.0.2.44", BytesScaled: 90000, PacketsScaled: 900},
		{TenantID: other, Exporter: "rr-other", TS: now.Add(-90 * time.Second),
			SrcAddr: "203.0.113.200", DstAddr: "192.0.2.99", BytesScaled: 1 << 30, PacketsScaled: 1},
	}); err != nil {
		t.Fatal(err)
	}

	topo := topology.NewIndexedStore()
	topo.ObserveRouting(tenant, topology.RoutingInput{
		Prefix: "192.0.2.0/24", OriginASN: 64500, PeerASN: 64496, EventType: "possible_hijack",
	}, now.Add(-3*time.Minute))
	topo.ObserveRouting(other, topology.RoutingInput{
		Prefix: "192.0.2.0/24", OriginASN: 65000, PeerASN: 65001, EventType: "other-tenant",
	}, now.Add(-3*time.Minute))

	seedChange(t, db, tenant, change.Event{
		Source: "bgp", Kind: change.Kind("routing"), Title: "BGP origin changed for 192.0.2.0/24",
		Summary: "unexpected origin AS64500", Prefix: "192.0.2.0/24", OccurredAt: now.Add(-4 * time.Minute),
	})

	cfg := &config.Config{HSTSEnabled: true, HSTSMaxAge: time.Hour, AuthMode: "dev", AIMaxEvidence: 50}
	srv := New(cfg, logging.New(io.Discard, "error", "json"), db, db.Pool(), nil, nil).
		WithTSDB(metrics).
		WithFlowStore(flows).
		WithTopology(topo)

	rec := apiReq(t, srv.Handler(), http.MethodPost, "/v1/ai/ask", tenant, map[string]any{
		"question": "why is 192.0.2.0/24 slow and unreachable? check bgp route, flow, topology, and metrics",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("ask: status %d body %s", rec.Code, rec.Body)
	}
	var ans aiAnswer
	mustJSON(t, rec, &ans)
	if ans.InsufficientEvidence {
		t.Fatalf("expected direct evidence, got insufficient: %+v", ans)
	}
	planes := map[string]bool{}
	titles := []string{}
	for _, e := range ans.Evidence {
		planes[e.Plane] = true
		titles = append(titles, e.Title)
	}
	for _, want := range []string{"metrics", "bgp", "flow", "topology"} {
		if !planes[want] {
			t.Fatalf("missing %s evidence; planes=%v titles=%v body=%s", want, planes, titles, rec.Body.String())
		}
	}
	if strings.Contains(rec.Body.String(), "should-not-leak") || strings.Contains(rec.Body.String(), "203.0.113.200") {
		t.Fatalf("cross-tenant evidence leaked: %s", rec.Body.String())
	}

	rec = apiReq(t, srv.Handler(), http.MethodPost, "/v1/ai/ask", other, map[string]any{
		"question": "why is 198.51.100.0/24 slow and unreachable? check bgp route, flow, topology, and metrics",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("other ask: status %d body %s", rec.Code, rec.Body)
	}
	var otherAns aiAnswer
	mustJSON(t, rec, &otherAns)
	for _, e := range otherAns.Evidence {
		if strings.Contains(e.Title, "192.0.2.0/24") {
			t.Fatalf("other tenant saw tenant evidence: %+v", otherAns)
		}
	}
}

// End-to-end RCA against Postgres (S24 Done-when): a critical BGP incident for
// tenant A becomes cited evidence in a grounded answer; every finding resolves to
// real evidence (citation integrity); feedback persists; and tenant B — with no
// such incident — gets an insufficient-evidence answer, proving the assistant is
// tenant-scoped via the S23 boundary (it never sees another tenant's signals).
func TestAIAskGroundedCitedAndTenantScoped(t *testing.T) {
	h, db := setupAPI(t)
	c := BuildCorrelator(db.Pool(), 5*time.Minute, quietLog())
	ctx := context.Background()
	// A fresh tenant isolates this test's incident from the shared integration DB
	// (the default tenant's incidents are asserted on by TestIncidentCorrelationAndAPI).
	tnA, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("aimain-%d", time.Now().UnixNano()), "AI Main")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	tenant := tnA.ID
	now := time.Now().UTC().Truncate(time.Second)

	incA, err := c.Ingest(ctx, incident.Signal{
		TenantID: tenant, Plane: "bgp", Kind: "bgp.possible_hijack", Severity: incident.SeverityCritical,
		Title: "possible hijack 192.0.2.0/24", Target: "192.0.2.0/24", Prefix: "192.0.2.0/24", OccurredAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Tenant A: a grounded, cited root cause naming the routing event.
	rec := apiReq(t, h, http.MethodPost, "/v1/ai/ask", tenant, map[string]any{
		"question": "why is 192.0.2.0/24 unreachable? any routing changes?",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("ask: status %d body %s", rec.Code, rec.Body)
	}
	var ans aiAnswer
	mustJSON(t, rec, &ans)
	if ans.InsufficientEvidence || len(ans.Evidence) == 0 {
		t.Fatalf("expected a grounded answer, got %+v", ans)
	}
	if !strings.Contains(strings.ToLower(ans.RootCause), "hijack") {
		t.Errorf("root cause should name the routing signal, got %q", ans.RootCause)
	}
	ids := map[string]bool{}
	for _, e := range ans.Evidence {
		ids[e.ID] = true
	}
	for _, f := range ans.Findings {
		for _, cit := range f.Citations {
			if !ids[cit.EvidenceID] {
				t.Errorf("finding cites missing evidence %q (citation integrity)", cit.EvidenceID)
			}
		}
	}

	// Feedback persists, tenant-scoped → 204.
	if rec := apiReq(t, h, http.MethodPost, "/v1/ai/feedback", tenant, map[string]any{
		"answer_id": ans.ID, "rating": "up", "comment": "spot on",
	}); rec.Code != http.StatusNoContent {
		t.Errorf("feedback: status %d body %s", rec.Code, rec.Body)
	}

	// Tenant B has no such incident → insufficient evidence (tenant isolation:
	// the assistant cannot see tenant A's signals).
	tn, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("aiiso-%d", time.Now().UnixNano()), "AI Isolation")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	rec = apiReq(t, h, http.MethodPost, "/v1/ai/ask", tn.ID, map[string]any{
		"question": "why is 192.0.2.0/24 unreachable? any routing changes?",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("tenant B ask: status %d body %s", rec.Code, rec.Body)
	}
	var bAns aiAnswer
	mustJSON(t, rec, &bAns)
	if !bAns.InsufficientEvidence || len(bAns.Evidence) != 0 {
		t.Errorf("tenant B must not see tenant A's incident; got %+v", bAns)
	}

	// A copied tenant-A incident ID is also a dead end in tenant B. The
	// incident-only subject does not broaden into unrelated metrics/events.
	rec = apiReq(t, h, http.MethodPost, "/v1/ai/ask", tn.ID, map[string]any{
		"question": "explain this copied incident",
		"subject":  map[string]string{"incident_id": incA.ID},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("tenant B copied-ID ask: status %d body %s", rec.Code, rec.Body)
	}
	var copiedIDAnswer aiAnswer
	mustJSON(t, rec, &copiedIDAnswer)
	if !copiedIDAnswer.InsufficientEvidence || len(copiedIDAnswer.Evidence) != 0 {
		t.Errorf("cross-tenant incident subject must return no evidence, got %+v", copiedIDAnswer)
	}
}

func TestAIAskKeepsTopologyContextSeparateAcrossTenants(t *testing.T) {
	db := changeDB(t)
	tenants := [2]string{freshTenant(t, db, "ai-topology-a"), freshTenant(t, db, "ai-topology-b")}
	markers := [2]string{"owned-topology-alpha", "owned-topology-bravo"}
	const address = "192.0.2.45"
	const diagnosis = "confirms a carrier failure"
	topo := topology.NewIndexedStore()
	for i, tenant := range tenants {
		topo.ObserveDevice(tenant, topology.DeviceInput{Address: address, Name: markers[i], InterfaceIPs: []string{address}}, time.Now())
	}
	evidenceID := regexp.MustCompile(`E[0-9a-f]+-[1-9][0-9]*\b`)
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prompt, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		id := evidenceID.Find(prompt)
		first, second := strings.Contains(string(prompt), markers[0]), strings.Contains(string(prompt), markers[1])
		if err != nil || r.URL.Path != "/api/chat" || len(id) == 0 || first == second {
			t.Error("expected one tenant's topology evidence in the model prompt")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		name := markers[1]
		if first {
			name = markers[0]
		}
		claim := name + " " + diagnosis
		payload, err := json.Marshal(map[string]any{
			"root_cause": claim, "root_cause_citations": []string{string(id)}, "confidence": "high",
			"findings": []map[string]any{{"statement": claim, "citations": []string{string(id)}}},
		})
		if err != nil {
			t.Error(err)
			return
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"message": map[string]string{"content": string(payload)}}); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(model.Close)
	cfg := &config.Config{AuthMode: "dev", AIMaxEvidence: 50, AIModelProvider: "ollama", AIModelEndpoint: model.URL,
		AIModelName: "topology-fixture", AIModelTimeout: 5 * time.Second}
	srv := New(cfg, logging.New(io.Discard, "error", "json"), db, db.Pool(), nil, nil).WithTopology(topo)
	h := srv.Handler()
	for i, tenant := range tenants {
		rec := apiReq(t, h, http.MethodPost, "/v1/ai/ask", tenant, map[string]any{
			"question": "Why is the service at " + address + " failing?",
		})
		var answer ai.Answer
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &answer) != nil || answer.Tenant != tenant ||
			answer.Reasoning.Execution != ai.ReasoningLocalAdapter || !answer.InsufficientEvidence || answer.RootCauseGrounded ||
			len(answer.RootCauseCitations) != 0 || len(answer.Findings) == 0 || !strings.HasPrefix(answer.Findings[0].Statement, "Topology context:") {
			t.Fatalf("tenant %d did not receive an insufficient-evidence answer with its own topology", i)
		}
		body := rec.Body.String()
		if !strings.Contains(body, markers[i]) || strings.Contains(body, markers[1-i]) || strings.Contains(body, diagnosis) {
			t.Fatalf("tenant %d answer published a foreign observation or an unsupported diagnosis", i)
		}
	}
}

// TestAIFeedbackRejectsForeignAnswerID proves RTA-04: with answer persistence
// enabled, feedback referencing an answer this tenant was never issued is
// rejected 404, while feedback for a real persisted answer still succeeds.
// Before the fix a made-up answer_id was accepted (204).
func TestAIFeedbackRejectsForeignAnswerID(t *testing.T) {
	_, db := setupAPI(t)
	cfg := &config.Config{AuthMode: "dev", AIPersistAnswers: true, AIAnswerRetention: 24 * time.Hour, AIRedactPII: true}
	srv := New(cfg, logging.New(io.Discard, "error", "json"), db, db.Pool(), nil, nil).
		WithTenantStatus(NewTenantStatusCache(db.Pool(), 0))
	h := srv.Handler()
	ctx := context.Background()

	tn, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("aifb-%d", time.Now().UnixNano()), "AI Feedback")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	tenant := tn.ID

	answerID := fmt.Sprintf("ans_%d_1", time.Now().UnixNano())
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		return (store.AIAnswers{}).Save(ctx, sc, store.AIAnswerInput{
			AnswerID: answerID, Question: "why?", RootCause: "because", Confidence: "high",
			Model: "builtin", ConfigHash: "h", Payload: []byte(`{}`),
		})
	}); err != nil {
		t.Fatalf("seed answer: %v", err)
	}

	if rec := apiReq(t, h, http.MethodPost, "/v1/ai/feedback", tenant, map[string]any{
		"answer_id": answerID, "rating": "up",
	}); rec.Code != http.StatusNoContent {
		t.Fatalf("feedback for a real persisted answer: status %d body %s", rec.Code, rec.Body)
	}

	if rec := apiReq(t, h, http.MethodPost, "/v1/ai/feedback", tenant, map[string]any{
		"answer_id": "ans_does_not_exist", "rating": "down",
	}); rec.Code != http.StatusNotFound {
		t.Fatalf("feedback for a foreign answer_id: status %d, want 404 (RTA-04); body %s", rec.Code, rec.Body)
	}

	// The question is kept the way the answer is: redacted while answers are
	// kept, not at all when they are not. Feedback ages out with the answers.
	kept := func() (questions []string) {
		t.Helper()
		if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
			rows, err := sc.Q.Query(ctx, `SELECT question FROM ai_feedback ORDER BY created_at`)
			if err != nil {
				return err
			}
			questions, err = pgx.CollectRows(rows, pgx.RowTo[string])
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return questions
	}
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		_, err := sc.Q.Exec(ctx, `INSERT INTO ai_feedback (tenant_id, answer_id, question, rating, created_at) VALUES ($1, $2, 'two days old', 'up', now() - interval '2 days')`, tenant, answerID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	ask := map[string]any{"answer_id": answerID, "rating": "up", "question": "why did ada@acme.example lose the VPN?"}
	if rec := apiReq(t, h, http.MethodPost, "/v1/ai/feedback", tenant, ask); rec.Code != http.StatusNoContent {
		t.Fatalf("feedback with a question = %d %s", rec.Code, rec.Body)
	}
	got := kept()
	if len(got) != 2 || strings.Contains(got[1], "ada@acme.example") || !strings.Contains(got[1], "lose the VPN") {
		t.Fatalf("kept %q; want the old row gone and the question without the address", got)
	}
	cfg.AIPersistAnswers = false
	if rec := apiReq(t, h, http.MethodPost, "/v1/ai/feedback", tenant, ask); rec.Code != http.StatusNoContent {
		t.Fatalf("feedback while answers are not kept = %d %s", rec.Code, rec.Body)
	}
	if got = kept(); len(got) != 3 || got[2] != "" {
		t.Fatalf("kept %q; want no question while answers are not kept", got)
	}
}

// CQA-080: latest means one incident in this tenant, including its signals,
// never a global newest incident or an unrelated same-tenant event.
func TestAIAskLatestIncidentTenantScope(t *testing.T) {
	h, db := setupAPI(t)
	ctx := context.Background()
	c := BuildCorrelator(db.Pool(), time.Minute, quietLog())
	now := time.Now().UTC()
	tenants := []string{freshTenant(t, db, "latest-a"), freshTenant(t, db, "latest-b"), freshTenant(t, db, "latest-empty")}
	for i, tenant := range tenants[:2] {
		for j, suffix := range []string{"older", "latest"} {
			_, err := c.Ingest(ctx, incident.Signal{TenantID: tenant, Plane: "network", Kind: "test.failure", Severity: incident.SeverityCritical, Title: fmt.Sprintf("tenant-%d-%s", i, suffix), Target: fmt.Sprintf("tenant-%d-%s.example.test", i, suffix), OccurredAt: now.Add(time.Duration(i*10+j-30) * time.Minute)})
			if err != nil {
				t.Fatal(err)
			}
		}
		seedChange(t, db, tenant, change.Event{Source: "qa", Kind: change.Kind("config"), Title: "unrelated-newer-change", Target: "unrelated.example.test", OccurredAt: now})
	}
	for i, tenant := range tenants {
		rec := apiReq(t, h, http.MethodPost, "/v1/ai/ask", tenant, map[string]any{"question": "What caused the latest incident?"})
		if rec.Code != http.StatusOK {
			t.Fatalf("status%d: %s", rec.Code, rec.Body)
		}
		var ans aiAnswer
		mustJSON(t, rec, &ans)
		if i == 2 {
			if len(ans.Evidence) != 0 || !ans.InsufficientEvidence {
				t.Fatalf("empty tenant received evidence: %+v", ans)
			}
			continue
		}
		if len(ans.Evidence) != 2 {
			t.Fatalf("want incident and its signal: %+v", ans)
		}
		for _, e := range ans.Evidence {
			if e.Title != fmt.Sprintf("tenant-%d-latest", i) {
				t.Fatalf("unrelated or foreign evidence: %+v", e)
			}
		}
	}
}
