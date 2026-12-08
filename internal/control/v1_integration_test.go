// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/agent"
	"github.com/ctlplne/probectl/internal/browser"
	"github.com/ctlplne/probectl/internal/browsercanary"
	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/canary"
	"github.com/ctlplne/probectl/internal/crypto"
	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
	"github.com/ctlplne/probectl/internal/lifecycle"
	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/pipeline"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/topology"
)

func setupAPI(t *testing.T) (http.Handler, *store.DB) {
	return setupAPIWithLatest(t, nil)
}

func TestFleetHealthTenantIsolation(t *testing.T) {
	h, db := setupAPI(t)
	ctx := context.Background()
	tenantA, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("fleet-a-%d", time.Now().UnixNano()), "Fleet A")
	if err != nil {
		t.Fatalf("create tenant A: %v", err)
	}
	tenantB, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("fleet-b-%d", time.Now().UnixNano()), "Fleet B")
	if err != nil {
		t.Fatalf("create tenant B: %v", err)
	}

	seed := func(tenantID, agentID, secret string) {
		t.Helper()
		err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
			if _, err := (store.Agents{}).Register(ctx, sc, agentID, secret, secret+".example", "v1.3.0", "spiffe://probectl/tenant/"+tenantID+"/agent/"+agentID, []string{"flow"}); err != nil {
				return err
			}
			plan := &agent.RolloutPlan{
				Target:     agent.VerifiedArtifact{Version: "v1.4.0", Digest: "sha256:" + secret, Method: "cosign verify", VerifiedBy: "operator"},
				Waves:      []agent.Wave{{Cohort: lifecycle.CohortCanary, AgentIDs: []string{agentID}, Status: agent.WaveHalted}},
				Halted:     true,
				HaltReason: secret + "-failure",
			}
			raw, err := encodeRolloutPlan(plan)
			if err != nil {
				return err
			}
			_, err = (store.Rollouts{}).Create(ctx, sc, "rollout-"+secret, raw)
			return err
		})
		if err != nil {
			t.Fatalf("seed %s: %v", secret, err)
		}
	}
	seed(tenantA.ID, uuid(t), "tenant-a-only")
	seed(tenantB.ID, uuid(t), "tenant-b-only")

	for _, tc := range []struct {
		tenant string
		want   string
		deny   string
	}{{tenantA.ID, "tenant-a-only", "tenant-b-only"}, {tenantB.ID, "tenant-b-only", "tenant-a-only"}} {
		rec := apiReq(t, h, http.MethodGet, "/v1/agents", tc.tenant, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET fleet for %s = %d: %s", tc.tenant, rec.Code, rec.Body)
		}
		body := rec.Body.String()
		if !strings.Contains(body, tc.want) || strings.Contains(body, tc.deny) {
			t.Fatalf("tenant fleet boundary failed: want %q and no %q in %s", tc.want, tc.deny, body)
		}
	}
}

func TestCoverageAPITenantIsolation(t *testing.T) {
	latest := NewLatestResults(20)
	srv, db := setupAPIServerWithLatest(t, latest)
	srv.WithCoverageEvidence()
	ctx := context.Background()

	type fixture struct {
		tenantID string
		agentID  string
		testID   string
		target   string
		region   string
		site     string
	}
	seed := func(prefix string, observedAt time.Time) fixture {
		t.Helper()
		tenant, err := store.NewTenants(db.Pool()).Create(
			ctx, fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano()), prefix,
		)
		if err != nil {
			t.Fatal(err)
		}
		f := fixture{
			tenantID: tenant.ID, agentID: uuid(t), target: prefix + ".example:443",
			region: prefix + "-region", site: prefix + "-site",
		}
		if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant.ID)), db.Pool(),
			func(ctx context.Context, scope tenancy.Scope) error {
				created, err := (store.Tests{}).Create(ctx, scope, store.TestInput{
					Name: prefix + "-test", Type: "tcp", Target: f.target,
					IntervalSeconds: 60, TimeoutSeconds: 5, Enabled: true,
				})
				if err != nil {
					return err
				}
				f.testID = created.ID
				_, err = (store.Agents{}).RegisterWithLabels(
					ctx, scope, f.agentID, prefix+"-agent", prefix+"-host", "0.6.0",
					"spiffe://probectl/tenant/"+tenant.ID+"/agent/"+f.agentID,
					[]string{"tcp"}, map[string]string{"region": f.region, "site": f.site},
				)
				return err
			}); err != nil {
			t.Fatal(err)
		}
		for i, at := range []time.Time{
			observedAt.Add(-2 * time.Minute),
			observedAt.Add(-time.Minute),
			observedAt,
		} {
			err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant.ID)), db.Pool(),
				func(ctx context.Context, sc tenancy.Scope) error {
					_, err := (store.CoverageEvidenceRecords{}).Record(ctx, sc, store.CoverageObservation{
						ResultID: fmt.Sprintf("%s-result-%d", prefix, i),
						TestID:   f.testID, AgentID: f.agentID, ProbeFamily: "tcp",
						Target: f.target, IntervalSeconds: "60", ObservedAt: at,
					})
					return err
				})
			if err != nil {
				t.Fatal(err)
			}
		}
		// The synthetic fixture represents a consumer with a completed five-
		// minute observation window. Production records this watermark itself.
		if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant.ID)), db.Pool(),
			func(ctx context.Context, sc tenancy.Scope) error {
				_, err := sc.Q.Exec(ctx, `UPDATE coverage_evidence_state SET started_at=$2
					WHERE tenant_id=$1::uuid`, tenant.ID, observedAt.Add(-10*time.Minute))
				return err
			}); err != nil {
			t.Fatal(err)
		}
		return f
	}

	aTime := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	bTime := time.Now().Add(-2 * time.Minute).UTC().Truncate(time.Second)
	a := seed("coverage-api-a", aTime)
	b := seed("coverage-api-b", bTime)
	topo := topology.NewIndexedStore()
	topo.ObserveServiceEdge(a.tenantID, topology.ServiceEdgeInput{
		Source: "coverage-api-a-service", Destination: "coverage-api-a-database",
		Protocol: "coverage-api-a-protocol",
	}, aTime)
	topo.ObserveServiceEdge(b.tenantID, topology.ServiceEdgeInput{
		Source: "coverage-api-b-secret-service", Destination: "coverage-api-b-secret-database",
		Protocol: "coverage-api-b-secret-protocol",
	}, bTime)
	srv.WithTopology(topo)
	h := srv.Handler()

	rec := apiReq(t, h, http.MethodGet, "/v1/coverage/vantages", a.tenantID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("coverage = %d: %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	for _, want := range []string{a.target, a.region, a.site, aTime.Format(time.RFC3339)} {
		if !strings.Contains(body, want) {
			t.Fatalf("coverage response missing tenant A evidence %q: %s", want, body)
		}
	}
	if !strings.Contains(body, `"state":"on_cadence"`) ||
		!strings.Contains(body, `"current_assignment_verified":false`) {
		t.Fatalf("tenant A cadence receipt is not explicit: %s", body)
	}
	for _, denied := range []string{b.target, b.region, b.site, bTime.Format(time.RFC3339)} {
		if strings.Contains(body, denied) {
			t.Fatalf("coverage response leaked tenant B evidence %q: %s", denied, body)
		}
	}
	// A fresh server with an empty process-local result view reads the same
	// durable evidence. Its tenant B request must still exclude tenant A.
	replica, _ := setupAPIServerWithLatest(t, NewLatestResults(20))
	replica.WithCoverageEvidence()
	for _, tc := range []struct{ tenant, want, deny string }{
		{a.tenantID, a.target, b.target}, {b.tenantID, b.target, a.target},
	} {
		response := apiReq(t, replica.Handler(), http.MethodGet, "/v1/coverage/vantages", tc.tenant, nil)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), tc.want) ||
			strings.Contains(response.Body.String(), tc.deny) {
			t.Fatalf("replica coverage for %s = %d: %s", tc.tenant, response.Code, response.Body)
		}
	}
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(a.tenantID)), db.Pool(),
		func(ctx context.Context, sc tenancy.Scope) error {
			var foreign int
			if err := sc.Q.QueryRow(ctx, `SELECT count(*) FROM public.coverage_evidence_latest
				WHERE tenant_id=$1::uuid`, b.tenantID).Scan(&foreign); err != nil {
				return err
			}
			if foreign != 0 {
				return fmt.Errorf("tenant A read %d tenant B coverage evidence rows", foreign)
			}
			return nil
		}); err != nil {
		t.Fatal(err)
	}
	// The app role cannot write tenant B's table through tenant A's scope,
	// even if a future handler or bus message supplies B's identifiers.
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(a.tenantID)), db.Pool(),
		func(ctx context.Context, sc tenancy.Scope) error {
			_, err := sc.Q.Exec(ctx, `INSERT INTO public.coverage_evidence_latest
				(tenant_id,test_id,agent_id,probe_family,target,observed_at,result_id,interval_seconds)
				VALUES ($1::uuid,$2::uuid,$3::uuid,'tcp',$4,now(),'forged','60')`,
				b.tenantID, b.testID, b.agentID, b.target)
			return err
		})
	if err == nil || (!strings.Contains(err.Error(), "row-level security") && !strings.Contains(err.Error(), "tenant write fence")) {
		t.Fatalf("foreign coverage evidence insert escaped RLS/write fence: %v", err)
	}

	debt := apiReq(t, h, http.MethodGet, "/v1/coverage/debt", a.tenantID, nil)
	if debt.Code != http.StatusOK {
		t.Fatalf("coverage debt = %d: %s", debt.Code, debt.Body)
	}
	debtBody := debt.Body.String()
	for _, want := range []string{
		a.region, a.site, aTime.Format(time.RFC3339),
		"coverage-api-a-service", "coverage-api-a-database",
	} {
		if !strings.Contains(debtBody, want) {
			t.Fatalf("coverage debt missing tenant A evidence %q: %s", want, debtBody)
		}
	}
	for _, denied := range []string{
		b.region, b.site, bTime.Format(time.RFC3339),
		"coverage-api-b-secret-service", "coverage-api-b-secret-database",
		"coverage-api-b-secret-protocol",
	} {
		if strings.Contains(debtBody, denied) {
			t.Fatalf("coverage debt leaked tenant B evidence %q: %s", denied, debtBody)
		}
	}
	// Exercise the actual authenticated result consumer, including a forged
	// shared-lane key and an accepted record visible to another replica.
	consumer := NewCoverageEvidenceConsumer(nil, db.Pool(), pipeline.NewRegistryBinding(db.Pool()), nil)
	encoded, err := proto.Marshal(&resultv1.Result{
		TenantId: a.tenantID, AgentId: a.agentID, ResultId: "coverage-bus-accepted",
		CanaryType: "tcp", ServerAddress: a.target,
		StartTimeUnixNano: time.Now().Add(-10 * time.Second).UnixNano(),
		Attributes:        map[string]string{otel.AttrTestID: a.testID, otel.AttrTestInterval: "60"},
	})
	if err != nil {
		t.Fatal(err)
	}
	msg := bus.Message{Topic: bus.NetworkResultsTopic, Key: bus.TenantKey(b.tenantID, "forged"), Value: encoded}
	if err := consumer.handleLane(ctx, msg, ""); err != nil {
		t.Fatalf("forged result delivery: %v", err)
	}
	msg.Key = bus.TenantKey(a.tenantID, "accepted")
	if err := consumer.handleLane(ctx, msg, ""); err != nil {
		t.Fatalf("authenticated result delivery: %v", err)
	}
	replicated := apiReq(t, replica.Handler(), http.MethodGet, "/v1/coverage/vantages", a.tenantID, nil)
	var replicaBody struct {
		Items []struct {
			LastEvidenceAt time.Time `json:"last_evidence_at"`
		} `json:"items"`
	}
	if replicated.Code != http.StatusOK || json.Unmarshal(replicated.Body.Bytes(), &replicaBody) != nil ||
		len(replicaBody.Items) != 1 || !replicaBody.Items[0].LastEvidenceAt.After(aTime) ||
		strings.Contains(replicated.Body.String(), b.target) {
		t.Fatalf("replica did not read accepted tenant A result: %d %s", replicated.Code, replicated.Body)
	}
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(a.tenantID)), db.Pool(),
		func(ctx context.Context, sc tenancy.Scope) error {
			snapshot, err := (store.CoverageEvidenceRecords{}).Snapshot(ctx, sc)
			if err != nil {
				return err
			}
			if len(snapshot.Latest) != 1 || snapshot.Latest[0].ResultID != "coverage-bus-accepted" {
				return fmt.Errorf("accepted bus result missing from tenant RLS projection: %+v", snapshot.Latest)
			}
			return nil
		}); err != nil {
		t.Fatal(err)
	}
	// Database read failures must never become an empty/uncovered 200.
	srv.coverageEvidence = unavailableCoverageEvidence{}
	for _, path := range []string{"/v1/coverage/vantages", "/v1/coverage/debt"} {
		failed := apiReq(t, srv.Handler(), http.MethodGet, path, a.tenantID, nil)
		if failed.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s during coverage-store outage = %d: %s", path, failed.Code, failed.Body)
		}
	}
}

type unavailableCoverageEvidence struct{}

func (unavailableCoverageEvidence) Snapshot(context.Context, tenancy.Scope) (store.CoverageEvidenceSnapshot, error) {
	return store.CoverageEvidenceSnapshot{}, errors.New("simulated coverage database outage")
}

func setupAPIWithLatest(t *testing.T, latest *LatestResults) (http.Handler, *store.DB) {
	srv, db := setupAPIServerWithLatest(t, latest)
	return srv.Handler(), db
}

func apiReq(t *testing.T, h http.Handler, method, path, tenant string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, r)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if tenant != "" {
		req.Header.Set("X-Probectl-Tenant", tenant)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func uuid(t *testing.T) string {
	t.Helper()
	b, err := crypto.Random(16)
	if err != nil {
		t.Fatal(err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func TestTestsCRUDAPI(t *testing.T) {
	h, _ := setupAPI(t)
	name := fmt.Sprintf("api-%d", time.Now().UnixNano())

	// Create → 201 + Location + body.
	rec := apiReq(t, h, http.MethodPost, "/v1/tests", "",
		map[string]any{"name": name, "type": "icmp", "target": "1.1.1.1", "interval_seconds": 30})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", rec.Code, rec.Body)
	}
	if loc := rec.Header().Get("Location"); !strings.HasPrefix(loc, "/v1/tests/") {
		t.Errorf("Location = %q", loc)
	}
	var created store.Test
	mustJSON(t, rec, &created)
	if created.ID == "" || created.Name != name || created.IntervalSeconds != 30 || !created.Enabled {
		t.Fatalf("created = %+v", created)
	}

	// List contains it.
	rec = apiReq(t, h, http.MethodGet, "/v1/tests", "", nil)
	var listed struct{ Items []store.Test }
	mustJSON(t, rec, &listed)
	if !containsID(listed.Items, created.ID) {
		t.Error("created test not present in list")
	}

	// Get → 200.
	if rec = apiReq(t, h, http.MethodGet, "/v1/tests/"+created.ID, "", nil); rec.Code != http.StatusOK {
		t.Errorf("get = %d", rec.Code)
	}

	// Update → 200 with changed fields.
	rec = apiReq(t, h, http.MethodPut, "/v1/tests/"+created.ID, "",
		map[string]any{"name": name, "type": "tcp", "target": "host:443", "interval_seconds": 120, "enabled": false})
	if rec.Code != http.StatusOK {
		t.Fatalf("update = %d: %s", rec.Code, rec.Body)
	}
	var updated store.Test
	mustJSON(t, rec, &updated)
	if updated.Type != "tcp" || updated.IntervalSeconds != 120 || updated.Enabled {
		t.Errorf("updated = %+v", updated)
	}

	// Duplicate name → 409.
	if rec = apiReq(t, h, http.MethodPost, "/v1/tests", "",
		map[string]any{"name": name, "type": "icmp", "target": "1.1.1.1"}); rec.Code != http.StatusConflict {
		t.Errorf("duplicate name = %d, want 409", rec.Code)
	}

	// Validation → 422.
	for _, bad := range []map[string]any{
		{"type": "icmp", "target": "x"},                                             // no name
		{"name": "n1", "type": "bogus", "target": "x"},                              // bad type
		{"name": "n2", "type": "icmp"},                                              // missing target
		{"name": "n3", "type": "icmp", "target": "x", "interval_seconds": 99999999}, // interval out of range
	} {
		if rec = apiReq(t, h, http.MethodPost, "/v1/tests", "", bad); rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("invalid %v = %d, want 422", bad, rec.Code)
		}
	}

	// Malformed JSON → 400.
	req := httptest.NewRequest(http.MethodPost, "/v1/tests", strings.NewReader("{"))
	req.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusBadRequest {
		t.Errorf("malformed body = %d, want 400", rec2.Code)
	}

	// Bad tenant header → 400.
	if rec = apiReq(t, h, http.MethodGet, "/v1/tests", "not-a-uuid", nil); rec.Code != http.StatusBadRequest {
		t.Errorf("bad tenant header = %d, want 400", rec.Code)
	}

	// Delete → 204, then 404.
	if rec = apiReq(t, h, http.MethodDelete, "/v1/tests/"+created.ID, "", nil); rec.Code != http.StatusNoContent {
		t.Errorf("delete = %d, want 204", rec.Code)
	}
	if rec = apiReq(t, h, http.MethodGet, "/v1/tests/"+created.ID, "", nil); rec.Code != http.StatusNotFound {
		t.Errorf("get after delete = %d, want 404", rec.Code)
	}
}

func TestBrowserSyntheticCreateRunAndLatestResult(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			_, _ = w.Write([]byte("Welcome"))
			return
		}
		http.NotFound(w, r)
	}))
	defer app.Close()

	script, err := browsercanary.MarshalScript(browser.Script{
		Name:     "login",
		StartURL: app.URL + "/login",
		Steps: []browser.Step{
			{Name: "open", Action: browser.Goto},
			{Name: "welcome", Action: browser.AssertText, Value: "Welcome"},
			{Name: "status", Action: browser.AssertStatus, Status: 200},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	latest := NewLatestResults(0)
	h, _ := setupAPIWithLatest(t, latest)
	name := fmt.Sprintf("browser-%d", time.Now().UnixNano())

	rec := apiReq(t, h, http.MethodPost, "/v1/tests", "", map[string]any{
		"name":             name,
		"type":             browsercanary.Type,
		"target":           app.URL + "/login",
		"interval_seconds": 30,
		"timeout_seconds":  2,
		"params": map[string]string{
			canary.AllowPrivateParam:  "true",
			browsercanary.ScriptParam: script,
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create browser test = %d: %s", rec.Code, rec.Body)
	}
	var created store.Test
	mustJSON(t, rec, &created)
	if created.Type != browsercanary.Type || created.Params[browsercanary.ScriptParam] == "" {
		t.Fatalf("created test lost browser script: %+v", created)
	}

	c, err := browsercanary.New(canary.Config{
		Type:    created.Type,
		Target:  created.Target,
		Timeout: time.Duration(created.TimeoutSeconds) * time.Second,
		Params:  created.Params,
	})
	if err != nil {
		t.Fatalf("build canary from created API test: %v", err)
	}
	res, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("run browser canary: %v", err)
	}
	if !res.Success {
		t.Fatalf("browser canary result failed: %+v", res)
	}

	err = NewResultViewConsumer(nil, latest, nil).SinkResult(context.Background(), &resultv1.Result{
		TenantId:          tenancy.DefaultTenantID.String(),
		AgentId:           "agent-browser",
		CanaryType:        res.Type,
		ServerAddress:     res.Target,
		Success:           res.Success,
		ErrorMessage:      res.Error,
		StartTimeUnixNano: res.StartedAt.UnixNano(),
		DurationNano:      int64(res.Duration),
		Metrics:           res.Metrics,
		Attributes:        res.Attributes,
	})
	if err != nil {
		t.Fatalf("sink latest result: %v", err)
	}

	rec = apiReq(t, h, http.MethodGet, "/v1/results/latest", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("latest results = %d: %s", rec.Code, rec.Body)
	}
	var listed struct {
		Items []ResultView `json:"items"`
	}
	mustJSON(t, rec, &listed)
	for _, item := range listed.Items {
		if item.Type != browsercanary.Type || item.Target != created.Target {
			continue
		}
		if _, ok := item.Metrics["transaction.step.0.duration_ms"]; !ok ||
			item.Attributes["browser.step.1.action"] != string(browser.AssertText) ||
			item.Attributes["browser.step.1.success"] != "true" {
			t.Fatalf("latest browser result missing step details: %+v", item)
		}
		return
	}
	t.Fatalf("latest browser result not found: %+v", listed.Items)
}

// TestTestsAPITenantIsolation proves the /v1 API never crosses tenants: a test
// created in tenant B is invisible to the default tenant (RLS, end to end).
func TestTestsAPITenantIsolation(t *testing.T) {
	h, db := setupAPI(t)
	tn, err := store.NewTenants(db.Pool()).Create(context.Background(),
		fmt.Sprintf("apiiso-%d", time.Now().UnixNano()), "API Isolation")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	name := fmt.Sprintf("iso-%d", time.Now().UnixNano())

	rec := apiReq(t, h, http.MethodPost, "/v1/tests", tn.ID,
		map[string]any{"name": name, "type": "icmp", "target": "1.1.1.1"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create in tenant B = %d: %s", rec.Code, rec.Body)
	}
	var created store.Test
	mustJSON(t, rec, &created)

	// Default tenant must not see it in the list...
	rec = apiReq(t, h, http.MethodGet, "/v1/tests", "", nil)
	var listed struct{ Items []store.Test }
	mustJSON(t, rec, &listed)
	if containsID(listed.Items, created.ID) {
		t.Fatal("default tenant can see tenant B's test — isolation breach")
	}
	// ...nor fetch it by id (404, not 403 — it does not exist for this tenant).
	if rec = apiReq(t, h, http.MethodGet, "/v1/tests/"+created.ID, "", nil); rec.Code != http.StatusNotFound {
		t.Errorf("cross-tenant get = %d, want 404", rec.Code)
	}
	// Tenant B can.
	if rec = apiReq(t, h, http.MethodGet, "/v1/tests/"+created.ID, tn.ID, nil); rec.Code != http.StatusOK {
		t.Errorf("tenant B get = %d, want 200", rec.Code)
	}
}

func TestAgentsAPI(t *testing.T) {
	h, db := setupAPI(t)
	agentID := uuid(t)
	err := tenancy.InTenant(tenancy.WithTenant(context.Background(), tenancy.DefaultTenantID), db.Pool(),
		func(ctx context.Context, s tenancy.Scope) error {
			_, e := store.Agents{}.Register(ctx, s, agentID, "api-agent", "host-x", "0.1.0",
				"spiffe://probectl/tenant/x/agent/"+agentID, []string{"icmp"})
			return e
		})
	if err != nil {
		t.Fatalf("seed agent: %v", err)
	}

	if rec := apiReq(t, h, http.MethodGet, "/v1/agents", "", nil); rec.Code != http.StatusOK {
		t.Errorf("list agents = %d", rec.Code)
	}
	if rec := apiReq(t, h, http.MethodGet, "/v1/agents/"+agentID, "", nil); rec.Code != http.StatusOK {
		t.Errorf("get agent = %d", rec.Code)
	}

	rec := apiReq(t, h, http.MethodPatch, "/v1/agents/"+agentID, "", map[string]any{"name": "renamed"})
	if rec.Code != http.StatusOK {
		t.Fatalf("patch agent = %d: %s", rec.Code, rec.Body)
	}
	var a store.Agent
	mustJSON(t, rec, &a)
	if a.Name != "renamed" {
		t.Errorf("rename failed: %+v", a)
	}

	if rec := apiReq(t, h, http.MethodDelete, "/v1/agents/"+agentID, "", nil); rec.Code != http.StatusNoContent {
		t.Errorf("delete agent = %d, want 204", rec.Code)
	}
	if rec := apiReq(t, h, http.MethodGet, "/v1/agents/"+agentID, "", nil); rec.Code != http.StatusNotFound {
		t.Errorf("get after delete = %d, want 404", rec.Code)
	}
}

func mustJSON(t *testing.T, rec *httptest.ResponseRecorder, dst any) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), dst); err != nil {
		t.Fatalf("decode body: %v (%s)", err, rec.Body)
	}
}

func containsID(tests []store.Test, id string) bool {
	for _, x := range tests {
		if x.ID == id {
			return true
		}
	}
	return false
}
