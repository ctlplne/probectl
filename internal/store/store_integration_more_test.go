// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/change"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/notify"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// U-057: integration coverage for the store paths the original suite skipped —
// agents, incidents, change events, alert rules, synthetic tests, AI feedback/
// answers, MCP + SCIM tokens, SIEM cursor, and incident-integration links —
// all against the real schema (RLS included), via the same setup/skip harness.

func TestAgentsRegistry(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	tn, err := NewTenants(pool).Create(ctx, fmt.Sprintf("ag-%d", time.Now().UnixNano()), "Agents")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}

	// agents.id is a uuid column; mint a unique v4 UUID per run (global PK).
	agentID := fmt.Sprintf("a8000000-0000-4000-8000-%012x", time.Now().UnixNano()&0xffffffffffff)
	inTenant(ctx, t, pool, tn.ID, func(ctx context.Context, s tenancy.Scope) error {
		spiffe := "spiffe://probectl/tenant/" + tn.ID + "/agent/" + agentID
		a, err := (Agents{}).Register(ctx, s, agentID, "edge-1", "host-1", "1.0.0", spiffe, []string{"icmp", "tcp"})
		if err != nil {
			t.Fatalf("register: %v", err)
		}
		if a.ID != agentID {
			t.Fatalf("registered id = %q", a.ID)
		}
		// Re-register = idempotent upsert (new version sticks).
		if _, err := (Agents{}).Register(ctx, s, agentID, "edge-1", "host-1", "1.1.0", spiffe, []string{"icmp"}); err != nil {
			t.Fatalf("re-register: %v", err)
		}
		if hb, err := (Agents{}).Heartbeat(ctx, s, agentID); err != nil || hb == nil {
			t.Fatalf("heartbeat: %v", err)
		}
		if got, err := (Agents{}).Get(ctx, s, agentID); err != nil || got.AgentVersion != "1.1.0" {
			t.Fatalf("get after upsert: %v / %+v", err, got)
		}
		if ren, err := (Agents{}).Rename(ctx, s, agentID, "edge-renamed"); err != nil || ren.Name != "edge-renamed" {
			t.Fatalf("rename: %v / %+v", err, ren)
		}
		if list, err := (Agents{}).list(ctx, s); err != nil || len(list) != 1 {
			t.Fatalf("list: %v / %d", err, len(list))
		}
		if err := (Agents{}).Delete(ctx, s, agentID); err != nil {
			t.Fatalf("delete: %v", err)
		}
		if list, err := (Agents{}).list(ctx, s); err != nil || len(list) != 0 {
			t.Fatalf("list after delete: %v / %d", err, len(list))
		}
		return nil
	})
}

func TestAlertMaintenanceTenantIsolation(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenantA, err := NewTenants(pool).Create(ctx, "maint-a-"+suffix, "Maintenance A")
	if err != nil {
		t.Fatal(err)
	}
	tenantB, err := NewTenants(pool).Create(ctx, "maint-b-"+suffix, "Maintenance B")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Add(time.Hour)

	for _, tc := range []struct {
		tenant string
		name   string
	}{
		{tenant: tenantA.ID, name: "tenant A patch"},
		{tenant: tenantB.ID, name: "tenant B patch"},
	} {
		inTenant(ctx, t, pool, tc.tenant, func(ctx context.Context, s tenancy.Scope) error {
			window := alert.MaintenanceWindow{
				ID: "shared-id", TenantID: "untrusted-other-tenant", Name: tc.name,
				Reason: "planned", StartsAt: start, EndsAt: start.Add(time.Hour),
				CreatedBy: "operator@example.test", AuditRef: "audit:" + tc.name,
				CreatedAt: start.Add(-time.Hour), UpdatedAt: start.Add(-time.Hour),
			}
			return (AlertMaintenance{}).Upsert(ctx, s, window)
		})
	}

	for _, tc := range []struct {
		tenant string
		want   string
		deny   string
	}{
		{tenant: tenantA.ID, want: "tenant A patch", deny: "tenant B patch"},
		{tenant: tenantB.ID, want: "tenant B patch", deny: "tenant A patch"},
	} {
		inTenant(ctx, t, pool, tc.tenant, func(ctx context.Context, s tenancy.Scope) error {
			windows, err := (AlertMaintenance{}).List(ctx, s)
			if err != nil {
				return err
			}
			if len(windows) != 1 || windows[0].Name != tc.want || windows[0].Name == tc.deny ||
				windows[0].TenantID != tc.tenant {
				t.Fatalf("tenant %s windows = %+v", tc.tenant, windows)
			}
			return nil
		})
	}
}

func TestAlertEvaluationReceiptsAreTenantIsolatedAndStorageBounded(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenantA, err := NewTenants(pool).Create(ctx, "alert-eval-a-"+suffix, "Alert eval A")
	if err != nil {
		t.Fatal(err)
	}
	tenantB, err := NewTenants(pool).Create(ctx, "alert-eval-b-"+suffix, "Alert eval B")
	if err != nil {
		t.Fatal(err)
	}
	type seeded struct {
		tenant string
		ruleID string
		target string
	}
	seeds := []seeded{
		{tenant: tenantA.ID, target: "tenant-a-target"},
		{tenant: tenantB.ID, target: "tenant-b-target"},
	}
	base := time.Now().UTC().Add(-time.Hour)
	for i := range seeds {
		inTenant(ctx, t, pool, seeds[i].tenant, func(ctx context.Context, s tenancy.Scope) error {
			rule, err := (AlertRules{}).Create(ctx, s, alert.Rule{
				Name: "bounded-receipts", Enabled: true, Metric: "rtt",
				Type: alert.Threshold, Comparison: alert.GT, Threshold: 100,
				Severity: alert.SeverityWarning,
			})
			if err != nil {
				return err
			}
			seeds[i].ruleID = rule.ID
			for n := 0; n < MaxAlertEvaluationReceiptsPerSeries+2; n++ {
				value := float64(n)
				if err := (AlertEvaluations{}).Append(ctx, s, alert.EvaluationReceipt{
					ContractVersion: alert.EvaluationReceiptVersion,
					Fingerprint:     "same-fingerprint", RuleID: rule.ID,
					RuleRevision: "rev-1", State: alert.EvaluationSteady,
					ObservedAt:    base.Add(time.Duration(n) * time.Minute),
					ObservedValue: &value,
					Expectation: alert.EvaluationExpectation{
						Kind: alert.Threshold, Comparison: alert.GT, Threshold: floatRefForStoreTest(100),
					},
					RequiredBreaches: 1, Reason: seeds[i].target,
					Labels: map[string]string{"target": seeds[i].target},
				}); err != nil {
					return err
				}
			}
			return nil
		})
	}
	for _, seed := range seeds {
		inTenant(ctx, t, pool, seed.tenant, func(ctx context.Context, s tenancy.Scope) error {
			items, truncated, err := (AlertEvaluations{}).List(
				ctx, s, seed.ruleID, "same-fingerprint", MaxAlertEvaluationReceiptRead,
			)
			if err != nil {
				return err
			}
			if truncated || len(items) != MaxAlertEvaluationReceiptsPerSeries ||
				items[0].Reason != seed.target ||
				items[len(items)-1].Labels["target"] != seed.target {
				t.Fatalf("tenant %s receipts = %d truncated=%v first=%+v last=%+v",
					seed.tenant, len(items), truncated, items[0], items[len(items)-1])
			}
			for _, item := range items {
				if item.Reason != seed.target || item.Labels["target"] != seed.target {
					t.Fatalf("tenant %s cross-tenant receipt = %+v", seed.tenant, item)
				}
			}
			return nil
		})
	}
}

// The history of an alert about a new test began 72 minutes before that test: the rule had measured nothing then
// (DPR-1367). What the rule did not find is part of a series from its own first receipt on.
func TestTheHistoryOfASeriesBeginsWithTheSeries(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	tenant, err := NewTenants(pool).Create(ctx, fmt.Sprintf("history-%d", time.Now().UnixNano()), "History")
	if err != nil {
		t.Fatal(err)
	}
	inTenant(ctx, t, pool, tenant.ID, func(ctx context.Context, s tenancy.Scope) error {
		rule, err := (AlertRules{}).Create(ctx, s, alert.Rule{Name: "history", Enabled: true, Metric: "rtt", Type: alert.Threshold,
			Comparison: alert.GT, Threshold: 100, Severity: alert.SeverityWarning})
		if err != nil {
			return err
		}
		began := time.Now().UTC().Add(-time.Hour)
		for minute, state := range map[int]alert.EvaluationState{-72: alert.EvaluationNoData, 0: alert.EvaluationNormal, 5: alert.EvaluationNoData, 6: alert.EvaluationFiring} {
			fingerprint := "eval:mine"
			if state == alert.EvaluationNoData {
				fingerprint = "eval:the-rule"
			}
			if err := (AlertEvaluations{}).Append(ctx, s, alert.EvaluationReceipt{ContractVersion: alert.EvaluationReceiptVersion, Fingerprint: fingerprint,
				RuleID: rule.ID, RuleRevision: "rev-1", State: state, ObservedAt: began.Add(time.Duration(minute) * time.Minute), RequiredBreaches: 1, Reason: "x",
				Expectation: alert.EvaluationExpectation{Kind: alert.Threshold, Comparison: alert.GT, Threshold: floatRefForStoreTest(100)}}); err != nil {
				return err
			}
		}
		for fingerprint, want := range map[string]int{"eval:mine": 3, "eval:nobody": 0, "": 4} {
			items, _, err := (AlertEvaluations{}).List(ctx, s, rule.ID, fingerprint, 0)
			if err != nil {
				return err
			}
			if len(items) != want {
				t.Errorf("history of %q: %d entries, want %d", fingerprint, len(items), want)
			}
		}
		return nil
	})
}

func floatRefForStoreTest(value float64) *float64 { return &value }

func TestAgentsProducerReadinessTenantIsolation(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	sfx := time.Now().UnixNano()
	tenantA, err := NewTenants(pool).Create(ctx, fmt.Sprintf("producer-a-%d", sfx), "Producer A")
	if err != nil {
		t.Fatalf("create tenant A: %v", err)
	}
	tenantB, err := NewTenants(pool).Create(ctx, fmt.Sprintf("producer-b-%d", sfx), "Producer B")
	if err != nil {
		t.Fatalf("create tenant B: %v", err)
	}
	agentID := fmt.Sprintf("a9000000-0000-4000-8000-%012x", sfx&0xffffffffffff)
	inTenant(ctx, t, pool, tenantA.ID, func(ctx context.Context, scope tenancy.Scope) error {
		_, registerErr := (Agents{}).Reserve(ctx, scope, agentID, "flow-a", "host-a", "1.0.0",
			"spiffe://probectl/tenant/"+tenantA.ID+"/agent/"+agentID, []string{"collector", "flow"})
		return registerErr
	})

	assertPlane := func(tenantID, plane string, wantRegistered, wantConnected, wantHealthy bool) {
		t.Helper()
		inTenant(ctx, t, pool, tenantID, func(ctx context.Context, scope tenancy.Scope) error {
			rows, readErr := (Agents{}).ProducerReadiness(ctx, scope, time.Now().Add(-time.Hour))
			if readErr != nil {
				return readErr
			}
			for _, row := range rows {
				if row.ID == plane {
					if row.Registered != wantRegistered || row.Connected != wantConnected || row.Healthy != wantHealthy {
						t.Fatalf("tenant %s plane %s = %+v, want registered=%t connected=%t healthy=%t", tenantID, plane, row, wantRegistered, wantConnected, wantHealthy)
					}
					return nil
				}
			}
			t.Fatalf("plane %s missing from readiness", plane)
			return nil
		})
	}
	// Identity issuance creates only a tenant-bound registry reservation. It
	// must not leak to another tenant or claim an operational connection.
	assertPlane(tenantA.ID, "flow", true, false, false)
	assertPlane(tenantB.ID, "flow", false, false, false)

	inTenant(ctx, t, pool, tenantA.ID, func(ctx context.Context, scope tenancy.Scope) error {
		_, registerErr := (Agents{}).Register(ctx, scope, agentID, "flow-a", "host-a", "1.0.0",
			"spiffe://probectl/tenant/"+tenantA.ID+"/agent/"+agentID, []string{"collector", "flow"})
		return registerErr
	})
	assertPlane(tenantA.ID, "flow", true, true, true)
	assertPlane(tenantB.ID, "flow", false, false, false)
}

func TestIncidentLifecycle(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	tn, err := NewTenants(pool).Create(ctx, fmt.Sprintf("inc-%d", time.Now().UnixNano()), "Incidents")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}

	inTenant(ctx, t, pool, tn.ID, func(ctx context.Context, s tenancy.Scope) error {
		now := time.Now().UTC()
		inc, err := (Incidents{}).Create(ctx, s, incident.Incident{
			TenantID: tn.ID, Status: incident.StatusOpen, Severity: incident.SeverityCritical,
			Title: "checkout degraded", Target: "checkout", StartedAt: now, LastSeenAt: now,
		})
		if err != nil {
			t.Fatalf("create incident: %v", err)
		}
		if _, err := (Incidents{}).AppendSignal(ctx, s, inc.ID, incident.Signal{
			TenantID: tn.ID, Plane: "bgp", Kind: "bgp.withdrawal", Severity: incident.SeverityCritical,
			Title: "route withdrawn", Target: "checkout", OccurredAt: now,
		}); err != nil {
			t.Fatalf("append signal: %v", err)
		}
		full, err := (Incidents{}).Get(ctx, s, inc.ID)
		if err != nil || full == nil {
			t.Fatalf("get: %v", err)
		}
		if len(full.Signals) != 1 || full.Signals[0].Plane != "bgp" {
			t.Fatalf("signals = %+v", full.Signals)
		}
		if open, err := (Incidents{}).OpenIncidents(ctx, s); err != nil || len(open) != 1 {
			t.Fatalf("open incidents: %v / %d", err, len(open))
		}
		if res, err := (Incidents{}).Resolve(ctx, s, inc.ID); err != nil || res.ResolvedAt == nil {
			t.Fatalf("resolve: %v / %+v", err, res)
		}
		if open, err := (Incidents{}).OpenIncidents(ctx, s); err != nil || len(open) != 0 {
			t.Fatalf("open after resolve: %v / %d", err, len(open))
		}
		if all, more, err := (Incidents{}).List(ctx, s, DefaultIncidentListLimit); err != nil || len(all) != 1 || more {
			t.Fatalf("list: %v / %d / truncated=%v", err, len(all), more)
		}
		return nil
	})
}

func TestChangeEventsStore(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	tn, err := NewTenants(pool).Create(ctx, fmt.Sprintf("chg-%d", time.Now().UnixNano()), "Changes")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}

	inTenant(ctx, t, pool, tn.ID, func(ctx context.Context, s tenancy.Scope) error {
		old := time.Now().UTC().Add(-2 * time.Hour)
		recent := time.Now().UTC().Add(-5 * time.Minute)
		if _, err := (ChangeEvents{}).Create(ctx, s, change.Event{
			TenantID: tn.ID, Source: "generic", Kind: change.Kind("deploy"),
			Title: "old deploy", Target: "svc-a", OccurredAt: old,
		}); err != nil {
			t.Fatalf("create old: %v", err)
		}
		if _, err := (ChangeEvents{}).Create(ctx, s, change.Event{
			TenantID: tn.ID, Source: "generic", Kind: change.Kind("deploy"),
			Title: "recent deploy", Target: "svc-a", Actor: "ci", Ref: "abc123", OccurredAt: recent,
		}); err != nil {
			t.Fatalf("create recent: %v", err)
		}
		page, err := (ChangeEvents{}).TimelinePageInScope(ctx, s, time.Date(1, 1, 1, 0, 0, 0, 1, time.UTC), time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC), time.Time{}, "", 10, 32<<20)
		all := page.Events
		if err != nil || len(all) != 2 {
			t.Fatalf("list: %v / %d", err, len(all))
		}
		between, err := (ChangeEvents{}).Between(ctx, s, time.Now().UTC().Add(-time.Hour), time.Now().UTC(), 10)
		if err != nil || len(between) != 1 || between[0].Title != "recent deploy" {
			t.Fatalf("between: %v / %+v", err, between)
		}
		future := time.Now().UTC().Add(2 * time.Hour)
		if _, err := (ChangeEvents{}).Create(ctx, s, change.Event{
			TenantID: tn.ID, Source: "generic", Kind: change.Kind("deploy"),
			Title: "future deploy", Target: "svc-a", OccurredAt: future,
		}); err != nil {
			t.Fatalf("create future: %v", err)
		}
		window, err := (ChangeEvents{}).Between(ctx, s, recent.Add(-time.Minute), recent.Add(time.Minute), 10)
		if err != nil || len(window) != 1 || window[0].Title != "recent deploy" {
			t.Fatalf("between should exclude future events: %v / %+v", err, window)
		}
		return nil
	})
}

func TestAlertRulesCRUD(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	tn, err := NewTenants(pool).Create(ctx, fmt.Sprintf("alr-%d", time.Now().UnixNano()), "Alerts")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}

	inTenant(ctx, t, pool, tn.ID, func(ctx context.Context, s tenancy.Scope) error {
		r, err := (AlertRules{}).Create(ctx, s, alert.Rule{
			TenantID: tn.ID, Name: "latency-high", Enabled: true,
			Metric: "probe.rtt.ms", Match: map[string]string{"target": "svc-a"},
			Type: alert.Threshold, Comparison: alert.GT, Threshold: 200,
			Severity: alert.SeverityCritical,
		})
		if err != nil {
			t.Fatalf("create rule: %v", err)
		}
		if got, err := (AlertRules{}).Get(ctx, s, r.ID); err != nil || got.Name != "latency-high" {
			t.Fatalf("get: %v / %+v", err, got)
		}
		if list, err := (AlertRules{}).List(ctx, s); err != nil || len(list) != 1 {
			t.Fatalf("list: %v / %d", err, len(list))
		}
		if enabled, err := (AlertRules{}).ListEnabled(ctx, s); err != nil || len(enabled) != 1 {
			t.Fatalf("list enabled: %v / %d", err, len(enabled))
		}
		upd := *r
		upd.Enabled = false
		upd.Threshold = 500
		if got, err := (AlertRules{}).Update(ctx, s, r.ID, upd); err != nil || got.Threshold != 500 || got.Enabled {
			t.Fatalf("update: %v / %+v", err, got)
		}
		if enabled, err := (AlertRules{}).ListEnabled(ctx, s); err != nil || len(enabled) != 0 {
			t.Fatalf("list enabled after disable: %v / %d", err, len(enabled))
		}
		if err := (AlertRules{}).Delete(ctx, s, r.ID); err != nil {
			t.Fatalf("delete: %v", err)
		}
		if list, err := (AlertRules{}).List(ctx, s); err != nil || len(list) != 0 {
			t.Fatalf("list after delete: %v / %d", err, len(list))
		}
		return nil
	})
}

func TestSyntheticTestsCRUD(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	tn, err := NewTenants(pool).Create(ctx, fmt.Sprintf("tst-%d", time.Now().UnixNano()), "Tests")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}

	inTenant(ctx, t, pool, tn.ID, func(ctx context.Context, s tenancy.Scope) error {
		in := TestInput{Name: "ping-a", Type: "icmp", Target: "203.0.113.10",
			IntervalSeconds: 60, TimeoutSeconds: 5, Params: map[string]string{"count": "3"}, Enabled: true}
		tt, err := (Tests{}).Create(ctx, s, in)
		if err != nil {
			t.Fatalf("create test: %v", err)
		}
		if got, err := (Tests{}).Get(ctx, s, tt.ID); err != nil || got.Name != "ping-a" || got.Params["count"] != "3" {
			t.Fatalf("get: %v / %+v", err, got)
		}
		in.Name = "ping-b"
		in.Enabled = false
		if got, err := (Tests{}).Update(ctx, s, tt.ID, in); err != nil || got.Name != "ping-b" || got.Enabled {
			t.Fatalf("update: %v / %+v", err, got)
		}
		if list, err := (Tests{}).List(ctx, s); err != nil || len(list) != 1 {
			t.Fatalf("list: %v / %d", err, len(list))
		}
		if err := (Tests{}).Delete(ctx, s, tt.ID); err != nil {
			t.Fatalf("delete: %v", err)
		}
		if got, _ := (Tests{}).Get(ctx, s, tt.ID); got != nil {
			t.Fatalf("get after delete should be nil, got %+v", got)
		}
		return nil
	})
}

func TestAIFeedbackAndAnswers(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	tn, err := NewTenants(pool).Create(ctx, fmt.Sprintf("aif-%d", time.Now().UnixNano()), "AI")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}

	inTenant(ctx, t, pool, tn.ID, func(ctx context.Context, s tenancy.Scope) error {
		if err := (AIFeedback{}).Save(ctx, s, AIFeedbackInput{
			AnswerID: "ans-1", Question: "why down", Rating: "up", Comment: "good", UserID: "u1",
		}); err != nil {
			t.Fatalf("save feedback: %v", err)
		}
		// U-093: persisted answer artifact — idempotent save + retention prune.
		in := AIAnswerInput{AnswerID: "ans-1", Question: "why down", RootCause: "deploy X",
			Confidence: "high", Model: "builtin", ConfigHash: "abc", Payload: []byte(`{"id":"ans-1"}`)}
		if err := (AIAnswers{}).Save(ctx, s, in); err != nil {
			t.Fatalf("save answer: %v", err)
		}
		if err := (AIAnswers{}).Save(ctx, s, in); err != nil { // duplicate = no-op
			t.Fatalf("idempotent save: %v", err)
		}
		var n int
		if err := s.Q.QueryRow(ctx, `SELECT count(*) FROM ai_answers WHERE answer_id = 'ans-1'`).Scan(&n); err != nil || n != 1 {
			t.Fatalf("answer rows = %d (%v), want 1", n, err)
		}
		// Nothing is old enough to prune; then everything is.
		if pruned, err := (AIAnswers{}).PruneOlderThan(ctx, s, 24*time.Hour); err != nil || pruned != 0 {
			t.Fatalf("prune (young): %v / %d", err, pruned)
		}
		if pruned, err := (AIAnswers{}).PruneOlderThan(ctx, s, 0); err != nil || pruned != 1 {
			t.Fatalf("prune (all): %v / %d", err, pruned)
		}
		return nil
	})
}

func TestTokenStores(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	tn, err := NewTenants(pool).Create(ctx, fmt.Sprintf("tok-%d", time.Now().UnixNano()), "Tokens")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}

	// MCP tokens (hash in, tenant/user out; revocation kills auth). user_id
	// has an FK to users, so create a real user inside the tenant scope.
	var userID string
	inTenant(ctx, t, pool, tn.ID, func(ctx context.Context, s tenancy.Scope) error {
		u, err := (Users{}).Create(ctx, s, "mcp-user@example.com", "MCP User")
		if err != nil {
			t.Fatalf("create user: %v", err)
		}
		userID = u.ID
		return nil
	})
	mcp := NewMCPTokens(pool)
	// mcp_tokens.token_hash is GLOBAL-unique (auth lookup is pre-tenant), so a fixed
	// fixture secret collides with a leftover row in the reused CI DB even though the
	// tenant is unique — make the secret (hence the hash) unique per run.
	h1 := crypto.Hash([]byte(fmt.Sprintf("mcp-secret-%d", time.Now().UnixNano())))
	if _, err := mcp.Create(ctx, tn.ID, userID, "cli", h1); err != nil {
		t.Fatalf("mcp create: %v", err)
	}
	gotTenant, gotUser, err := mcp.Authenticate(ctx, h1)
	if err != nil || gotTenant != tn.ID || gotUser != userID {
		t.Fatalf("mcp auth: %v / %s / %s", err, gotTenant, gotUser)
	}
	if err := mcp.RevokeForUser(ctx, tn.ID, userID); err != nil {
		t.Fatalf("mcp revoke: %v", err)
	}
	if _, _, err := mcp.Authenticate(ctx, h1); err == nil {
		t.Fatal("revoked MCP token still authenticates")
	}

	// SCIM tokens (create/auth/list/revoke).
	scim := NewScimTokens(pool)
	h2 := crypto.Hash([]byte(fmt.Sprintf("scim-secret-%d", time.Now().UnixNano()))) // global-unique hash → unique per run
	id, err := scim.Create(ctx, tn.ID, "okta", h2)
	if err != nil {
		t.Fatalf("scim create: %v", err)
	}
	if gotTenant, _, err := scim.Authenticate(ctx, h2); err != nil || gotTenant != tn.ID {
		t.Fatalf("scim auth: %v / %s", err, gotTenant)
	}
	if list, err := scim.list(ctx, tn.ID); err != nil || len(list) != 1 {
		t.Fatalf("scim list: %v / %d", err, len(list))
	}
	if err := scim.Revoke(ctx, tn.ID, id); err != nil {
		t.Fatalf("scim revoke: %v", err)
	}
	if _, _, err := scim.Authenticate(ctx, h2); err == nil {
		t.Fatal("revoked SCIM token still authenticates")
	}
}

func TestOTLPTokensStrictRLSAndPreTenantAuth(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	sfx := time.Now().UnixNano()
	tnA, err := NewTenants(pool).Create(ctx, fmt.Sprintf("otlp-rls-a-%d", sfx), "OTLP RLS A")
	if err != nil {
		t.Fatalf("create tenant A: %v", err)
	}
	tnB, err := NewTenants(pool).Create(ctx, fmt.Sprintf("otlp-rls-b-%d", sfx), "OTLP RLS B")
	if err != nil {
		t.Fatalf("create tenant B: %v", err)
	}

	otlp := NewOTLPTokens(pool)
	hashA := crypto.Hash([]byte(fmt.Sprintf("otlp-secret-a-%d", sfx)))
	hashB := crypto.Hash([]byte(fmt.Sprintf("otlp-secret-b-%d", sfx)))
	idA, err := otlp.Create(ctx, tnA.ID, "tenant-a", hashA)
	if err != nil {
		t.Fatalf("create tenant A token: %v", err)
	}
	idB, err := otlp.Create(ctx, tnB.ID, "tenant-b", hashB)
	if err != nil {
		t.Fatalf("create tenant B token: %v", err)
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin no-guc tx: %v", err)
	}
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+tenancy.AppRole); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("assume app role: %v", err)
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM otlp_tokens`).Scan(&count); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("count without tenant GUC: %v", err)
	}
	if count != 0 {
		_ = tx.Rollback(ctx)
		t.Fatalf("direct app-role SELECT without tenant GUC saw %d rows, want 0", count)
	}
	tag, err := tx.Exec(ctx, `UPDATE otlp_tokens SET revoked_at = now() WHERE id = $1`, idA)
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("direct app-role UPDATE without tenant GUC: %v", err)
	}
	if tag.RowsAffected() != 0 {
		_ = tx.Rollback(ctx)
		t.Fatalf("direct app-role UPDATE without tenant GUC touched %d rows, want 0", tag.RowsAffected())
	}
	var authTenant string
	if err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM otlp_authenticate_token($1)`, hashA).Scan(&authTenant); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("pre-tenant auth function: %v", err)
	}
	if authTenant != tnA.ID {
		_ = tx.Rollback(ctx)
		t.Fatalf("pre-tenant auth tenant = %s, want %s", authTenant, tnA.ID)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatalf("rollback no-guc tx: %v", err)
	}

	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tenant-guc tx: %v", err)
	}
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+tenancy.AppRole); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("assume app role for tenant GUC: %v", err)
	}
	if _, err := tx.Exec(ctx, "SELECT set_config('probectl.tenant_id', $1, true)", tnA.ID); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("set tenant GUC: %v", err)
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM otlp_tokens`).Scan(&count); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("count with tenant GUC: %v", err)
	}
	if count != 1 {
		_ = tx.Rollback(ctx)
		t.Fatalf("direct app-role SELECT with tenant A GUC saw %d rows, want 1", count)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatalf("rollback tenant-guc tx: %v", err)
	}

	gotTenant, err := otlp.Authenticate(ctx, hashA)
	if err != nil || gotTenant != tnA.ID {
		t.Fatalf("store auth tenant A: %v / %s", err, gotTenant)
	}
	listA, err := otlp.list(ctx, tnA.ID)
	if err != nil {
		t.Fatalf("list tenant A: %v", err)
	}
	if len(listA) != 1 || listA[0].ID != idA || listA[0].TenantID != tnA.ID {
		t.Fatalf("tenant A list = %+v, want only %s", listA, idA)
	}
	listB, err := otlp.list(ctx, tnB.ID)
	if err != nil {
		t.Fatalf("list tenant B: %v", err)
	}
	if len(listB) != 1 || listB[0].ID != idB || listB[0].TenantID != tnB.ID {
		t.Fatalf("tenant B list = %+v, want only %s", listB, idB)
	}
	if err := otlp.Revoke(ctx, tnA.ID, idB); err != ErrInvalidOTLPToken {
		t.Fatalf("tenant A revoke of tenant B token = %v, want ErrInvalidOTLPToken", err)
	}
}

func TestSIEMCursorAndIntegrationLinks(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	tn, err := NewTenants(pool).Create(ctx, fmt.Sprintf("sie-%d", time.Now().UnixNano()), "SIEM")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}

	inTenant(ctx, t, pool, tn.ID, func(ctx context.Context, s tenancy.Scope) error {
		// SIEM delivery cursor (AUD-16): starts at zero; a claim+compare-and-set
		// advance moves it forward and clears the claim.
		if cur, err := (SIEMDelivery{}).Cursor(ctx, s); err != nil || cur != 0 {
			t.Fatalf("initial cursor: %v / %d", err, cur)
		}
		cur, held, err := (SIEMDelivery{}).ClaimPage(ctx, s, "owner-1", time.Minute)
		if err != nil || !held || cur != 0 {
			t.Fatalf("claim page: err=%v held=%v cur=%d", err, held, cur)
		}
		committed, err := (SIEMDelivery{}).CommitCursor(ctx, s, "owner-1", 0, 42)
		if err != nil || !committed {
			t.Fatalf("commit cursor: err=%v committed=%v", err, committed)
		}
		if cur, err := (SIEMDelivery{}).Cursor(ctx, s); err != nil || cur != 42 {
			t.Fatalf("cursor after advance: %v / %d", err, cur)
		}
		// Stale compare-and-set (wrong `from`) must not move the cursor.
		if committed, err := (SIEMDelivery{}).CommitCursor(ctx, s, "owner-1", 0, 99); err != nil || committed {
			t.Fatalf("stale CAS should not commit: err=%v committed=%v", err, committed)
		}
		if cur, err := (SIEMDelivery{}).Cursor(ctx, s); err != nil || cur != 42 {
			t.Fatalf("cursor must stay at 42 after stale CAS: %v / %d", err, cur)
		}

		// Incident integration links need a real incident (FK).
		now := time.Now().UTC()
		inc, err := (Incidents{}).Create(ctx, s, incident.Incident{
			TenantID: tn.ID, Status: incident.StatusOpen, Severity: incident.SeverityCritical,
			Title: "linked incident", StartedAt: now, LastSeenAt: now,
		})
		if err != nil {
			t.Fatalf("create incident: %v", err)
		}
		l := notify.Link{TenantID: tn.ID, IncidentID: inc.ID, Connector: "pagerduty", ExternalRef: "PD-1", Status: "open"}
		if err := (IncidentIntegrations{}).Upsert(ctx, s, l); err != nil {
			t.Fatalf("upsert link: %v", err)
		}
		l.Status = "resolved"
		if err := (IncidentIntegrations{}).Upsert(ctx, s, l); err != nil {
			t.Fatalf("upsert (update) link: %v", err)
		}
		if got, err := (IncidentIntegrations{}).Get(ctx, s, inc.ID, "pagerduty"); err != nil || got == nil || got.Status != "resolved" {
			t.Fatalf("get link: %v / %+v", err, got)
		}
		if got, err := (IncidentIntegrations{}).FindByRef(ctx, s, "pagerduty", "PD-1"); err != nil || got == nil || got.IncidentID != inc.ID {
			t.Fatalf("find by ref: %v / %+v", err, got)
		}
		if list, err := (IncidentIntegrations{}).ListForIncident(ctx, s, inc.ID); err != nil || len(list) != 1 {
			t.Fatalf("list links: %v / %d", err, len(list))
		}
		return nil
	})
}

// TestAgentsRegisterDuplicateNameIsAConflict (DPR-048): a second registration
// under a name the tenant already uses is a conflict the operator can act on,
// not a raw unique-constraint error.
//
// DPR-216 strengthened the tail of this test. "Reuse its agent_id" is only
// actionable if the caller can still act, so the re-register below has to work
// inside the SAME transaction that just saw the conflict — and the savepoint
// that makes it work must undo the failed insert and nothing else. The extra
// assertions pin that blast radius: the rejected id never landed, the first
// registration survived with its update, and the transaction commits.
func TestAgentsRegisterDuplicateNameIsAConflict(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	tn, err := NewTenants(pool).Create(ctx, fmt.Sprintf("agdup-%d", time.Now().UnixNano()), "Agents dup")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	first := fmt.Sprintf("a8000000-0000-4000-8000-%012x", time.Now().UnixNano()&0xffffffffffff)
	second := fmt.Sprintf("a8000000-0000-4000-8001-%012x", time.Now().UnixNano()&0xffffffffffff)
	inTenant(ctx, t, pool, tn.ID, func(ctx context.Context, s tenancy.Scope) error {
		if _, err := (Agents{}).Register(ctx, s, first, "helm-flow-1", "host-1", "1.0.0", "", []string{"collector", "flow"}); err != nil {
			t.Fatalf("first register: %v", err)
		}
		_, err := (Agents{}).Register(ctx, s, second, "helm-flow-1", "host-2", "1.0.0", "", []string{"collector", "flow"})
		ae, ok := apierror.As(err)
		if !ok || ae.Kind != apierror.KindConflict || !strings.Contains(err.Error(), `"helm-flow-1"`) {
			t.Fatalf("duplicate name must be a named conflict, got %v", err)
		}
		// The same id re-registering is still the idempotent upsert.
		again, err := (Agents{}).Register(ctx, s, first, "helm-flow-1", "host-1", "1.0.1", "", []string{"collector", "flow"})
		if err != nil {
			t.Fatalf("re-register same id: %v", err)
		}
		if again.ID != first || again.AgentVersion != "1.0.1" {
			t.Fatalf("re-register returned %+v, want the first id at 1.0.1", again)
		}
		// The rejected id must not have been created, and undoing it must not
		// have taken the first registration with it.
		var rejected, kept int
		if err := s.Q.QueryRow(ctx,
			`SELECT count(*) FILTER (WHERE id = $1), count(*) FILTER (WHERE id = $2) FROM agents`,
			second, first,
		).Scan(&rejected, &kept); err != nil {
			t.Fatalf("count agents after the conflict: %v", err)
		}
		if rejected != 0 || kept != 1 {
			t.Fatalf("after the conflict: rejected id rows = %d (want 0), first id rows = %d (want 1)", rejected, kept)
		}
		return nil
	})
	// The transaction committed, so the surviving registration is durable.
	inTenant(ctx, t, pool, tn.ID, func(ctx context.Context, s tenancy.Scope) error {
		var version string
		if err := s.Q.QueryRow(ctx, `SELECT agent_version FROM agents WHERE id = $1`, first).Scan(&version); err != nil {
			t.Fatalf("read the committed registration: %v", err)
		}
		if version != "1.0.1" {
			t.Fatalf("committed agent_version = %q, want 1.0.1", version)
		}
		return nil
	})
}
