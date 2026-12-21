// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/anomaly"
	"github.com/ctlplne/probectl/internal/auth"
)

type recordedAlertEvaluations struct {
	tenants []string
	limit   *int
}

func (*recordedAlertEvaluations) AlertTagAdmission(context.Context, *auth.Principal) (func(), error) {
	return func() {}, nil
}
func (b *recordedAlertEvaluations) AlertEvaluations(_ context.Context, p *auth.Principal, input AlertEvaluationsInput) (alert.EvaluationsResult, error) {
	b.tenants = append(b.tenants, p.TenantID)
	b.limit = input.Limit
	return alert.EvaluationsResult{TagSelectionAccess: "available", Items: []alert.EvaluationReceipt{{RuleID: input.RuleID, TagSelection: &alert.TagSelectionReceipt{TargetKind: "test", TagRevision: "9007199254740993", AsOf: time.Date(2026, 11, 3, 22, 0, 0, 0, time.UTC)}}}}, nil
}
func TestNativeAlertEvaluationsRequireUserStrictBoundsAndPreserveExactClock(t *testing.T) {
	const id = "11111111-1111-4111-8111-111111111111"
	b := &recordedAlertEvaluations{}
	s := newTestServer(&fakeBackend{}, testGate(), WithAlertEvaluationBackend(b, json.RawMessage(`{"type":"object"}`)))
	p := principal("tenant-a", "alert.read")
	p.UserID = "reader"
	if !listedToolNames(t, handle(t, s, p, 1, "tools/list", nil))["alert_evaluations"] {
		t.Fatal("ordinary alert reader lost receipt parity without metadata grants")
	}
	missing := principal("tenant-a", "tags.read", "test.read", "metrics.read")
	missing.UserID = "reader"
	if code, _ := errCode(handle(t, s, missing, 2, "tools/call", map[string]any{"name": "alert_evaluations", "arguments": map[string]any{"rule_id": id}})); code != codeForbidden || len(b.tenants) != 0 {
		t.Fatal("missing alert.read reached native receipt backend")
	}
	if code, _ := errCode(handle(t, s, principal("tenant-a", "alert.read"), 3, "tools/call", map[string]any{"name": "alert_evaluations", "arguments": map[string]any{"rule_id": id}})); code != codeUnauthorized || len(b.tenants) != 0 {
		t.Fatal("non-user receipt caller reached backend")
	}
	for _, raw := range []string{
		`{"rule_id":"` + id + `","tenant_id":"foreign"}`,
		`{"Rule_ID":"` + id + `"}`,
		`{"rule_id":"` + id + `","limit":0}`,
		`{"rule_id":"` + id + `","limit":101}`,
		`{"rule_id":"` + id + `","limit":1.5}`,
		`{"rule_id":"` + id + `","limit":null}`,
		`{"rule_id":"not-owned"}`,
		`{"rule_id":"` + id + `","fingerprint":"` + strings.Repeat("x", 2049) + `"}`,
	} {
		if resultOf(t, handle(t, s, p, 4, "tools/call", map[string]any{"name": "alert_evaluations", "arguments": json.RawMessage(raw)}))["isError"] != true || len(b.tenants) != 0 {
			t.Fatal("ambiguous, unbounded or hinted receipt input reached backend")
		}
	}
	// Duplicate fields are rejected by native RPC syntax before dispatch, not
	// represented as a tool-result error. Both layers must keep the backend cold.
	duplicate := json.RawMessage(`{"rule_id":"` + id + `","rule_id":"` + id + `"}`)
	if code, ok := errCode(handle(t, s, p, 4, "tools/call", map[string]any{"name": "alert_evaluations", "arguments": duplicate})); !ok || code != codeInvalidParams || len(b.tenants) != 0 {
		t.Fatal("duplicate native receipt keys passed the RPC boundary")
	}
	for _, tenant := range []string{"tenant-a", "tenant-b"} {
		p.TenantID = tenant
		out := resultOf(t, handle(t, s, p, 5, "tools/call", map[string]any{"name": "alert_evaluations", "arguments": map[string]any{"rule_id": id, "limit": 100}}))
		encoded, err := json.Marshal(out)
		if err != nil || out["isError"] == true || b.tenants[len(b.tenants)-1] != tenant || b.limit == nil || *b.limit != 100 || !strings.Contains(string(encoded), "9007199254740993") {
			t.Fatal("native receipt lost current tenant, explicit limit or exact decimal clock")
		}
	}
	hidden := newTestServer(&fakeBackend{}, testGate(), WithAlertEvaluationBackend(b, nil))
	if listedToolNames(t, handle(t, hidden, p, 6, "tools/list", nil))["alert_evaluations"] {
		t.Fatal("native receipt published without its API schema")
	}
}

type statisticEvaluations struct{ items []alert.EvaluationReceipt }

func (statisticEvaluations) AlertTagAdmission(context.Context, *auth.Principal) (func(), error) {
	return func() {}, nil
}
func (b statisticEvaluations) AlertEvaluations(context.Context, *auth.Principal, AlertEvaluationsInput) (alert.EvaluationsResult, error) {
	return alert.EvaluationsResult{Items: b.items}, nil
}

// A measured value or model bound whose plain decimal carries a Luhn-valid
// card run must reach the caller exactly instead of failing the whole tool.
func TestNativeAlertEvaluationsCarryCardShapedStatisticsExactly(t *testing.T) {
	const id = "11111111-1111-4111-8111-111111111111"
	fraction, wide := 0.4111111111111111, 4222222222222.5
	at := time.Date(2026, 11, 3, 22, 0, 0, 0, time.UTC)
	calendar := alert.SeasonalEvaluationCalendar{Timezone: "UTC", Median: &fraction, Spread: &wide, Lower: &fraction, Upper: &wide}
	items := []alert.EvaluationReceipt{
		{RuleID: id, State: alert.EvaluationFiring, ObservedAt: at, ObservedValue: &fraction, Expectation: alert.EvaluationExpectation{Kind: alert.Threshold, Comparison: alert.GT, Threshold: &wide}},
		{RuleID: id, State: alert.EvaluationFiring, ObservedAt: at, ObservedValue: &wide, Expectation: alert.EvaluationExpectation{Kind: alert.Baseline, Mean: &fraction, StdDev: &wide, Lower: &fraction, Upper: &wide}},
		{RuleID: id, State: alert.EvaluationFiring, ObservedAt: at, ObservedValue: &fraction, Expectation: alert.EvaluationExpectation{Kind: alert.Baseline, Seasonal: &alert.SeasonalEvaluationEvidence{Subject: "metric subject", ObservedAt: at, Calendar: calendar}}},
		{RuleID: id, State: alert.EvaluationFiring, ObservedAt: at, Expectation: alert.EvaluationExpectation{Kind: alert.Baseline, Seasonal: &alert.SeasonalEvaluationEvidence{Subject: strings.Repeat("a", 64), IncidentID: id, ObservedAt: at, Calendar: calendar,
			Exact: &anomaly.SeasonalDecimalBand{Current: "5", Median: "4", Spread: "1", Lower: "3", Upper: "6"}}}},
	}
	s := newTestServer(&fakeBackend{}, testGate(), WithAlertEvaluationBackend(statisticEvaluations{items}, json.RawMessage(`{"type":"object"}`)))
	p := principal("tenant-a", "alert.read")
	p.UserID = "reader"
	out := resultOf(t, handle(t, s, p, 1, "tools/call", map[string]any{"name": "alert_evaluations", "arguments": map[string]any{"rule_id": id}}))
	if out["isError"] == true {
		t.Fatal("card-shaped statistics failed the native receipt")
	}
	var got alert.EvaluationsResult
	if raw, err := json.Marshal(out["structuredContent"]); err != nil || json.Unmarshal(raw, &got) != nil || len(got.Items) != len(items) {
		t.Fatalf("native receipt is not the API receipt shape: %v", out["structuredContent"])
	}
	same := func(a, b *float64) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }
	for i, want := range items {
		have := got.Items[i]
		if !same(have.ObservedValue, want.ObservedValue) || !same(have.Expectation.Threshold, want.Expectation.Threshold) || !same(have.Expectation.Mean, want.Expectation.Mean) ||
			!same(have.Expectation.StdDev, want.Expectation.StdDev) || !same(have.Expectation.Lower, want.Expectation.Lower) || !same(have.Expectation.Upper, want.Expectation.Upper) {
			t.Fatalf("receipt %d changed a measured or model number", i)
		}
		if want.Expectation.Seasonal == nil {
			continue
		}
		seasonal := have.Expectation.Seasonal
		if seasonal == nil || !same(seasonal.Calendar.Median, &fraction) || !same(seasonal.Calendar.Spread, &wide) || !same(seasonal.Calendar.Lower, &fraction) || !same(seasonal.Calendar.Upper, &wide) || seasonal.Calendar.Timezone != "UTC" {
			t.Fatalf("receipt %d changed its seasonal calendar", i)
		}
	}
	if got.Items[3].RuleID != id || got.Items[3].Expectation.Seasonal.Subject != strings.Repeat("a", 64) || got.Items[3].Expectation.Seasonal.IncidentID != id || got.Items[3].Expectation.Seasonal.Exact == nil || got.Items[3].Expectation.Seasonal.Exact.Median != "4" {
		t.Fatal("flow receipt lost its typed identities or exact band")
	}
}
