// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flowstore

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/flow"
)

// The stored parts an answer may read are those listed before it. The rules
// that decide whether a statement kept to them, one case each.
func TestFlowPlanInputMarksSeparateListedRowsFromLaterArrivals(t *testing.T) {
	list := func(names ...string) []any {
		values := make([]any, len(names))
		for i, name := range names {
			values[i] = name
		}
		return values
	}
	listed, err := decodePlanParts(list("a a_1_1_0", "a a_4_6_1", "b b_2_2_0_9"))
	if err != nil || len(listed) != 3 {
		t.Fatal(listed, err)
	}
	marks := planMarks(listed)
	if len(marks) != 2 || marks["a"] != 6 || marks["b"] != 2 {
		t.Fatal("marks are not each partition's highest listed block", marks)
	}
	for name, test := range map[string]struct {
		closing []any
		held    bool
	}{
		"unchanged":                               {list("a a_1_1_0", "a a_4_6_1", "b b_2_2_0_9"), true},
		"a new part is skipped by every read":     {list("a a_1_1_0", "a a_4_6_1", "a a_7_7_0", "b b_2_2_0_9"), true},
		"a new partition is skipped":              {list("a a_1_1_0", "a a_4_6_1", "b b_2_2_0_9", "c c_1_1_0"), true},
		"older parts merged among themselves":     {list("a a_1_6_2", "b b_2_2_0_9"), true},
		"new parts merged among themselves":       {list("a a_1_1_0", "a a_4_6_1", "a a_7_9_1", "b b_2_2_0_9"), true},
		"a later arrival merged into an old part": {list("a a_1_1_0", "a a_4_7_2", "b b_2_2_0_9"), false},
		"an earlier block stored after the list":  {list("a a_1_1_0", "a a_3_3_0", "a a_4_6_1", "b b_2_2_0_9"), false},
		"an earlier block in the other partition": {list("a a_1_1_0", "a a_4_6_1", "b b_1_1_0", "b b_2_2_0_9"), false},
	} {
		closing, err := decodePlanParts(test.closing)
		if err != nil {
			t.Fatal(name, err)
		}
		if got := planInputsHeld(listed, closing, marks); got != test.held {
			t.Errorf("%s: held=%v, want %v", name, got, test.held)
		}
	}
	for _, bad := range [][]any{list("a"), list("a b_1_1_0"), list("a a_1_1"), list("a a_1_1_0_2_3"), list("a a_x_1_0"), list("a a_2_1_0"), list("a a_-1_1_0"), list(" _1_1_0"), {json.Number("1")}} {
		if parts, err := decodePlanParts(bad); err == nil {
			t.Errorf("part name %v was placed as %v", bad, parts)
		}
	}
	if _, err := decodePlanParts("a a_1_1_0"); err == nil {
		t.Error("a list that is not a list was accepted")
	}
}

func steadyPlan(t *testing.T) flow.QueryPlan {
	t.Helper()
	from := time.Date(2026, 10, 28, 0, 0, 0, 0, time.UTC)
	plan, err := flow.NormalizeQueryPlan(flow.QueryPlan{From: from, To: from.Add(time.Hour), View: "table", GroupBy: []string{"src_port"}, Metrics: []flow.QueryMetric{{Measure: "bytes", Calculation: "total", Role: "primary"}}}, from.Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

// Unmarked, the statement is the one it was. Marked, every read of the input
// carries the bound and the statement ends with its input list.
func TestFlowPlanStatementBindsEveryInputReadToTheMarks(t *testing.T) {
	plan, budget := steadyPlan(t), DefaultExplorerBudget()
	plain, plainParams, err := planSQLWithCurrentMetadata(budget, plan, sharedFlowsTable, nil, "red", nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain, "_part") || strings.Contains(plain, planInputsKind) || plainParams[planMarksParam] != "" {
		t.Fatal("the unmarked statement changed shape")
	}
	marked, params, err := planSQLForMarks(map[string]int64{"a": 6}, budget, plan, sharedFlowsTable, nil, "red", nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if params[planMarksParam] != `{"a":6}` {
		t.Fatal("marks are not a bound value", params[planMarksParam])
	}
	input := "<{to:DateTime64(9,'UTC')} AND " + planMarkedSQL + planOnceMark + ") AS flow_input"
	if strings.Count(marked, " FINAL WHERE tenant_id={tenant:String}") != 1 || strings.Count(marked, input) != 1 {
		t.Fatal("the tenant-bound input is not read under the marks")
	}
	settings, _ := budget.settings()
	closing := "\nUNION ALL\n" + planInputsSQL(sharedFlowsTable, "CAST([],'Array(String)')", []string{"'0'"}) + "\n" + settings
	if !strings.HasSuffix(marked, closing) || strings.Count(marked, "'"+planInputsKind+"'") != 1 || !strings.Contains(closing, "WHERE tenant_id={tenant:String} AND ts>=") {
		t.Fatal("the statement does not end with its tenant-bound input list")
	}
	if strings.Replace(strings.Replace(marked, " AND "+planMarkedSQL, "", 1), closing, "\n"+settings, 1) != plain {
		t.Fatal("marking changed more than the input bound and the closing list")
	}
	empty, params, err := planSQLForMarks(map[string]int64{}, budget, plan, sharedFlowsTable, nil, "red", nil, nil, nil, nil)
	if err != nil || params[planMarksParam] != "{}" || !strings.Contains(empty, planMarkedSQL) {
		t.Fatal("an empty list must still bound the read: nothing was stored, so nothing is read", err)
	}
}

// The answer is read again only when a later arrival was merged under it, a
// bounded number of times; every other failure returns at once.
func TestFlowPlanAnswerIsReadAgainOnlyWhenItsInputMoved(t *testing.T) {
	const quiet = `["a a_1_1_0","a a_2_2_0"]`
	const moved = `["a a_1_3_1"]`
	var mu sync.Mutex
	var lists, statements int
	var closings []string
	var failure int
	server := httptest.NewServer(standIn(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
			return // schema preparation when the store opens
		}
		mu.Lock()
		defer mu.Unlock()
		form := map[string]string{}
		reader, err := r.MultipartReader()
		for err == nil {
			var part *multipart.Part
			if part, err = reader.NextPart(); err == nil {
				value, _ := io.ReadAll(io.LimitReader(part, 1<<20))
				form[part.FormName()] = string(value)
			}
		}
		if err != io.EOF || r.URL.Query().Get(tenantSettingName) != "red" || form["param_tenant"] != "red" {
			t.Error("a read left the tenant's scope", err)
		}
		query := form["query"]
		if !strings.Contains(query, "'"+planInputsKind+"'") {
			if !strings.HasPrefix(query, "SELECT "+planPartListSQL+" AS g FROM "+sharedFlowsTable+" WHERE tenant_id={tenant:String} AND ") {
				t.Error("unexpected statement", query)
			}
			lists++
			_, _ = w.Write([]byte(`{"g":` + quiet + "}\n"))
			return
		}
		statements++
		if form["param_"+planMarksParam] != `{"a":2}` {
			t.Error("the statement did not carry the listed marks", form["param_"+planMarksParam])
		}
		if failure != 0 {
			w.WriteHeader(failure)
			return
		}
		closing := closings[min(statements, len(closings))-1]
		_, _ = w.Write([]byte(`{"kind":"counts","g":[],"c":[],"o":0,"p":0,"bi":-1,"duration":"0","metrics":["0"],"total_groups":0,"oldest_input":""}` + "\n" +
			`{"kind":"totals","g":[],"c":[],"o":0,"p":0,"bi":-1,"duration":"0","metrics":["0"],"total_groups":0,"oldest_input":""}` + "\n" +
			`{"kind":"inputs","g":` + closing + `,"c":[],"o":0,"p":0,"bi":-1,"duration":"0","metrics":["0"],"total_groups":0,"oldest_input":""}` + "\n"))
	}))
	defer server.Close()
	store, err := NewClickHouse(server.URL, 0)
	if err != nil {
		t.Fatal(err)
	}
	lane, err := store.readLane(Target{}, "red")
	if err != nil {
		t.Fatal(err)
	}
	budget := DefaultExplorerBudget()
	plan := steadyPlan(t)
	read := planSteadyRead{lane: lane, budget: budget, plan: plan, query: PlanQuery{TenantID: "red", Plan: plan}}
	ask := func(ctx context.Context, failWith int, responses ...string) (PlanResult, int, int, error) {
		t.Helper()
		mu.Lock()
		lists, statements, closings, failure = 0, 0, responses, failWith
		mu.Unlock()
		result, err := store.planSteadyAnswer(withExplorerBudget(ctx, budget), read, sharedFlowsTable)
		mu.Lock()
		defer mu.Unlock()
		return result, lists, statements, err
	}

	if result, listed, read, err := ask(t.Context(), 0, quiet); err != nil || result.SnapshotRetries != 0 || listed != 1 || read != 1 {
		t.Fatal("a quiet answer was not read exactly once", err, result.SnapshotRetries, listed, read)
	}
	if result, listed, read, err := ask(t.Context(), 0, `["a a_1_2_1","a a_3_3_0"]`); err != nil || result.SnapshotRetries != 0 || listed != 1 || read != 1 {
		t.Fatal("an arrival and a merge of older parts read the answer again", err, result.SnapshotRetries, listed, read)
	}
	if result, listed, read, err := ask(t.Context(), 0, moved, moved, quiet); err != nil || result.SnapshotRetries != 2 || listed != 3 || read != 3 {
		t.Fatal("a moved input was not read again until it held", err, result.SnapshotRetries, listed, read)
	}
	if _, listed, read, err := ask(t.Context(), 0, moved); !errors.Is(err, ErrPlanSnapshot) || listed != PlanSnapshotAttempts || read != PlanSnapshotAttempts {
		t.Fatal("an input that never held was not refused after the bounded reads", err, listed, read)
	}
	if _, _, read, err := ask(t.Context(), http.StatusInternalServerError, quiet); err == nil || errors.Is(err, ErrPlanSnapshot) || read != 1 {
		t.Fatal("a store failure was read again", err, read)
	}
	if _, _, read, err := ask(t.Context(), 0, `["a not-a-part"]`); err == nil || errors.Is(err, ErrPlanSnapshot) || read != 1 {
		t.Fatal("an unreadable input list was read again or accepted", err, read)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, read, err := ask(ctx, 0, moved); !errors.Is(err, context.Canceled) || read > 1 {
		t.Fatal("a canceled caller kept reading", err, read)
	}
}

// Two outputs that disagree on the number of groups are the same condition,
// seen from the answer itself; an answer without its input list is refused.
func TestFlowPlanDecodeTreatsDisagreeingOutputsAsMovedInput(t *testing.T) {
	plan := steadyPlan(t)
	row := func(kind string, groups string, group ...any) map[string]any {
		return map[string]any{"kind": kind, "g": group, "c": []any{}, "o": "0", "p": "0", "metrics": []any{"100"}, "total_groups": groups, "oldest_input": ""}
	}
	counts := row("counts", "2")
	counts["g"], counts["oldest_input"] = []any{}, plan.From.Format("2006-01-02 15:04:05")
	if _, err := decodePlanRows(plan, []map[string]any{counts, row("detail", "1", "20001")}); !errors.Is(err, errPlanInputMoved) {
		t.Fatal("a group count that differs between outputs is not a moved input", err)
	}
	if _, err := decodePlanRows(plan, []map[string]any{counts, row("detail", "2", "20001"), row("detail", "1", "20002")}); !errors.Is(err, errPlanInputMoved) {
		t.Fatal("a group count that differs between rows is not a moved input", err)
	}
	if _, err := decodePlanRows(plan, []map[string]any{row("detail", "1", "20001")}); err == nil || errors.Is(err, errPlanInputMoved) {
		t.Fatal("a response without its count is a broken response, not a moved input", err)
	}
	inputs := map[string]any{"kind": planInputsKind, "g": []any{"a a_1_1_0"}}
	listed, _ := decodePlanParts(inputs["g"])
	whole := []map[string]any{counts, row("detail", "2", "20001"), row("detail", "2", "20002")}
	if _, err := decodeSteadyPlanRows(plan, whole, listed, planMarks(listed)); err == nil || errors.Is(err, errPlanInputMoved) {
		t.Fatal("an answer without its input list was accepted or read again", err)
	}
	if _, err := decodeSteadyPlanRows(plan, append(whole, inputs, inputs), listed, planMarks(listed)); err == nil || errors.Is(err, errPlanInputMoved) {
		t.Fatal("two input lists were accepted or read again", err)
	}
	if result, err := decodeSteadyPlanRows(plan, append(whole, inputs), listed, planMarks(listed)); err != nil || result.TotalGroups != 2 {
		t.Fatal("a whole answer under its listed input was refused", err)
	}
}
