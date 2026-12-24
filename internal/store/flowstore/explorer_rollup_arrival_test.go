// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flowstore

import (
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Two reads decide where an answer comes from: where the raw flows begin, and whether the
// hourly rows know of earlier ones. A tenant's first flow can be stored between them. That is
// no history beyond the raw flows, as it is when those have expired.
func TestAFlowStoredBetweenTheReadsIsNoHistoryBeyondRaw(t *testing.T) {
	at := time.Date(2026, 12, 24, 4, 50, 30, 0, time.UTC)
	stored, looks, probes := false, 0, 0
	server := httptest.NewServer(standIn(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
			return // schema preparation when the store opens
		}
		form := map[string]string{}
		parts, err := r.MultipartReader()
		for err == nil {
			var part *multipart.Part
			if part, err = parts.NextPart(); err == nil {
				value, _ := io.ReadAll(io.LimitReader(part, 1<<20))
				form[part.FormName()] = string(value)
			}
		}
		if !errors.Is(err, io.EOF) || form["param_tenant"] != "red" {
			t.Error("a read left the tenant's scope", err)
		}
		switch query := form["query"]; {
		case strings.HasPrefix(query, "SELECT ts FROM "+sharedFlowsTable+" WHERE tenant_id={tenant:String} "):
			looks++
			if stored && strings.Contains(query, "ORDER BY ts") {
				_, _ = io.WriteString(w, `{"ts":"2026-12-24 04:50:30.000"}`+"\n")
			}
		case strings.Contains(query, " AS before_raw FROM "):
			probes++
			before := `"1"`
			if form["param_raw_from"] == chTimeParam(at) {
				before = `"0"`
			}
			stored = stored || probes == 1 && form["param_to"] == chTimeParam(at.Add(time.Second))
			_, _ = io.WriteString(w, `{"legacy":"0","before_raw":`+before+"}\n")
		default:
			t.Error("unexpected statement", query)
		}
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
	plan := steadyPlan(t)
	plan.DataSeries, plan.From, plan.To = "raw", at.Add(-time.Second), at.Add(time.Second)
	ctx := withExplorerBudget(t.Context(), DefaultExplorerBudget())
	source, err := store.planSourceFor(ctx, Target{}, lane, "red", plan)
	if err != nil || source.kind != "raw" || probes != 2 {
		t.Fatalf("the first flow came in between the reads: %+v, %v after %d looks and %d probes", source, err, looks, probes)
	}

	stored, looks, probes = false, 0, 0
	plan.To = at.Add(2 * time.Second) // nothing comes in this time: the raw flows are gone
	var refused *PlanCoverageError
	if _, err := store.planSourceFor(ctx, Target{}, lane, "red", plan); !errors.As(err, &refused) || probes != 1 {
		t.Fatalf("expired raw flows: %v after %d probes, want a refusal after one", err, probes)
	}
}
