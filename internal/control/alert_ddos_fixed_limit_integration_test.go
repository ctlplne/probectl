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
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/fairness"
	"github.com/ctlplne/probectl/internal/flow"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Detection has to work on the day somebody turns it on. A fixed limit needs no week of
// history: two minutes above it are an attack, whatever kind of traffic each minute held.
func TestAFixedLimitFindsAnAttackWithoutAWeekOfHistory(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	rows := seasonalFlowFixtureStore(t, f, true)
	views := flow.NewPostgresQueryViewStore(f.pool, 0, audit.TenantRecord)
	gate, metrics := fairness.NewGate(fairness.DefaultPolicy(), nil), tsdb.NewMemory()
	f.server.WithTSDB(metrics).WithFlowStore(rows).WithFlowQueryViews(views).WithFairness(gate)
	socket := httptest.NewTLSServer(f.server.Handler())
	t.Cleanup(socket.Close)
	attacked, quiet := f.tenants[0], f.tenants[1]

	minute := time.Now().UTC().Truncate(time.Minute)
	send := func(tenant, to string, at time.Time, port uint16, records int, bytes uint64) {
		t.Helper()
		var batch []flowstore.Row
		for i := range records {
			batch = append(batch, flowstore.Row{TenantID: tenant, AgentID: "edge", Exporter: "203.0.113.15", Protocol: "ipfix",
				TS: at.Add(30 * time.Second), StartTS: at.Add(20 * time.Second), SrcAddr: fmt.Sprintf("198.51.100.%d", i+1), DstAddr: to,
				SrcPort: port, DstPort: 443, Transport: "udp", Sampling: 1, Bytes: bytes, BytesScaled: bytes, Packets: 1000, PacketsScaled: 1000})
		}
		if err := rows.Insert(tenancy.WithTenant(t.Context(), tenancy.ID(tenant)), batch); err != nil {
			t.Fatal(err)
		}
	}
	const limit = 60_000_000 / 8 * 60 // 60 Mbps for a minute
	for i := -2; i < 10; i++ {        // the clock moves on while the test runs
		at := minute.Add(time.Duration(i) * time.Minute)
		if at.Minute()%2 == 0 {
			send(attacked, "192.0.2.10", at, 53, 40, limit/20)
			send(quiet, "192.0.2.10", at, 53, 40, limit/20)
		} else {
			send(attacked, "192.0.2.10", at, 4444, 40, limit/20) // another kind of traffic
			send(quiet, "192.0.2.10", at, 53, 10, limit/20)      // half the limit: one minute above it is no attack
		}
		send(quiet, "192.0.4.10", at, 53, 10, limit/20)
	}

	saved := map[string]flow.SavedQueryView{}
	ask := func(tenant, mode, prefix string) flow.DDoSAssessmentInput {
		return flow.DDoSAssessmentInput{Version: saved[tenant].Version, Prefix: prefix, Direction: "ingress", PeriodSeconds: 60, ReferenceMode: mode,
			BytesFloor: fmt.Sprint(limit), PacketsFloor: "1000000000", GrowthBasisPoints: 1, VectorShareBasisPoints: 6000,
			MinObservedRecords: 1, MinObservedAddresses: 2}
	}
	for _, tenant := range f.tenants {
		grantSeasonalFlowFixture(f, tenant)
		definition := fieldComparisonViewDefinition("Attack detection 192.0.2.0/24")
		definition.Time.LookbackSeconds, definition.Plan.Filter = 60, nil
		view, err := views.SaveQueryView(tenancy.WithTenant(t.Context(), tenancy.ID(tenant)), tenant, f.users[tenant], flow.SaveQueryView{Definition: definition})
		if err != nil {
			t.Fatal(err)
		}
		saved[tenant] = view
		for _, mode := range []string{"", flow.DDoSReferenceFixedLimit} {
			input := ask(tenant, mode, "192.0.2.0/24")
			callSeasonalAPI(t, socket, f.tokens[tenant], http.MethodPost, "/v1/alerts", map[string]any{"name": "limit" + mode, "severity": "critical",
				"query_source": alert.QuerySourceInput{ViewID: view.ID, ViewVersion: view.Version, Condition: alert.QueryCondition{Mode: alert.DDoSCondition, DDoS: &input}}}, http.StatusCreated)
		}
	}

	observed := map[string][]string{}
	for _, tenant := range f.tenants {
		for range 2 { // the second look at the same minute tells nothing new
			evaluator, ok := BuildAlertEvaluator(f.pool, metrics, alert.ChannelDeps{}, time.Minute, tenancy.ID(tenant), nil, f.server.log,
				AlertTagDependencies{Gate: gate, Queries: f.server, IncidentWindow: time.Minute, IncidentObserver: func(_ context.Context, item *incident.Incident, _ bool) {
					observed[item.TenantID] = append(observed[item.TenantID], item.Title+" "+string(item.Severity))
				}})
			if !ok {
				t.Fatal("no evaluator")
			}
			_ = evaluator.Tick(t.Context()) // the rule that compares with last week has nothing to compare with
		}
	}
	if got := observed[attacked]; len(got) != 1 || got[0] != "limitfixed_limit critical" {
		t.Errorf("the attacked tenant heard %q, want its fixed limit once", got)
	}
	if got := observed[quiet]; len(got) != 0 {
		t.Errorf("the tenant below its limit heard %q", got)
	}

	assess := func(tenant, mode, prefix string, want int) flow.DDoSAssessment {
		t.Helper()
		var out flow.DDoSAssessment
		raw := callSeasonalAPI(t, socket, f.tokens[tenant], http.MethodPost, "/v1/explorer/flow-views/"+saved[tenant].ID+"/ddos-assessment", ask(tenant, mode, prefix), want)
		if err := json.Unmarshal(raw, &out); want == http.StatusOK && err != nil {
			t.Fatal(err)
		}
		return out
	}
	if now := assess(quiet, flow.DDoSReferenceFixedLimit, "192.0.4.0/24", http.StatusOK); now.Detection != nil || now.After.Bytes != fmt.Sprint(limit/2) || now.Before.Bytes != "0" {
		t.Errorf("below the limit: %+v", now)
	}
	// Nothing goes to this network: it is quiet, and that is an answer.
	if now := assess(attacked, flow.DDoSReferenceFixedLimit, "192.0.3.0/24", http.StatusOK); now.Detection != nil || now.After.Bytes != "0" {
		t.Errorf("a network without traffic: %+v", now)
	}
	assess(attacked, "", "192.0.2.0/24", http.StatusConflict) // last week is unknown
	fast := ask(attacked, flow.DDoSReferenceFixedLimit, "192.0.2.0/24")
	fast.PeriodSeconds = 5
	callSeasonalAPI(t, socket, f.tokens[attacked], http.MethodPost, "/v1/explorer/flow-views/"+saved[attacked].ID+"/ddos-assessment", fast, http.StatusUnprocessableEntity)
}
