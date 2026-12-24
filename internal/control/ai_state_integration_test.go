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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// TestAQuestionAboutTheStateOfThingsStaysInItsTenant: "What is wrong right now?" is answered from
// the caller's own tests, incidents and agents, and only from those that the caller may read.
func TestAQuestionAboutTheStateOfThingsStaysInItsTenant(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	socket := httptest.NewTLSServer(f.server.Handler())
	t.Cleanup(socket.Close)
	owner, other := f.tenants[0], f.tenants[1]
	now := time.Now().UTC()
	f.server.latestResults = NewLatestResults(0)
	for i, tenant := range f.tenants {
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			may := []string{"ai.query", permTestRead, permAgentRead, permIncidentRead}
			if tenant == other {
				may = may[:2] // the neighbor's role may ask and read tests, and nothing else
			}
			for _, permission := range may {
				if err := (store.Roles{}).AddPermission(ctx, sc, f.roles[tenant], permission); err != nil {
					return err
				}
			}
			name, agent := []string{"Checkout", "Payroll"}[i], []string{"branch-berlin", "branch-lagos"}[i]
			test, err := (store.Tests{}).Create(ctx, sc, store.TestInput{Name: name, Type: "http", Target: "https://shop.example",
				IntervalSeconds: 60, TimeoutSeconds: 3, Enabled: true})
			if err != nil {
				return err
			}
			id := []string{"0a000000-0000-4000-8000-0000000000a1", "0a000000-0000-4000-8000-0000000000b1"}[i]
			if _, err := (store.Agents{}).Register(ctx, sc, id, agent, agent, "v1", "spiffe://probectl/tenant/"+tenant+"/agent/"+id, []string{"http"}); err != nil {
				return err
			}
			if _, err := (store.Incidents{}).Create(ctx, sc, incident.Incident{Severity: incident.SeverityCritical, Title: name + " cannot be reached",
				Target: "shop.example", StartedAt: now, LastSeenAt: now}); err != nil {
				return err
			}
			f.server.latestResults.Record(tenant, ResultView{Type: "http", Target: "https://shop.example", AgentID: id, ObservedAt: now,
				Error: "unexpected HTTP status 404 (want 200-399)", Attributes: map[string]string{otel.AttrTestID: test.ID}})
			return nil
		})
	}
	ask := func(tenant, question string) string {
		t.Helper()
		var answer aiAnswer
		raw := callSeasonalAPI(t, socket, f.tokens[tenant], http.MethodPost, "/v1/ai/ask", map[string]any{"question": question}, http.StatusOK)
		if err := json.Unmarshal(raw, &answer); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), map[string]string{owner: "Payroll", other: "Checkout"}[tenant]) ||
			strings.Contains(string(raw), map[string]string{owner: "lagos", other: "berlin"}[tenant]) {
			t.Errorf("the answer names something of the neighbor: %s", raw)
		}
		return answer.RootCause
	}
	fails := " (it answered with status 404, expected was 200-399)."
	if got, want := ask(owner, "What is wrong right now?"),
		`The only test fails: "Checkout"`+fails+` 1 incident is open: "Checkout cannot be reached". The only agent is online.`; got != want {
		t.Errorf("the owner is told %s\nwant %s", got, want)
	}
	// The neighbor may not read incidents or agents, so the answer does not speak of them.
	if got, want := ask(other, "What is wrong right now?"), `The only test fails: "Payroll"`+fails; got != want {
		t.Errorf("the neighbor is told %s\nwant %s", got, want)
	}
	if got := ask(owner, "Is branch-berlin online?"); !strings.HasPrefix(got, "The agent branch-berlin is online.") {
		t.Errorf("about its own agent the owner is told %s", got)
	}
	// About something that no test covers, everything else is no answer.
	if got := ask(owner, "Any issues with 192.0.2.0/24?"); strings.Contains(got, "Checkout") {
		t.Errorf("about a prefix without a test the owner is told %s", got)
	}
	// Its name is nothing to the neighbor, whether it exists or not.
	if got := ask(other, "Is branch-elsewhere online?"); strings.Contains(got, "is online") {
		t.Errorf("about an unknown agent the neighbor is told %s", got)
	}
}
