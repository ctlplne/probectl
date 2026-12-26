// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// firingNow is an evaluator with alerts that fire, which remembers who is on them.
type firingNow struct{ alerts []alert.ActiveAlert }

func (f *firingNow) Active() []alert.ActiveAlert { return slices.Clone(f.alerts) }
func (f *firingNow) Silence(string, time.Duration) (alert.ActiveAlert, error) {
	return alert.ActiveAlert{}, alert.ErrNotActive
}
func (f *firingNow) Acknowledge(fingerprint, by string) (alert.ActiveAlert, error) {
	for i := range f.alerts {
		if f.alerts[i].Fingerprint == fingerprint {
			f.alerts[i].AckedBy = by
			return f.alerts[i], nil
		}
	}
	return alert.ActiveAlert{}, alert.ErrNotActive
}

// Nobody could say "I am on it": an incident only knew "Resolve", an alert's "Acknowledge" was seen nowhere else, and a note
// was signed with 36 characters.
func TestSomebodyTakesAnIncident(t *testing.T) {
	srv, db := setupSessionAPI(t, auth.Identity{})
	h := srv.Handler()
	tenant, elsewhere := freshTenant(t, db, "taken"), freshTenant(t, db, "taken-elsewhere")
	works := []string{permIncidentRead, permIncidentWrite, permAlertRead, permAlertWrite, permAuditRead}
	sam, asSam := directoryPrincipal(t, db, tenant, "sam@example.com", works...)
	dana, asDana := directoryPrincipal(t, db, tenant, "dana@example.com", works...)
	_, asBo := directoryPrincipal(t, db, tenant, "bo@example.com", permIncidentRead)
	_, asStranger := directoryPrincipal(t, db, elsewhere, "eve@example.com", works...)
	if err := tenancy.InTenant(tenancy.WithTenant(context.Background(), tenancy.ID(tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		_, err := sc.Q.Exec(ctx, `UPDATE users SET display_name = 'Dana Reyes' WHERE id = $1`, dana)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	labels := func(agent string) map[string]string {
		return map[string]string{"test_id": "11111111-1111-4111-8111-111111111111", "agent_id": agent, "server_address": "shop.example"}
	}
	evaluator := &firingNow{}
	srv.WithAlertState(tenant, evaluator)
	correlator := BuildCorrelator(db.Pool(), 5*time.Minute, quietLog())
	failsFrom := func(rule, agent string) *incident.Incident {
		t.Helper()
		sig := signalFromAlert(alert.Alert{TenantID: tenant, RuleID: rule, RuleName: "Shop fails", Metric: "probectl_probe_success", Severity: alert.SeverityCritical,
			State: alert.StateFiring, Labels: labels(agent), At: time.Now().UTC()})
		inc, err := correlator.Ingest(context.Background(), sig)
		if err != nil {
			t.Fatal(err)
		}
		evaluator.alerts = append(evaluator.alerts, alert.ActiveAlert{Fingerprint: rule + "/" + agent, RuleID: rule, RuleName: "Shop fails", Metric: "probectl_probe_success", Labels: labels(agent), Since: time.Now().UTC()})
		return inc
	}
	inc := failsFrom("22222222-2222-4222-8222-222222222222", "agent-a")
	failsFrom("22222222-2222-4222-8222-222222222222", "agent-b")
	evaluator.alerts = append(evaluator.alerts, alert.ActiveAlert{Fingerprint: "something else", RuleID: "33333333-3333-4333-8333-333333333333", Metric: "probectl_agent_up", Labels: map[string]string{"agent_id": "agent-c"}})

	patch := func(token string, body map[string]any) (int, incident.Incident, string) {
		t.Helper()
		rec := bearerReq(t, h, http.MethodPatch, "/v1/incidents/"+inc.ID, tenant, token, body)
		var got incident.Incident
		said := rec.Body.String()
		if rec.Code == http.StatusOK {
			mustJSON(t, rec, &got)
		}
		return rec.Code, got, said
	}
	on := func() (who []string) {
		for _, a := range evaluator.alerts {
			who = append(who, a.AckedBy)
		}
		return who
	}

	if code, _, said := patch(asBo, map[string]any{"taken": true}); code != http.StatusForbidden {
		t.Fatalf("somebody who may only look took it: %d %s", code, said)
	}
	if rec := bearerReq(t, h, http.MethodPatch, "/v1/incidents/"+inc.ID, elsewhere, asStranger, map[string]any{"taken": true}); rec.Code != http.StatusNotFound {
		t.Fatalf("somebody of another tenant = %d, want 404: %s", rec.Code, rec.Body)
	}
	code, got, said := patch(asSam, map[string]any{"taken": true})
	if code != http.StatusOK || got.Taken == nil || got.Taken.By != "sam@example.com" || got.Taken.UserID != sam || got.Taken.At.IsZero() {
		t.Fatalf("Sam takes it = %d %s", code, said)
	}
	if want := []string{"sam@example.com", "sam@example.com", ""}; !slices.Equal(on(), want) {
		t.Fatalf("on the alerts = %q, want %q: both of the incident, and no other", on(), want)
	}

	// Everybody sees it, in the list and in the room, also who may only look.
	var list struct{ Items []incident.Incident }
	mustJSON(t, bearerReq(t, h, http.MethodGet, "/v1/incidents", tenant, asBo, nil), &list)
	var room incident.Incident
	mustJSON(t, bearerReq(t, h, http.MethodGet, "/v1/incidents/"+inc.ID, tenant, asBo, nil), &room)
	if len(list.Items) != 1 || list.Items[0].Taken == nil || list.Items[0].Taken.By != "sam@example.com" || room.Taken == nil || room.Taken.By != "sam@example.com" {
		t.Fatalf("list %+v, room %+v, want Sam in both", list.Items, room.Taken)
	}

	// One finds it from the test as well, whatever the incident is called.
	mustJSON(t, bearerReq(t, h, http.MethodGet, "/v1/incidents?test_id=11111111-1111-4111-8111-111111111111", tenant, asBo, nil), &list)
	if len(list.Items) != 1 || list.Items[0].ID != inc.ID || list.Items[0].Taken == nil {
		t.Fatalf("the incidents of the test = %+v", list.Items)
	}
	mustJSON(t, bearerReq(t, h, http.MethodGet, "/v1/incidents?test_id="+uuid(t), tenant, asBo, nil), &list)
	if len(list.Items) != 0 {
		t.Fatalf("the incidents of another test = %+v", list.Items)
	}
	if rec := bearerReq(t, h, http.MethodGet, "/v1/incidents?test_id=shop", tenant, asBo, nil); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("test_id=shop = %d, want 422", rec.Code)
	}

	// Dana presses the same button on a page that is a minute old.
	if code, _, said := patch(asDana, map[string]any{"taken": true}); code != http.StatusConflict || !strings.Contains(said, "sam@example.com has this incident since") {
		t.Fatalf("Dana, who did not see Sam on it = %d %s, want 409 and a name", code, said)
	}
	if code, got, said := patch(asDana, map[string]any{"taken": true, "taken_from": sam}); code != http.StatusOK || got.Taken == nil || got.Taken.By != "Dana Reyes" {
		t.Fatalf("Dana takes it over = %d %s", code, said)
	}
	if want := []string{"dana@example.com", "dana@example.com", ""}; !slices.Equal(on(), want) {
		t.Fatalf("on the alerts = %q, want %q", on(), want)
	}
	if code, _, said := patch(asSam, map[string]any{"taken": false}); code != http.StatusConflict {
		t.Fatalf("Sam gives back what is Dana's = %d %s", code, said)
	}

	// A note is signed with a name.
	note := bearerReq(t, h, http.MethodPost, "/v1/incidents/"+inc.ID+"/journal", tenant, asDana, map[string]any{"kind": "note", "body": "The provider knows."})
	var journal struct {
		Items []incidentJournalEntryResponse
	}
	mustJSON(t, bearerReq(t, h, http.MethodGet, "/v1/incidents/"+inc.ID+"/journal", tenant, asBo, nil), &journal)
	if note.Code != http.StatusCreated || !strings.Contains(note.Body.String(), `"author":"Dana Reyes"`) || len(journal.Items) != 1 || journal.Items[0].Author != "Dana Reyes" {
		t.Fatalf("note = %d %s, journal %+v, want Dana Reyes", note.Code, note.Body, journal.Items)
	}

	if code, got, said := patch(asDana, map[string]any{"taken": false}); code != http.StatusOK || got.Taken != nil {
		t.Fatalf("Dana gives it back = %d %s", code, said)
	}
	if want := []string{"", "", ""}; !slices.Equal(on(), want) {
		t.Fatalf("on the alerts = %q, want nobody", on())
	}

	// The other way round: whoever acknowledges an alert has its incident.
	rec := bearerReq(t, h, http.MethodPost, "/v1/alerts/active/ack", tenant, asSam, map[string]any{"fingerprint": evaluator.alerts[1].Fingerprint})
	mustJSON(t, bearerReq(t, h, http.MethodGet, "/v1/incidents/"+inc.ID, tenant, asBo, nil), &room)
	if rec.Code != http.StatusOK || room.Taken == nil || room.Taken.By != "sam@example.com" {
		t.Fatalf("acknowledged = %d %s, and the incident is with %+v, want Sam", rec.Code, rec.Body, room.Taken)
	}
	if want := []string{"sam@example.com", "sam@example.com", ""}; !slices.Equal(on(), want) {
		t.Fatalf("on the alerts = %q, want %q: the same failure at another place as well", on(), want)
	}
	if rec := bearerReq(t, h, http.MethodPost, "/v1/alerts/active/ack", tenant, asSam, map[string]any{"fingerprint": "it recovered"}); rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "this alert is over") {
		t.Fatalf("an alert that is over = %d %s", rec.Code, rec.Body)
	}

	// The trail says who was on it, and when.
	audited := bearerReq(t, h, http.MethodGet, "/v1/audit?limit=100", tenant, asSam, nil).Body.String()
	for _, action := range []string{"incident.take", "incident.release", "alert.acknowledge", "alert.unacknowledge"} {
		if !strings.Contains(audited, `"`+action+`"`) {
			t.Errorf("the audit trail has no %s", action)
		}
	}

	// What is over cannot be taken; what is opened again is nobody's.
	if rec := bearerReq(t, h, http.MethodPatch, "/v1/incidents/"+inc.ID, tenant, asSam, map[string]any{"status": "resolved"}); rec.Code != http.StatusOK {
		t.Fatalf("resolve = %d %s", rec.Code, rec.Body)
	}
	if code, _, said := patch(asDana, map[string]any{"taken": true, "taken_from": sam}); code != http.StatusConflict || !strings.Contains(said, "is over") {
		t.Fatalf("Dana takes what is over = %d %s", code, said)
	}
	if rec := bearerReq(t, h, http.MethodPatch, "/v1/incidents/"+inc.ID, tenant, asSam, map[string]any{"status": "open"}); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"taken"`) {
		t.Fatalf("opened again = %d %s, want nobody on it", rec.Code, rec.Body)
	}
	if err := tenancy.InTenant(tenancy.WithTenant(context.Background(), tenancy.ID(elsewhere)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		_, _, err := (store.Incidents{}).Take(ctx, sc, inc.ID, sam, "")
		return err
	}); err == nil {
		t.Fatal("the database gave the incident of one tenant to another")
	}
}
