// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package terraformprovider

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

// api is a server that answers what it is told to, and writes down what it is asked.
type api struct {
	*httptest.Server
	answers map[string]string // by method and path
	asked   []string
}

func newAPI(t *testing.T, answers map[string]string) (*api, *client) {
	t.Helper()
	a := &api{answers: answers}
	a.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		a.asked = append(a.asked, strings.TrimSpace(r.Method+" "+r.URL.Path+" "+string(body)))
		answer, known := a.answers[r.Method+" "+r.URL.Path]
		if !known {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if answer == "" {
			w.WriteHeader(http.StatusNoContent)
		}
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(a.Close)
	return a, testClient(a.URL, "tenant-a", "token-a")
}

func (a *api) expect(t *testing.T, want ...string) {
	t.Helper()
	if !slices.Equal(a.asked, want) {
		t.Errorf("the server was asked\n  %s\nwant\n  %s", strings.Join(a.asked, "\n  "), strings.Join(want, "\n  "))
	}
	a.asked = nil
}

// changed is the data of a resource whose configuration changes, as apply passes it to an update.
func changed(t *testing.T, resource *schema.Resource, d *schema.ResourceData, config map[string]any) *schema.ResourceData {
	t.Helper()
	diff, err := resource.Diff(t.Context(), d.State(), terraform.NewResourceConfigRaw(config), nil)
	if err != nil {
		t.Fatal(err)
	}
	next, err := schema.InternalMap(resource.Schema).Data(d.State(), diff)
	if err != nil {
		t.Fatal(err)
	}
	return next
}

// `terraform destroy` said that 51 resources were destroyed, and the mail channel was still there (DPR-1435).
func TestDestroyTakesAwayWhatWasMade(t *testing.T) {
	server, meta := newAPI(t, map[string]string{"POST /v1/slos/definitions": `{"id":"s 1"}`, "PUT /v1/slos/definitions/s 1": `{"id":"s 1"}`, "DELETE /v1/slos/definitions/s 1": "",
		"PUT /v1/tests/t-1/tags": `{"test_id":"t-1"}`})
	resource := resourceAPIResource()
	d := schema.TestResourceDataRaw(t, resource.Schema, map[string]any{"method": "POST", "path": "/v1/slos/definitions", "body": `{"a":1}`})
	assertNoDiagnostics(t, resource.CreateContext(t.Context(), d, meta))
	// A changed body made a second object, because it was sent as another POST.
	d = changed(t, resource, d, map[string]any{"method": "POST", "path": "/v1/slos/definitions", "body": `{"a":2}`})
	assertNoDiagnostics(t, resource.UpdateContext(t.Context(), d, meta))
	if said := resource.DeleteContext(t.Context(), d, meta); len(said) != 0 || d.Id() != "" {
		t.Errorf("destroy says %v and keeps %q", said, d.Id())
	}
	server.expect(t, `POST /v1/slos/definitions {"a":1}`, `PUT /v1/slos/definitions/s 1 {"a":2}`, "DELETE /v1/slos/definitions/s 1")

	// What a PUT made has no address that anybody could know. Then destroy says that it is still there.
	d = schema.TestResourceDataRaw(t, resource.Schema, map[string]any{"method": "PUT", "path": "/v1/tests/t-1/tags", "body": `{"tags":{}}`, "id_attribute": "test_id"})
	assertNoDiagnostics(t, resource.CreateContext(t.Context(), d, meta))
	said := resource.DeleteContext(t.Context(), d, meta)
	if len(said) != 1 || said[0].Severity != diag.Warning || !strings.Contains(said[0].Detail, "/v1/tests/t-1/tags made is still there") {
		t.Errorf("destroy says %v, want a warning that nothing was deleted", said)
	}
	server.expect(t, `PUT /v1/tests/t-1/tags {"tags":{}}`)
}

func TestAChannelIsMadeReadChangedAndRemoved(t *testing.T) {
	const list = `{"items":[{"id":"other","name":"x","type":"slack"},{"id":"c-1","name":"NOC","type":"email","to":"n***","recipients":["noc@corp.example"],"incidents":"warning","summary":"weekly","summary_hour":17,"summary_time_zone":"Asia/Kolkata"}]}`
	server, meta := newAPI(t, map[string]string{"POST /v1/notification-channels": `{"id":"c-1"}`, "GET /v1/notification-channels": list, "PUT /v1/notification-channels/c-1": `{"id":"c-1"}`, "DELETE /v1/notification-channels/c-1": ""})
	resource := New().ResourcesMap["probectl_notification_channel"]
	config := map[string]any{"name": "NOC", "type": "email", "recipients": []any{"noc@corp.example"}, "incidents": "warning", "summary": "weekly", "summary_hour": 17}
	d := schema.TestResourceDataRaw(t, resource.Schema, config)
	assertNoDiagnostics(t, resource.CreateContext(t.Context(), d, meta))
	server.expect(t, `POST /v1/notification-channels {"incidents":"warning","name":"NOC","recipients":["noc@corp.example"],"summary":"weekly","summary_hour":17,"type":"email"}`, "GET /v1/notification-channels")
	if again, err := resource.Diff(t.Context(), d.State(), terraform.NewResourceConfigRaw(config), nil); err != nil || again != nil && len(again.Attributes) > 0 {
		t.Errorf("a second plan is not empty: %v, %v", again, err)
	}
	// Somebody turned the summary off in the console. The next plan shows it.
	server.answers["GET /v1/notification-channels"] = strings.Replace(list, `"weekly"`, `"none"`, 1)
	assertNoDiagnostics(t, resource.ReadContext(t.Context(), d, meta))
	if drift, err := resource.Diff(t.Context(), d.State(), terraform.NewResourceConfigRaw(config), nil); err != nil || drift == nil || drift.Attributes["summary"] == nil {
		t.Errorf("the change of somebody else does not show: %v, %v", drift, err)
	}
	server.asked = nil
	assertNoDiagnostics(t, resource.DeleteContext(t.Context(), d, meta))
	server.expect(t, "DELETE /v1/notification-channels/c-1")
	// It is gone: the next plan makes it again.
	server.answers["GET /v1/notification-channels"] = `{"items":[]}`
	d.SetId("c-1")
	if assertNoDiagnostics(t, resource.ReadContext(t.Context(), d, meta)); d.Id() != "" {
		t.Errorf("a channel that is gone stays in the state as %q", d.Id())
	}
}

func TestASilenceIsTheSameHoweverItsTimesAreWritten(t *testing.T) {
	server, meta := newAPI(t, map[string]string{"POST /v1/alerts/maintenance": `{"id":"w-1"}`, "DELETE /v1/alerts/maintenance/w-1": "",
		"GET /v1/alerts/maintenance": `{"items":[{"id":"w-1","name":"Release","starts_at":"2027-01-10T22:00:00Z","ends_at":"2027-01-10T23:00:00Z","rule_ids":["r-1"],"match":{"test_id":"t-1"}}]}`})
	resource := New().ResourcesMap["probectl_maintenance_window"]
	config := map[string]any{"name": "Release", "starts_at": "2027-01-11T03:30:00+05:30", "ends_at": "2027-01-10T23:00:00Z", "rule_ids": []any{"r-1"}, "match": map[string]any{"test_id": "t-1"}}
	d := schema.TestResourceDataRaw(t, resource.Schema, config)
	assertNoDiagnostics(t, resource.CreateContext(t.Context(), d, meta))
	if again, err := resource.Diff(t.Context(), d.State(), terraform.NewResourceConfigRaw(config), nil); err != nil || again != nil && len(again.Attributes) > 0 {
		t.Errorf("a second plan is not empty: %v, %v", again, err)
	}
	server.asked = nil
	assertNoDiagnostics(t, resource.UpdateContext(t.Context(), d, meta))
	var sent map[string]any
	if _, body, _ := strings.Cut(server.asked[0], "{"); json.Unmarshal([]byte("{"+body), &sent) != nil || sent["id"] != "w-1" {
		t.Errorf("a changed window is sent as %q, want its own id in it", server.asked[0])
	}
	server.asked = nil
	assertNoDiagnostics(t, resource.DeleteContext(t.Context(), d, meta))
	server.expect(t, "DELETE /v1/alerts/maintenance/w-1")
}

func TestATestHasItsTags(t *testing.T) {
	server, meta := newAPI(t, map[string]string{"POST /v1/tests": `{"id":"t-1"}`, "PUT /v1/tests/t-1/tags": `{}`,
		"GET /v1/tests/t-1":           `{"id":"t-1","name":"shop","type":"http","target":"https://shop.example/","interval_seconds":60,"timeout_seconds":10,"enabled":true}`,
		"POST /v1/tags/tests/resolve": `{"items":[{"target_id":"t-1","items":[{"key":"region","value":"north","source":"manual"},{"key":"owner","value":"netbox","source":"netbox"}]}]}`})
	resource := resourceTest()
	config := map[string]any{"name": "shop", "type": "http", "target": "https://shop.example/", "tags": map[string]any{"region": "north"}}
	d := schema.TestResourceDataRaw(t, resource.Schema, config)
	assertNoDiagnostics(t, resource.CreateContext(t.Context(), d, meta))
	if !slices.Contains(server.asked, `PUT /v1/tests/t-1/tags {"tags":{"region":"north"}}`) {
		t.Errorf("the tags were not set: %q", server.asked)
	}
	if d.Get("timeout_seconds") != 10 {
		t.Errorf("a web page has a timeout of %v seconds, want what the server gives it", d.Get("timeout_seconds"))
	}
	// The tag of an import is not in the configuration, and is no difference.
	if again, err := resource.Diff(t.Context(), d.State(), terraform.NewResourceConfigRaw(config), nil); err != nil || again != nil && len(again.Attributes) > 0 {
		t.Errorf("a second plan is not empty: %v, %v", again, err)
	}
	// A test without tags needs no right to read them.
	server.asked = nil
	plain := schema.TestResourceDataRaw(t, resource.Schema, map[string]any{"name": "shop", "type": "http", "target": "https://shop.example/"})
	assertNoDiagnostics(t, resource.CreateContext(t.Context(), plain, meta))
	if slices.ContainsFunc(server.asked, func(one string) bool { return strings.Contains(one, "tags") }) {
		t.Errorf("a test without tags asked %q", server.asked)
	}
}
