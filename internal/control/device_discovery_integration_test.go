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
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	gouuid "github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// TestDeviceDiscoveryScanReviewAddStaysInItsTenant (blind test G3): an admin
// queues a scan on one of the tenant's device collectors; the collector,
// holding a token that can do nothing else, pulls it, reports what answered
// (only addresses inside the job's ranges with its credentials are kept);
// the admin approves a device and the collector is told to poll it. Another
// tenant sees none of it and cannot pull another tenant's work.
func TestDeviceDiscoveryScanReviewAddStaysInItsTenant(t *testing.T) {
	srv, db := setupSessionAPI(t, auth.Identity{})
	h := srv.Handler()
	ctx := context.Background()
	tenantA := freshTenant(t, db, "disco-a")
	tenantB := freshTenant(t, db, "disco-b")
	in := func(tenant string, fn func(context.Context, tenancy.Scope) error) {
		t.Helper()
		if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), db.Pool(), fn); err != nil {
			t.Fatal(err)
		}
	}
	collector := func(tenant string) string {
		id := gouuid.NewString()
		in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			if _, err := (store.Agents{}).Register(ctx, sc, id, "device-collector", "dc-1", "test", "", nil); err != nil {
				return err
			}
			return (store.Agents{}).MarkCollector(ctx, sc, id, "device")
		})
		return id
	}
	collectorA, collectorB := collector(tenantA), collector(tenantB)

	adminA := createUserWithPerms(t, db, tenantA, "admin@disco-a.test", nil, "agent.read", "agent.write")
	adminB := createUserWithPerms(t, db, tenantB, "admin@disco-b.test", nil, "agent.read", "agent.write")
	session := func(tenant, user, email string) *http.Cookie {
		sess, err := srv.sessions.Issue(ctx, auth.Session{TenantID: tenant, UserID: user, Email: email, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return &http.Cookie{Name: auth.SessionCookie, Value: sess}
	}
	cookieA, cookieB := session(tenantA, adminA, "admin@disco-a.test"), session(tenantB, adminB, "admin@disco-b.test")
	as := func(c *http.Cookie, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		raw := ""
		if body != nil {
			b, _ := json.Marshal(body)
			raw = string(b)
		}
		rec := sessionReq(t, h, method, path, c, raw)
		for _, next := range rec.Result().Cookies() {
			if next.Name == auth.SessionCookie && next.Value != "" {
				c.Value = next.Value
			}
		}
		return rec
	}
	// The collector's token holds only device.discovery.collect.
	token := func(tenant, email string) string {
		user := createUserWithPerms(t, db, tenant, email, nil, "device.discovery.collect", "test.read")
		tok, err := auth.RandomToken()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.NewMCPTokens(db.Pool()).CreateWithLifetime(ctx, tenant, user, "device collector", crypto.Hash([]byte(tok)),
			time.Now().Add(time.Hour), []string{"device.discovery.collect"}); err != nil {
			t.Fatal(err)
		}
		return tok
	}
	tokA, tokB := token(tenantA, "collector@disco-a.test"), token(tenantB, "collector@disco-b.test")
	bearer := func(tok, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	pull := func(tok, collectorID string) (device.DiscoveryWork, int) {
		t.Helper()
		rec := bearer(tok, http.MethodPost, "/v1/device-discovery/work", map[string]string{"collector_id": collectorID})
		var w device.DiscoveryWork
		_ = json.Unmarshal(rec.Body.Bytes(), &w)
		return w, rec.Code
	}

	// What the console says of tenant A's collector: "false", then "true" once it asked for work,
	// with the names of its credentials as soon as it says them.
	says := func() string {
		t.Helper()
		var list struct {
			Items []map[string]any `json:"items"`
		}
		rec := as(cookieA, http.MethodGet, "/v1/device-discovery/collectors", nil)
		if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Items) != 1 || list.Items[0]["id"] != collectorA {
			t.Fatalf("collectors = %d %s", rec.Code, rec.Body)
		}
		said, named := list.Items[0]["credentials"]
		if !named {
			return fmt.Sprint(list.Items[0]["linked"])
		}
		return fmt.Sprint(list.Items[0]["linked"], " ", said)
	}
	if got := says(); got != "false" {
		t.Fatalf("a collector that never asked for work reads %q", got)
	}

	// The collector token can do nothing else.
	if rec := bearer(tokA, http.MethodGet, "/v1/tests", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("collector token read tests: %d", rec.Code)
	}

	// 1. Unsafe or foreign scans are refused; a good one is queued.
	job := map[string]any{"name": "lab", "collector_id": collectorA, "ranges": []string{"127.0.0.0/30"},
		"credentials": []map[string]string{{"name": "snmp-lab", "transport": "snmpv2c"}}, "rescan_hours": 24}
	public := map[string]any{"name": "lab", "collector_id": collectorA, "ranges": []string{"8.8.8.0/24"},
		"credentials": []map[string]string{{"name": "snmp-lab", "transport": "snmpv2c"}}}
	if rec := as(cookieA, http.MethodPost, "/v1/device-discovery/jobs", public); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("public range = %d %s, want 422", rec.Code, rec.Body)
	}
	foreign := map[string]any{"name": "lab", "collector_id": collectorB, "ranges": []string{"127.0.0.0/30"},
		"credentials": []map[string]string{{"name": "snmp-lab", "transport": "snmpv2c"}}}
	if rec := as(cookieA, http.MethodPost, "/v1/device-discovery/jobs", foreign); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("another tenant's collector = %d %s, want 422", rec.Code, rec.Body)
	}
	rec := as(cookieA, http.MethodPost, "/v1/device-discovery/jobs", job)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var created store.DeviceDiscoveryJob
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}

	// 2. Only tenant A's collector gets the job, once. A pull is also the
	// collector's heartbeat, so age its row first and watch who refreshes it.
	in(tenantA, func(ctx context.Context, sc tenancy.Scope) error {
		_, err := sc.Q.Exec(ctx, `UPDATE agents SET last_seen_at = now() - interval '2 hours', status = 'offline' WHERE id = $1`, collectorA)
		return err
	})
	seenA := func() (*time.Time, string) {
		t.Helper()
		var at *time.Time
		var status string
		in(tenantA, func(ctx context.Context, sc tenancy.Scope) error {
			return sc.Q.QueryRow(ctx, `SELECT last_seen_at, status FROM agents WHERE id = $1`, collectorA).Scan(&at, &status)
		})
		return at, status
	}
	if _, code := pull(tokB, collectorA); code != http.StatusNotFound {
		t.Fatalf("tenant B pulled tenant A's collector: %d", code)
	}
	if at, status := seenA(); status != "offline" || at == nil || time.Since(*at) < time.Hour {
		t.Fatalf("tenant B's refused pull touched tenant A's collector: %v %s", at, status)
	}
	work, code := pull(tokA, collectorA)
	if code != http.StatusOK || len(work.Jobs) != 1 || work.Jobs[0].ID != created.ID || work.Jobs[0].TenantID != tenantA ||
		work.Jobs[0].Credentials[0].Name != "snmp-lab" || len(work.Devices) != 0 {
		t.Fatalf("first pull = %d %+v", code, work)
	}
	if at, status := seenA(); status != "online" || at == nil || time.Since(*at) > time.Minute {
		t.Fatalf("a pull did not mark the collector seen: %v %s", at, status)
	}
	if again, _ := pull(tokA, collectorA); len(again.Jobs) != 0 {
		t.Fatalf("a running job was handed out twice: %+v", again)
	}
	if got := says(); got != "true" {
		t.Fatalf("a collector of a version that does not name its credentials reads %q", got)
	}
	for said, want := range map[string]string{
		`[]`: "true []",
		`[{"name":"gnmi","transports":["gnmi"]}]`: "true [map[name:gnmi transports:[gnmi]]]",
	} {
		body := json.RawMessage(`{"collector_id":"` + collectorA + `","credentials":` + said + `}`)
		if rec := bearer(tokA, http.MethodPost, "/v1/device-discovery/work", body); rec.Code != http.StatusOK {
			t.Fatalf("pull with %s = %d %s", said, rec.Code, rec.Body)
		}
		if got := says(); got != want {
			t.Fatalf("a collector that said %s reads %q, want %q", said, got, want)
		}
	}

	// 3. The report keeps only addresses inside the ranges with the job's credentials.
	report := func(devs ...device.DiscoveredDevice) int {
		t.Helper()
		rec := bearer(tokA, http.MethodPost, "/v1/device-discovery/jobs/"+created.ID+"/results",
			map[string]any{"collector_id": collectorA, "devices": devs})
		var out map[string]int
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
			t.Fatalf("report = %d %s", rec.Code, rec.Body)
		}
		return out["kept"]
	}
	dev := func(addr, cred string) device.DiscoveredDevice {
		return device.DiscoveredDevice{Address: addr, SysName: "sw-" + addr, Credential: cred, Transport: "snmpv2c", Role: "switch", Confidence: 0.9}
	}
	if kept := report(dev("127.0.0.1", "snmp-lab"), dev("127.0.0.2", "snmp-lab"), dev("10.9.9.9", "snmp-lab"), dev("127.0.0.3", "stolen")); kept != 2 {
		t.Fatalf("kept %d devices, want the 2 inside the range with the job's credential", kept)
	}
	var view deviceDiscoveryJobView
	if rec := as(cookieA, http.MethodGet, "/v1/device-discovery/jobs/"+created.ID, nil); rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &view) != nil {
		t.Fatalf("get job = %d %s", rec.Code, rec.Body)
	}
	if view.Job.Status != "review" || len(view.Results) != 2 || view.Job.NextRunAt == nil || time.Until(*view.Job.NextRunAt) < 23*time.Hour {
		t.Fatalf("job after report = %+v (%d results)", view.Job, len(view.Results))
	}
	if view.Job.Answered != 2 || view.Job.Pending != 2 {
		t.Fatalf("counts after report = answered %d, pending %d; want 2, 2", view.Job.Answered, view.Job.Pending)
	}

	// 4. Tenant B sees nothing and cannot review it.
	var listB struct{ Items []store.DeviceDiscoveryJob }
	if rec := as(cookieB, http.MethodGet, "/v1/device-discovery/jobs", nil); rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &listB) != nil || len(listB.Items) != 0 {
		t.Fatalf("tenant B list = %d %s", rec.Code, rec.Body)
	}
	for _, path := range []string{"/v1/device-discovery/jobs/" + created.ID} {
		if rec := as(cookieB, http.MethodGet, path, nil); rec.Code != http.StatusNotFound {
			t.Fatalf("tenant B read %s: %d", path, rec.Code)
		}
	}
	if rec := as(cookieB, http.MethodPost, "/v1/device-discovery/jobs/"+created.ID+"/review", map[string]any{"approve": []string{"127.0.0.1"}}); rec.Code != http.StatusNotFound {
		t.Fatalf("tenant B reviewed tenant A's job: %d %s", rec.Code, rec.Body)
	}

	// 5. Approve one, ignore one: the collector is told to poll the approved one.
	if rec := as(cookieA, http.MethodPost, "/v1/device-discovery/jobs/"+created.ID+"/review",
		map[string]any{"approve": []string{"127.0.0.1"}, "ignore": []string{"127.0.0.2"}}); rec.Code != http.StatusOK {
		t.Fatalf("review = %d %s", rec.Code, rec.Body)
	}
	work, _ = pull(tokA, collectorA)
	if len(work.Devices) != 1 || work.Devices[0].Address != "127.0.0.1" || work.Devices[0].Credential != "snmp-lab" {
		t.Fatalf("approved devices = %+v", work.Devices)
	}

	// Its counters can be streamed too, by its own tenant, once it is monitored.
	stream := "/v1/device-discovery/jobs/" + created.ID + "/stream"
	on := map[string]any{"address": "127.0.0.1", "credential": "gnmi-lab", "port": 57400}
	if rec := as(cookieB, http.MethodPost, stream, on); rec.Code != http.StatusNotFound {
		t.Fatalf("tenant B streamed tenant A's device: %d %s", rec.Code, rec.Body)
	}
	if rec := as(cookieA, http.MethodPost, stream, map[string]any{"address": "127.0.0.2", "credential": "gnmi-lab"}); rec.Code != http.StatusNotFound {
		t.Fatalf("an ignored device was streamed: %d %s", rec.Code, rec.Body)
	}
	if rec := as(cookieA, http.MethodPost, stream, map[string]any{"address": "127.0.0.1", "credential": "not a name"}); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("a credential that is no name: %d %s", rec.Code, rec.Body)
	}
	if rec := as(cookieA, http.MethodPost, stream, on); rec.Code != http.StatusOK {
		t.Fatalf("stream = %d %s", rec.Code, rec.Body)
	}
	work, _ = pull(tokA, collectorA)
	if len(work.Devices) != 2 || work.Devices[1] != (device.ManagedDevice{Address: "127.0.0.1", Port: 57400, Transport: "gnmi", Credential: "gnmi-lab"}) {
		t.Fatalf("work with streaming on = %+v", work.Devices)
	}
	monitored := func(c *http.Cookie) (out struct{ Items []store.MonitoredDevice }) {
		t.Helper()
		if rec := as(c, http.MethodGet, "/v1/device-discovery/devices", nil); rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
			t.Fatalf("monitored devices = %d %s", rec.Code, rec.Body)
		}
		return out
	}
	if got := monitored(cookieA).Items; len(got) != 1 || got[0].CollectorID != collectorA || got[0].Stream == nil || got[0].Stream.Port != 57400 {
		t.Fatalf("tenant A's monitored devices = %+v", got)
	}
	if got := monitored(cookieB).Items; len(got) != 0 {
		t.Fatalf("tenant B sees tenant A's devices: %+v", got)
	}
	if rec := as(cookieA, http.MethodPost, stream, map[string]any{"address": "127.0.0.1"}); rec.Code != http.StatusOK {
		t.Fatalf("stop streaming = %d %s", rec.Code, rec.Body)
	}
	if work, _ = pull(tokA, collectorA); len(work.Devices) != 1 {
		t.Fatalf("work with streaming off = %+v", work.Devices)
	}

	// 6. A rescan keeps the decisions.
	if rec := as(cookieA, http.MethodPost, "/v1/device-discovery/jobs/"+created.ID+"/run", nil); rec.Code != http.StatusOK {
		t.Fatalf("run = %d %s", rec.Code, rec.Body)
	}
	if work, _ = pull(tokA, collectorA); len(work.Jobs) != 1 {
		t.Fatalf("rescan not handed out: %+v", work)
	}
	report(dev("127.0.0.1", "snmp-lab"), dev("127.0.0.2", "snmp-lab"))
	as(cookieA, http.MethodGet, "/v1/device-discovery/jobs/"+created.ID, nil)
	rec = as(cookieA, http.MethodGet, "/v1/device-discovery/jobs/"+created.ID, nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &view)
	decisions := map[string]string{}
	for _, r := range view.Results {
		decisions[r.Address] = r.Decision
	}
	if decisions["127.0.0.1"] != "approved" || decisions["127.0.0.2"] != "ignored" {
		t.Fatalf("decisions after rescan = %v", decisions)
	}
	// Nothing is left to decide, in the job and in the list.
	var listA struct{ Items []store.DeviceDiscoveryJob }
	if rec := as(cookieA, http.MethodGet, "/v1/device-discovery/jobs", nil); rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &listA) != nil || len(listA.Items) != 1 {
		t.Fatalf("tenant A list = %d %s", rec.Code, rec.Body)
	}
	if view.Job.Answered != 2 || view.Job.Pending != 0 || listA.Items[0].Answered != 2 || listA.Items[0].Pending != 0 {
		t.Fatalf("counts after review = job %d/%d, list %d/%d; want answered 2, pending 0",
			view.Job.Answered, view.Job.Pending, listA.Items[0].Answered, listA.Items[0].Pending)
	}

	// 7. Deleting the job stops polling its devices; every step was audited.
	if rec := as(cookieA, http.MethodDelete, "/v1/device-discovery/jobs/"+created.ID, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete = %d", rec.Code)
	}
	if work, _ = pull(tokA, collectorA); len(work.Devices) != 0 {
		t.Fatalf("devices of a deleted job still polled: %+v", work.Devices)
	}
	var actions []string
	in(tenantA, func(ctx context.Context, sc tenancy.Scope) error {
		rows, err := sc.Q.Query(ctx, `SELECT DISTINCT action FROM audit_events WHERE tenant_id = $1 AND action LIKE 'device.discovery_%' ORDER BY action`, tenantA)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a string
			if err := rows.Scan(&a); err != nil {
				return err
			}
			actions = append(actions, a)
		}
		return rows.Err()
	})
	want := []string{"device.discovery_claim", "device.discovery_create", "device.discovery_delete", "device.discovery_result", "device.discovery_review", "device.discovery_run"}
	if len(actions) != len(want) {
		t.Fatalf("audited %v, want %v", actions, want)
	}
}
