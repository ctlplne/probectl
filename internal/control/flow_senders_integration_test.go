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
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	gouuid "github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/collectorlink"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/flow"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// TestFlowSendersStayInTheirTenant: a person names a router and the site it
// stands at; their own tenant's collector is told to take its flow, and traffic
// ranks by that name and site. Another tenant sees none of it, names the same
// address as it likes, and cannot ask as this tenant's collector.
func TestFlowSendersStayInTheirTenant(t *testing.T) {
	srv, db := setupSessionAPI(t, auth.Identity{})
	h := srv.Handler()
	ctx := context.Background()
	server := httptest.NewTLSServer(h)
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}

	type side struct {
		tenant, collector string
		admin, reader     *http.Cookie
		link              flow.SendersLink
		token             string
	}
	setup := func(slug string) side {
		t.Helper()
		out := side{tenant: freshTenant(t, db, slug), collector: gouuid.NewString()}
		if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(out.tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
			if _, err := (store.Agents{}).Register(ctx, sc, out.collector, "flows", "flow-1", "test", "", nil); err != nil {
				return err
			}
			return (store.Agents{}).MarkCollector(ctx, sc, out.collector, "flow")
		}); err != nil {
			t.Fatal(err)
		}
		session := func(who string, permissions ...string) *http.Cookie {
			email := who + "@" + slug + ".test"
			user := createUserWithPerms(t, db, out.tenant, email, nil, permissions...)
			value, err := srv.sessions.Issue(ctx, auth.Session{TenantID: out.tenant, UserID: user, Email: email, ExpiresAt: time.Now().Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			return &http.Cookie{Name: auth.SessionCookie, Value: value}
		}
		out.admin, out.reader = session("admin", "flow.read", "agent.write"), session("reader", "flow.read", "ai.query")
		user := createUserWithPerms(t, db, out.tenant, "collector@"+slug+".test", nil, flow.SendersPermission, "flow.read")
		token, err := auth.RandomToken()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.NewMCPTokens(db.Pool()).CreateWithLifetime(ctx, out.tenant, user, "flow collector", crypto.Hash([]byte(token)),
			time.Now().Add(time.Hour), []string{flow.SendersPermission}); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(t.TempDir(), "token")
		if err := os.WriteFile(file, []byte(token), 0o600); err != nil {
			t.Fatal(err)
		}
		if out.link, err = flow.NewSendersLink(flow.SendersConfig{Config: collectorlink.Config{APIURL: server.URL, CAFile: ca, TokenFile: file}}); err != nil {
			t.Fatal(err)
		}
		out.token = token
		return out
	}
	red, blue := setup("senders-red"), setup("senders-blue")
	call := func(c *http.Cookie, method, path, body string, want int, into any) string {
		t.Helper()
		rec := sessionReq(t, h, method, path, c, body)
		for _, next := range rec.Result().Cookies() {
			if next.Name == auth.SessionCookie && next.Value != "" {
				c.Value = next.Value
			}
		}
		if rec.Code != want {
			t.Fatalf("%s %s = %d %s, want %d", method, path, rec.Code, rec.Body, want)
		}
		if into != nil {
			if err := json.Unmarshal(rec.Body.Bytes(), into); err != nil {
				t.Fatal(err)
			}
		}
		return rec.Body.String()
	}
	ask := func(link flow.SendersLink, collector string) ([]string, error) {
		answer, err := link.Senders(ctx, flow.SendersQuestion{CollectorID: collector, Addresses: []string{"198.51.100.7"},
			Listeners: []flow.SenderListener{{Protocol: "ipfix", Port: 4739}}})
		return answer.Senders, err
	}
	type list struct {
		Items      []store.FlowSender
		Collectors []flowCollectorView
	}

	// Nobody is on a new tenant's list, and a collector that never asked says so.
	var found list
	call(red.admin, http.MethodGet, "/v1/flow-senders", "", http.StatusOK, &found)
	if len(found.Items) != 0 || len(found.Collectors) != 1 || found.Collectors[0].TakesList || found.Collectors[0].ID != red.collector {
		t.Fatalf("a new tenant's list = %+v", found)
	}
	if got, err := ask(red.link, red.collector); err != nil || len(got) != 0 {
		t.Fatalf("an empty list = %v, %v", got, err)
	}

	// One router at a time, by someone who may.
	const router = "/v1/flow-senders/192.0.2.1"
	call(red.reader, http.MethodPut, router, `{"name":"edge"}`, http.StatusForbidden, nil)
	for _, bad := range []string{"192.0.2.0%2F24", "0.0.0.0", "224.0.0.1", "router.example"} {
		call(red.admin, http.MethodPut, "/v1/flow-senders/"+bad, `{"name":"edge"}`, http.StatusUnprocessableEntity, nil)
	}
	call(red.admin, http.MethodPut, router, `{"name":"`+strings.Repeat("x", 121)+`"}`, http.StatusUnprocessableEntity, nil)
	call(red.admin, http.MethodPut, router, `{"name":" hq-edge-1 ","site":"HQ"}`, http.StatusOK, nil)
	call(red.admin, http.MethodPut, "/v1/flow-senders/192.0.2.2", `{"name":"hq-edge-2","site":"HQ"}`, http.StatusOK, nil)
	call(red.admin, http.MethodPut, "/v1/flow-senders/"+url.PathEscape("2001:db8::1"), `{}`, http.StatusOK, nil)
	call(blue.admin, http.MethodPut, router, `{"name":"warehouse"}`, http.StatusOK, nil)

	// Each collector gets its own tenant's list, and only its own.
	if got, err := ask(red.link, red.collector); err != nil || !reflect.DeepEqual(got, []string{"192.0.2.1", "192.0.2.2", "2001:db8::1"}) {
		t.Fatalf("red's collector got %v, %v", got, err)
	}
	if got, err := ask(blue.link, blue.collector); err != nil || !reflect.DeepEqual(got, []string{"192.0.2.1"}) {
		t.Fatalf("blue's collector got %v, %v", got, err)
	}
	if got, err := ask(blue.link, red.collector); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("blue asked as red's collector: %v, %v", got, err)
	}
	// Its token opens nothing else, not even what its owner may read.
	req := httptest.NewRequest(http.MethodGet, "/v1/flow-senders", nil)
	req.Header.Set("Authorization", "Bearer "+red.token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("a collector's token read the console's list: %d", rec.Code)
	}

	found = list{}
	call(red.reader, http.MethodGet, "/v1/flow-senders", "", http.StatusOK, &found)
	if len(found.Items) != 3 || found.Items[0].Name != "2001:db8::1" || found.Items[1].Name != "hq-edge-1" || found.Items[1].Site != "HQ" {
		t.Fatalf("red's routers = %+v", found.Items)
	}
	if c := found.Collectors[0]; !c.TakesList || !reflect.DeepEqual(c.Addresses, []string{"198.51.100.7"}) ||
		!reflect.DeepEqual(c.Listeners, []flow.SenderListener{{Protocol: "ipfix", Port: 4739}}) {
		t.Fatalf("red's collector says %+v", c)
	}

	// Traffic ranks by what each tenant calls its routers.
	now := time.Now().UTC()
	var rows []flowstore.Row
	for _, one := range []struct {
		tenant, exporter string
		bytes            uint64
	}{{red.tenant, "192.0.2.1", 100}, {red.tenant, "192.0.2.2", 200}, {red.tenant, "192.0.2.3", 50}, {blue.tenant, "192.0.2.1", 9000}} {
		rows = append(rows, flowstore.Row{TenantID: one.tenant, AgentID: "c", Exporter: one.exporter, Protocol: "ipfix", TS: now, StartTS: now,
			SrcAddr: "10.0.0.1", DstAddr: "10.0.0.2", SrcPort: 443, DstPort: 51000, BytesScaled: one.bytes, PacketsScaled: 1})
	}
	if err := srv.flowStore.Insert(ctx, rows); err != nil {
		t.Fatal(err)
	}
	top := func(c *http.Cookie, query string) (out []string) {
		t.Helper()
		var got struct{ Items []flowstore.TopRow }
		call(c, http.MethodGet, "/v1/flows/top?"+query, "", http.StatusOK, &got)
		for _, row := range got.Items {
			out = append(out, strings.TrimSpace(row.Key+" "+row.Detail))
		}
		return out
	}
	for query, want := range map[string][]string{
		"by=site":                       {"HQ", "192.0.2.3"},
		"by=exporter":                   {"192.0.2.2 hq-edge-2", "192.0.2.1 hq-edge-1", "192.0.2.3"},
		"by=exporter&filter=site:HQ":    {"192.0.2.2 hq-edge-2", "192.0.2.1 hq-edge-1"},
		"by=port":                       {"443 HTTPS"},
		"by=src&filter=site:192.0.2.3":  {"10.0.0.1"},
		"by=src&filter=site:warehouse":  nil,
		"by=exporter&filter=site:other": nil,
	} {
		if got := top(red.reader, query); !reflect.DeepEqual(got, want) {
			t.Errorf("red's %s = %v, want %v", query, got, want)
		}
	}
	if got := top(blue.reader, "by=site"); !reflect.DeepEqual(got, []string{"warehouse"}) {
		t.Errorf("blue's traffic by site = %v", got)
	}

	// The Explorer ranks them the same way, and narrows by name or by address.
	explore := func(c *http.Cookie, grouping, filter string) (out []string) {
		t.Helper()
		var got struct{ Rows []map[string]any }
		call(c, http.MethodPost, "/v1/explorer/query", `{"question":"q","source":"flow","dimensions":["site"],"groupings":[`+grouping+`],"measures":["bps"],"visualization":"table","limit":100,"filters":{`+filter+`}}`, http.StatusOK, &got)
		for _, row := range got.Rows {
			out = append(out, row["site"].(string))
		}
		return out
	}
	for name, one := range map[string]struct {
		got, want []string
	}{
		"by site":                {explore(red.reader, `"site"`, ``), []string{"HQ", "192.0.2.3"}},
		"one site":               {explore(red.reader, `"site"`, `"site":"HQ"`), []string{"HQ"}},
		"one router's address":   {explore(red.reader, `"site"`, `"site":"192.0.2.1"`), []string{"192.0.2.1"}},
		"over time, one site":    {explore(red.reader, ``, `"site":"HQ"`), []string{"HQ", "HQ"}},
		"over time, one address": {explore(red.reader, ``, `"site":"192.0.2.3"`), []string{"192.0.2.3"}},
		"another tenant":         {explore(blue.reader, `"site"`, ``), []string{"warehouse"}},
	} {
		if !reflect.DeepEqual(one.got, one.want) {
			t.Errorf("explorer, %s = %v, want %v", name, one.got, one.want)
		}
	}

	// Off the list, and not another tenant's to take off.
	call(blue.admin, http.MethodDelete, "/v1/flow-senders/192.0.2.2", "", http.StatusNotFound, nil)
	call(red.admin, http.MethodDelete, router, "", http.StatusNoContent, nil)
	call(red.admin, http.MethodDelete, router, "", http.StatusNotFound, nil)
	if got, _ := ask(red.link, red.collector); !reflect.DeepEqual(got, []string{"192.0.2.2", "2001:db8::1"}) {
		t.Fatalf("after the removal red's collector got %v", got)
	}
	if got, _ := ask(blue.link, blue.collector); !reflect.DeepEqual(got, []string{"192.0.2.1"}) {
		t.Fatalf("red's removal changed blue's list: %v", got)
	}

	// Every change is on record; a question that brings nothing new is not.
	for range 3 {
		if _, err := ask(red.link, red.collector); err != nil {
			t.Fatal(err)
		}
	}
	counts := map[string]int{}
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(red.tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		found, err := sc.Q.Query(ctx, `SELECT action, count(*) FROM audit_events WHERE tenant_id = $1 AND action LIKE 'flow.sender%' GROUP BY action`, red.tenant)
		if err != nil {
			return err
		}
		defer found.Close()
		for found.Next() {
			var action string
			var n int
			if err := found.Scan(&action, &n); err != nil {
				return err
			}
			counts[action] = n
		}
		return found.Err()
	}); err != nil {
		t.Fatal(err)
	}
	if want := map[string]int{"flow.sender_save": 3, "flow.sender_remove": 1, "flow.senders_collect": 3}; !reflect.DeepEqual(counts, want) {
		t.Fatalf("audit records = %v, want %v", counts, want)
	}
}
