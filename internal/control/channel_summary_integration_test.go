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

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Two tenants ask for a summary. Each hears about its own network, once, with no more than
// the person who asked may read.
func TestAChannelGetsASummaryOfItsOwnNetwork(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	chat := &chatService{sent: map[string][]string{}}
	deps := alert.ChannelDeps{HTTPClient: chat}
	metrics, flows := tsdb.NewMemory(), flowstore.NewMemory()
	f.server.WithAlertChannelDeps(deps).WithTSDB(metrics).WithFlowStore(flows)
	socket := httptest.NewTLSServer(f.server.Handler())
	t.Cleanup(socket.Close)
	call := func(tenant, method, path string, body any, want int, into any) {
		t.Helper()
		raw := callSeasonalAPI(t, socket, f.tokens[tenant], method, path, body, want)
		if into != nil {
			if err := json.Unmarshal(raw, into); err != nil {
				t.Fatal(err)
			}
		}
	}
	const slack = "https://hooks.example.com/services/T0/B0/"
	now := time.Now()
	names := map[string]string{f.tenants[0]: "red", f.tenants[1]: "blue"}
	channels := map[string]notificationChannelView{}
	for tenant, name := range names {
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			for _, permission := range append([]string{permAlertRead, permAlertWrite}, summaryPermissions...) {
				if err := (store.Roles{}).AddPermission(ctx, sc, f.roles[tenant], permission); err != nil {
					return err
				}
			}
			for _, test := range []struct {
				name   string
				worked []float64
			}{{name + " shop", []float64{1, 1, 1, 0}}, {name + " dns", []float64{1, 1}}} {
				saved, err := (store.Tests{}).Create(ctx, sc, store.TestInput{Name: test.name, Type: "http", Target: "https://example.com", IntervalSeconds: 60, TimeoutSeconds: 3, Enabled: true})
				if err != nil {
					return err
				}
				for i, worked := range test.worked {
					at := now.Add(-time.Duration(i+1) * time.Second).UnixMilli()
					labels := map[string]string{"tenant_id": tenant, "test_id": saved.ID, "agent_id": "a"}
					if err := metrics.Write(ctx, []tsdb.Series{{Metric: "probectl_probe_success", Labels: labels, Value: worked, TimeMillis: at},
						{Metric: "probectl_probe_duration_seconds", Labels: labels, Value: 0.12, TimeMillis: at}}); err != nil {
						return err
					}
				}
			}
			return flows.Insert(ctx, []flowstore.Row{{TenantID: tenant, TS: now.Add(-time.Second), Exporter: "198.18.0.1", Protocol: "netflow5", SrcAddr: "10.0.0.1", DstAddr: "10.0.0.2",
				SrcPort: 50000, DstPort: 443, SrcASName: name + " net", BytesScaled: 3_000_000}})
		})
		if _, err := BuildCorrelator(f.pool, time.Minute, f.server.log).Ingest(t.Context(), incident.Signal{TenantID: tenant, Plane: "bgp", Kind: "bgp.possible_hijack",
			Severity: incident.SeverityCritical, Title: "Hijack of " + name, Summary: "because", Target: name, OccurredAt: now}); err != nil {
			t.Fatal(err)
		}
		var channel notificationChannelView
		call(tenant, http.MethodPost, "/v1/notification-channels", map[string]any{"name": "Team", "type": "slack", "url": slack + name,
			"summary": "weekly", "summary_time_zone": "Asia/Kolkata"}, http.StatusCreated, &channel)
		kolkata, err := time.LoadLocation("Asia/Kolkata")
		if err != nil {
			t.Fatal(err)
		}
		if next := channel.SummaryNextAt; next == nil || !next.After(now) || next.In(kolkata).Format("Mon 15:04") != "Mon 08:00" {
			t.Fatalf("the next summary is at %v", next)
		}
		channels[tenant] = channel
	}
	for _, bad := range []map[string]any{
		{"name": "x", "type": "slack", "url": slack + "x", "summary": "hourly"},
		{"name": "x", "type": "slack", "url": slack + "x", "summary": "daily", "summary_time_zone": "Local"},
		{"name": "x", "type": "pagerduty", "secret": "key", "summary": "daily"},
	} {
		call(f.tenants[0], http.MethodPost, "/v1/notification-channels", bad, http.StatusUnprocessableEntity, nil)
	}

	sender := NewChannelSummaries(f.server, deps, f.server.log)
	clock := now
	sender.now = func() time.Time { return clock }
	look := func() {
		t.Helper()
		for tenant := range names {
			if err := sender.serve(t.Context(), tenant); err != nil {
				t.Fatal(err)
			}
		}
	}
	look()
	if got := chat.heard(slack+"red") + chat.heard(slack+"blue"); got != "" {
		t.Fatalf("a summary went out before its time: %s", got)
	}
	clock = channels[f.tenants[0]].SummaryNextAt.Add(30 * time.Second)
	look()
	look()
	for tenant, name := range names {
		got := chat.heard(slack + name)
		for _, want := range []string{"Your network this week", "1 incident, still open. 83.3% of all test runs worked. 3.0 MB of traffic.",
			"Hijack of " + name, name + " shop: 75% worked, 120 ms on average", "1 test never failed.", "Service HTTPS (443): 3.0 MB (100%)", "Network " + name + " net"} {
			if strings.Count(got, want) != 1 {
				t.Errorf("%s was told %q, want %q in it once", name, got, want)
			}
		}
		for other := range names {
			if other != tenant && strings.Contains(got, names[other]) {
				t.Errorf("%s heard about %s: %s", name, names[other], got)
			}
		}
		var list struct{ Items []notificationChannelView }
		call(tenant, http.MethodGet, "/v1/notification-channels", nil, http.StatusOK, &list)
		if next := list.Items[0].SummaryNextAt; next == nil || !next.Equal(channels[tenant].SummaryNextAt.AddDate(0, 0, 7)) || list.Items[0].SummarySentAt == nil {
			t.Errorf("after a summary the channel says %+v", list.Items[0])
		}
	}

	// A receiver that is down hears it later, once.
	red := f.tenants[0]
	clock = clock.AddDate(0, 0, 7)
	chat.down = true
	look()
	var list struct{ Items []notificationChannelView }
	call(red, http.MethodGet, "/v1/notification-channels", nil, http.StatusOK, &list)
	if one := list.Items[0]; one.Problem != "the receiver answered with status 502" || !one.SummaryNextAt.Equal(clock.Add(summaryRetry).Truncate(time.Microsecond)) {
		t.Errorf("a summary that did not arrive leaves %+v", one)
	}
	chat.down = false
	clock = clock.Add(summaryRetry + time.Second)
	look()
	look()
	if got := strings.Count(chat.heard(slack+"red"), "Your network this week"); got != 2 {
		t.Errorf("after two weeks and a failure, %d summaries arrived", got)
	}

	// It never says more than the person who asked for it may read now.
	f.in(red, func(ctx context.Context, sc tenancy.Scope) error {
		_, err := sc.Q.Exec(ctx, `DELETE FROM role_permissions WHERE tenant_id = $1 AND role_id = $2 AND permission_key = $3`, red, f.roles[red], permFlowRead)
		return err
	})
	call(red, http.MethodPost, "/v1/notification-channels/"+channels[red].ID+"/test", map[string]any{"message": "summary"}, http.StatusAccepted, nil)
	heard := chat.sent[slack+"red"]
	if last := heard[len(heard)-1]; !strings.Contains(last, "Hijack of red") || strings.Contains(last, "traffic") {
		t.Errorf("without flow.read the summary says %q", last)
	}
	f.in(red, func(ctx context.Context, sc tenancy.Scope) error {
		_, err := sc.Q.Exec(ctx, `UPDATE users SET status = 'disabled' WHERE tenant_id = $1 AND id = $2`, red, f.users[red])
		return err
	})
	clock = clock.AddDate(0, 0, 7)
	look()
	if len(chat.sent[slack+"red"]) != len(heard) {
		t.Errorf("a summary went out for someone who may not sign in: %v", chat.sent[slack+"red"])
	}
	f.in(red, func(ctx context.Context, sc tenancy.Scope) error {
		one, err := (store.NotificationChannels{}).Get(ctx, sc, channels[red].ID)
		if !strings.Contains(one.Problem, "save the channel again") {
			t.Errorf("the channel says %q", one.Problem)
		}
		return err
	})
}
