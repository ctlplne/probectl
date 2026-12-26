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
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/cost"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/slo"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// summaryGoal is a goal of 99.9% for the test whose target bears its name.
func summaryGoal(t *testing.T, name, costs string) slo.SLO {
	t.Helper()
	ref := `{metricSource: {type: probectl, spec: {target: "https://` + name + `.example"`
	goal, err := slo.Parse([]byte(`{apiVersion: openslo/v1, kind: SLO, metadata: {name: ` + name + `}, spec: {description: "` + costs + `", service: shop,
		indicator: {metadata: {name: i}, spec: {ratioMetric: {good: ` + ref + `, outcome: success}}}, total: ` + ref + `}}}}}},
		timeWindow: [{duration: 30d, isRolling: true}], budgetingMethod: Occurrences, objectives: [{target: 0.999}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	return goal
}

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
	names := map[string]string{f.tenants[0]: "north", f.tenants[1]: "south"}
	goals := slo.NewEngine(nil).WithClock(func() time.Time { return now })
	f.server.WithSLO(goals)
	for tenant, name := range names {
		goals.SetTenantDefinitions(tenant, []slo.SLO{summaryGoal(t, name+"-goal", "One miss costs the "+name+" customer a day."), summaryGoal(t, name+"-kept", "never told")})
		for i := range 2 * slo.MinEvents {
			at := now.Add(-time.Duration(i) * time.Second)
			goals.ObserveResult(tenant, "http", "https://"+name+"-goal.example", "", i%4 != 0, at)
			goals.ObserveResult(tenant, "http", "https://"+name+"-kept.example", "", true, at)
		}
	}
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
			// Its line of 20 Mbps to the offices has filled up for a month, and its second router was out of reach once.
			if _, err := (store.CostLinks{}).Save(ctx, sc, store.CostLink{Name: name + " office line", Device: "10.0.0.1", IfName: "wan", IfIndex: "3", SpeedMbps: 20,
				LinkTerms: cost.LinkTerms{PricePerMbps: 2, CommitMbps: 50}, Currency: "EUR"}); err != nil {
				return err
			}
			for day := range 28 {
				at := now.Add(-time.Duration(day)*24*time.Hour - 2*time.Second).UnixMilli()
				of := map[string]string{"tenant_id": tenant, "device": "10.0.0.1", "device_name": name + " edge", "if_name": "wan", "if_index": "3"}
				rate := 15 - 0.2*float64(day)
				if err := metrics.Write(ctx, []tsdb.Series{{Metric: "probectl_device_if_out_bits_per_second", Labels: of, Value: rate * 1e6, TimeMillis: at},
					{Metric: "probectl_device_if_utilization", Labels: of, Value: rate / 100, TimeMillis: at}}); err != nil {
					return err
				}
			}
			for address, answers := range map[string][]float64{"10.0.0.1": {1, 1}, "10.0.0.2": {1, 0, 1, 1}} {
				for i, answered := range answers {
					if err := metrics.Write(ctx, []tsdb.Series{{Metric: "probectl_device_reachable", Labels: map[string]string{"tenant_id": tenant, "device": address}, Value: answered,
						TimeMillis: now.Add(-time.Duration(i+1) * time.Second).UnixMilli()}}); err != nil {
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
		if channel.SummaryHour != 8 {
			t.Fatalf("without an hour it is told at %d", channel.SummaryHour)
		}
		// Another hour, and back: when the next one goes out follows.
		body := map[string]any{"name": "Team", "type": "slack", "summary": "weekly", "summary_time_zone": "Asia/Kolkata", "summary_hour": 17}
		call(tenant, http.MethodPut, "/v1/notification-channels/"+channel.ID, body, http.StatusOK, &channel)
		if next := channel.SummaryNextAt; channel.SummaryHour != 17 || next == nil || next.In(kolkata).Format("Mon 15:04") != "Mon 17:00" {
			t.Fatalf("asked for 17:00, the next summary is at %v", next)
		}
		delete(body, "summary_hour")
		call(tenant, http.MethodPut, "/v1/notification-channels/"+channel.ID, body, http.StatusOK, &channel)
		channels[tenant] = channel
	}
	for _, bad := range []map[string]any{
		{"name": "x", "type": "slack", "url": slack + "x", "summary": "hourly"},
		{"name": "x", "type": "slack", "url": slack + "x", "summary": "daily", "summary_time_zone": "Local"},
		{"name": "x", "type": "slack", "url": slack + "x", "summary": "daily", "summary_hour": 24},
		{"name": "x", "type": "slack", "url": slack + "x", "summary": "daily", "summary_hour": -1},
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
	if got := chat.heard(slack+"north") + chat.heard(slack+"south"); got != "" {
		t.Fatalf("a summary went out before its time: %s", got)
	}
	clock = channels[f.tenants[0]].SummaryNextAt.Add(30 * time.Second)
	look()
	look()
	for tenant, name := range names {
		got := chat.heard(slack + name)
		for _, want := range []string{"Your network this week", "1 incident, still open. 83.3% of all test runs worked. 1 goal missed. 3.0 MB of traffic.",
			"Hijack of " + name, name + " shop: 75% worked, 120 ms on average", "1 test never failed.", "Service HTTPS (443): 3.0 MB (100%)", "Network " + name + " net",
			name + " office line (" + name + " edge wan): 75% of its speed, over 80% from ", "10.0.0.2: answered 75% of the time", "1 answered every time.",
			name + " office line: EUR 100, for ", " of it for bandwidth that nobody used", "Smaller commits would save up to EUR ",
			name + "-goal: 75% so far, the goal is 99.9%. One miss costs the " + name + " customer a day.", name + "-kept: 100% so far, the goal is 99.9%"} {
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
	if got := strings.Count(chat.heard(slack+"north"), "Your network this week"); got != 2 {
		t.Errorf("after two weeks and a failure, %d summaries arrived", got)
	}

	// It never says more than the person who asked for it may read now.
	f.in(red, func(ctx context.Context, sc tenancy.Scope) error {
		_, err := sc.Q.Exec(ctx, `DELETE FROM role_permissions WHERE tenant_id = $1 AND role_id = $2 AND permission_key = $3`, red, f.roles[red], permFlowRead)
		return err
	})
	call(red, http.MethodPost, "/v1/notification-channels/"+channels[red].ID+"/test", map[string]any{"message": "summary"}, http.StatusAccepted, nil)
	heard := chat.sent[slack+"north"]
	if last := heard[len(heard)-1]; !strings.Contains(last, "Hijack of north") || strings.Contains(last, "traffic") {
		t.Errorf("without flow.read the summary says %q", last)
	}
	f.in(red, func(ctx context.Context, sc tenancy.Scope) error {
		_, err := sc.Q.Exec(ctx, `UPDATE users SET status = 'disabled' WHERE tenant_id = $1 AND id = $2`, red, f.users[red])
		return err
	})
	clock = clock.AddDate(0, 0, 7)
	look()
	if len(chat.sent[slack+"north"]) != len(heard) {
		t.Errorf("a summary went out for someone who may not sign in: %v", chat.sent[slack+"north"])
	}
	f.in(red, func(ctx context.Context, sc tenancy.Scope) error {
		one, err := (store.NotificationChannels{}).Get(ctx, sc, channels[red].ID)
		if !strings.Contains(one.Problem, "save the channel again") {
			t.Errorf("the channel says %q", one.Problem)
		}
		return err
	})
}

// A token for Terraform writes alerts and reads no traffic. It must not get the traffic by giving a channel of its own a
// summary, which is read with the rights of the person behind the token, nor by leading somebody's summary elsewhere.
func TestAChannelGetsNoMoreThanTheTokenThatSavesIt(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	f.server.WithAlertChannelDeps(alert.ChannelDeps{HTTPClient: &chatService{sent: map[string][]string{}}})
	socket := httptest.NewTLSServer(f.server.Handler())
	t.Cleanup(socket.Close)
	tenant := f.tenants[0]
	f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
		for _, permission := range append([]string{permAlertRead, permAlertWrite}, summaryPermissions...) {
			if err := (store.Roles{}).AddPermission(ctx, sc, f.roles[tenant], permission); err != nil {
				return err
			}
		}
		return nil
	})
	with := func(scopes ...string) func(method, path string, body map[string]any, want int) string {
		token, err := auth.RandomToken()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.NewMCPTokens(f.pool).CreateWithLifetime(t.Context(), tenant, f.users[tenant], "narrow", crypto.Hash([]byte(token)), time.Now().Add(time.Hour), scopes); err != nil {
			t.Fatal(err)
		}
		return func(method, path string, body map[string]any, want int) string {
			t.Helper()
			return string(callSeasonalAPI(t, socket, token, method, path, body, want))
		}
	}
	channel := func(more map[string]any) map[string]any {
		body := map[string]any{"name": "Mine", "type": "webhook", "url": "https://hooks.example.com/mine"}
		maps.Copy(body, more)
		return body
	}
	narrow, whole := with(permAlertRead, permAlertWrite), with("read", permAlertWrite)
	if said := narrow(http.MethodPost, "/v1/notification-channels", channel(map[string]any{"summary": "daily"}), http.StatusForbidden); !strings.Contains(said, "flow.read") || !strings.Contains(said, "metrics.read") {
		t.Errorf("it does not say what the token lacks: %s", said)
	}
	narrow(http.MethodPost, "/v1/notification-channels", channel(map[string]any{"incidents": "info"}), http.StatusForbidden)
	narrow(http.MethodPost, "/v1/notification-channels", channel(nil), http.StatusCreated)
	var saved notificationChannelView
	if err := json.Unmarshal([]byte(whole(http.MethodPost, "/v1/notification-channels", channel(map[string]any{"name": "Ours", "summary": "daily", "incidents": "info"}), http.StatusCreated)), &saved); err != nil {
		t.Fatal(err)
	}
	// Somebody else's summary, led to another address.
	narrow(http.MethodPut, "/v1/notification-channels/"+saved.ID, channel(map[string]any{"name": "Ours", "url": "https://hooks.example.com/thief", "summary": "daily"}), http.StatusForbidden)
	narrow(http.MethodPut, "/v1/notification-channels/"+saved.ID, channel(map[string]any{"name": "Ours"}), http.StatusOK) // taking it away gives nothing
}
