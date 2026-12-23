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
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// otlpReceiver stands in for the tenants' collectors: it keeps what each address was sent.
type otlpReceiver struct {
	mu     sync.Mutex
	status int // 0 means that it takes everything
	keys   map[string][]string
	values map[string]map[string][]float64 // address, then "test name / metric"
}

func (o *otlpReceiver) Do(r *http.Request) (*http.Response, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	answer := &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(nil))}
	if o.status != 0 {
		answer.StatusCode = o.status
		return answer, nil
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	var got colmetricspb.ExportMetricsServiceRequest
	if err := proto.Unmarshal(body, &got); err != nil {
		return nil, err
	}
	at := r.URL.String()
	o.keys[at] = append(o.keys[at], r.Header.Get("X-Api-Key"))
	if o.values[at] == nil {
		o.values[at] = map[string][]float64{}
	}
	for _, rm := range got.ResourceMetrics {
		about := map[string]string{}
		for _, kv := range rm.Resource.Attributes {
			about[kv.Key] = kv.Value.GetStringValue()
		}
		for _, m := range rm.ScopeMetrics[0].Metrics {
			for _, p := range m.GetGauge().DataPoints {
				key := about["probectl.test.name"] + " from " + about["probectl.agent.name"] + about["probectl.agent.id"] + " / " + m.Name
				o.values[at][key] = append(o.values[at][key], p.GetAsDouble())
			}
		}
	}
	return answer, nil
}

// Two tenants send their results to their own receivers. Each receiver gets its own
// tenant's, under the names people gave, once; one that was away gets what it missed; and a
// key never comes back out of the API.
func TestTestResultsGoToEachTenantsOwnOpenTelemetryReceiver(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	receiver := &otlpReceiver{keys: map[string][]string{}, values: map[string]map[string][]float64{}}
	deps := alert.ChannelDeps{HTTPClient: receiver}
	metrics := tsdb.NewMemory()
	f.server.WithAlertChannelDeps(deps).WithTSDB(metrics)
	socket := httptest.NewTLSServer(f.server.Handler())
	t.Cleanup(socket.Close)
	red, blue := f.tenants[0], f.tenants[1]
	call := func(tenant, method, path string, body any, want int) (view otlpExportView) {
		t.Helper()
		raw := callSeasonalAPI(t, socket, f.tokens[tenant], method, path, body, want)
		if bytes.Contains(raw, []byte("s3cret")) {
			t.Errorf("%s %s gave the key away: %s", method, path, raw)
		}
		if want == http.StatusOK {
			if err := json.Unmarshal(raw, &view); err != nil {
				t.Fatal(err)
			}
		}
		return view
	}
	now := time.Now().Truncate(time.Millisecond)
	tests := map[string]string{}
	measure := func(tenant string, ago time.Duration, worked float64) {
		t.Helper()
		labels := map[string]string{"tenant_id": tenant, "test_id": tests[tenant], "agent_id": "probe-1", "canary_type": "http", "server_address": "shop.example"}
		at := now.Add(-ago).UnixMilli()
		if err := metrics.Write(t.Context(), []tsdb.Series{{Metric: "probectl_probe_success", Labels: labels, Value: worked, TimeMillis: at},
			{Metric: "probectl_probe_duration_seconds", Labels: labels, Value: 0.25, TimeMillis: at},
			{Metric: "probectl_agents_online", Labels: labels, Value: 7, TimeMillis: at}}); err != nil {
			t.Fatal(err)
		}
	}
	for tenant, name := range map[string]string{red: "red shop", blue: "blue shop"} {
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			for _, permission := range []string{permMetricsRead, permMetricsWrite} {
				if err := (store.Roles{}).AddPermission(ctx, sc, f.roles[tenant], permission); err != nil {
					return err
				}
			}
			saved, err := (store.Tests{}).Create(ctx, sc, store.TestInput{Name: name, Type: "http", Target: "https://shop.example", IntervalSeconds: 60, TimeoutSeconds: 3, Enabled: true})
			tests[tenant] = saved.ID
			return err
		})
	}
	measure(red, 3*time.Hour, 1) // before anybody asked

	const own, elsewhere = "https://red.example.com:4318", "https://blue.example.com/otlp/v1/metrics"
	if view := call(red, http.MethodGet, "/v1/otlp-export", nil, http.StatusOK); view.Configured {
		t.Errorf("before anybody set it: %+v", view)
	}
	for _, bad := range []map[string]any{
		{"endpoint": "http://red.example.com:4318"}, {"endpoint": "https://127.0.0.1:4318"}, {"endpoint": "https://me@red.example.com"},
		{"endpoint": own, "header": "Host", "secret": "x"}, {"endpoint": own, "header": "X-Api-Key"}, {"endpoint": own, "header": "a b", "secret": "x"}, {},
	} {
		call(red, http.MethodPut, "/v1/otlp-export", bad, http.StatusUnprocessableEntity)
	}
	view := call(red, http.MethodPut, "/v1/otlp-export", map[string]any{"endpoint": own + "/", "header": "x-api-key", "secret": "s3cret-red"}, http.StatusOK)
	if !view.Configured || view.Endpoint != own || view.Header != "X-Api-Key" || !view.HasSecret || !view.Enabled || view.LastSentAt != nil {
		t.Errorf("saved %+v", view)
	}
	call(blue, http.MethodPut, "/v1/otlp-export", map[string]any{"endpoint": elsewhere}, http.StatusOK)

	exporter := NewOTLPExporter(f.server, deps, f.server.log)
	exporter.now = func() time.Time { return now }
	look := func() {
		t.Helper()
		for _, tenant := range f.tenants {
			if err := exporter.serve(t.Context(), tenant); err != nil {
				t.Fatal(err)
			}
		}
	}
	later := func(d time.Duration) { now = now.Add(d) }
	later(10 * time.Minute)
	measure(red, 8*time.Minute, 1)
	measure(red, 7*time.Minute, 0)
	measure(blue, 8*time.Minute, 1)
	measure(red, 10*time.Second, 1) // may still be on its way to the store
	look()
	look()
	const redTest, blueTest = "red shop from probe-1 / ", "blue shop from probe-1 / "
	expect := func(at string, want map[string][]float64) {
		t.Helper()
		if len(receiver.values[at]) != len(want) {
			t.Errorf("%s got %v, want %v", at, receiver.values[at], want)
		}
		for key, values := range want {
			if !slices.Equal(receiver.values[at][key], values) {
				t.Errorf("%s got %q = %v, want %v", at, key, receiver.values[at][key], values)
			}
		}
	}
	expect(own+"/v1/metrics", map[string][]float64{redTest + "probectl.probe.success": {1, 0}, redTest + "probectl.probe.duration": {25e7, 25e7}})
	expect(elsewhere, map[string][]float64{blueTest + "probectl.probe.success": {1}, blueTest + "probectl.probe.duration": {25e7}})
	if keys := receiver.keys[own+"/v1/metrics"]; len(keys) == 0 || slices.ContainsFunc(keys, func(k string) bool { return k != "s3cret-red" }) {
		t.Errorf("the receiver was given the keys %v", keys)
	}

	// The receiver does not take the key for a while. Afterwards it gets what it missed.
	receiver.status = http.StatusUnauthorized
	later(5 * time.Minute)
	measure(red, 4*time.Minute, 0)
	look()
	if view := call(red, http.MethodGet, "/v1/otlp-export", nil, http.StatusOK); view.FailedAt == nil || view.Problem != "the receiver did not accept the key (401)" || view.LastSentAt == nil {
		t.Errorf("after a refusal: %+v", view)
	}
	receiver.status, receiver.values = 0, map[string]map[string][]float64{}
	later(20 * time.Minute)
	f.in(red, func(ctx context.Context, sc tenancy.Scope) error { // the refusal is over a minute old
		_, err := sc.Q.Exec(ctx, `UPDATE otlp_exports SET failed_at = now() - interval '2 minutes' WHERE tenant_id = $1`, red)
		return err
	})
	look()
	expect(own+"/v1/metrics", map[string][]float64{redTest + "probectl.probe.success": {1, 0}, redTest + "probectl.probe.duration": {25e7, 25e7}})
	if view := call(red, http.MethodGet, "/v1/otlp-export", nil, http.StatusOK); view.FailedAt != nil || view.Problem != "" {
		t.Errorf("after it came back: %+v", view)
	}

	// A test message, and a change that must not take the key to another address.
	call(red, http.MethodPost, "/v1/otlp-export/test", nil, http.StatusAccepted)
	if got := receiver.values[own+"/v1/metrics"]["A test message from probectl from  / probectl.probe.success"]; !slices.Equal(got, []float64{1}) {
		t.Errorf("the test message arrived as %v in %v", got, receiver.values)
	}
	if view := call(red, http.MethodPut, "/v1/otlp-export", map[string]any{"endpoint": own, "header": "X-Api-Key", "enabled": false}, http.StatusOK); !view.HasSecret || view.Enabled {
		t.Errorf("the key was lost in a change that left it out: %+v", view)
	}
	call(red, http.MethodPut, "/v1/otlp-export", map[string]any{"endpoint": elsewhere, "header": "X-Api-Key"}, http.StatusUnprocessableEntity)
	receiver.values = map[string]map[string][]float64{}
	later(5 * time.Minute)
	measure(red, 4*time.Minute, 1)
	look()
	expect(own+"/v1/metrics", nil)
	call(red, http.MethodDelete, "/v1/otlp-export", nil, http.StatusNoContent)
	call(red, http.MethodPost, "/v1/otlp-export/test", nil, http.StatusNotFound)
	if view := call(blue, http.MethodGet, "/v1/otlp-export", nil, http.StatusOK); view.Endpoint != elsewhere {
		t.Errorf("the other tenant's destination is %+v", view)
	}
	var sealed int
	f.in(blue, func(ctx context.Context, sc tenancy.Scope) error {
		return sc.Q.QueryRow(ctx, `SELECT count(*) FROM otlp_exports`).Scan(&sealed)
	})
	if sealed != 1 {
		t.Errorf("a tenant sees %d destinations, want its own", sealed)
	}
}
