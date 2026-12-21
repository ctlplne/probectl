// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package slo_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/snappy"
	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/auth"
	prompb "github.com/ctlplne/probectl/internal/gen/prometheus/v1"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/slo"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
)

const (
	metricSLOName    = "checkout-requests"
	metricSLOService = "checkout-requests-service"
	metricSLOBad     = `checkout_requests_total{outcome=~"error|timeout"}`
	metricSLOTotal   = `checkout_requests_total`
)

// metricSLOLane is one tenant writing its own request counters: the ok,
// error and timeout requests each 15-second reading adds. Whole numbers keep
// every minute's failed share exact.
type metricSLOLane struct {
	tenant, cookie, token, display string
	perReading                     map[string]float64
	started                        time.Time
}

type metricSLOStatus struct {
	Running bool         `json:"slo_running"`
	Items   []slo.Status `json:"items"`
}

// TestShippedMetricSLOsReadEachTenantsOwnCounters (FX-48, F42): two tenants
// define the same SLO over the same counter name and push their own counters
// through the shipped remote-write receiver into real Prometheus. Each SLO
// counts its own tenant's counters only, the failing tenant pages once and the
// healthy one never does, the CLI and the SLOs page show the same, and a
// restart rebuilds each window from the store.
func TestShippedMetricSLOsReadEachTenantsOwnCounters(t *testing.T) {
	stack := shipped.Start(t, shipped.Options{Name: "slo-metric-source", TenantBand: 3, Env: map[string]string{
		"PROBECTL_SLO_ENABLED": "true",
	}})
	operator := stack.OnboardOperator(t, "root@msp-metric-slo.example")
	lanes := []*metricSLOLane{
		{display: "Checkout west", perReading: map[string]float64{"ok": 18, "error": 1, "timeout": 1}},
		{display: "Checkout east", perReading: map[string]float64{"ok": 20, "error": 0, "timeout": 0}},
	}
	for i, lane := range lanes {
		lane.provision(t, stack, operator, i)
		lane.define(t, stack)
	}
	// Twelve minutes of history, then a reading every 15 seconds until the
	// writers stop: each tenant's counters advance at its own rates.
	ctx, stop := context.WithCancel(context.Background())
	var writers sync.WaitGroup
	for _, lane := range lanes {
		lane.started = time.Now().Add(-12 * time.Minute)
		var history []time.Time
		for at := lane.started; at.Before(time.Now()); at = at.Add(30 * time.Second) {
			history = append(history, at)
		}
		lane.write(t, stack, history...)
		writers.Add(1)
		go func() {
			defer writers.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case <-time.After(15 * time.Second):
					lane.write(t, stack, time.Now())
				}
			}
		}()
	}
	stopWriters := func() { stop(); writers.Wait() }
	t.Cleanup(stopWriters)

	red, blue := lanes[0], lanes[1]
	for _, lane := range lanes {
		shipped.Await(t, "the metric SLO's window is read from the tenant's own counters", 150*time.Second, func() bool {
			status := lane.status(t, stack)
			return status.TotalEvents >= 500
		})
	}
	redStatus, blueStatus := red.status(t, stack), blue.status(t, stack)
	if redStatus.Attainment != 0.9 || blueStatus.Attainment != 1 || redStatus.Indicator.Kind != "metric" ||
		redStatus.Indicator.Bad != metricSLOBad || redStatus.Indicator.Total != metricSLOTotal || !redStatus.WindowFilling {
		t.Fatalf("metric statuses: red %+v, blue %+v; another tenant's counters leaked in, or the indicator changed", redStatus, blueStatus)
	}
	inc := red.awaitBurn(t, stack)
	assertNoMetricSLOIncident(t, stack, blue, inc.ID)

	// The CLI reads the same statuses with an API token.
	for _, lane := range lanes {
		var cli metricSLOStatus
		stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": lane.token}, &cli, "slo", "list")
		if len(cli.Items) != 1 || cli.Items[0].Name != metricSLOName || cli.Items[0].Indicator.Kind != "metric" || cli.Items[0].Attainment != lane.status(t, stack).Attainment {
			t.Fatalf("CLI SLO list for %s = %+v", lane.display, cli.Items)
		}
	}
	red.render(t, stack, blue)

	// A restart rebuilds each window from the store without a new page.
	stopWriters()
	before, blueBefore := red.status(t, stack), blue.status(t, stack)
	stack.RestartControl(t, "metric-slo-restart", nil)
	// One pass reads each tenant's SLO in turn, so each window is awaited.
	shipped.Await(t, "the restarted engine reads each metric window again", 150*time.Second, func() bool {
		after, blueAfter := red.status(t, stack), blue.status(t, stack)
		return after.TotalEvents >= before.TotalEvents && after.Attainment == 0.9 && after.DataSince.Equal(before.DataSince) &&
			blueAfter.TotalEvents >= blueBefore.TotalEvents && blueAfter.Attainment == 1 && blueAfter.DataSince.Equal(blueBefore.DataSince)
	})
	assertNoMetricSLOIncident(t, stack, blue, inc.ID)
}

func (lane *metricSLOLane) provision(t *testing.T, stack *shipped.Stack, operator string, index int) {
	t.Helper()
	var tenant struct{ ID string }
	slug := fmt.Sprintf("metric-slo-%d-%d", index, time.Now().UnixNano())
	stack.MustCLI(t, map[string]string{"PROBECTL_API_TOKEN": operator}, &tenant,
		"provider", "create-tenant", "--body", fmt.Sprintf(`{"slug":%q,"name":%q,"isolation_model":"pooled"}`, slug, lane.display))
	lane.tenant = tenant.ID
	email := [2]string{"ada@acme.example", "bob@globex.example"}[index]
	lane.cookie = stack.SignIn(t, lane.tenant, email, lane.display)
	lane.token = stack.APIToken(t, lane.cookie, "metrics.read", "metrics.write")
}

func (lane *metricSLOLane) define(t *testing.T, stack *shipped.Stack) {
	t.Helper()
	document := `apiVersion: openslo/v1
kind: SLO
metadata:
  name: ` + metricSLOName + `
  annotations:
    probectl.io/burn-windows: "fast:10m/2m@5:critical"
spec:
  service: ` + metricSLOService + `
  indicator:
    metadata:
      name: checkout-request-errors
    spec:
      ratioMetric:
        counter: true
        bad:
          metricSource:
            type: prometheus
            spec:
              query: '` + metricSLOBad + `'
        total:
          metricSource:
            type: prometheus
            spec:
              query: '` + metricSLOTotal + `'
  timeWindow:
    - duration: 1d
      isRolling: true
  budgetingMethod: Occurrences
  objectives:
    - target: 0.99
`
	if code, body := stack.Do(t, lane.cookie, http.MethodPost, "/v1/slos/definitions", map[string]string{"document": document}); code != http.StatusCreated {
		t.Fatalf("define the metric SLO = %d: %s", code, body)
	}
}

// write pushes the tenant's counters at each time through the shipped
// remote-write receiver, authenticated by the tenant's own token.
func (lane *metricSLOLane) write(t *testing.T, stack *shipped.Stack, at ...time.Time) {
	request := &prompb.WriteRequest{}
	for outcome, rate := range lane.perReading {
		series := &prompb.TimeSeries{Labels: []*prompb.Label{
			{Name: "__name__", Value: "checkout_requests_total"}, {Name: "instance", Value: "shop-1"}, {Name: "outcome", Value: outcome},
		}}
		for _, when := range at {
			readings := float64(when.Sub(lane.started) / (15 * time.Second))
			series.Samples = append(series.Samples, &prompb.Sample{Value: readings * rate, Timestamp: when.UnixMilli()})
		}
		request.Timeseries = append(request.Timeseries, series)
	}
	raw, err := proto.Marshal(request)
	if err != nil {
		t.Error(err)
		return
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, stack.BaseURL+"/v1/prometheus/write", bytes.NewReader(snappy.Encode(nil, raw)))
	if err != nil {
		t.Error(err)
		return
	}
	req.Header.Set("Authorization", "Bearer "+lane.token)
	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("Content-Encoding", "snappy")
	resp, err := stack.Client().Do(req)
	if err != nil {
		t.Errorf("remote-write for %s: %v", lane.display, err)
		return
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("remote-write for %s = %d", lane.display, resp.StatusCode)
	}
}

func (lane *metricSLOLane) status(t *testing.T, stack *shipped.Stack) slo.Status {
	t.Helper()
	code, raw := stack.Do(t, lane.cookie, http.MethodGet, "/v1/slos", nil)
	var state metricSLOStatus
	if code != http.StatusOK || jsonUnmarshal(raw, &state) != nil || !state.Running || len(state.Items) != 1 || state.Items[0].Name != metricSLOName {
		t.Fatalf("SLO statuses for %s = %d: %s", lane.display, code, raw)
	}
	return state.Items[0]
}

// awaitBurn waits for the failing tenant's one burn-rate incident.
func (lane *metricSLOLane) awaitBurn(t *testing.T, stack *shipped.Stack) incident.Incident {
	t.Helper()
	var matched incident.Incident
	shipped.Await(t, "the failing tenant's counters page once", 200*time.Second, func() bool {
		var page struct{ Items []incident.Incident }
		if code, raw := stack.Do(t, lane.cookie, http.MethodGet, "/v1/incidents", nil); code != http.StatusOK || jsonUnmarshal(raw, &page) != nil {
			return false
		}
		for _, item := range page.Items {
			if item.Target == metricSLOService {
				code, raw := stack.Do(t, lane.cookie, http.MethodGet, "/v1/incidents/"+item.ID, nil)
				return code == http.StatusOK && jsonUnmarshal(raw, &matched) == nil && len(matched.Signals) > 0
			}
		}
		return false
	})
	signal := matched.Signals[0]
	if matched.TenantID != lane.tenant || signal.Kind != "slo.burn_rate" || signal.Attributes["slo.name"] != metricSLOName || signal.Attributes["slo.window"] != "fast" {
		t.Fatalf("the metric burn signal lost its objective or tenant: %+v", matched)
	}
	return matched
}

func assertNoMetricSLOIncident(t *testing.T, stack *shipped.Stack, lane *metricSLOLane, foreignID string) {
	t.Helper()
	if code, _ := stack.Do(t, lane.cookie, http.MethodGet, "/v1/incidents/"+foreignID, nil); code != http.StatusNotFound {
		t.Fatalf("the healthy tenant read another tenant's incident: %d", code)
	}
	var page struct{ Items []incident.Incident }
	if code, raw := stack.Do(t, lane.cookie, http.MethodGet, "/v1/incidents", nil); code != http.StatusOK || jsonUnmarshal(raw, &page) != nil {
		t.Fatalf("incidents for %s = %d", lane.display, code)
	}
	for _, item := range page.Items {
		if item.Target == metricSLOService {
			t.Fatal("the healthy tenant paged for another tenant's counters")
		}
	}
}

// render shows the failing tenant's metric SLO, and the counters form, in both
// shipped themes with no accessibility violation.
func (lane *metricSLOLane) render(t *testing.T, stack *shipped.Stack, sibling *metricSLOLane) {
	t.Helper()
	for _, theme := range []string{"light", "dark"} {
		base := testsupport.RenderSpec{
			URL:            stack.BaseURL + "/ui/slos",
			Cookies:        []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: lane.cookie}},
			TrustCertFiles: stack.TrustCerts(), CAFile: stack.CAFile, Theme: theme, Accessibility: true,
		}
		table := base
		table.Expect = []string{metricSLOName, "From your counters", "90.00%"}
		table.Absent = []string{sibling.display}
		table.Controls = []testsupport.RenderControl{{Role: "table", Name: "SLO statuses"}}
		table.ScreenshotName = "FX-48-F42-metric-slo-" + theme
		testsupport.RenderUI(t, table)

		code := base
		code.Expect = []string{metricSLOName}
		code.Steps = []testsupport.RenderStep{{Click: "View as YAML", Role: "button",
			Expect: []string{"kind: metric", `bad: "checkout_requests_total{outcome=~`, "total: " + metricSLOTotal}}}
		code.ScreenshotName = "FX-48-F42-metric-slo-yaml-" + theme
		testsupport.RenderUI(t, code)

		editor := base
		editor.Expect = []string{metricSLOName}
		editor.Steps = []testsupport.RenderStep{
			{Click: "New SLO", Role: "button", Expect: []string{"Source"}},
			{Select: "#slo-source", Value: "metric", Expect: []string{"Failed events counter", "All events counter"}},
			{Fill: "#slo-counter-part", Value: metricSLOBad},
			{Fill: "#slo-counter-total", Value: metricSLOTotal, Expect: []string{"Create SLO"}},
		}
		editor.ScreenshotName = "FX-48-F42-metric-slo-editor-" + theme
		testsupport.RenderUI(t, editor)
	}
}

func jsonUnmarshal(raw []byte, out any) error {
	return json.Unmarshal(raw, out)
}
