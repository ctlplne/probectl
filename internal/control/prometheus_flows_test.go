// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

type promSeriesJSON struct {
	Metric map[string]string `json:"metric"`
	Value  [2]any            `json:"value"`
	Values [][2]any          `json:"values"`
}

func promSeriesOf(t *testing.T, env promEnvelope) []promSeriesJSON {
	t.Helper()
	var data struct {
		Result []promSeriesJSON `json:"result"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		t.Fatalf("decode: %v %s", err, env.Data)
	}
	return data.Result
}

func promNumber(t *testing.T, value any) float64 {
	t.Helper()
	text, _ := value.(string)
	number, err := strconv.ParseFloat(text, 64)
	if err != nil {
		t.Fatalf("value %v: %v", value, err)
	}
	return number
}

// Grafana finds the traffic like any other series, and charts what the Flow page shows.
func TestGrafanaChartsTraffic(t *testing.T) {
	srv, _ := promServer(t)
	own := tenancy.DefaultTenantID.String()
	flows := flowstore.NewMemory()
	now := time.Now()
	row := func(tenant, src string, port uint16, ago time.Duration, bytes uint64) flowstore.Row {
		return flowstore.Row{TenantID: tenant, TS: now.Add(-ago), Exporter: "198.18.0.1", SrcAddr: src, DstAddr: "192.0.2.9", SrcPort: 50000, DstPort: port, DstASN: 64500, DstASName: "Example Net", BytesScaled: bytes}
	}
	if err := flows.Insert(t.Context(), []flowstore.Row{
		row(own, "10.0.0.1", 443, 2*time.Minute, 3_000_000),
		row(own, "10.0.0.2", 53, 2*time.Minute, 750_000),
		row(own, "10.0.0.1", 443, 20*time.Minute, 6_000_000),
		row(otherTenant, "10.66.6.6", 443, 2*time.Minute, 900_000_000),
	}); err != nil {
		t.Fatal(err)
	}
	srv.WithFlowStore(flows)
	api := "/v1/grafana/api/v1/"
	match := "?match[]=" + url.QueryEscape(flowRateMetric)

	for path, want := range map[string]string{
		"label/__name__/values": flowRateMetric,
		"label/__name__/values?match[]=" + url.QueryEscape(`{__name__=~".*flow.*"}`): flowRateMetric,
		"labels" + match:            `"by"`,
		"label/by/values" + match:   `"site"`,
		"label/src/values" + match:  `"10.0.0.2"`,
		"label/port/values" + match: `"443"`,
		"series" + match:            `"10.0.0.1"`,
	} {
		env := decodeEnvelope(t, do(srv, http.MethodGet, api+path), http.StatusOK)
		if !strings.Contains(string(env.Data), want) || strings.Contains(string(env.Data), "10.66.6.6") {
			t.Errorf("%s: want %s and no other tenant, got %s", path, want, env.Data)
		}
	}

	instant := func(query string) []promSeriesJSON {
		t.Helper()
		return promSeriesOf(t, decodeEnvelope(t, doForm(srv, http.MethodPost, api+"query", url.Values{"query": {query}}), http.StatusOK))
	}
	got := instant(flowRateMetric + `{by="port"}`)
	if len(got) != 2 || got[0].Metric["name"] != "HTTPS (443)" || promNumber(t, got[0].Value[1]) != 80_000 || promNumber(t, got[1].Value[1]) != 20_000 {
		t.Errorf("by port, now: %+v, want 80,000 bits a second of HTTPS (443) and then 20,000", got)
	}
	if got = instant(`{__name__="` + flowRateMetric + `",by="dst_asn",src="10.0.0.2"}`); len(got) != 1 || got[0].Metric["name"] != "AS64500 Example Net" || promNumber(t, got[0].Value[1]) != 20_000 {
		t.Errorf("one sender's network: %+v", got)
	}

	env := decodeEnvelope(t, doForm(srv, http.MethodPost, api+"query_range", url.Values{
		"query": {flowRateMetric + `{by="src"}`}, "step": {"60"},
		"start": {strconv.FormatInt(now.Add(-time.Hour).Unix(), 10)}, "end": {strconv.FormatInt(now.Unix(), 10)},
	}), http.StatusOK)
	lines := promSeriesOf(t, env)
	if len(lines) != 2 || lines[0].Metric["name"] != "10.0.0.1" || lines[0].Metric[promapi.TenantLabel] != own {
		t.Fatalf("over an hour: %+v", lines)
	}
	bits := 0.0
	for _, point := range lines[0].Values {
		bits += promNumber(t, point[1]) * 60
	}
	if math.Abs(bits-9_000_000*8) > 1 || len(lines[0].Values) != 19 {
		t.Errorf("the line of 10.0.0.1 holds %.0f bits in %d points, want 72,000,000 in the 19 minutes from its first traffic to its last", bits, len(lines[0].Values))
	}

	for query, say := range map[string]string{
		`{by="src",src=~"10.*"}`: "not with =~",
		`{by="weather"}`:         "weather",
		`{color="red"}`:          "color",
	} {
		env := decodeEnvelope(t, doForm(srv, http.MethodPost, api+"query", url.Values{"query": {flowRateMetric + query}}), http.StatusBadRequest)
		if !strings.Contains(env.Error, say) {
			t.Errorf("%s: %q does not say %q", query, env.Error, say)
		}
	}
}

// Measurements alone do not open the traffic: that takes flow.read.
func TestGrafanaTrafficNeedsFlowRead(t *testing.T) {
	srv, _ := promServer(t)
	srv.WithFlowStore(flowstore.NewMemory())
	tenant := tenancy.DefaultTenantID.String()
	ask := func(handler func(http.ResponseWriter, *http.Request) error, target string, permissions ...string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, target, nil)
		request.SetPathValue("name", "__name__")
		held := map[string]bool{}
		for _, permission := range permissions {
			held[permission] = true
		}
		principal := &auth.Principal{TenantID: tenant, UserID: "00000000-0000-0000-0000-00000000000a", Permissions: held}
		rec := httptest.NewRecorder()
		if err := handler(rec, request.WithContext(auth.WithPrincipal(tenancy.WithTenant(request.Context(), tenancy.ID(tenant)), principal))); err != nil {
			t.Fatal(err)
		}
		return rec
	}
	query := "/v1/grafana/api/v1/query?query=" + flowRateMetric
	names := "/v1/grafana/api/v1/label/__name__/values"
	if rec := ask(srv.handlePromQuery, query, ai.PermMetricsRead); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), permFlowRead) {
		t.Errorf("without flow.read: %d %s", rec.Code, rec.Body.String())
	}
	if rec := ask(srv.handlePromLabelValues, names, ai.PermMetricsRead); strings.Contains(rec.Body.String(), flowRateMetric) {
		t.Errorf("the traffic is offered to someone who may not read it: %s", rec.Body.String())
	}
	if rec := ask(srv.handlePromQuery, query, ai.PermMetricsRead, permFlowRead); rec.Code != http.StatusOK {
		t.Errorf("with flow.read: %d %s", rec.Code, rec.Body.String())
	}
	if rec := ask(srv.handlePromLabelValues, names, ai.PermMetricsRead, permFlowRead); !strings.Contains(rec.Body.String(), flowRateMetric) {
		t.Errorf("the traffic is not offered: %s", rec.Body.String())
	}
}

func TestFlowRateLinesKeepTheEdgesHonest(t *testing.T) {
	base := time.Unix(1_800_000_000, 0).Truncate(time.Minute)
	rows := []flowstore.TopRow{{Key: "a", Bytes: 1000}, {Key: "no line"}}
	points := []flowstore.SeriesPoint{
		{TS: base, Key: "a", Bytes: 100},                      // 20 s of it lie inside: left out
		{TS: base.Add(time.Minute), Key: "a", Bytes: 600},     // a whole minute
		{TS: base.Add(3 * time.Minute), Key: "a", Bytes: 300}, // 40 s of it lie inside
	}
	lines := flowRateLines("t", "src", rows, points, base.Add(40*time.Second), base.Add(3*time.Minute+40*time.Second), 20*time.Second, time.Minute)
	if len(lines) != 1 {
		t.Fatalf("lines = %+v, want one", lines)
	}
	got := map[int64][]float64{}
	for _, point := range lines[0].Points {
		minute := (point.TimeMillis/1000 - base.Unix()) / 60
		got[minute] = append(got[minute], point.Value)
	}
	if want := map[int64][]float64{1: {80, 80, 80}, 2: {0, 0, 0}, 3: {60, 60, 60}}; !reflect.DeepEqual(got, want) {
		t.Errorf("bits a second by minute = %v, want %v", got, want)
	}
	quiet := flowRateLines("t", "src", rows, points[1:2], base.Add(-time.Hour), base.Add(time.Hour), time.Minute, time.Minute)
	if len(quiet) != 1 || len(quiet[0].Points) != 1 {
		t.Errorf("an hour without a record on each side reads as no traffic: %+v", quiet)
	}
}

func TestFlowRateNames(t *testing.T) {
	for _, c := range [][4]string{
		{"port", "443", "HTTPS", "HTTPS (443)"},
		{"port", "8080", "HTTP (8080)", "HTTP (8080)"},
		{"port", "49152", "", "49152"},
		{"exporter", "198.51.100.1", "edge-1", "edge-1"},
		{"dst_asn", "64500", "", "AS64500"},
		{"pair", "10.0.0.1", "10.0.0.2", "10.0.0.1 → 10.0.0.2"},
	} {
		if got := flowRateLabels("t", c[0], c[1], c[2])["name"]; got != c[3] {
			t.Errorf("%s %s %s is called %q, want %q", c[0], c[1], c[2], got, c[3])
		}
	}
}

func TestFlowRateStep(t *testing.T) {
	for _, c := range []struct {
		step                  string
		window, every, bucket time.Duration
	}{
		{"", time.Hour, time.Minute, time.Minute},
		{"15", time.Hour, 15 * time.Second, time.Minute},
		{"90", time.Hour, 90 * time.Second, 2 * time.Minute},
		{"5m", time.Hour, 5 * time.Minute, 5 * time.Minute},
		{"15", 1000 * time.Hour, time.Hour, time.Hour},
	} {
		every, bucket, err := flowRateStep(c.step, c.window)
		if err != nil || every != c.every || bucket != c.bucket {
			t.Errorf("step %q over %s = %s of %s (%v), want %s of %s", c.step, c.window, every, bucket, err, c.every, c.bucket)
		}
	}
	if _, _, err := flowRateStep("soon", time.Hour); err == nil {
		t.Error(`step "soon" was accepted`)
	}
}
