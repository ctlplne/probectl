// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	devicepkg "github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/topology"
)

func TestDeviceInventoryAPIReadsTenantTopology(t *testing.T) {
	topo := topology.NewIndexedStore()
	now := time.Date(2026, 6, 30, 12, 0, 0, 0, time.UTC)
	def := tenancy.DefaultTenantID.String()
	topo.ObserveDevice(def, topology.DeviceInput{Address: "10.0.0.1", Name: "edge-r1", InterfaceIPs: []string{"192.0.2.1"}}, now)
	topo.ObserveDevice(otherTenant, topology.DeviceInput{Address: "10.0.0.99", Name: "secret-sw"}, now)
	srv := testServer(fakePinger{}).WithTopology(topo)

	rec := do(srv, http.MethodGet, "/v1/devices")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		TopologyRunning bool                  `json:"topology_running"`
		Items           []deviceInventoryItem `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.TopologyRunning || len(resp.Items) != 1 {
		t.Fatalf("resp = %+v", resp)
	}
	if got := resp.Items[0]; got.Address != "10.0.0.1" || got.Name != "edge-r1" || got.Labels["probectl.device.address"] != "10.0.0.1" {
		t.Fatalf("device = %+v", got)
	}
	if strings.Contains(rec.Body.String(), "secret-sw") || strings.Contains(rec.Body.String(), "10.0.0.99") {
		t.Fatalf("CROSS-TENANT LEAK: %s", rec.Body.String())
	}
	topo.ObserveDevice(def, topology.DeviceInput{Address: "10.0.0.2", Name: "edge-r2"}, now)
	rec = do(srv, http.MethodGet, "/v1/devices?limit=1")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"truncated":true`) || strings.Contains(rec.Body.String(), "secret-sw") {
		t.Fatalf("bounded tenant inventory concealed more devices or leaked another tenant: %d %s", rec.Code, rec.Body)
	}
}

func TestDeviceMetricsAPILatestSummariesAreTenantScoped(t *testing.T) {
	mem := tsdb.NewMemory()
	now := time.Date(2026, 6, 30, 12, 0, 0, 0, time.UTC)
	def := tenancy.DefaultTenantID.String()
	if err := mem.Write(context.Background(), []tsdb.Series{
		{Metric: "probectl_device_cpu_utilization", Labels: map[string]string{
			"tenant_id": def, "agent_id": "collector-1", "device": "10.0.0.1", "device_name": "edge-r1", "source": "snmp",
		}, Value: 40, TimeMillis: now.Add(-time.Minute).UnixMilli()},
		{Metric: "probectl_device_cpu_utilization", Labels: map[string]string{
			"tenant_id": def, "agent_id": "collector-1", "device": "10.0.0.1", "device_name": "edge-r1", "source": "snmp",
		}, Value: 42, TimeMillis: now.UnixMilli()},
		{Metric: "probectl_device_if_in_octets", Labels: map[string]string{
			"tenant_id": def, "agent_id": "collector-1", "device": "10.0.0.1", "if_index": "1", "if_name": "xe-0/0/0",
		}, Value: 1000, TimeMillis: now.UnixMilli()},
		{Metric: "probectl_device_cpu_utilization", Labels: map[string]string{
			"tenant_id": otherTenant, "agent_id": "collector-x", "device": "10.0.0.99", "device_name": "secret-sw",
		}, Value: 99, TimeMillis: now.UnixMilli()},
	}); err != nil {
		t.Fatal(err)
	}
	srv := testServer(fakePinger{}).WithTSDB(mem)

	rec := do(srv, http.MethodGet, "/v1/device/metrics?device=10.0.0.1&metric=probectl.device.cpu.utilization&limit=5")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		MetricsRunning bool                  `json:"metrics_running"`
		EffectiveLimit int                   `json:"effective_limit"`
		Items          []deviceMetricSummary `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.MetricsRunning || resp.EffectiveLimit != 5 || len(resp.Items) != 1 {
		t.Fatalf("resp = %+v", resp)
	}
	if got := resp.Items[0]; got.Device != "10.0.0.1" || got.DeviceName != "edge-r1" || got.Metric != "probectl_device_cpu_utilization" || got.Value != 42 {
		t.Fatalf("metric summary = %+v", got)
	}
	if strings.Contains(rec.Body.String(), "secret-sw") || strings.Contains(rec.Body.String(), "10.0.0.99") {
		t.Fatalf("CROSS-TENANT LEAK: %s", rec.Body.String())
	}
	rec = do(srv, http.MethodGet, "/v1/device/metrics?device=10.0.0.1&limit=1")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"truncated":true`) || strings.Contains(rec.Body.String(), "secret-sw") {
		t.Fatalf("bounded tenant metric view concealed more series or leaked another tenant: %d %s", rec.Code, rec.Body)
	}
}

func TestDeviceNeighborAPITenantScopedWithFreshnessAndBounds(t *testing.T) {
	st := devicepkg.NewMemoryNeighborStore()
	now := time.Now().UTC().Add(-time.Minute)
	def := tenancy.DefaultTenantID.String()
	for tenant, pair := range map[string][2]string{
		def:         {"10.0.0.1", "leaf-a"},
		otherTenant: {"10.0.0.99", "secret-leaf-b"},
	} {
		deviceAddress, remote := pair[0], pair[1]
		if err := st.ReplaceSnapshot(context.Background(), tenant, devicepkg.NeighborSnapshot{
			TenantID: tenant, AgentID: "agent-1", DeviceAddress: deviceAddress,
			DeviceName: "core", ObservedAt: now,
			Neighbors: []devicepkg.NeighborEvidence{{
				LocalPortID: "xe-0/0/1", RemoteChassisID: remote,
				RemoteDeviceName: remote, RemotePortID: "Ethernet1",
				Protocol: devicepkg.NeighborProtocolLLDP, Confidence: 0.95,
				FreshUntil: now.Add(2 * time.Minute),
			}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	srv := testServer(fakePinger{}).WithDeviceNeighbors(st)
	rec := do(srv, http.MethodGet, "/v1/device/neighbors?protocol=lldp&limit=5")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var resp deviceNeighborResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.CollectionRunning || len(resp.Items) != 1 || resp.Items[0].RemoteDeviceName != "leaf-a" ||
		resp.Items[0].Freshness != "current" || resp.Retention.MaxPerDevice != devicepkg.MaxNeighborsPerDevice {
		t.Fatalf("response = %+v", resp)
	}
	if strings.Contains(rec.Body.String(), "secret-leaf-b") || strings.Contains(rec.Body.String(), "10.0.0.99") {
		t.Fatalf("CROSS-TENANT NEIGHBOR LEAK: %s", rec.Body.String())
	}
	if bad := do(srv, http.MethodGet, "/v1/device/neighbors?protocol=telnet"); bad.Code != http.StatusBadRequest {
		t.Fatalf("invalid protocol status = %d body=%s", bad.Code, bad.Body.String())
	}
}

func TestDeviceCollectionOutcomeAPITenantScopedVersionedAndRedacted(t *testing.T) {
	st := devicepkg.NewMemoryCollectionOutcomeStore()
	now := time.Now().UTC().Truncate(time.Second)
	def := tenancy.DefaultTenantID.String()
	for tenant, target := range map[string]string{
		def:         "router-a.internal",
		otherTenant: "secret-router-b.internal",
	} {
		at := now
		if err := st.UpsertCollectionOutcome(context.Background(), tenant, devicepkg.CollectionOutcome{
			TenantID: tenant, AgentID: "agent-1", ConfiguredTarget: target,
			Protocol: devicepkg.NeighborProtocolLLDP, LastAttemptAt: &at,
			State: devicepkg.CollectionStateFailed, Reason: devicepkg.CollectionReasonPollFailed,
			NextAction: devicepkg.CollectionActionVerifyLocalAccess,
		}); err != nil {
			t.Fatal(err)
		}
	}
	srv := testServer(fakePinger{}).WithDeviceCollectionOutcomes(st)
	rec := do(srv, http.MethodGet, "/v1/device/collection-outcomes?state=failed&limit=5")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var resp deviceCollectionOutcomeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.ContractVersion != "probectl.device-collection-outcomes/v1" ||
		!resp.CollectionRunning || len(resp.Items) != 1 ||
		resp.Items[0].ConfiguredTarget != "router-a.internal" ||
		resp.Retention.MaxPerTenant != devicepkg.MaxCollectionOutcomesPerTenant {
		t.Fatalf("response = %+v", resp)
	}
	body := rec.Body.String()
	for _, forbidden := range []string{"secret-router-b", "community", "password", "raw_varbind"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Fatalf("collection outcome leaked forbidden data %q: %s", forbidden, body)
		}
	}
	if bad := do(srv, http.MethodGet, "/v1/device/collection-outcomes?state=unknown"); bad.Code != http.StatusBadRequest {
		t.Fatalf("invalid state status = %d body=%s", bad.Code, bad.Body.String())
	}
}

func TestDeviceCollectionOutcomeAPIReportsUnwiredHonestly(t *testing.T) {
	rec := do(testServer(fakePinger{}), http.MethodGet, "/v1/device/collection-outcomes")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"collection_running":false`) ||
		!strings.Contains(rec.Body.String(), `"items":[]`) {
		t.Fatalf("unwired response status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestDeviceSyslogAPITenantScoped(t *testing.T) {
	srv := testServer(fakePinger{})
	def := tenancy.DefaultTenantID.String()
	postJSONAsTenant(t, srv, http.MethodPost, "/v1/device/syslog", otherTenant,
		`{"device":"edge-b","raw":"<131>Jul  2 12:34:56 edge-b SECRET tenant-b"}`)
	postJSONAsTenant(t, srv, http.MethodPost, "/v1/device/syslog", def,
		`{"raw":"<134>Jul  2 12:35:00 edge-a Interface Gi0/1 down"}`)

	rec := do(srv, http.MethodGet, "/v1/device/syslog?limit=10")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Items []devicepkg.SyslogEvent `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Items) != 1 || resp.Items[0].TenantID != def || resp.Items[0].Device != "edge-a" {
		t.Fatalf("syslog response = %+v", resp)
	}
	if strings.Contains(rec.Body.String(), "tenant-b") || strings.Contains(rec.Body.String(), "edge-b") {
		t.Fatalf("CROSS-TENANT SYSLOG LEAK: %s", rec.Body.String())
	}
	postJSONAsTenant(t, srv, http.MethodPost, "/v1/device/syslog", def,
		`{"raw":"<134>Jul  2 12:36:00 edge-a Interface Gi0/2 down"}`)
	rec = do(srv, http.MethodGet, "/v1/device/syslog?limit=1")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"truncated":true`) || strings.Contains(rec.Body.String(), "tenant-b") {
		t.Fatalf("bounded tenant syslog concealed more rows or leaked another tenant: %d %s", rec.Code, rec.Body)
	}
}

func TestDeviceConfigArchiveAPIRedactsAndScopesTenant(t *testing.T) {
	srv := testServer(fakePinger{})
	def := tenancy.DefaultTenantID.String()
	postJSONAsTenant(t, srv, http.MethodPost, "/v1/device/configs", otherTenant,
		`{"device":"edge-b","content":"hostname edge-b\nsecret tenant-b-only\n"}`)
	first := postJSONAsTenant(t, srv, http.MethodPost, "/v1/device/configs", def,
		`{"device":"edge-a","source":"startup-config","content":"hostname edge-a\nenable secret raw-password\ninterface Gi0/1\n"}`)
	if !strings.Contains(first.Body.String(), "[redacted]") || strings.Contains(first.Body.String(), "raw-password") {
		t.Fatalf("archive response did not redact config secret: %s", first.Body.String())
	}
	postJSONAsTenant(t, srv, http.MethodPost, "/v1/device/configs", def,
		`{"device":"edge-a","source":"running-config","content":"hostname edge-a\ninterface Gi0/2\n"}`)

	rec := do(srv, http.MethodGet, "/v1/device/configs?device=edge-a&limit=10")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Items []devicepkg.ConfigVersion `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Items) != 2 {
		t.Fatalf("config response = %+v", resp)
	}
	if !resp.Items[0].Drifted || resp.Items[0].Version != 2 || resp.Items[0].PreviousHash == "" {
		t.Fatalf("latest config did not report versioned drift: %+v", resp.Items[0])
	}
	if strings.Contains(rec.Body.String(), "tenant-b-only") || strings.Contains(rec.Body.String(), "edge-b") {
		t.Fatalf("CROSS-TENANT CONFIG LEAK: %s", rec.Body.String())
	}
	rec = do(srv, http.MethodGet, "/v1/device/configs?device=edge-a&limit=1")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"truncated":true`) || strings.Contains(rec.Body.String(), "tenant-b-only") {
		t.Fatalf("bounded tenant archive concealed more versions or leaked another tenant: %d %s", rec.Code, rec.Body)
	}
}

func postJSONAsTenant(t *testing.T, srv *Server, method, path, tenant, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Probectl-Tenant", tenant)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code < 200 || rec.Code >= 300 {
		t.Fatalf("%s %s status = %d body=%s", method, path, rec.Code, rec.Body.String())
	}
	return rec
}

// TestDeviceMetricsAPIReadsBackFromPrometheus (DPR-050): with the production
// TSDB (Prometheus remote write) there is no local snapshot; the API asks the
// TSDB for the tenant's latest device samples — tenant-scoped in the selector
// itself — instead of answering metrics_running=false.
func TestDeviceMetricsAPIReadsBackFromPrometheus(t *testing.T) {
	def := tenancy.DefaultTenantID.String()
	observed := time.Now().UTC().Add(-45 * time.Second).Truncate(time.Millisecond)
	const cpuMetric = "probectl_device_cpu_utilization"
	const portMetric = "probectl_device_if_in_octets"
	queries := make(chan string, 4)
	prom := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evaluated, err := time.Parse(time.RFC3339Nano, r.FormValue("time"))
		if r.URL.Path != "/api/v1/query" || r.Method != http.MethodPost || err != nil || !evaluated.After(observed) {
			http.Error(w, "expected a pinned instant query", http.StatusBadRequest)
			return
		}
		query := r.FormValue("query")
		select {
		case queries <- query:
		default:
			http.Error(w, "unexpected additional instant query", http.StatusBadRequest)
			return
		}
		type point struct {
			Metric map[string]string `json:"metric"`
			Value  []any             `json:"value"`
		}
		var result []point
		for _, name := range []string{cpuMetric, portMetric} {
			if name == portMetric && !strings.Contains(query, `__name__=~"probectl_device_.+"`) {
				continue
			}
			labels := map[string]string{"__name__": name, "tenant_id": def}
			at := float64(evaluated.UnixMilli()) / 1000
			if strings.HasPrefix(query, "group by") {
				result = append(result, point{labels, []any{at, "1"}})
				continue
			}
			labels["agent_id"], labels["device"] = "collector-1", "10.0.0.1"
			value := "42"
			if name == cpuMetric {
				labels["device_name"], labels["source"] = "edge-r1", "snmp"
			} else {
				labels["if_index"], labels["if_name"], value = "1", "xe-0/0/0", "1000"
			}
			timeLabels := maps.Clone(labels)
			timeLabels["__name__"] = deviceSampleTimePrefix + name
			result = append(result, point{labels, []any{at, value}}, point{timeLabels, []any{at, strconv.FormatFloat(float64(observed.UnixMilli())/1000, 'f', 3, 64)}})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"resultType": "vector", "result": result}})
	}))
	defer prom.Close()
	srv := testServer(fakePinger{}).WithTSDB(tsdb.NewPrometheusWithClient(prom.URL, prom.Client()))

	rec := do(srv, http.MethodGet, "/v1/device/metrics?device=10.0.0.1&limit=5")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		MetricsRunning bool                  `json:"metrics_running"`
		Source         string                `json:"source"`
		Items          []deviceMetricSummary `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.MetricsRunning || resp.Source != "tsdb" || len(resp.Items) != 2 || len(queries) != 2 {
		t.Fatalf("resp = %+v", resp)
	}
	for range 2 {
		query := <-queries
		if !strings.Contains(query, `tenant_id="`+def+`"`) || !strings.Contains(query, `device="10.0.0.1"`) || !strings.Contains(query, `__name__=~"probectl_device_.+"`) {
			t.Fatalf("selector must be tenant- and device-scoped: %q", query)
		}
	}
	var cpu *deviceMetricSummary
	for i := range resp.Items {
		if resp.Items[i].Metric == cpuMetric {
			cpu = &resp.Items[i]
		}
	}
	if cpu == nil || cpu.Device != "10.0.0.1" || cpu.DeviceName != "edge-r1" || cpu.Value != 42 || !cpu.LastSeen.Equal(observed) {
		t.Fatalf("cpu summary = %+v", resp.Items)
	}

	// A metric filter narrows the selector to that exact series name.
	rec = do(srv, http.MethodGet, "/v1/device/metrics?metric=probectl.device.cpu.utilization")
	if rec.Code != http.StatusOK || len(queries) != 2 {
		t.Fatalf("metric filter did not return a pinned vector (status %d)", rec.Code)
	}
	for range 2 {
		query := <-queries
		if !strings.Contains(query, cpuMetric+"{") || strings.Contains(query, portMetric) || strings.Contains(query, `__name__=~`) {
			t.Fatalf("metric filter selector = %q", query)
		}
	}
	// Label values that could break out of the selector are refused.
	if rec = do(srv, http.MethodGet, `/v1/device/metrics?device=10.0.0.1"}or{tenant_id=~".%2B`); rec.Code != http.StatusBadRequest {
		t.Fatalf("selector injection must be a 400, got %d %s", rec.Code, rec.Body.String())
	}
}

// memTrapEvents is a tenant-partitioned fake of the trap read model.
type memTrapEvents struct {
	rows map[string][]devicepkg.TrapRecord
}

func (m memTrapEvents) RecordTrapEvent(context.Context, string, devicepkg.TrapRecord) (bool, error) {
	return false, nil
}

func (m memTrapEvents) ListTrapEvents(_ context.Context, tenant string, f devicepkg.TrapFilter) ([]devicepkg.TrapRecord, bool, error) {
	var out []devicepkg.TrapRecord
	for _, r := range m.rows[tenant] {
		if (f.Device == "" || r.DeviceAddress == f.Device) &&
			(f.Since.IsZero() || !r.ReceivedAt.Before(f.Since)) && (f.Until.IsZero() || r.ReceivedAt.Before(f.Until)) {
			out = append(out, r)
		}
	}
	truncated := len(out) > f.Limit
	if truncated {
		out = out[:f.Limit]
	}
	return out, truncated, nil
}

func TestDeviceTrapAPITenantScopedFilteredAndBounded(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	def := tenancy.DefaultTenantID.String()
	trap := func(tenant, addr, principal string, at time.Time) devicepkg.TrapRecord {
		return devicepkg.TrapRecord{
			ID: "id-" + addr, TenantID: tenant, AgentID: "agent-1", DeviceAddress: addr, AuthPrincipal: principal,
			Version: "snmpv3", Kind: "snmp.trap.link_down", Severity: "warning", TrapOID: ".1.3.6.1.6.3.1.1.5.3",
			TrapName: "linkDown", IfIndex: 2, Fingerprint: "fp-" + addr, ObservedAt: at, ReceivedAt: at,
			VarBinds: []devicepkg.TrapVarBind{{OID: ".1.3.6.1.2.1.2.2.1.1.2", Type: "Integer", Value: "2"}},
		}
	}
	st := memTrapEvents{rows: map[string][]devicepkg.TrapRecord{
		def:         {trap(def, "10.0.0.1", "acme-ro", now), trap(def, "10.0.0.2", "acme-ro", now.Add(-time.Hour))},
		otherTenant: {trap(otherTenant, "10.0.0.99", "secret-globex-ro", now)},
	}}
	srv := testServer(fakePinger{}).WithDeviceTraps(st)

	rec := do(srv, http.MethodGet, "/v1/device/traps")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var resp deviceTrapResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.ContractVersion != "probectl.device-traps/v1" || !resp.CollectionRunning || len(resp.Items) != 2 ||
		resp.EffectiveLimit != devicepkg.DefaultTrapRead || resp.LatestAt == nil || !resp.LatestAt.Equal(now) ||
		resp.Retention.MaxPerTenant != devicepkg.MaxTrapsPerTenant || resp.Retention.RetentionDays != 30 {
		t.Fatalf("response = %+v", resp)
	}
	if body := rec.Body.String(); strings.Contains(body, "10.0.0.99") || strings.Contains(body, "secret-globex-ro") {
		t.Fatalf("CROSS-TENANT TRAP LEAK: %s", body)
	}
	if strings.Contains(rec.Body.String(), `"tenant_id"`) {
		t.Fatalf("trap rows serialize the tenant id: %s", rec.Body.String())
	}

	for query, want := range map[string]int{
		"?device=10.0.0.2":  1,
		"?device=10.0.0.99": 0, // the other tenant's device
		"?limit=1":          1,
		"?limit=100000":     2,
		"?since=" + now.Add(-30*time.Minute).Format(time.RFC3339): 1,
		"?until=" + now.Add(-30*time.Minute).Format(time.RFC3339): 1,
	} {
		rec := do(srv, http.MethodGet, "/v1/device/traps"+query)
		var got deviceTrapResponse
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil || len(got.Items) != want {
			t.Errorf("GET /v1/device/traps%s = %d %s, want %d items", query, rec.Code, rec.Body.String(), want)
		}
		if query == "?limit=100000" && got.EffectiveLimit != devicepkg.MaxTrapRead {
			t.Errorf("limit above the cap reported effective_limit %d, want %d", got.EffectiveLimit, devicepkg.MaxTrapRead)
		}
		if query == "?limit=1" && !got.Truncated {
			t.Errorf("limit=1 over two traps was not marked truncated")
		}
	}
	for _, bad := range []string{
		"?since=yesterday", "?until=2026-13-01", "?limit=0", "?limit=-3",
		"?since=" + now.Format(time.RFC3339) + "&until=" + now.Add(-time.Hour).Format(time.RFC3339),
		"?device=" + strings.Repeat("d", 256),
	} {
		if rec := do(srv, http.MethodGet, "/v1/device/traps"+bad); rec.Code != http.StatusBadRequest {
			t.Errorf("GET /v1/device/traps%s = %d, want 400", bad, rec.Code)
		}
	}
}

func TestDeviceTrapAPIReportsUnwiredHonestly(t *testing.T) {
	rec := do(testServer(fakePinger{}), http.MethodGet, "/v1/device/traps")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"collection_running":false`) ||
		!strings.Contains(rec.Body.String(), `"items":[]`) {
		t.Fatalf("unwired response status=%d body=%s", rec.Code, rec.Body.String())
	}
}
