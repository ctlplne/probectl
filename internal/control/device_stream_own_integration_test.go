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
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// ownDeviceLab is one tenant whose collector reads 10.0.0.9 because its own
// file lists it. Both tenants of a test use the same address.
type ownDeviceLab struct {
	tenant, collector string
	call              func(method, path string, body any) (int, []byte)
}

func (l ownDeviceLab) stream(address string, more map[string]any) (int, string) {
	body := map[string]any{"collector_id": l.collector, "address": address, "credential": "gnmi-lab"}
	for key, value := range more {
		body[key] = value
	}
	code, out := l.call(http.MethodPost, "/v1/device-discovery/devices/stream", body)
	return code, string(out)
}

func (l ownDeviceLab) work(t *testing.T) device.DiscoveryWork {
	t.Helper()
	var work device.DiscoveryWork
	code, out := l.call(http.MethodPost, "/v1/device-discovery/work", map[string]string{"collector_id": l.collector})
	if code != http.StatusOK || json.Unmarshal(out, &work) != nil {
		t.Fatalf("work = %d %s", code, out)
	}
	return work
}

func ownDeviceLabs(t *testing.T) [2]ownDeviceLab {
	t.Helper()
	srv, db := setupAPIServerWithLatest(t, NewLatestResults(10))
	readings := tsdb.NewMemory()
	srv.tsdbWriter = readings
	h := srv.Handler()
	ctx := context.Background()
	var labs [2]ownDeviceLab
	for i := range labs {
		tenant, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("own-devices-%d-%d", i, time.Now().UnixNano()), "Own devices")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = db.Pool().Exec(context.Background(), `DELETE FROM tenants WHERE id = $1`, tenant.ID) })
		id := uuid(t)
		inTenantT(t, db.Pool(), tenant.ID, func(ctx context.Context, sc tenancy.Scope) error {
			if _, err := (store.Agents{}).Register(ctx, sc, id, "routers", "dc-1", "test", "", nil); err != nil {
				return err
			}
			return (store.Agents{}).MarkCollector(ctx, sc, id, "device")
		})
		if err := readings.Write(ctx, []tsdb.Series{{
			Metric: "probectl_device_reachable", Value: 1, TimeMillis: time.Now().UnixMilli(),
			Labels: map[string]string{"tenant_id": tenant.ID, "agent_id": id, "device": "10.0.0.9", "source": "snmp"},
		}}); err != nil {
			t.Fatal(err)
		}
		labs[i] = ownDeviceLab{tenant: tenant.ID, collector: id, call: func(method, path string, body any) (int, []byte) {
			rec := apiReq(t, h, method, path, tenant.ID, body)
			return rec.Code, rec.Body.Bytes()
		}}
	}
	return labs
}

// A device that a collector's own file lists is streamed from the console,
// with nobody editing that file. Only its own tenant can do that, only for its
// own collector, and only for an address that this collector reads: anything
// else would send the collector's login where its operator never sent it.
func TestDeviceOfTheCollectorsFileStreamsFromTheConsole(t *testing.T) {
	labs := ownDeviceLabs(t)
	a, b := labs[0], labs[1]
	theirs := a
	theirs.collector = b.collector
	for name, try := range map[string]func() (int, string){
		"another tenant's collector":             func() (int, string) { return theirs.stream("10.0.0.9", nil) },
		"an address the collector does not read": func() (int, string) { return a.stream("203.0.113.66", nil) },
	} {
		if code, body := try(); code != http.StatusNotFound {
			t.Fatalf("%s: %d %s, want 404", name, code, body)
		}
	}
	for name, more := range map[string]map[string]any{
		"no credential":             {"credential": ""},
		"a credential that is none": {"credential": "not a name"},
	} {
		if code, body := a.stream("10.0.0.9", more); code != http.StatusUnprocessableEntity {
			t.Fatalf("%s: %d %s, want 422", name, code, body)
		}
	}
	if code, body := a.stream("10.0.0.9", map[string]any{"port": 57400}); code != http.StatusOK {
		t.Fatalf("stream = %d %s", code, body)
	}

	// The collector is told to stream it, and nothing more: it polls it by itself.
	want := device.ManagedDevice{Address: "10.0.0.9", Port: 57400, Transport: device.TransportGNMI, Credential: "gnmi-lab"}
	if work := a.work(t); len(work.Devices) != 1 || work.Devices[0] != want || len(work.Jobs) != 0 {
		t.Fatalf("work = %+v, want only %+v", work, want)
	}
	if work := b.work(t); len(work.Devices) != 0 {
		t.Fatalf("tenant B's collector was given tenant A's device: %+v", work)
	}

	// It is no scan, so nobody finds one that they did not start.
	var scans struct{ Items []store.DeviceDiscoveryJob }
	if code, out := a.call(http.MethodGet, "/v1/device-discovery/jobs", nil); code != http.StatusOK || json.Unmarshal(out, &scans) != nil || len(scans.Items) != 0 {
		t.Fatalf("scans = %d %s, want none", code, out)
	}
	monitored := func(l ownDeviceLab) []store.MonitoredDevice {
		t.Helper()
		var list struct{ Items []store.MonitoredDevice }
		if code, out := l.call(http.MethodGet, "/v1/device-discovery/devices", nil); code != http.StatusOK || json.Unmarshal(out, &list) != nil {
			t.Fatalf("devices = %d %s", code, out)
		}
		return list.Items
	}
	if got := monitored(b); len(got) != 0 {
		t.Fatalf("tenant B sees tenant A's device: %+v", got)
	}
	listed := monitored(a)
	if len(listed) != 1 || listed[0].Stream == nil || listed[0].Stream.Port != 57400 || listed[0].CollectorID != a.collector {
		t.Fatalf("tenant A's devices = %+v", listed)
	}
	job := "/v1/device-discovery/jobs/" + listed[0].JobID
	if code, _ := a.call(http.MethodPost, job+"/run", nil); code != http.StatusNotFound {
		t.Fatalf("ran a scan that is none: %d", code)
	}

	// From here on it is switched like a device that a scan found.
	if code, out := a.call(http.MethodPost, job+"/stream", map[string]any{"address": "10.0.0.9"}); code != http.StatusOK {
		t.Fatalf("stop = %d %s", code, out)
	}
	if work := a.work(t); len(work.Devices) != 0 {
		t.Fatalf("still streamed after it was stopped: %+v", work.Devices)
	}
	if code, body := a.stream("10.0.0.9", nil); code != http.StatusOK {
		t.Fatalf("stream again = %d %s", code, body)
	}
	if got := monitored(a); len(got) != 1 || got[0].JobID != listed[0].JobID || got[0].Stream == nil || got[0].Stream.Port != device.DefaultGNMIPort {
		t.Fatalf("streamed again = %+v", got)
	}
}

// When a scan finds the device as well and it is added, the scan takes the
// switch over: the device is then polled as the scan found it, and streamed on.
func TestScanTakesOverTheStreamOfAFileDevice(t *testing.T) {
	a := ownDeviceLabs(t)[0]
	if code, body := a.stream("10.0.0.9", nil); code != http.StatusOK {
		t.Fatalf("stream = %d %s", code, body)
	}
	var scan store.DeviceDiscoveryJob
	if code, out := a.call(http.MethodPost, "/v1/device-discovery/jobs", map[string]any{
		"name": "lab", "collector_id": a.collector, "ranges": []string{"10.0.0.8/30"},
		"credentials": []map[string]string{{"name": "snmp-lab", "transport": "snmpv2c"}},
	}); code != http.StatusCreated || json.Unmarshal(out, &scan) != nil {
		t.Fatalf("scan = %d %s", code, out)
	}
	if work := a.work(t); len(work.Jobs) != 1 || len(work.Devices) != 1 {
		t.Fatalf("work = %+v, want the scan and the stream", work)
	}
	path := "/v1/device-discovery/jobs/" + scan.ID
	found := device.DiscoveredDevice{Address: "10.0.0.9", SysName: "edge", Credential: "snmp-lab", Transport: device.TransportSNMPv2c, Port: 161}
	if code, out := a.call(http.MethodPost, path+"/results", map[string]any{"collector_id": a.collector, "devices": []device.DiscoveredDevice{found}}); code != http.StatusOK {
		t.Fatalf("results = %d %s", code, out)
	}
	if code, out := a.call(http.MethodPost, path+"/review", map[string]any{"approve": []string{"10.0.0.9"}}); code != http.StatusOK {
		t.Fatalf("review = %d %s", code, out)
	}
	work := a.work(t)
	if len(work.Devices) != 2 || work.Devices[0].Transport != device.TransportSNMPv2c || work.Devices[1].Transport != device.TransportGNMI {
		t.Fatalf("devices = %+v, want it polled and streamed, once each", work.Devices)
	}
}
