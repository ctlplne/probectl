// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package device

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDiscoveryFixtureClassifiesAndRequiresReview(t *testing.T) {
	now := fixedClock(time.Date(2026, 6, 30, 10, 0, 0, 0, time.UTC))
	job := DiscoveryJob{
		ID:        "job-1",
		TenantID:  "tenant-a",
		CreatedBy: "netops@example.com",
		Ranges:    []string{"10.0.0.0/30"},
		Credentials: []DiscoveryCredential{{
			TenantID: "tenant-a", Name: "core-ro", Transport: TransportSNMPv2c,
		}},
		ClassifierRules: []ClassifierRule{
			{Role: "core-router", SysNameContains: []string{"core"}, SysDescrContains: []string{"router"}, Confidence: 0.93},
			{Role: "access-switch", SysNameContains: []string{"access"}, SysDescrContains: []string{"switch"}, Confidence: 0.91},
		},
		MaxHosts: 2,
	}
	fixture := FixtureDiscoveryProber{
		"10.0.0.1": {
			Device:   "10.0.0.1",
			SysName:  "core-r1",
			SysDescr: "router os",
			Interfaces: map[uint32]Interface{
				1: {Index: 1, Name: "ge-0/0/0", Descr: "wan uplink", SpeedMbps: 10000, OperUp: true, Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.1")}},
			},
		},
		"10.0.0.2": {
			Device:   "10.0.0.2",
			SysName:  "access-sw1",
			SysDescr: "switch os",
			Interfaces: map[uint32]Interface{
				7: {Index: 7, Name: "Gi0/7", Descr: "user port", SpeedMbps: 1000, OperUp: true},
			},
		},
	}

	result, err := RunDiscovery(context.Background(), job, mapCreds{"core-ro": {Community: "public"}}, fixture, now)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if result.Status != DiscoveryStatusReviewRequired || len(result.Devices) != 2 {
		t.Fatalf("result = %+v", result)
	}
	assertDevice := func(idx int, address, role string) DiscoveredDevice {
		t.Helper()
		d := result.Devices[idx]
		if d.TenantID != "tenant-a" || d.Address != address || d.Role != role ||
			d.ActivationState != ActivationPendingReview || d.Credential != "core-ro" ||
			d.Transport != TransportSNMPv2c || len(d.Interfaces) == 0 {
			t.Fatalf("device[%d] = %+v", idx, d)
		}
		return d
	}
	core := assertDevice(0, "10.0.0.1", "core-router")
	access := assertDevice(1, "10.0.0.2", "access-switch")
	if core.Interfaces[0].Addrs[0] != "10.0.0.1" || access.Interfaces[0].Name != "Gi0/7" {
		t.Fatalf("interfaces not preserved: core=%+v access=%+v", core.Interfaces, access.Interfaces)
	}
	if !hasAudit(result.AuditEvents, AuditDiscoveryJobStarted) ||
		!hasAudit(result.AuditEvents, AuditDiscoveryDeviceFound) ||
		!hasAudit(result.AuditEvents, AuditDiscoveryReviewRequired) {
		t.Fatalf("missing audit receipt events: %+v", result.AuditEvents)
	}

	targets, events, err := buildDiscoveryImport(result, DiscoveryReview{
		TenantID:        "tenant-a",
		JobID:           "job-1",
		ReviewedBy:      "lead@example.com",
		AcceptDeviceIDs: []string{core.ID},
	}, now)
	if err != nil {
		t.Fatalf("review: %v", err)
	}
	if len(targets) != 1 || targets[0].Address != "10.0.0.1" || targets[0].Credential != "core-ro" {
		t.Fatalf("targets = %+v", targets)
	}
	if len(events) != 1 || events[0].Action != AuditDiscoveryDeviceApproved || events[0].TenantID != "tenant-a" {
		t.Fatalf("events = %+v", events)
	}
}

func TestDiscoveryStoreTenantIsolation(t *testing.T) {
	store := newMemoryDiscoveryStore()
	a := DiscoveryResult{TenantID: "tenant-a", JobID: "job-a", Status: DiscoveryStatusReviewRequired,
		Devices: []DiscoveredDevice{{ID: "a", TenantID: "tenant-a", Address: "10.0.0.1"}}}
	b := DiscoveryResult{TenantID: "tenant-b", JobID: "job-b", Status: DiscoveryStatusReviewRequired,
		Devices: []DiscoveredDevice{{ID: "b", TenantID: "tenant-b", Address: "10.1.0.1"}}}
	if err := store.saveDiscoveryResult(a); err != nil {
		t.Fatal(err)
	}
	if err := store.saveDiscoveryResult(b); err != nil {
		t.Fatal(err)
	}
	rows := store.listDiscoveryResults("tenant-a")
	if len(rows) != 1 || rows[0].JobID != "job-a" || rows[0].Devices[0].Address != "10.0.0.1" {
		t.Fatalf("tenant-a rows = %+v", rows)
	}
	if _, ok := store.getDiscoveryResult("tenant-a", "job-b"); ok {
		t.Fatal("tenant-a could read tenant-b discovery result")
	}
	if _, ok := store.getDiscoveryResult("tenant-b", "job-b"); !ok {
		t.Fatal("tenant-b could not read its own result")
	}
}

func TestDiscoveryValidationSafeRangesAndCredentialScope(t *testing.T) {
	base := DiscoveryJob{
		ID:       "job-safe",
		TenantID: "tenant-a",
		Ranges:   []string{"10.0.0.1"},
		Credentials: []DiscoveryCredential{{
			TenantID: "tenant-a", Name: "ro", Transport: TransportSNMPv2c,
		}},
		MaxHosts: 1,
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("base validate: %v", err)
	}
	for _, off := range []string{"198.18.0.2", "198.19.255.254", "100.64.0.1", "100.127.255.254", "127.0.0.1", "169.254.1.1"} {
		job := base
		job.Ranges = []string{off}
		if err := job.Validate(); err != nil {
			t.Errorf("%s is on nobody's Internet: %v", off, err)
		}
	}
	for _, public := range []string{"8.8.8.0/24", "198.17.255.255", "198.20.0.1", "100.63.255.255", "100.128.0.1", "198.0.0.0/8", "100.0.0.0/9"} {
		job := base
		job.Ranges = []string{public}
		if err := job.Validate(); !errors.Is(err, ErrUnsafeDiscoveryRange) {
			t.Errorf("%s: %v, want it refused", public, err)
		}
	}
	tooWide := base
	tooWide.Ranges = []string{"10.0.0.0/24"}
	if err := tooWide.Validate(); !errors.Is(err, ErrUnsafeDiscoveryRange) {
		t.Fatalf("wide range error = %v", err)
	}
	wrongTenant := base
	wrongTenant.Credentials = []DiscoveryCredential{{TenantID: "tenant-b", Name: "ro", Transport: TransportSNMPv2c}}
	if err := wrongTenant.Validate(); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("tenant mismatch error = %v", err)
	}
}

func TestLoadDiscoveryFixture(t *testing.T) {
	prober, err := LoadDiscoveryFixture(strings.NewReader(`{
	  "devices": [{
	    "address": "10.0.0.5",
	    "sys_name": "edge-r1",
	    "sys_descr": "router",
	    "interfaces": [{"index": 1, "name": "wan0", "addrs": ["10.0.0.5"], "oper_up": true}]
	  }]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	inv, err := prober.Probe(context.Background(), Target{Address: "10.0.0.5", Credential: "ro"}, Credential{Community: "public"})
	if err != nil {
		t.Fatal(err)
	}
	if inv.SysName != "edge-r1" || inv.Interfaces[1].Addrs[0].String() != "10.0.0.5" {
		t.Fatalf("fixture inventory = %+v", inv)
	}
}

func TestDiscoveryInterfaceStatusDoesNotInventUnavailableState(t *testing.T) {
	for state := uint32(0); state <= 7; state++ {
		inv := Inventory{Device: "192.0.2.1", Interfaces: map[uint32]Interface{7: {Index: 7, OperStatus: state, OperUp: state == 1}}}
		got := discoveredDevice(DiscoveryJob{ID: "status-job", TenantID: "tenant-red"}, inv, DiscoveryCredential{}, "", 0)
		body, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		var decoded struct {
			Interfaces []map[string]any `json:"interfaces"`
		}
		if err := json.Unmarshal(body, &decoded); err != nil || len(decoded.Interfaces) != 1 {
			t.Fatal("discovery lost its interface", err)
		}
		row := decoded.Interfaces[0]
		up, present := row["oper_up"]
		if state == 0 {
			if present || row["oper_status"] != nil {
				t.Fatal("unavailable discovery state became false/down or a fabricated enum")
			}
		} else if !present || up != (state == 1) || row["oper_status"] != float64(state) {
			t.Fatal("discovery narrowed an actual IF-MIB state", state, row)
		}
	}
}

func TestDiscoveryFixtureKeepsLegacyBinaryAndExactInterfaceStates(t *testing.T) {
	for _, item := range []struct {
		input       string
		known, up   bool
		oper, admin uint32
	}{
		{input: `{"index":7}`},
		{input: `{"index":7,"oper_up":false}`, known: true},
		{input: `{"index":7,"oper_up":true}`, known: true, up: true},
		{input: `{"index":7,"oper_status":7,"admin_status":3}`, known: true, oper: 7, admin: 3},
		{input: `{"index":7,"oper_status":1,"admin_status":1}`, known: true, up: true, oper: 1, admin: 1},
	} {
		fixture, err := LoadDiscoveryFixture(strings.NewReader(`{"devices":[{"address":"192.0.2.1","interfaces":[` + item.input + `]}]}`))
		if err != nil {
			t.Fatal(err)
		}
		inventory, err := fixture.Probe(t.Context(), Target{Address: "192.0.2.1", Credential: "ro"}, Credential{Community: "public"})
		if err != nil {
			t.Fatal(err)
		}
		got := discoveredDevice(DiscoveryJob{ID: "fixture-state", TenantID: "tenant-red"}, inventory, DiscoveryCredential{}, "", 0).Interfaces[0]
		if (got.OperUp != nil) != item.known || got.OperUp != nil && *got.OperUp != item.up || got.OperStatus != item.oper || got.AdminStatus != item.admin {
			t.Fatal("discovery invented or narrowed a legacy binary or exact state", item.input)
		}
	}
}

func TestDiscoveryInterfaceStateCopiesKeepTenantAndStoredValue(t *testing.T) {
	store := newMemoryDiscoveryStore()
	for _, tenant := range []string{"tenant-red", "tenant-blue"} {
		device := discoveredDevice(DiscoveryJob{ID: "same-job", TenantID: tenant}, Inventory{Device: "192.0.2.1", Interfaces: map[uint32]Interface{7: {Index: 7, OperStatus: 2, AdminStatus: 1}}}, DiscoveryCredential{}, "", 0)
		if err := store.saveDiscoveryResult(DiscoveryResult{TenantID: tenant, JobID: "same-job", Devices: []DiscoveredDevice{device}}); err != nil {
			t.Fatal(err)
		}
	}
	first, ok := store.getDiscoveryResult("tenant-red", "same-job")
	if !ok || first.Devices[0].Interfaces[0].OperUp == nil {
		t.Fatal("own discovery lost an explicit down observation")
	}
	*first.Devices[0].Interfaces[0].OperUp = true
	for _, tenant := range []string{"tenant-red", "tenant-blue"} {
		got, ok := store.getDiscoveryResult(tenant, "same-job")
		if !ok || len(got.Devices) != 1 || got.Devices[0].TenantID != tenant || got.Devices[0].Interfaces[0].OperUp == nil || *got.Devices[0].Interfaces[0].OperUp {
			t.Fatal("caller mutation changed stored or sibling tenant interface state", tenant)
		}
	}
}

func hasAudit(events []DiscoveryAuditEvent, action string) bool {
	for _, e := range events {
		if e.Action == action {
			return true
		}
	}
	return false
}

func fixedClock(t time.Time) func() time.Time {
	return func() time.Time {
		t = t.Add(time.Second)
		return t
	}
}

// crowd answers for one address in twenty, and counts how many addresses are asked at once.
type crowd struct {
	now, most, asked atomic.Int64
}

func (c *crowd) Probe(ctx context.Context, target Target, _ Credential) (Inventory, error) {
	c.asked.Add(1)
	for busy := c.now.Add(1); ; {
		most := c.most.Load()
		if busy <= most || c.most.CompareAndSwap(most, busy) {
			break
		}
	}
	defer c.now.Add(-1)
	time.Sleep(5 * time.Millisecond)
	last := netip.MustParseAddr(target.Address).As4()[3]
	if last%20 != 0 {
		return Inventory{}, errors.New("nobody there")
	}
	return Inventory{SysName: "sw-" + target.Address}, ctx.Err()
}

// A /24 asked one address after the other took forty minutes on a real network, because every
// address without a device has to time out.
func TestAScanAsksManyAddressesAtATime(t *testing.T) {
	prober := &crowd{}
	job := DiscoveryJob{ID: "job", TenantID: "t", Ranges: []string{"10.9.8.0/24"},
		Credentials: []DiscoveryCredential{{TenantID: "t", Name: "ro", Transport: TransportSNMPv2c}}}
	result, err := RunDiscovery(t.Context(), job, mapCreds{"ro": {Community: "public"}}, prober, nil)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, d := range result.Devices {
		found = append(found, d.Address)
	}
	if want := "10.9.8.100 10.9.8.120 10.9.8.140 10.9.8.160 10.9.8.180 10.9.8.20 10.9.8.200 10.9.8.220 10.9.8.240 10.9.8.40 10.9.8.60 10.9.8.80"; strings.Join(found, " ") != want {
		t.Errorf("found %s\nwant %s", strings.Join(found, " "), want)
	}
	if asked, most := prober.asked.Load(), prober.most.Load(); asked != 254 || most < 8 || most > discoveryWorkers {
		t.Errorf("asked %d addresses, at most %d at a time; want 254 and up to %d", asked, most, discoveryWorkers)
	}
	if len(result.AuditEvents) != 14 || result.AuditEvents[1].Metadata["address"] != "10.9.8.20" {
		t.Errorf("the audit trail follows the addresses: %d events, first found %v", len(result.AuditEvents), result.AuditEvents[1].Metadata)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := RunDiscovery(ctx, job, mapCreds{"ro": {Community: "public"}}, prober, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("a scan that was stopped: %v", err)
	}
}

// Nothing answers at this address: a scan waits for it twice two seconds, not twice five.
func TestAScanWaitsBrieflyForAFirstAnswer(t *testing.T) {
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	port := uint16(silent.LocalAddr().(*net.UDPAddr).Port) //nolint:gosec // a port
	began := time.Now()
	_, err = SNMPDiscoveryProber{}.Probe(t.Context(), Target{Address: "127.0.0.1", Port: port, Transport: TransportSNMPv2c, Credential: "ro"}, Credential{Community: "public"})
	if took := time.Since(began); err == nil || took < 2*discoveryPatience-time.Second || took > 9*time.Second {
		t.Fatalf("a silent address took %s: %v", took, err)
	}
	conn, err := dialForDiscovery(Target{Address: "127.0.0.1", Port: port, Transport: TransportSNMPv2c}, Credential{Community: "public"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if session := conn.(discoveryConn); session.g.Timeout != discoveryPatience || session.patient != 5*time.Second {
		t.Fatalf("a session waits %s and then %s", session.g.Timeout, session.patient)
	}
}
