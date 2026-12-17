// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package device

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeDiscoveryLink struct {
	mu      sync.Mutex
	work    []DiscoveryWork
	reports []struct {
		job     string
		devices []DiscoveredDevice
		failure string
	}
}

func (f *fakeDiscoveryLink) Pull(context.Context) (DiscoveryWork, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.work) == 0 {
		return DiscoveryWork{}, nil
	}
	w := f.work[0]
	f.work = f.work[1:]
	return w, nil
}

func (f *fakeDiscoveryLink) Report(_ context.Context, job string, devices []DiscoveredDevice, failure string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reports = append(f.reports, struct {
		job     string
		devices []DiscoveredDevice
		failure string
	}{job, devices, failure})
	return nil
}

func (r *Runtime) managedAddresses() []string {
	r.managed.mu.Lock()
	defer r.managed.mu.Unlock()
	var out []string
	for key := range r.managed.running {
		out = append(out, strings.Split(key, "|")[0])
	}
	return out
}

// TestConsoleDiscoveryScansReportsAndPollsApprovedDevices (blind test G3):
// the collector runs a pulled scan with its own credentials, reports what
// answered, starts polling the devices the console approved with its own
// defaults, and stops polling one that is no longer approved. Devices in its
// static config are never touched.
func TestConsoleDiscoveryScansReportsAndPollsApprovedDevices(t *testing.T) {
	cfg := &Config{TenantID: "t-a", AgentID: "dc-1",
		Devices:   []Target{{Address: "10.0.0.9", Transport: TransportSNMPv2c, Credential: "ro", Interval: time.Hour}},
		Discovery: DiscoveryConfig{Enabled: true, APIURL: "https://probectl.test", TokenFile: "/dev/null"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	rt, err := New(cfg, &captureEmitter{}, mapCreds{"ro": {Community: "public"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rt.dialSNMP = stubConnDialer(healthyConn(), nil)
	job := DiscoveryJob{ID: "job-1", TenantID: "t-a", Ranges: []string{"10.0.0.0/30"},
		Credentials: []DiscoveryCredential{{TenantID: "t-a", Name: "ro", Transport: TransportSNMPv2c}}}
	link := &fakeDiscoveryLink{work: []DiscoveryWork{
		{Jobs: []DiscoveryJob{job}},
		{Devices: []ManagedDevice{{Address: "10.0.0.1", Transport: TransportSNMPv2c, Credential: "ro"},
			{Address: "10.0.0.2", Transport: TransportSNMPv2c, Credential: "missing"},
			{Address: "10.0.0.9", Transport: TransportSNMPv2c, Credential: "ro"}}},
		{Devices: nil},
	}}
	rt.WithDiscovery(link, FixtureDiscoveryProber{
		"10.0.0.1": {Device: "10.0.0.1", SysName: "access-sw1", SysDescr: "switch os"},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup

	// 1. A scan runs with the collector's own credential and is reported.
	rt.discoveryOnce(ctx, &wg)
	if len(link.reports) != 1 || link.reports[0].job != "job-1" || link.reports[0].failure != "" ||
		len(link.reports[0].devices) != 1 || link.reports[0].devices[0].Address != "10.0.0.1" {
		t.Fatalf("reports = %+v", link.reports)
	}

	// 2. Approved devices are polled with defaults; an unknown credential is
	// skipped and the static device is left alone.
	rt.discoveryOnce(ctx, &wg)
	got := rt.managedAddresses()
	if len(got) != 1 || got[0] != "10.0.0.1" {
		t.Fatalf("managed = %v, want only 10.0.0.1", got)
	}

	// 3. No longer approved: polling stops.
	rt.discoveryOnce(ctx, &wg)
	if got := rt.managedAddresses(); len(got) != 0 {
		t.Fatalf("managed after removal = %v", got)
	}
	cancel()
	wg.Wait()
}

func TestNormalizeTargetsAppliesCollectorDefaults(t *testing.T) {
	cfg := &Config{TenantID: "t-a", AgentID: "dc-1", Traps: TrapConfig{}, Discovery: DiscoveryConfig{Enabled: true, APIURL: "https://p.test", TokenFile: "/tok"}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a discovery-only collector with no static devices must be valid: %v", err)
	}
	if cfg.Discovery.CollectorID != "dc-1" || cfg.Discovery.Interval != defaultDiscoveryInterval {
		t.Fatalf("defaults = %+v", cfg.Discovery)
	}
	out, err := cfg.NormalizeTargets([]Target{{Address: "10.0.0.1", Transport: TransportSNMPv2c, Credential: "ro"}})
	if err != nil || len(out) != 1 || out[0].Port != 161 || out[0].Interval != 60*time.Second {
		t.Fatalf("normalized = %+v, %v", out, err)
	}
	for name, d := range map[string]DiscoveryConfig{
		"plain http":   {Enabled: true, APIURL: "http://p.test", TokenFile: "/tok"},
		"no token":     {Enabled: true, APIURL: "https://p.test"},
		"too frequent": {Enabled: true, APIURL: "https://p.test", TokenFile: "/tok", Interval: time.Second},
	} {
		c := &Config{TenantID: "t-a", AgentID: "dc-1", Discovery: d}
		if err := c.Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
