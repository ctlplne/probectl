// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package device

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/collectorlink"
)

// Console-driven discovery (blind test G3). The collector pulls work from
// the control plane over HTTPS with a token that holds only
// device.discovery.collect, runs each scan with the SNMP credentials only it
// holds, reports what answered, and polls the devices the tenant approved.

// DiscoveryConfig is the collector's discovery link to the control plane.
type DiscoveryConfig struct {
	Enabled bool `yaml:"enabled"`
	// CollectorID is this collector's registered ID; defaults to agent_id.
	CollectorID string `yaml:"collector_id"`
	// GNMICAFile verifies the certificates of devices whose streaming is turned on
	// in the console; empty uses system roots. Verification is never off.
	GNMICAFile string `yaml:"gnmi_ca_file"`
	// The link's token holds only device.discovery.collect.
	collectorlink.Config `yaml:",inline"`
}

func (d *DiscoveryConfig) validate(agentID string) error {
	if !d.Enabled {
		return nil
	}
	if d.CollectorID == "" {
		d.CollectorID = agentID
	}
	if err := d.Validate("discovery", "device.discovery.collect"); err != nil {
		return fmt.Errorf("device: %w", err)
	}
	return nil
}

// DiscoveryWork is one pull: scans to run now and devices to poll.
type DiscoveryWork struct {
	Jobs    []DiscoveryJob  `json:"jobs"`
	Devices []ManagedDevice `json:"devices"`
}

// ManagedDevice is a console-approved device for this collector to poll.
type ManagedDevice struct {
	Address    string `json:"address"`
	Port       uint16 `json:"port,omitempty"`
	Transport  string `json:"transport"`
	Credential string `json:"credential"`
}

// DiscoveryLink talks to the control plane for console discovery.
type DiscoveryLink interface {
	Pull(ctx context.Context) (DiscoveryWork, error)
	Report(ctx context.Context, jobID string, devices []DiscoveredDevice, failure string) error
}

// HTTPDiscoveryLink is the HTTPS DiscoveryLink.
type HTTPDiscoveryLink struct {
	collector   string
	credentials []NamedCredential
	link        *collectorlink.Link
}

// NewHTTPDiscoveryLink builds the link from a validated config.
func NewHTTPDiscoveryLink(cfg DiscoveryConfig) (*HTTPDiscoveryLink, error) {
	link, err := collectorlink.New(cfg.Config)
	if err != nil {
		return nil, fmt.Errorf("device: discovery: %w", err)
	}
	return &HTTPDiscoveryLink{collector: cfg.CollectorID, credentials: CredentialNames(os.Environ()), link: link}, nil
}

func (l *HTTPDiscoveryLink) post(ctx context.Context, path string, body, out any) error {
	if err := l.link.Post(ctx, path, body, out); err != nil {
		return fmt.Errorf("device: discovery: %w", err)
	}
	return nil
}

// DiscoveryPull is what the collector says when it asks for work: who it is, and
// the names of the credentials it has.
type DiscoveryPull struct {
	CollectorID string            `json:"collector_id"`
	Credentials []NamedCredential `json:"credentials"`
}

// Pull fetches due scans (claimed for this collector) and approved devices.
func (l *HTTPDiscoveryLink) Pull(ctx context.Context) (DiscoveryWork, error) {
	var w DiscoveryWork
	err := l.post(ctx, "/v1/device-discovery/work", DiscoveryPull{CollectorID: l.collector, Credentials: l.credentials}, &w)
	return w, err
}

// Report sends one scan's answering devices, or why it failed.
func (l *HTTPDiscoveryLink) Report(ctx context.Context, jobID string, devices []DiscoveredDevice, failure string) error {
	if devices == nil {
		devices = []DiscoveredDevice{}
	}
	return l.post(ctx, "/v1/device-discovery/jobs/"+url.PathEscape(jobID)+"/results",
		map[string]any{"collector_id": l.collector, "devices": devices, "error": failure}, nil)
}

// NormalizeTargets applies the collector's defaults and collection profile
// to devices that came from the console, as if they were in its config.
func (c *Config) NormalizeTargets(targets []Target) ([]Target, error) {
	if len(targets) == 0 {
		return nil, nil
	}
	clone := Config{
		TenantID: c.TenantID, AgentID: c.AgentID, CollectionProfile: c.CollectionProfile,
		SNMPVendorProfiles: c.SNMPVendorProfiles, Evidence: c.Evidence,
		CounterMemoryBytes: c.CounterMemoryBytes, CounterWorkUnits: c.CounterWorkUnits,
		CorrelationRetention: c.CorrelationRetention, Devices: append([]Target(nil), targets...),
	}
	if err := clone.Validate(); err != nil {
		return nil, err
	}
	return clone.Devices, nil
}

// WithDiscovery turns on console discovery for this runtime.
func (r *Runtime) WithDiscovery(link DiscoveryLink, prober DiscoveryProber) *Runtime {
	r.discoveryLink, r.discoveryProber = link, prober
	return r
}

// managedDevices tracks the poll loops of console-approved devices so a
// device no longer approved stops being polled.
type managedDevices struct {
	mu      sync.Mutex
	running map[string]context.CancelFunc
}

func deviceKey(d Target) string {
	return fmt.Sprintf("%s|%d|%s|%s", d.Address, d.Port, d.Transport, d.Credential)
}

// syncManaged starts loops for newly approved devices and stops loops for
// devices no longer approved; static config devices are never touched.
func (r *Runtime) syncManaged(ctx context.Context, wg *sync.WaitGroup, targets []Target) {
	// One way to read a device at a time: polling and streaming go together, but
	// neither runs twice.
	static := map[string]bool{}
	way := func(d Target) string { return fmt.Sprintf("%s|%t", d.Address, d.Transport == TransportGNMI) }
	for _, d := range r.cfg.Devices {
		static[way(d)] = true
	}
	want := map[string]Target{}
	for _, d := range targets {
		if !static[way(d)] {
			want[deviceKey(d)] = d
		}
	}
	r.managed.mu.Lock()
	defer r.managed.mu.Unlock()
	if r.managed.running == nil {
		r.managed.running = map[string]context.CancelFunc{}
	}
	for key, cancel := range r.managed.running {
		if _, ok := want[key]; !ok {
			cancel()
			delete(r.managed.running, key)
			r.log.Info("approved device no longer to be read; stopped", "device", strings.Split(key, "|")[0])
		}
	}
	for key, dev := range want {
		if _, ok := r.managed.running[key]; ok {
			continue
		}
		cred, err := r.creds.Resolve(dev.Credential)
		if err == nil && dev.Transport == TransportSNMPv3 {
			err = validateSNMPv3Credential(dev, cred)
		}
		if err != nil {
			r.log.Warn("approved device not polled: credential unavailable", "device", dev.Address, "credential", dev.Credential, "error", err.Error())
			continue
		}
		// The cancel is kept in r.managed.running and called when the device
		// is no longer approved, or with ctx when the collector stops.
		devCtx, cancel := context.WithCancel(ctx) //nolint:gosec // G118: cancel stored and called on removal
		r.managed.running[key] = cancel
		credFn := func() (Credential, error) { return r.creds.Resolve(dev.Credential) }
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.readLoop(devCtx, dev, credFn)
		}()
		r.log.Info("reading approved device", "device", dev.Address, "transport", dev.Transport)
	}
}

// discoveryLoop pulls work until ctx ends.
func (r *Runtime) discoveryLoop(ctx context.Context, wg *sync.WaitGroup) {
	ticker := time.NewTicker(r.cfg.Discovery.Interval)
	defer ticker.Stop()
	for {
		r.discoveryOnce(ctx, wg)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// discoveryReportWaits are the pauses before a report is sent again. The control plane offers a scan
// that nobody reported again only after an hour, and its devices would be found twice.
var discoveryReportWaits = []time.Duration{2 * time.Second, 10 * time.Second, 30 * time.Second, time.Minute}

func reportScan(ctx context.Context, link DiscoveryLink, jobID string, devices []DiscoveredDevice, failure string, waits []time.Duration) error {
	err := link.Report(ctx, jobID, devices, failure)
	for _, wait := range waits {
		var refused *collectorlink.Refused
		if err == nil || errors.As(err, &refused) && refused.Final() {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(wait):
		}
		err = link.Report(ctx, jobID, devices, failure)
	}
	return err
}

func (r *Runtime) discoveryOnce(ctx context.Context, wg *sync.WaitGroup) {
	work, err := r.discoveryLink.Pull(ctx)
	if err != nil {
		if ctx.Err() == nil {
			r.log.Warn("device discovery pull failed", "error", err.Error())
		}
		return
	}
	for _, job := range work.Jobs {
		result, err := RunDiscovery(ctx, job, r.creds, r.discoveryProber, time.Now)
		failure := ""
		if err != nil {
			failure = err.Error()
		}
		if err := reportScan(ctx, r.discoveryLink, job.ID, result.Devices, failure, discoveryReportWaits); err != nil {
			r.log.Warn("device discovery report failed", "job", job.ID, "error", err.Error())
			continue
		}
		r.log.Info("device discovery scan reported", "job", job.ID, "answered", len(result.Devices), "failed", failure != "")
	}
	targets := make([]Target, 0, len(work.Devices))
	for _, d := range work.Devices {
		target := Target{Address: d.Address, Port: d.Port, Transport: d.Transport, Credential: d.Credential}
		if d.Transport == TransportGNMI {
			target.GNMI.CAFile = r.cfg.Discovery.GNMICAFile
		}
		targets = append(targets, target)
	}
	devices, err := r.cfg.NormalizeTargets(targets)
	if err != nil {
		r.log.Warn("approved devices refused by this collector's config", "error", err.Error())
		return
	}
	r.syncManaged(ctx, wg, devices)
}
