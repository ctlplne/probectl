// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package device

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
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
	// APIURL is the control plane's HTTPS origin, e.g. https://probectl:8443.
	APIURL string `yaml:"api_url"`
	// CAFile verifies the control plane's certificate; empty uses system roots.
	CAFile string `yaml:"ca_file"`
	// TokenFile holds a token with only device.discovery.collect.
	TokenFile string `yaml:"token_file"`
	// Interval between pulls; default 30s, minimum 10s.
	Interval time.Duration `yaml:"interval"`
}

const (
	defaultDiscoveryInterval = 30 * time.Second
	minDiscoveryInterval     = 10 * time.Second
	maxDiscoveryResponse     = 4 << 20
)

func (d *DiscoveryConfig) validate(agentID string) error {
	if !d.Enabled {
		return nil
	}
	if d.CollectorID == "" {
		d.CollectorID = agentID
	}
	u, err := url.Parse(d.APIURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return errors.New("device: discovery.api_url must be the control plane's HTTPS URL")
	}
	if d.TokenFile == "" {
		return errors.New("device: discovery.token_file is required (a token holding only device.discovery.collect)")
	}
	if d.Interval == 0 {
		d.Interval = defaultDiscoveryInterval
	}
	if d.Interval < minDiscoveryInterval {
		return fmt.Errorf("device: discovery.interval must be at least %s", minDiscoveryInterval)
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
	base, collector, tokenFile string
	client                     *http.Client
}

// NewHTTPDiscoveryLink builds the link from a validated config.
func NewHTTPDiscoveryLink(cfg DiscoveryConfig) (*HTTPDiscoveryLink, error) {
	var client *http.Client
	if cfg.CAFile != "" {
		var err error
		if client, err = crypto.HardenedHTTPClientWithCAFile(30*time.Second, cfg.CAFile); err != nil {
			return nil, fmt.Errorf("device: discovery CA: %w", err)
		}
	} else {
		client = crypto.HardenedHTTPClient(30 * time.Second)
	}
	return &HTTPDiscoveryLink{base: strings.TrimRight(cfg.APIURL, "/"), collector: cfg.CollectorID,
		tokenFile: cfg.TokenFile, client: client}, nil
}

// token is re-read each call so a rotated token file is picked up.
func (l *HTTPDiscoveryLink) token() (string, error) {
	raw, err := os.ReadFile(l.tokenFile)
	if err != nil {
		return "", fmt.Errorf("device: read discovery token: %w", err)
	}
	t := strings.TrimSpace(string(raw))
	if t == "" {
		return "", errors.New("device: discovery token file is empty")
	}
	return t, nil
}

func (l *HTTPDiscoveryLink) post(ctx context.Context, path string, body, out any) error {
	tok, err := l.token()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.base+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := l.client.Do(req)
	if err != nil {
		return fmt.Errorf("device: discovery %s: %w", path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDiscoveryResponse))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("device: discovery %s: HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}

// Pull fetches due scans (claimed for this collector) and approved devices.
func (l *HTTPDiscoveryLink) Pull(ctx context.Context) (DiscoveryWork, error) {
	var w DiscoveryWork
	err := l.post(ctx, "/v1/device-discovery/work", map[string]string{"collector_id": l.collector}, &w)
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
	static := map[string]bool{}
	for _, d := range r.cfg.Devices {
		static[d.Address] = true
	}
	want := map[string]Target{}
	for _, d := range targets {
		if !static[d.Address] {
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
			r.log.Info("discovered device no longer approved; stopped polling", "device", strings.Split(key, "|")[0])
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
			r.pollLoop(devCtx, dev, credFn)
		}()
		r.log.Info("polling approved device", "device", dev.Address, "transport", dev.Transport)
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
		if err := r.discoveryLink.Report(ctx, job.ID, result.Devices, failure); err != nil {
			r.log.Warn("device discovery report failed", "job", job.ID, "error", err.Error())
			continue
		}
		r.log.Info("device discovery scan reported", "job", job.ID, "answered", len(result.Devices), "failed", failure != "")
	}
	targets := make([]Target, 0, len(work.Devices))
	for _, d := range work.Devices {
		targets = append(targets, Target{Address: d.Address, Port: d.Port, Transport: d.Transport, Credential: d.Credential})
	}
	devices, err := r.cfg.NormalizeTargets(targets)
	if err != nil {
		r.log.Warn("approved devices refused by this collector's config", "error", err.Error())
		return
	}
	r.syncManaged(ctx, wg, devices)
}
