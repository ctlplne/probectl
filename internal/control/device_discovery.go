// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Device discovery from the console (blind test G3): scan, review, add. A
// tenant admin starts a job on one of the tenant's device collectors; the
// collector pulls it with a token that can do nothing else
// (device.discovery.collect), scans with SNMP credentials only it holds,
// and reports what answered; the admin approves devices, and the collector
// polls them from its next pull. Ranges stay private (the existing
// discovery safety rules) and capped at 1,024 hosts a job.

const permDeviceDiscoveryCollect = "device.discovery.collect"

var (
	discoveryCredentialNameRE = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,128}$`)
	discoveryRescanHours      = map[int]bool{0: true, 6: true, 12: true, 24: true, 168: true}
)

type deviceDiscoveryJobRequest struct {
	CollectorID string                            `json:"collector_id"`
	Name        string                            `json:"name"`
	Ranges      []string                          `json:"ranges"`
	Credentials []store.DeviceDiscoveryCredential `json:"credentials"`
	RescanHours int                               `json:"rescan_hours"`
}

type deviceDiscoveryJobView struct {
	Job     store.DeviceDiscoveryJob      `json:"job"`
	Results []store.DeviceDiscoveryResult `json:"results"`
}

type deviceDiscoveryReviewRequest struct {
	Approve []string `json:"approve"`
	Ignore  []string `json:"ignore"`
}

// deviceDiscoveryWork is what a collector pulls: jobs to run now (in the
// device agent's own job format) and the devices approved for it to poll.
type deviceDiscoveryWork = device.DiscoveryWork

type deviceDiscoveryReport struct {
	CollectorID string                    `json:"collector_id"`
	Devices     []device.DiscoveredDevice `json:"devices"`
	Error       string                    `json:"error"`
}

// discoveryJobFor is the job in the device agent's format; Validate applies
// the private-range and host-count rules the CLI discovery always had.
func discoveryJobFor(tenant, id string, ranges []string, creds []store.DeviceDiscoveryCredential) device.DiscoveryJob {
	job := device.DiscoveryJob{ID: id, TenantID: tenant, Ranges: ranges}
	for _, c := range creds {
		job.Credentials = append(job.Credentials, device.DiscoveryCredential{
			TenantID: tenant, Name: c.Name, Transport: c.Transport, Port: c.Port,
		})
	}
	return job
}

func (req *deviceDiscoveryJobRequest) clean(tenant string) error {
	req.Name = strings.TrimSpace(req.Name)
	req.CollectorID = strings.TrimSpace(req.CollectorID)
	if req.Name == "" || utf8.RuneCountInString(req.Name) > 120 {
		return apierror.Validation("name must be between 1 and 120 characters")
	}
	if req.CollectorID == "" || len(req.CollectorID) > 200 {
		return apierror.Validation("choose the device collector that runs the scan")
	}
	if len(req.Ranges) == 0 || len(req.Ranges) > 16 {
		return apierror.Validation("give between 1 and 16 ranges")
	}
	for i, r := range req.Ranges {
		req.Ranges[i] = strings.TrimSpace(r)
	}
	if len(req.Credentials) == 0 || len(req.Credentials) > 8 {
		return apierror.Validation("give between 1 and 8 SNMP credential names configured on the collector")
	}
	for _, c := range req.Credentials {
		if !discoveryCredentialNameRE.MatchString(c.Name) {
			return apierror.Validation(fmt.Sprintf("credential %q: use the name the collector's secrets backend knows it by (letters, digits, . _ / -)", c.Name))
		}
	}
	if !discoveryRescanHours[req.RescanHours] {
		return apierror.Validation("rescan_hours must be 0 (once), 6, 12, 24 or 168")
	}
	// The placeholder id only satisfies Validate; the store assigns the real one.
	if err := discoveryJobFor(tenant, "new", req.Ranges, req.Credentials).Validate(); err != nil {
		return apierror.Validation(strings.TrimPrefix(err.Error(), "device discovery: "))
	}
	return nil
}

// deviceCollectorReport is what a device collector last said about itself. Credentials is nil for
// one of a version that does not name them, and empty for one that has none.
type deviceCollectorReport struct {
	Credentials []device.NamedCredential `json:"credentials,omitzero"`
}

// deviceCollectorView is a collector a scan can run on, with the names of the
// credentials it has, so that nobody has to know them by heart.
type deviceCollectorView struct {
	store.Collector
	Linked bool `json:"linked"` // it asked this server for work, so a scan can run on it
	deviceCollectorReport
}

func (s *Server) handleListDeviceCollectors(w http.ResponseWriter, r *http.Request) error {
	items := []deviceCollectorView{}
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		known, err := (store.Collectors{}).List(ctx, sc, "device")
		for _, c := range known {
			view := deviceCollectorView{Collector: c, Linked: len(c.Report) != 0}
			if view.Linked {
				_ = json.Unmarshal(c.Report, &view.deviceCollectorReport)
			}
			items = append(items, view)
		}
		return err
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

func (s *Server) handleListDiscoveryJobs(w http.ResponseWriter, r *http.Request) error {
	var items []store.DeviceDiscoveryJob
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		items, err = (store.DeviceDiscovery{}).ListJobs(ctx, sc)
		return err
	}); err != nil {
		return err
	}
	if items == nil {
		items = []store.DeviceDiscoveryJob{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

func (s *Server) handleCreateDiscoveryJob(w http.ResponseWriter, r *http.Request) error {
	tenant, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	var req deviceDiscoveryJobRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if err := req.clean(tenant); err != nil {
		return err
	}
	var job store.DeviceDiscoveryJob
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		ok, err := (store.DeviceDiscovery{}).IsDeviceCollector(ctx, sc, req.CollectorID)
		if err != nil {
			return err
		}
		if !ok {
			return apierror.Validation("that collector is not one of this tenant's device collectors")
		}
		if job, err = (store.DeviceDiscovery{}).CreateJob(ctx, sc, store.DeviceDiscoveryJobInput{
			CollectorID: req.CollectorID, Name: req.Name, Ranges: req.Ranges,
			Credentials: req.Credentials, RescanHours: req.RescanHours,
		}); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "device.discovery_create", job.ID, map[string]any{
			"collector_id": req.CollectorID, "ranges": req.Ranges, "rescan_hours": req.RescanHours,
		})
	}); err != nil {
		return err
	}
	w.Header().Set("Location", "/v1/device-discovery/jobs/"+job.ID)
	writeJSON(w, http.StatusCreated, job)
	return nil
}

func (s *Server) handleGetDiscoveryJob(w http.ResponseWriter, r *http.Request) error {
	var view deviceDiscoveryJobView
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		if view.Job, err = (store.DeviceDiscovery{}).GetJob(ctx, sc, r.PathValue("id")); err != nil {
			return err
		}
		view.Results, err = (store.DeviceDiscovery{}).Results(ctx, sc, view.Job.ID)
		return err
	}); err != nil {
		return err
	}
	if view.Results == nil {
		view.Results = []store.DeviceDiscoveryResult{}
	}
	writeJSON(w, http.StatusOK, view)
	return nil
}

func (s *Server) handleRunDiscoveryJob(w http.ResponseWriter, r *http.Request) error {
	var job store.DeviceDiscoveryJob
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		if job, err = (store.DeviceDiscovery{}).RunNow(ctx, sc, r.PathValue("id")); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "device.discovery_run", job.ID, nil)
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, job)
	return nil
}

func (s *Server) handleReviewDiscoveryJob(w http.ResponseWriter, r *http.Request) error {
	var req deviceDiscoveryReviewRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	if len(req.Approve)+len(req.Ignore) == 0 || len(req.Approve)+len(req.Ignore) > 4096 {
		return apierror.Validation("approve or ignore between 1 and 4096 addresses")
	}
	var changed int
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		job, err := (store.DeviceDiscovery{}).GetJob(ctx, sc, r.PathValue("id"))
		if err != nil {
			return err
		}
		if changed, err = (store.DeviceDiscovery{}).Review(ctx, sc, job.ID, req.Approve, req.Ignore); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "device.discovery_review", job.ID, map[string]any{
			"approved": len(req.Approve), "ignored": len(req.Ignore), "changed": changed,
		})
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]int{"changed": changed})
	return nil
}

// handleListMonitoredDevices lists the devices added from scans.
func (s *Server) handleListMonitoredDevices(w http.ResponseWriter, r *http.Request) error {
	items := []store.MonitoredDevice{}
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		found, err := (store.DeviceDiscovery{}).Monitored(ctx, sc, "")
		items = append(items, found...)
		return err
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

// handleStreamDevice turns streaming telemetry on or off for a monitored device.
func (s *Server) handleStreamDevice(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Address string `json:"address"`
		store.DeviceStream
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	req.Address = strings.TrimSpace(req.Address)
	stream, err := cleanDeviceStream(req.DeviceStream)
	if err != nil {
		return err
	}
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		id := r.PathValue("id")
		if err := (store.DeviceDiscovery{}).SetStream(ctx, sc, id, req.Address, stream); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "device.stream", req.Address, map[string]any{
			"job": id, "streaming": stream != nil, "port": streamPort(stream),
		})
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]bool{"streaming": stream != nil})
	return nil
}

// cleanDeviceStream checks how a device is to be streamed; nil turns it off.
func cleanDeviceStream(in store.DeviceStream) (*store.DeviceStream, error) {
	in.Credential = strings.TrimSpace(in.Credential)
	if in.Credential == "" {
		return nil, nil
	}
	if !discoveryCredentialNameRE.MatchString(in.Credential) {
		return nil, apierror.Validation("credential: use the name the collector knows it by (letters, digits, . _ / -)")
	}
	if in.Port == 0 {
		in.Port = device.DefaultGNMIPort
	}
	return &in, nil
}

func streamPort(stream *store.DeviceStream) uint16 {
	if stream == nil {
		return 0
	}
	return stream.Port
}

// handleStreamOwnDevice turns streaming on for a device that a collector reads
// because its own file lists it, so that nobody has to edit that file. From
// then on it is switched like a device that a scan found.
func (s *Server) handleStreamOwnDevice(w http.ResponseWriter, r *http.Request) error {
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	var req struct {
		CollectorID string `json:"collector_id"`
		Address     string `json:"address"`
		store.DeviceStream
	}
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	req.CollectorID, req.Address = strings.TrimSpace(req.CollectorID), strings.TrimSpace(req.Address)
	stream, err := cleanDeviceStream(req.DeviceStream)
	if err != nil {
		return err
	}
	if stream == nil {
		return apierror.Validation("credential: name the one that the collector streams this device with")
	}
	// The operator of the collector put the device in its file. Any other
	// address could be anybody's, and the collector would send its login there.
	reads, err := s.collectorReads(r.Context(), tid, req.CollectorID, req.Address)
	if err != nil {
		return err
	}
	if !reads {
		return apierror.NotFound("this collector reads no device at that address")
	}
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		ok, err := (store.DeviceDiscovery{}).IsDeviceCollector(ctx, sc, req.CollectorID)
		if err != nil {
			return err
		}
		if !ok {
			return apierror.NotFound("not a device collector of this tenant")
		}
		if err := (store.DeviceDiscovery{}).StreamOwn(ctx, sc, req.CollectorID, req.Address, *stream); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "device.stream", req.Address, map[string]any{
			"collector_id": req.CollectorID, "streaming": true, "port": stream.Port,
		})
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]bool{"streaming": true})
	return nil
}

// collectorReads reports whether readings of the device at address come from
// this collector of the tenant.
func (s *Server) collectorReads(ctx context.Context, tid, collectorID, address string) (bool, error) {
	if collectorID == "" || address == "" {
		return false, nil
	}
	budget := flowstore.ExplorerOperationBudget(ctx, s.flowStore)
	if budget.Validate() != nil {
		return false, apierror.Unavailable("device readings are unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, budget.ExecutionLimit)
	defer cancel()
	series, _, _, err := s.deviceSeries(ctx, tid, address, "", budget.MemoryBytes/16)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(latestDeviceMetricSummaries(series, tid, address, "", 0),
		func(one deviceMetricSummary) bool { return one.AgentID == collectorID }), nil
}

func (s *Server) handleDeleteDiscoveryJob(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		if err := (store.DeviceDiscovery{}).DeleteJob(ctx, sc, id); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "device.discovery_delete", id, nil)
	}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// handleDiscoveryWork is the collector's pull: due jobs (claimed as
// running) and the devices approved for it. The token can only do this and
// report results.
func (s *Server) handleDiscoveryWork(w http.ResponseWriter, r *http.Request) error {
	tenant, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	var pull device.DiscoveryPull
	if err := decodeJSON(r, &pull); err != nil {
		return err
	}
	collector := strings.TrimSpace(pull.CollectorID)
	if len(pull.Credentials) > 256 {
		return apierror.Validation("name at most 256 credentials")
	}
	for _, c := range pull.Credentials {
		if !discoveryCredentialNameRE.MatchString(c.Name) || len(c.Transports) > 3 {
			return apierror.Validation("a credential has a name (letters, digits, . _ / -) and at most three transports")
		}
	}
	work := deviceDiscoveryWork{Jobs: []device.DiscoveryJob{}, Devices: []device.ManagedDevice{}}
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		_, ok, err := (store.Collectors{}).Seen(ctx, sc, "device", collector, deviceCollectorReport{Credentials: pull.Credentials})
		if err != nil {
			return err
		}
		if !ok {
			return apierror.NotFound("not a device collector of this tenant")
		}
		jobs, err := (store.DeviceDiscovery{}).ClaimDue(ctx, sc, collector)
		if err != nil {
			return err
		}
		claimed := make([]string, 0, len(jobs))
		for _, j := range jobs {
			work.Jobs = append(work.Jobs, discoveryJobFor(tenant, j.ID, j.Ranges, j.Credentials))
			claimed = append(claimed, j.ID)
		}
		// A pull that claims a scan changes state and is audited; an empty
		// pull only marks the collector seen and re-reads its own approved
		// list (every 30 s).
		if len(claimed) > 0 {
			if err := s.recordAudit(ctx, sc, r, "device.discovery_claim", collector, map[string]any{"jobs": claimed}); err != nil {
				return err
			}
		}
		monitored, err := (store.DeviceDiscovery{}).Monitored(ctx, sc, collector)
		if err != nil {
			return err
		}
		for _, one := range monitored {
			// A device of the collector's own file is only streamed: the
			// collector polls it by itself, and no scan described it.
			var d device.DiscoveredDevice
			if json.Unmarshal(one.Device, &d) == nil && d.Address != "" {
				work.Devices = append(work.Devices, device.ManagedDevice{
					Address: d.Address, Port: d.Port, Transport: d.Transport, Credential: d.Credential,
				})
			}
			if one.Stream != nil {
				work.Devices = append(work.Devices, device.ManagedDevice{
					Address: one.Address, Port: one.Stream.Port, Transport: device.TransportGNMI, Credential: one.Stream.Credential,
				})
			}
		}
		return nil
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, work)
	return nil
}

// handleDiscoveryResults stores a collector's report for a job it is running.
// Only addresses inside the job's own ranges are kept.
func (s *Server) handleDiscoveryResults(w http.ResponseWriter, r *http.Request) error {
	var rep deviceDiscoveryReport
	if err := decodeJSON(r, &rep); err != nil {
		return err
	}
	if len(rep.Devices) > device.DefaultDiscoveryMaxHosts || len(rep.Error) > 500 {
		return apierror.Validation("discovery report is too large")
	}
	jobID := r.PathValue("id")
	kept := 0
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		job, err := (store.DeviceDiscovery{}).GetJob(ctx, sc, jobID)
		if err != nil {
			return err
		}
		if job.CollectorID != rep.CollectorID {
			return apierror.NotFound("running device discovery job not found")
		}
		found := make([]store.DeviceDiscoveryFound, 0, len(rep.Devices))
		for _, d := range rep.Devices {
			if !addressInRanges(d.Address, job.Ranges) || !knownCredential(d.Credential, job.Credentials) {
				continue
			}
			d.TenantID = sc.Tenant.String()
			raw, err := json.Marshal(d)
			if err != nil {
				return err
			}
			found = append(found, store.DeviceDiscoveryFound{Address: d.Address, Device: raw})
		}
		kept = len(found)
		if err := (store.DeviceDiscovery{}).Complete(ctx, sc, rep.CollectorID, job.ID, found, strings.TrimSpace(rep.Error)); err != nil {
			return err
		}
		return s.recordAudit(ctx, sc, r, "device.discovery_result", job.ID, map[string]any{
			"collector_id": rep.CollectorID, "devices": kept, "failed": rep.Error != "",
		})
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]int{"kept": kept})
	return nil
}

func addressInRanges(address string, ranges []string) bool {
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return false
	}
	for _, raw := range ranges {
		if p, err := netip.ParsePrefix(raw); err == nil && p.Contains(addr) {
			return true
		}
		if a, err := netip.ParseAddr(raw); err == nil && a == addr {
			return true
		}
	}
	return false
}

func knownCredential(name string, creds []store.DeviceDiscoveryCredential) bool {
	for _, c := range creds {
		if c.Name == name {
			return true
		}
	}
	return false
}
