// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// DeviceDiscoveryCredential names an SNMP credential configured on the
// collector; the secret never leaves the collector.
type DeviceDiscoveryCredential struct {
	Name      string `json:"name"`
	Transport string `json:"transport"`
	Port      uint16 `json:"port,omitempty"`
}

// DeviceDiscoveryJob is one console-started scan (blind test G3).
type DeviceDiscoveryJob struct {
	ID          string                      `json:"id"`
	TenantID    string                      `json:"tenant_id"`
	CollectorID string                      `json:"collector_id"`
	Name        string                      `json:"name"`
	Ranges      []string                    `json:"ranges"`
	Credentials []DeviceDiscoveryCredential `json:"credentials"`
	RescanHours int                         `json:"rescan_hours"`
	Status      string                      `json:"status"`
	LastError   string                      `json:"last_error,omitempty"`
	NextRunAt   *time.Time                  `json:"next_run_at,omitempty"`
	StartedAt   *time.Time                  `json:"started_at,omitempty"`
	FinishedAt  *time.Time                  `json:"finished_at,omitempty"`
	CreatedAt   time.Time                   `json:"created_at"`
	// Answered counts the devices the job's scans found; Pending counts those
	// still waiting for an approve or ignore decision.
	Answered int `json:"answered"`
	Pending  int `json:"pending"`
}

// DeviceDiscoveryJobInput is a new job, validated by the API first.
type DeviceDiscoveryJobInput struct {
	CollectorID string
	Name        string
	Ranges      []string
	Credentials []DeviceDiscoveryCredential
	RescanHours int
}

// DeviceDiscoveryResult is one device that answered, with the admin's decision.
type DeviceDiscoveryResult struct {
	JobID       string          `json:"job_id"`
	Address     string          `json:"address"`
	Device      json.RawMessage `json:"device"`
	Decision    string          `json:"decision"`
	FirstSeenAt time.Time       `json:"first_seen_at"`
	LastSeenAt  time.Time       `json:"last_seen_at"`
	DecidedAt   *time.Time      `json:"decided_at,omitempty"`
}

// DeviceDiscoveryFound is what a collector reports for one device.
type DeviceDiscoveryFound struct {
	Address string
	Device  json.RawMessage
}

// DeviceDiscovery stores jobs and results; every statement filters on the
// scope's tenant as well as running under FORCE RLS (docs/guardrails.md G7-1).
type DeviceDiscovery struct{}

const (
	maxDeviceDiscoveryJobs = 50
	// deviceDiscoveryStale re-offers a job a collector claimed but never
	// reported, for example after it restarted mid-scan.
	deviceDiscoveryStale = time.Hour
)

// The two counts are what a reviewer needs from the list: how many devices
// answered the latest scans and how many still wait for a decision. They are
// correlated on the row's own tenant and id, so they work in RETURNING too.
const deviceDiscoveryJobColumns = `id::text, tenant_id::text, collector_id, name, ranges, credentials,
 rescan_hours, status, last_error, next_run_at, started_at, finished_at, created_at,
 (SELECT count(*) FROM device_discovery_results r
   WHERE r.tenant_id = device_discovery_jobs.tenant_id AND r.job_id = device_discovery_jobs.id),
 (SELECT count(*) FROM device_discovery_results r
   WHERE r.tenant_id = device_discovery_jobs.tenant_id AND r.job_id = device_discovery_jobs.id
     AND r.decision = 'pending')`

func scanDeviceDiscoveryJob(row interface{ Scan(...any) error }) (DeviceDiscoveryJob, error) {
	var j DeviceDiscoveryJob
	var creds []byte
	if err := row.Scan(&j.ID, &j.TenantID, &j.CollectorID, &j.Name, &j.Ranges, &creds, &j.RescanHours,
		&j.Status, &j.LastError, &j.NextRunAt, &j.StartedAt, &j.FinishedAt, &j.CreatedAt,
		&j.Answered, &j.Pending); err != nil {
		return DeviceDiscoveryJob{}, notFound("device discovery job", err)
	}
	if err := json.Unmarshal(creds, &j.Credentials); err != nil {
		return DeviceDiscoveryJob{}, err
	}
	return j, nil
}

func collectDeviceDiscoveryJobs(rows pgx.Rows, err error) ([]DeviceDiscoveryJob, error) {
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (DeviceDiscoveryJob, error) {
		return scanDeviceDiscoveryJob(r)
	})
}

// CreateJob queues a job to run at once.
func (DeviceDiscovery) CreateJob(ctx context.Context, s tenancy.Scope, in DeviceDiscoveryJobInput) (DeviceDiscoveryJob, error) {
	var n int
	if err := s.Q.QueryRow(ctx, `SELECT count(*) FROM device_discovery_jobs WHERE tenant_id = $1`, s.Tenant.String()).Scan(&n); err != nil {
		return DeviceDiscoveryJob{}, err
	}
	if n >= maxDeviceDiscoveryJobs {
		return DeviceDiscoveryJob{}, apierror.Validation("this tenant already has 50 discovery jobs; delete one first")
	}
	creds, err := json.Marshal(in.Credentials)
	if err != nil {
		return DeviceDiscoveryJob{}, err
	}
	return scanDeviceDiscoveryJob(s.Q.QueryRow(ctx, `
		INSERT INTO device_discovery_jobs (tenant_id, collector_id, name, ranges, credentials, rescan_hours, next_run_at)
		VALUES ($1, $2, $3, $4, $5::jsonb, $6, now())
		RETURNING `+deviceDiscoveryJobColumns,
		s.Tenant.String(), in.CollectorID, in.Name, in.Ranges, string(creds), in.RescanHours))
}

// ListJobs returns the tenant's jobs, newest first.
func (DeviceDiscovery) ListJobs(ctx context.Context, s tenancy.Scope) ([]DeviceDiscoveryJob, error) {
	return collectDeviceDiscoveryJobs(s.Q.Query(ctx, `
		SELECT `+deviceDiscoveryJobColumns+` FROM device_discovery_jobs
		 WHERE tenant_id = $1 ORDER BY created_at DESC, id LIMIT 200`, s.Tenant.String()))
}

// GetJob returns one of the tenant's jobs.
func (DeviceDiscovery) GetJob(ctx context.Context, s tenancy.Scope, id string) (DeviceDiscoveryJob, error) {
	return scanDeviceDiscoveryJob(s.Q.QueryRow(ctx, `
		SELECT `+deviceDiscoveryJobColumns+` FROM device_discovery_jobs
		 WHERE tenant_id = $1 AND id::text = $2`, s.Tenant.String(), id))
}

// Results returns a job's discovered devices, by address.
func (DeviceDiscovery) Results(ctx context.Context, s tenancy.Scope, jobID string) ([]DeviceDiscoveryResult, error) {
	rows, err := s.Q.Query(ctx, `
		SELECT job_id::text, address, device, decision, first_seen_at, last_seen_at, decided_at
		  FROM device_discovery_results
		 WHERE tenant_id = $1 AND job_id::text = $2
		 ORDER BY address LIMIT 4096`, s.Tenant.String(), jobID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (DeviceDiscoveryResult, error) {
		var out DeviceDiscoveryResult
		var dev []byte
		err := r.Scan(&out.JobID, &out.Address, &dev, &out.Decision, &out.FirstSeenAt, &out.LastSeenAt, &out.DecidedAt)
		out.Device = append(json.RawMessage(nil), dev...)
		return out, err
	})
}

// DeleteJob removes a job and its results; devices approved through it are
// no longer polled once the collector next pulls its work.
func (DeviceDiscovery) DeleteJob(ctx context.Context, s tenancy.Scope, id string) error {
	tag, err := s.Q.Exec(ctx, `DELETE FROM device_discovery_jobs WHERE tenant_id = $1 AND id::text = $2`,
		s.Tenant.String(), id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return apierror.NotFound("device discovery job not found")
	}
	return nil
}

// RunNow queues a job to run at the collector's next pull.
func (DeviceDiscovery) RunNow(ctx context.Context, s tenancy.Scope, id string) (DeviceDiscoveryJob, error) {
	return scanDeviceDiscoveryJob(s.Q.QueryRow(ctx, `
		UPDATE device_discovery_jobs SET next_run_at = now(),
		       status = CASE WHEN status = 'running' THEN status ELSE 'queued' END
		 WHERE tenant_id = $1 AND id::text = $2
		RETURNING `+deviceDiscoveryJobColumns, s.Tenant.String(), id))
}

// ClaimDue hands a collector the jobs due for it and marks them running. A
// job claimed but not reported for an hour is offered again.
func (DeviceDiscovery) ClaimDue(ctx context.Context, s tenancy.Scope, collectorID string) ([]DeviceDiscoveryJob, error) {
	return collectDeviceDiscoveryJobs(s.Q.Query(ctx, `
		UPDATE device_discovery_jobs
		   SET status = 'running', started_at = now(), next_run_at = NULL
		 WHERE tenant_id = $1 AND collector_id = $2
		   AND ((next_run_at IS NOT NULL AND next_run_at <= now() AND status <> 'running')
		     OR (status = 'running' AND started_at < now() - make_interval(secs => $3)))
		RETURNING `+deviceDiscoveryJobColumns,
		s.Tenant.String(), collectorID, deviceDiscoveryStale.Seconds()))
}

// Complete records a collector's report for a job it is running: devices
// that answered (kept decisions stay), or the reason it failed. A rescan
// schedule queues the next run.
func (DeviceDiscovery) Complete(ctx context.Context, s tenancy.Scope, collectorID, jobID string, found []DeviceDiscoveryFound, failure string) error {
	var rescan int
	err := s.Q.QueryRow(ctx, `
		SELECT rescan_hours FROM device_discovery_jobs
		 WHERE tenant_id = $1 AND id::text = $2 AND collector_id = $3 AND status = 'running'
		 FOR UPDATE`, s.Tenant.String(), jobID, collectorID).Scan(&rescan)
	if err != nil {
		return notFound("running device discovery job", err)
	}
	for _, f := range found {
		if _, err := s.Q.Exec(ctx, `
			INSERT INTO device_discovery_results (tenant_id, job_id, address, device)
			VALUES ($1, $2::uuid, $3, $4::jsonb)
			ON CONFLICT (tenant_id, job_id, address) DO UPDATE
			   SET device = EXCLUDED.device, last_seen_at = now()`,
			s.Tenant.String(), jobID, f.Address, string(f.Device)); err != nil {
			return err
		}
	}
	status := "review"
	if failure != "" {
		status = "failed"
	}
	_, err = s.Q.Exec(ctx, `
		UPDATE device_discovery_jobs
		   SET status = $3, last_error = $4, finished_at = now(),
		       next_run_at = CASE WHEN rescan_hours > 0 THEN now() + make_interval(hours => rescan_hours) END
		 WHERE tenant_id = $1 AND id::text = $2`, s.Tenant.String(), jobID, status, failure)
	return err
}

// Review records the admin's decision for addresses in a job's results.
func (DeviceDiscovery) Review(ctx context.Context, s tenancy.Scope, jobID string, approve, ignore []string) (int, error) {
	changed := 0
	for decision, addrs := range map[string][]string{"approved": approve, "ignored": ignore} {
		if len(addrs) == 0 {
			continue
		}
		tag, err := s.Q.Exec(ctx, `
			UPDATE device_discovery_results SET decision = $3, decided_at = now()
			 WHERE tenant_id = $1 AND job_id::text = $2 AND address = ANY($4::text[])`,
			s.Tenant.String(), jobID, decision, addrs)
		if err != nil {
			return 0, err
		}
		changed += int(tag.RowsAffected())
	}
	return changed, nil
}

// ManagedDevices returns the devices approved for a collector across its jobs.
func (DeviceDiscovery) ManagedDevices(ctx context.Context, s tenancy.Scope, collectorID string) ([]json.RawMessage, error) {
	rows, err := s.Q.Query(ctx, `
		SELECT DISTINCT ON (r.address) r.device
		  FROM device_discovery_results r
		  JOIN device_discovery_jobs j ON j.tenant_id = r.tenant_id AND j.id = r.job_id
		 WHERE r.tenant_id = $1 AND j.collector_id = $2 AND r.decision = 'approved'
		 ORDER BY r.address, r.last_seen_at DESC
		 LIMIT 4096`, s.Tenant.String(), collectorID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (json.RawMessage, error) {
		var dev []byte
		err := r.Scan(&dev)
		return append(json.RawMessage(nil), dev...), err
	})
}

// DeviceCollector is a registered device collector a job can run on.
type DeviceCollector struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Hostname   string     `json:"hostname"`
	LastSeenAt *time.Time `json:"last_seen_at,omitempty"`
}

// DeviceCollectors lists the tenant's registered device collectors.
func (DeviceDiscovery) DeviceCollectors(ctx context.Context, s tenancy.Scope) ([]DeviceCollector, error) {
	rows, err := s.Q.Query(ctx, `
		SELECT id::text, name, hostname, last_seen_at FROM agents
		 WHERE tenant_id = $1 AND collector_plane = 'device'
		 ORDER BY name, id LIMIT 500`, s.Tenant.String())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (DeviceCollector, error) {
		var c DeviceCollector
		err := r.Scan(&c.ID, &c.Name, &c.Hostname, &c.LastSeenAt)
		return c, err
	})
}

// MarkDeviceCollectorSeen records a pull from one of the tenant's device
// collectors: the pull proves the collector runs and reaches the control
// plane, so a collector that only scans (no devices yet) shows online in the
// fleet instead of stale at its registration time. It reports false, and
// changes nothing, for an id that is not a device collector of the tenant.
func (DeviceDiscovery) MarkDeviceCollectorSeen(ctx context.Context, s tenancy.Scope, id string) (bool, error) {
	tag, err := s.Q.Exec(ctx, `
		UPDATE agents SET status = 'online', last_seen_at = now()
		 WHERE tenant_id = $1 AND id::text = $2 AND collector_plane = 'device'`,
		s.Tenant.String(), id)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// IsDeviceCollector reports whether id is one of the tenant's device collectors.
func (DeviceDiscovery) IsDeviceCollector(ctx context.Context, s tenancy.Scope, id string) (bool, error) {
	var ok bool
	err := s.Q.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM agents WHERE tenant_id = $1 AND id::text = $2 AND collector_plane = 'device')`,
		s.Tenant.String(), id).Scan(&ok)
	return ok, err
}
