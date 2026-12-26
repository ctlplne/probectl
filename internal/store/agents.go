// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/crypto"
	endpointwire "github.com/ctlplne/probectl/internal/endpoint/wire"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Agent is a registered agent. It is tenant-bound (F50): its id and tenant come
// from its mTLS certificate's SPIFFE identity.
type Agent struct {
	ID           string            `json:"id"`
	TenantID     string            `json:"tenant_id"`
	Name         string            `json:"name"`
	Hostname     string            `json:"hostname"`
	AgentVersion string            `json:"agent_version"`
	Status       string            `json:"status"`
	Capabilities []string          `json:"capabilities"`
	Labels       map[string]string `json:"labels"`
	SPIFFEID     string            `json:"spiffe_id"`
	RegisteredAt time.Time         `json:"registered_at"`
	LastSeenAt   *time.Time        `json:"last_seen_at,omitempty"`
	CreatedAt    time.Time         `json:"created_at"`
	// TestSetVersion is the central test-set version the agent last reported
	// as verified and applied (G9; 0 = none). Surfaced by the fleet view as
	// test_set, next to the tenant's current version.
	TestSetVersion uint64 `json:"-"`
	// L7CapturePosture is the L7 capture posture the agent last reported
	// over its mTLS channel (D-43); nil for agents that never reported one.
	L7CapturePosture *L7CapturePosture        `json:"l7_capture_posture,omitempty"`
	EndpointProcess  *EndpointProcessEvidence `json:"-"`
	// RunningExecutable is the digest of the executable a gRPC agent measured
	// itself running, with the time the control plane last observed it over
	// the agent's mTLS channel; nil for agents that never reported one.
	RunningExecutable *RunningExecutable `json:"-"`
	// CollectorPlane is the plane collector registration recorded for this
	// row ("flow", "bmp", ...); empty for a row that registered on the gRPC
	// agent channel, which clears it. The control plane writes it, never the
	// collector, so rollout membership can rest on it.
	CollectorPlane string `json:"-"`
	// AdvertiseAddress is the address the agent reported for other agents to
	// probe it in agent-to-agent tests; empty when it reported none.
	AdvertiseAddress string `json:"advertise_address,omitempty"`
}

// RunningExecutable is an agent's self-measured executable. MeasuredAt is the
// control plane's clock at the last authenticated registration or heartbeat
// that carried Digest, so a stopped agent's evidence ages like its liveness.
type RunningExecutable struct {
	Platform   string    `json:"platform"`
	Digest     string    `json:"digest"`
	MeasuredAt time.Time `json:"measured_at"`
}

var (
	executablePlatformRE = regexp.MustCompile(`^[a-z0-9]{1,16}/[a-z0-9]{1,16}$`)
	executableDigestRE   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// ValidRunningExecutable reports whether platform and digest are the bounded
// "<os>/<arch>" and "sha256:<64 hex>" forms the registry stores.
func ValidRunningExecutable(platform, digest string) bool {
	return executablePlatformRE.MatchString(platform) && executableDigestRE.MatchString(digest)
}

type EndpointProcessEvidence struct {
	endpointwire.ManagedProcess
	MeasuredAt *time.Time `json:"measured_at,omitempty"`
}

// L7CapturePosture is an eBPF agent's reported L7 capture state (D-43). Every
// string in it came from the agent and was bounded and validated by the
// transport before it was stored; the consent tenant is kept only when it
// equals the agent's own (certificate) tenant.
type L7CapturePosture struct {
	Enabled         bool      `json:"enabled"`
	ConsentTenant   string    `json:"consent_tenant,omitempty"`
	ConsentMismatch bool      `json:"consent_mismatch,omitempty"`
	Scope           []string  `json:"scope"`
	RedactionMode   string    `json:"redaction_mode"`
	EffectiveMode   string    `json:"effective_mode,omitempty"`
	RedactionFloor  string    `json:"redaction_floor,omitempty"`
	Active          bool      `json:"active"`
	State           string    `json:"state"`
	ReportedAt      time.Time `json:"reported_at"`
}

// Consented reports whether the posture states all three consent statements
// (enable, a consent tenant equal to the agent's, a non-empty scope).
func (p L7CapturePosture) Consented() bool {
	return p.Enabled && p.ConsentTenant != "" && len(p.Scope) > 0
}

// SameMaterial reports whether two postures agree on everything an audit
// receipt records: consent, scope, the local and effective modes, the floor
// and the state. ReportedAt and Active alone never make a change material.
func (p L7CapturePosture) SameMaterial(o L7CapturePosture) bool {
	if p.Enabled != o.Enabled || p.ConsentTenant != o.ConsentTenant || p.ConsentMismatch != o.ConsentMismatch ||
		p.RedactionMode != o.RedactionMode || p.EffectiveMode != o.EffectiveMode ||
		p.RedactionFloor != o.RedactionFloor || p.State != o.State || len(p.Scope) != len(o.Scope) {
		return false
	}
	for i := range p.Scope {
		if p.Scope[i] != o.Scope[i] {
			return false
		}
	}
	return true
}

// AgentL7Posture pairs an agent id with its recorded L7 capture posture.
type AgentL7Posture struct {
	AgentID string
	Posture L7CapturePosture
}

// L7CapturePostures lists the scoped tenant's agents that reported an L7
// capture posture, in id order, at most limit (truncated reports more exist).
func (Agents) L7CapturePostures(ctx context.Context, s tenancy.Scope, limit int) ([]AgentL7Posture, bool, error) {
	rows, err := s.Q.Query(ctx,
		`SELECT id::text, l7_capture_posture FROM agents WHERE l7_capture_posture IS NOT NULL ORDER BY id LIMIT $1`, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []AgentL7Posture
	for rows.Next() {
		var id string
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, false, err
		}
		var p L7CapturePosture
		if json.Unmarshal(raw, &p) != nil {
			continue
		}
		out = append(out, AgentL7Posture{AgentID: id, Posture: p})
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	truncated := len(out) > limit
	if truncated {
		out = out[:limit]
	}
	return out, truncated, nil
}

// RecordL7CapturePosture stores an agent's reported L7 capture posture and
// returns the one it replaces (nil when none was recorded). The row is locked
// for the read-compare-write so two concurrent reports cannot both see the
// same prior; RLS confines it to s.Tenant. An apierror NotFound means no such
// agent is registered in this tenant.
func (Agents) RecordL7CapturePosture(ctx context.Context, s tenancy.Scope, id string, p L7CapturePosture) (*L7CapturePosture, error) {
	var raw []byte
	if err := s.Q.QueryRow(ctx, `SELECT l7_capture_posture FROM agents WHERE id = $1 FOR UPDATE`, id).Scan(&raw); err != nil {
		return nil, notFound("agent", err)
	}
	var prior *L7CapturePosture
	if len(raw) > 0 {
		prior = &L7CapturePosture{}
		if err := json.Unmarshal(raw, prior); err != nil {
			prior = nil // an unreadable prior is replaced, and the change is treated as new
		}
	}
	next, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	if _, err := s.Q.Exec(ctx, `UPDATE agents SET l7_capture_posture = $2::jsonb WHERE id = $1`, id, string(next)); err != nil {
		return nil, err
	}
	return prior, nil
}

// Agents is the tenant-scoped agent registry.
type Agents struct{}

// ProducerReadiness is the bounded onboarding view for one shipped producer
// plane. Registered means a tenant-scoped registry row exists; Connected means
// that row has completed at least one authenticated transport registration or
// heartbeat; Healthy additionally requires an online, recent heartbeat.
type ProducerReadiness struct {
	ID         string `json:"id"`
	Registered bool   `json:"registered"`
	Connected  bool   `json:"connected"`
	Healthy    bool   `json:"healthy"`
}

const agentCols = `id::text, tenant_id::text, name, hostname, agent_version, status,
	capabilities, labels, spiffe_id, registered_at, last_seen_at, created_at,
	COALESCE(test_set_version, 0), l7_capture_posture, endpoint_process, running_executable,
	COALESCE(collector_plane, ''), COALESCE(advertise_address, '')`

// AgentOnlineWindow is how long after its last heartbeat or verified batch an
// agent still reads "online" (DPR-082). gRPC agents heartbeat every 30 s and a
// bus collector is touched at most once a minute by the ingest path, so five
// minutes tolerates a missed beat without letting a dead agent stay "online"
// for hours.
const AgentOnlineWindow = 5 * time.Minute

// agentNow is the clock the status derivation reads; tests override it.
var agentNow = time.Now

// deriveStatus turns the stored status into the truth the fleet view owes
// the operator (DPR-082): "online" is a claim about NOW, so it holds only
// while the last heartbeat or verified batch is inside AgentOnlineWindow; an
// agent seen longer ago reads "offline", one never seen reads "registered".
// The stored column is untouched — revoked/registered states pass through.
func deriveStatus(stored string, lastSeen *time.Time, now time.Time) string {
	if stored != "online" {
		return stored
	}
	if lastSeen == nil {
		return "registered"
	}
	if now.Sub(*lastSeen) > AgentOnlineWindow {
		return "offline"
	}
	return "online"
}

func scanAgent(row interface{ Scan(...any) error }, a *Agent) error {
	var caps, labels, posture, endpointProcess, executable []byte
	var testSet int64
	if err := row.Scan(&a.ID, &a.TenantID, &a.Name, &a.Hostname, &a.AgentVersion, &a.Status,
		&caps, &labels, &a.SPIFFEID, &a.RegisteredAt, &a.LastSeenAt, &a.CreatedAt, &testSet, &posture, &endpointProcess, &executable, &a.CollectorPlane, &a.AdvertiseAddress); err != nil {
		return err
	}
	if len(executable) > 0 {
		var measured RunningExecutable
		if json.Unmarshal(executable, &measured) == nil && !measured.MeasuredAt.IsZero() &&
			ValidRunningExecutable(measured.Platform, measured.Digest) {
			a.RunningExecutable = &measured
		}
	}
	if len(posture) > 0 {
		var p L7CapturePosture
		if json.Unmarshal(posture, &p) == nil {
			a.L7CapturePosture = &p
		}
	}
	if len(endpointProcess) > 0 {
		var evidence EndpointProcessEvidence
		if json.Unmarshal(endpointProcess, &evidence) == nil && evidence.Valid() &&
			(evidence.MeasuredAt != nil) == (evidence.ExecutableIdentity != "") {
			a.EndpointProcess = &evidence
		}
	}
	if testSet > 0 {
		a.TestSetVersion = uint64(testSet)
	}
	a.Status = deriveStatus(a.Status, a.LastSeenAt, agentNow())
	a.Capabilities = []string{}
	a.Labels = map[string]string{}
	if len(caps) > 0 {
		if err := json.Unmarshal(caps, &a.Capabilities); err != nil {
			return err
		}
	}
	if len(labels) > 0 {
		if err := json.Unmarshal(labels, &a.Labels); err != nil {
			return err
		}
	}
	return nil
}

// Reserve records an issued tenant-bound identity without claiming that its
// holder has connected to the mTLS transport. Enrollment calls this after SVID
// issuance so registry binding can fail closed immediately while operational
// readiness remains false until Register or Heartbeat observes the agent.
func (Agents) Reserve(ctx context.Context, s tenancy.Scope, id, name, hostname, version, spiffeID string, capabilities []string) (*Agent, error) {
	if capabilities == nil {
		capabilities = []string{}
	}
	caps, err := json.Marshal(capabilities)
	if err != nil {
		return nil, err
	}
	// CRY-09: a (tenant, name) collision raises SQLSTATE 23505 and ABORTS the
	// enclosing transaction. The savepoint keeps the conflict recoverable so the
	// enrollment path can disambiguate a shared-hostname name and retry, and so a
	// residual collision surfaces as a clean typed Conflict (409) rather than an
	// internal 500. Same idiom as Register.
	savepoint := false
	if _, sErr := s.Q.Exec(ctx, "SAVEPOINT agent_reserve"); sErr == nil {
		savepoint = true
	}
	var a Agent
	err = scanAgent(s.Q.QueryRow(ctx,
		`INSERT INTO agents (id, tenant_id, name, hostname, agent_version, status, capabilities, spiffe_id, last_seen_at)
		 VALUES ($1, $2, $3, $4, $5, 'registered', $6::jsonb, $7, NULL)
		 ON CONFLICT (id) DO UPDATE SET
		   name = `+keepAgentName+`, hostname = EXCLUDED.hostname, agent_version = EXCLUDED.agent_version,
		   capabilities = EXCLUDED.capabilities, spiffe_id = EXCLUDED.spiffe_id
		 RETURNING `+agentCols,
		id, s.Tenant.String(), name, hostname, version, string(caps), spiffeID), &a)
	if err != nil {
		if savepoint {
			_, _ = s.Q.Exec(ctx, "ROLLBACK TO SAVEPOINT agent_reserve")
		}
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "23505" {
			return nil, apierror.Conflict(fmt.Sprintf("an agent named %q is already registered in this tenant: reuse its agent_id, or enroll with another name", name))
		}
		return nil, err
	}
	if savepoint {
		_, _ = s.Q.Exec(ctx, "RELEASE SAVEPOINT agent_reserve")
	}
	return &a, nil
}

// MarkCollector records that collector registration created or renewed this
// row for plane. Only the collector registration path calls it; a later
// registration on the gRPC agent channel clears the mark again.
func (Agents) MarkCollector(ctx context.Context, s tenancy.Scope, id, plane string) error {
	tag, err := s.Q.Exec(ctx, `UPDATE agents SET collector_plane = $2 WHERE id = $1`, id, plane)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return apierror.NotFound("agent not found")
	}
	return nil
}

// Register upserts an agent identified by its certificate-derived id, marking
// it online after an authenticated transport registration. It is idempotent —
// an agent may re-register at any time. The id and tenant are authoritative
// (from the verified certificate), so this can never write into another tenant:
// RLS confines the row to s.Tenant.
func (Agents) Register(ctx context.Context, s tenancy.Scope, id, name, hostname, version, spiffeID string, capabilities []string) (*Agent, error) {
	return (Agents{}).RegisterWithLabels(ctx, s, id, name, hostname, version, spiffeID, capabilities, nil)
}

// RegisterWithLabels is Register plus bounded, operator-supplied placement
// metadata. The authenticated mTLS identity remains authoritative for tenant
// and agent id; labels can describe a vantage but can never select a tenant.
func (Agents) RegisterWithLabels(ctx context.Context, s tenancy.Scope, id, name, hostname, version, spiffeID string, capabilities []string, labels map[string]string) (*Agent, error) {
	return registerAgent(ctx, s, "EXCLUDED.name", id, name, hostname, version, spiffeID, capabilities, labels, nil)
}

// keepAgentName is the name an agent that connects ends up with: the one it
// already has, whether enrollment made it unique because another agent shares
// the hostname, or an operator chose it. A name that is still just the hostname
// follows the hostname. Taking the hostname every time refused the second of
// two agents on equally named hosts for good, and undid every rename
// (DPR-1119, DPR-1120).
const keepAgentName = `CASE WHEN agents.name = agents.hostname THEN EXCLUDED.name ELSE agents.name END`

// DisambiguateAgentName suffixes a hostname-derived agent name with a short,
// stable slice of the agent id, so agents on hosts that share a hostname get
// distinct names (CRY-09). The agent id is unique, so the result cannot collide
// with another agent's name.
func DisambiguateAgentName(name, agentID string) string {
	return name + "-" + agentID[:min(len(agentID), 8)]
}

// Connect registers an agent that names itself after its host. It keeps the
// name the agent already has (keepAgentName), and gives it a unique one when
// another agent holds the hostname. It binds the process generation in the same
// update that records the build version: a repeated registration for the same
// process keeps its latest observation, an ordinary registration clears it.
func (Agents) Connect(ctx context.Context, s tenancy.Scope, id, hostname, version, spiffeID string,
	capabilities []string, labels map[string]string, endpointProcess *endpointwire.ManagedProcess) (*Agent, error) {
	name := hostname
	if name == "" {
		name = id
	}
	a, err := registerAgent(ctx, s, keepAgentName, id, name, hostname, version, spiffeID, capabilities, labels, endpointProcess)
	if domain, ok := apierror.As(err); ok && domain.Kind == apierror.KindConflict {
		return registerAgent(ctx, s, keepAgentName, id, DisambiguateAgentName(name, id), hostname, version, spiffeID, capabilities, labels, endpointProcess)
	}
	return a, err
}

func registerAgent(ctx context.Context, s tenancy.Scope, nameSQL, id, name, hostname, version, spiffeID string,
	capabilities []string, labels map[string]string, endpointProcess *endpointwire.ManagedProcess) (*Agent, error) {
	var processJSON any
	if endpointProcess != nil {
		if !endpointProcess.Valid() || endpointProcess.Sequence != 0 {
			return nil, apierror.BadRequest("invalid endpoint process registration")
		}
		raw, err := json.Marshal(endpointProcess)
		if err != nil {
			return nil, err
		}
		processJSON = string(raw)
	}
	if capabilities == nil {
		capabilities = []string{}
	}
	caps, err := json.Marshal(capabilities)
	if err != nil {
		return nil, err
	}
	if labels == nil {
		labels = map[string]string{}
	}
	labelJSON, err := json.Marshal(labels)
	if err != nil {
		return nil, err
	}
	// DPR-216: the (tenant, name) uniqueness below raises SQLSTATE 23505, and a
	// raised error ABORTS the enclosing transaction. Returning a friendly typed
	// conflict out of a dead transaction is a promise the caller cannot act on:
	// its next statement — including the documented idempotent re-register of the
	// same agent id — fails with 25P02 "current transaction is aborted". The
	// savepoint keeps the conflict recoverable, which is what a conflict means.
	// Same idiom as touchCredential in credentiallocators.go. If there is no
	// transaction to take a savepoint in, this is a no-op and behavior is
	// exactly as before.
	savepoint := false
	if _, sErr := s.Q.Exec(ctx, "SAVEPOINT agent_register"); sErr == nil {
		savepoint = true
	}
	var a Agent
	err = scanAgent(s.Q.QueryRow(ctx,
		`INSERT INTO agents (id, tenant_id, name, hostname, agent_version, status, capabilities, labels, spiffe_id, last_seen_at, endpoint_process)
		 VALUES ($1, $2, $3, $4, $5, 'online', $6::jsonb, $7::jsonb, $8, now(), $9::jsonb)
		 ON CONFLICT (id) DO UPDATE SET
		   name = `+nameSQL+`, hostname = EXCLUDED.hostname, agent_version = EXCLUDED.agent_version,
		   status = 'online', capabilities = EXCLUDED.capabilities, labels = EXCLUDED.labels,
		   spiffe_id = EXCLUDED.spiffe_id,
		   last_seen_at = now(), collector_plane = NULL,
		   endpoint_process = CASE
		     WHEN agents.endpoint_process->>'run_id' = EXCLUDED.endpoint_process->>'run_id'
		      AND agents.endpoint_process->>'platform' = EXCLUDED.endpoint_process->>'platform'
		      AND agents.agent_version = EXCLUDED.agent_version
		     THEN agents.endpoint_process ELSE EXCLUDED.endpoint_process END
		 RETURNING `+agentCols,
		id, s.Tenant.String(), name, hostname, version, string(caps), string(labelJSON), spiffeID, processJSON), &a)
	if err != nil {
		if savepoint {
			// Undo only the failed insert, leaving the caller's transaction alive.
			_, _ = s.Q.Exec(ctx, "ROLLBACK TO SAVEPOINT agent_register")
		}
		// DPR-048: the (tenant, name) uniqueness is a conflict the operator can
		// act on — reuse the existing registration or pick another name — not
		// a raw SQLSTATE 23505 for the CLI to print.
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "23505" {
			return nil, apierror.Conflict(fmt.Sprintf("an agent or collector named %q is already registered in this tenant: reuse its agent_id, or register with another name", name))
		}
		return nil, err
	}
	if savepoint {
		_, _ = s.Q.Exec(ctx, "RELEASE SAVEPOINT agent_register")
	}
	return &a, nil
}

// RecordRunningExecutable stores the executable a registering gRPC agent
// measured itself running, stamped with the control plane's clock. A
// registration without a well-formed measurement clears the previous one, so
// evidence never outlives the process that produced it. Call it in the
// registration's own tenant transaction.
func (Agents) RecordRunningExecutable(ctx context.Context, s tenancy.Scope, id, platform, digest string) error {
	if !ValidRunningExecutable(platform, digest) {
		_, err := s.Q.Exec(ctx, `UPDATE agents SET running_executable = NULL WHERE id = $1 AND running_executable IS NOT NULL`, id)
		return err
	}
	_, err := s.Q.Exec(ctx, `UPDATE agents
	    SET running_executable = jsonb_build_object('platform', $2::text, 'digest', $3::text, 'measured_at', statement_timestamp())
	  WHERE id = $1`, id, platform, digest)
	return err
}

// ObserveEndpointProcess records a measurement only for the current process
// registration and a strictly newer heartbeat. An empty measurement clears
// prior evidence. Legacy heartbeats update liveness through a separate path.
func (Agents) ObserveEndpointProcess(ctx context.Context, s tenancy.Scope, id, spiffeID string,
	process endpointwire.ManagedProcess) (bool, error) {
	if !process.Valid() || process.Sequence == 0 {
		return false, apierror.BadRequest("invalid endpoint process heartbeat")
	}
	raw, err := json.Marshal(process)
	if err != nil {
		return false, err
	}
	tag, err := s.Q.Exec(ctx, `UPDATE agents
	    SET last_seen_at = statement_timestamp(), status = 'online',
	        endpoint_process = $4::jsonb || jsonb_build_object('measured_at',
	            CASE WHEN $5 THEN statement_timestamp() ELSE NULL END)
	    WHERE id = $1 AND tenant_id = $2 AND spiffe_id = $3 AND status <> 'revoked'
	      AND endpoint_process->>'platform' = $6 AND endpoint_process->>'run_id' = $7
	      AND (endpoint_process->>'sequence')::bigint < $8`,
		id, s.Tenant.String(), spiffeID, string(raw), process.ExecutableIdentity != "", process.Platform, process.RunID, process.Sequence)
	return err == nil && tag.RowsAffected() == 1, err
}

// RecordVersion stores the build version a verified batch reported for an
// agent (DPR-093). A no-op when the registry already holds it.
func (Agents) RecordVersion(ctx context.Context, s tenancy.Scope, id, version string) error {
	if version == "" {
		return nil
	}
	_, err := s.Q.Exec(ctx,
		`UPDATE agents SET agent_version = $2 WHERE id = $1 AND agent_version IS DISTINCT FROM $2`, id, version)
	return err
}

// HeartbeatVersion is Heartbeat for a producer that knows its own build
// version (the BMP listener, DPR-093): liveness and version in one touch.
func (Agents) HeartbeatVersion(ctx context.Context, s tenancy.Scope, id, version string) (*Agent, error) {
	var a Agent
	if err := scanAgent(s.Q.QueryRow(ctx,
		`UPDATE agents SET status = 'online', last_seen_at = now(),
		        agent_version = CASE WHEN $2 = '' THEN agent_version ELSE $2 END
		  WHERE id = $1 RETURNING `+agentCols, id, version), &a); err != nil {
		return nil, notFound("agent", err)
	}
	return &a, nil
}

// Heartbeat marks an agent online and records the time it was last seen.
func (Agents) Heartbeat(ctx context.Context, s tenancy.Scope, id string) (*Agent, error) {
	var a Agent
	if err := scanAgent(s.Q.QueryRow(ctx,
		`UPDATE agents SET status = 'online', last_seen_at = now() WHERE id = $1 RETURNING `+agentCols, id), &a); err != nil {
		return nil, notFound("agent", err)
	}
	return &a, nil
}

// Get returns an agent by id (RLS guarantees it belongs to the tenant).
func (Agents) Get(ctx context.Context, s tenancy.Scope, id string) (*Agent, error) {
	var a Agent
	if err := scanAgent(s.Q.QueryRow(ctx,
		`SELECT `+agentCols+` FROM agents WHERE id = $1`, id), &a); err != nil {
		return nil, notFound("agent", err)
	}
	return &a, nil
}

// RegistrationTimes looks up the current registrations for enrolled agent UUIDs
// in the scoped tenant. The database timestamp identifies the registration.
func (Agents) RegistrationTimes(ctx context.Context, s tenancy.Scope, ids []string) (map[string]time.Time, error) {
	present := make(map[string]time.Time, len(ids))
	if len(ids) == 0 {
		return present, nil
	}
	rows, err := s.Q.Query(ctx, `SELECT id::text, registered_at FROM agents WHERE tenant_id=$1 AND id=ANY($2::uuid[])`, s.Tenant.String(), ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var registered time.Time
		if err := rows.Scan(&id, &registered); err != nil {
			return nil, err
		}
		present[id] = registered
	}
	return present, rows.Err()
}

// ProducerReadiness reports all six shipped producer planes in a fixed-size
// query. The query runs through the tenant transaction, so Postgres RLS is the
// outer boundary; application code never receives another tenant's agents.
func (Agents) ProducerReadiness(ctx context.Context, s tenancy.Scope, freshAfter time.Time) ([]ProducerReadiness, error) {
	rows, err := s.Q.Query(ctx, `
		WITH planes(id) AS (
			VALUES ('synthetic'), ('flow'), ('bgp'), ('device'), ('ebpf'), ('endpoint')
		), matching AS (
			SELECT p.id, a.status, a.last_seen_at
			FROM planes p
			LEFT JOIN agents a ON CASE
				WHEN p.id = 'synthetic' THEN
					NOT (a.capabilities ? 'collector') OR
					a.capabilities ?| ARRAY['icmp', 'tcp', 'udp', 'http', 'dns', 'browser', 'voice', 'sip']
				ELSE a.capabilities ? p.id
			END
		)
		SELECT id,
		       count(status) > 0,
		       count(last_seen_at) > 0,
		       count(*) FILTER (WHERE status = 'online' AND last_seen_at >= $1) > 0
		FROM matching
		GROUP BY id
		ORDER BY CASE id
			WHEN 'synthetic' THEN 0 WHEN 'flow' THEN 1 WHEN 'bgp' THEN 2
			WHEN 'device' THEN 3 WHEN 'ebpf' THEN 4 ELSE 5 END`, freshAfter)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]ProducerReadiness, 0, 6)
	for rows.Next() {
		var readiness ProducerReadiness
		if err := rows.Scan(&readiness.ID, &readiness.Registered, &readiness.Connected, &readiness.Healthy); err != nil {
			return nil, err
		}
		out = append(out, readiness)
	}
	return out, rows.Err()
}

// PlaneMeasured reports whether anything watches a plane for this tenant: a
// registered collector of it or, for routing, a router, a prefix monitor or a signal
// that already arrived. It is what tells "nothing to report" from "nobody looked".
func (Agents) PlaneMeasured(ctx context.Context, s tenancy.Scope, plane string) (bool, error) {
	var measured bool
	err := s.Q.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM agents WHERE tenant_id = $1::uuid
		                 AND (capabilities ? $2 OR ($2 = 'bgp' AND capabilities ? 'bmp')))
		    OR ($2 = 'bgp' AND (
		         EXISTS (SELECT 1 FROM bgp_visibility_monitors WHERE tenant_id = $1::uuid)
		      OR EXISTS (SELECT 1 FROM bgp_routers WHERE tenant_id = $1::uuid)
		      OR EXISTS (SELECT 1 FROM incident_signals WHERE tenant_id = $1::uuid AND plane = 'bgp')))`,
		s.Tenant.String(), plane).Scan(&measured)
	return measured, err
}

// Rename updates an agent's display name (the agent's id and tenant remain
// certificate-derived; only the human label is editable via the API).
func (Agents) Rename(ctx context.Context, s tenancy.Scope, id, name string) (*Agent, error) {
	var a Agent
	if err := scanAgent(s.Q.QueryRow(ctx,
		`UPDATE agents SET name = $2 WHERE id = $1 RETURNING `+agentCols, id, name), &a); err != nil {
		return nil, notFound("agent", err)
	}
	return &a, nil
}

// Delete deregisters an agent. The agent will re-create its registration if it
// reconnects; this removes the current record (e.g. for a decommissioned host).
func (Agents) Delete(ctx context.Context, s tenancy.Scope, id string) error {
	// Serialize with evidence-SVID issuance, which holds this row FOR SHARE
	// while recording the new serial. Without an upfront lock, a delete could
	// revoke existing serials, then miss a newly inserted one before removing
	// the agent row (docs/guardrails.md G7-1, G7-4).
	var lockedID string
	if err := s.Q.QueryRow(ctx, `SELECT id::text FROM agents
		WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, s.Tenant.String(), id).Scan(&lockedID); err != nil {
		return notFound("agent", err)
	}
	// An old evidence SVID can remain valid until certificate expiry. Retire
	// its exact certificate as well as operator assignments in this tenant
	// transaction. A later raw-agent re-registration with the same id must not
	// reactivate that old evidence certificate (G7-1, G7-4). This marker is
	// intentionally distinct from an operator's whole-agent revocation.
	if _, err := s.Q.Exec(ctx, `UPDATE agent_identities
		SET revoked_at=statement_timestamp(), revoked_by='entity_registry_delete'
		WHERE tenant_id=$1 AND agent_id=$2 AND revoked_at IS NULL
		  AND spiffe_id=$3`, s.Tenant.String(), id,
		crypto.EntitySPIFFEID(s.Tenant.String(), id)); err != nil {
		return err
	}
	if _, err := s.Q.Exec(ctx, `UPDATE entity_source_contexts
		SET expires_at=GREATEST(assigned_at, statement_timestamp())
		WHERE tenant_id=$1 AND agent_id=$2 AND expires_at IS NULL`, s.Tenant.String(), id); err != nil {
		return err
	}
	if _, err := s.Q.Exec(ctx, `UPDATE entity_agent_contexts
		SET expires_at=GREATEST(assigned_at, statement_timestamp())
		WHERE tenant_id=$1 AND agent_id=$2 AND expires_at IS NULL`, s.Tenant.String(), id); err != nil {
		return err
	}
	tag, err := s.Q.Exec(ctx, `DELETE FROM agents WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return apierror.NotFound("agent not found")
	}
	return nil
}

// list returns the tenant's agents.
func (Agents) list(ctx context.Context, s tenancy.Scope) ([]Agent, error) {
	rows, err := s.Q.Query(ctx, `SELECT `+agentCols+` FROM agents ORDER BY registered_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Agent
	for rows.Next() {
		var a Agent
		if err := scanAgent(rows, &a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DefaultAgentPageSize bounds an unspecified agents page (SCALE-010).
const DefaultAgentPageSize = 200

// ListPage returns one cursor page of agents ordered by id, starting AFTER the
// given cursor id (empty = first page), capped at limit (SCALE-010). Cursor
// pagination keeps a fleet-scale /v1/agents response bounded — the unbounded
// list() loaded every row, which falls over at 10k+ agents. The id ordering is
// stable (UUID PK), so the next cursor is simply the last returned id.
func (Agents) ListPage(ctx context.Context, s tenancy.Scope, afterID string, limit int) ([]Agent, error) {
	if limit <= 0 || limit > 1000 {
		limit = DefaultAgentPageSize
	}
	// SCALE-002/012: empty cursor = first page. id is a uuid PK; binding "" to
	// `id > $1` makes Postgres reject the empty string as uuid (SQLSTATE 22P02),
	// so omit the cursor predicate on the first page.
	q := `SELECT ` + agentCols + ` FROM agents WHERE id > $1 ORDER BY id LIMIT $2`
	args := []any{afterID, limit}
	if afterID == "" {
		q = `SELECT ` + agentCols + ` FROM agents ORDER BY id LIMIT $1`
		args = []any{limit}
	}
	return listAgents(ctx, s, q, args...)
}

// ListByID returns those of these agents that this tenant has, by ID.
func (Agents) ListByID(ctx context.Context, s tenancy.Scope, ids []string) ([]Agent, error) {
	return listAgents(ctx, s, `SELECT `+agentCols+` FROM agents WHERE id::text = ANY($1) ORDER BY id`, ids)
}

func listAgents(ctx context.Context, s tenancy.Scope, query string, args ...any) ([]Agent, error) {
	rows, err := s.Q.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Agent
	for rows.Next() {
		var a Agent
		if err := scanAgent(rows, &a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Names returns what each of these agents is called: its name, or its host's.
// An agent that is gone, or is not this tenant's, is left out.
func (Agents) Names(ctx context.Context, s tenancy.Scope, ids []string) (map[string]string, error) {
	return namesByID(ctx, s, `SELECT id::text, COALESCE(NULLIF(name, ''), hostname) FROM agents WHERE id::text = ANY($1)`, ids)
}

// AllNames returns what every agent of the tenant is called.
func (Agents) AllNames(ctx context.Context, s tenancy.Scope) (map[string]string, error) {
	return namesByID(ctx, s, `SELECT id::text, COALESCE(NULLIF(name, ''), hostname) FROM agents`)
}

func namesByID(ctx context.Context, s tenancy.Scope, query string, args ...any) (map[string]string, error) {
	rows, err := s.Q.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := map[string]string{}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		names[id] = name
	}
	return names, rows.Err()
}

// HeartbeatBatchExecutables marks a WINDOW of agents online in one statement
// (Sprint 14, SCALE-012): the per-RPC UPDATE scaled linearly with fleet size;
// the transport now coalesces heartbeats and flushes per tenant. Within-window
// heartbeats collapse (same now()) — exactly the wanted semantics. It also
// records the central test-set version each agent reported as verified and
// applied (G9), so GET /v1/agents can say whether the agent runs the tenant's
// current tests, and the agent's measured executable digest (empty = the agent
// reported none). ids, versions and digests are parallel slices. A beat renews
// the measurement time only when it carries the digest the agent registered
// with: a beat without one, or with a different one, leaves the evidence to
// age instead of vouching for it.
func (Agents) HeartbeatBatchExecutables(ctx context.Context, s tenancy.Scope, ids []string, versions []uint64, digests []string) error {
	if len(ids) == 0 {
		return nil
	}
	if len(ids) != len(versions) || len(ids) != len(digests) {
		return apierror.Internal("heartbeat batch ids, versions and digests differ in length")
	}
	vs := make([]int64, len(versions))
	for i, v := range versions {
		vs[i] = int64(v)
	}
	_, err := s.Q.Exec(ctx,
		`UPDATE agents AS a SET status = 'online', last_seen_at = now(), test_set_version = v.ver,
		        running_executable = CASE
		          WHEN v.digest <> '' AND a.running_executable->>'digest' = v.digest
		          THEN a.running_executable || jsonb_build_object('measured_at', statement_timestamp())
		          ELSE a.running_executable END
		   FROM unnest($1::uuid[], $2::bigint[], $3::text[]) AS v(id, ver, digest)
		  WHERE a.id = v.id`, ids, vs, digests)
	return err
}
