// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package silo

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/tenancy"
)

var ErrUnknownTenant = errors.New("silo: tenant is not present in the registry")

// Router implements tenancy.Router over the tenant registry: it resolves
// every tenant's isolation targets from the tenants table (read as the
// least-privilege provider role), cached briefly. It FAILS CLOSED: if the
// registry cannot be read and the cache has expired, routing returns an
// error — a siloed tenant is never silently degraded to the pooled stores
// (the S-T2 watch-out).
type Router struct {
	pool   *pgxpool.Pool
	planes map[string]DataPlane
	ttl    time.Duration

	// Seams for tests; production uses time.Now + the registry query.
	now   func() time.Time
	fetch func(ctx context.Context) (map[string]registryRow, error)

	// quarantine (D-62) refuses every routed read and write of a quarantined
	// tenant; nil = the process registry (tenancy.CurrentQuarantine).
	quarantine *tenancy.Quarantine

	mu          sync.Mutex
	byID        map[string]registryRow
	fetched     time.Time
	generation  uint64
	staleServes uint64
	lastErr     string
}

// RouterStats reports the router's degradation counters (U-090): how often a
// stale snapshot was served on registry errors, and the last such error.
type RouterStats struct {
	StaleServes uint64
	LastError   string
	SnapshotAge time.Duration
}

// stats returns the current degradation counters.
func (r *Router) stats() RouterStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := RouterStats{StaleServes: r.staleServes, LastError: r.lastErr}
	if !r.fetched.IsZero() {
		st.SnapshotAge = r.now().Sub(r.fetched)
	}
	return st
}

type registryRow struct {
	slug      string
	status    string
	model     tenancy.IsolationModel
	residency string
}

// NewRouter builds the registry-backed isolation router.
func NewRouter(pool *pgxpool.Pool, planes map[string]DataPlane, ttl time.Duration) *Router {
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	if planes == nil {
		planes = map[string]DataPlane{}
	}
	r := &Router{pool: pool, planes: planes, ttl: ttl, byID: map[string]registryRow{}, now: time.Now}
	r.fetch = r.fetchRegistry
	return r
}

// WithQuarantine binds the router to a quarantine registry (D-62). Without it
// the router consults the process registry.
func (r *Router) WithQuarantine(q *tenancy.Quarantine) *Router {
	r.quarantine = q
	return r
}

func (r *Router) quarantined(tenantID string) error {
	q := r.quarantine
	if q == nil {
		q = tenancy.CurrentQuarantine()
	}
	return q.Check(tenantID)
}

// Invalidate drops the cache (called after lifecycle changes so a freshly
// siloed tenant routes correctly without waiting out the TTL).
func (r *Router) Invalidate() {
	r.mu.Lock()
	r.fetched = time.Time{}
	r.generation++
	r.mu.Unlock()
}

// load refreshes the registry snapshot if stale. Serving a stale-but-known
// snapshot on a read ERROR is tolerated for at most ONE extra TTL (U-090) —
// and is surfaced loudly (warn log + stats counter) every time it happens.
// Beyond that the router refuses to answer (fail closed) rather than route
// on ancient state: a siloed tenant must never ride an outdated registry.
func (r *Router) load(ctx context.Context) (map[string]registryRow, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("silo: tenant registry refresh canceled: %w", err)
		}

		// Snapshot the cache state, then release the global router mutex BEFORE
		// the registry query. Each caller may refresh independently: one slow
		// data-plane operation must not convoy unrelated tenants behind it.
		r.mu.Lock()
		now := r.now()
		if now.Sub(r.fetched) < r.ttl {
			snapshot := r.byID
			r.mu.Unlock()
			return snapshot, nil
		}
		generation := r.generation
		r.mu.Unlock()

		fresh, fetchErr := r.fetch(ctx)
		if err := ctx.Err(); err != nil {
			// A caller cancellation/deadline is not registry degradation and
			// must never be converted into a successful stale-cache response.
			return nil, fmt.Errorf("silo: tenant registry refresh canceled: %w", err)
		}
		if errors.Is(fetchErr, context.Canceled) || errors.Is(fetchErr, context.DeadlineExceeded) {
			return nil, fmt.Errorf("silo: tenant registry refresh canceled: %w", fetchErr)
		}

		r.mu.Lock()
		if err := ctx.Err(); err != nil {
			r.mu.Unlock()
			return nil, fmt.Errorf("silo: tenant registry refresh canceled: %w", err)
		}
		if generation != r.generation {
			// Invalidate happened while this query was in flight. Its result
			// predates the lifecycle change, so discard it and fetch again.
			r.mu.Unlock()
			continue
		}

		now = r.now()
		if now.Sub(r.fetched) < r.ttl {
			// Another caller published a fresh snapshot while this fetch was
			// running. Keep the first completed snapshot rather than letting a
			// slower, potentially older query overwrite it.
			snapshot := r.byID
			r.mu.Unlock()
			return snapshot, nil
		}
		if fetchErr != nil {
			age := now.Sub(r.fetched)
			r.lastErr = fetchErr.Error()
			if !r.fetched.IsZero() && age < 2*r.ttl {
				// Brief registry blip: serve the known snapshot, but say so.
				r.staleServes++
				snapshot := r.byID
				r.mu.Unlock()
				slog.Warn("silo: tenant registry unavailable — serving STALE snapshot",
					"age", age, "stale_cap", 2*r.ttl, "error", fetchErr)
				return snapshot, nil
			}
			r.mu.Unlock()
			return nil, fmt.Errorf("silo: tenant registry unavailable and the cached snapshot is too old to trust (age %s > stale cap %s): %w",
				age, 2*r.ttl, fetchErr)
		}
		r.byID, r.fetched, r.lastErr = fresh, now, ""
		r.mu.Unlock()
		return fresh, nil
	}
}

// fetchRegistry reads the tenant registry as the least-privilege provider role,
// whoever asks for a route: the audit clean-up's role cannot read it.
func (r *Router) fetchRegistry(ctx context.Context) (map[string]registryRow, error) {
	fresh := map[string]registryRow{}
	err := tenancy.InProvider(tenancy.WithoutAuditMaintenance(ctx), r.pool, func(ctx context.Context, q tenancy.Querier) error {
		rows, err := q.Query(ctx, `SELECT id::text, slug, status, isolation_model, residency FROM tenants`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var row registryRow
			var model string
			if err := rows.Scan(&id, &row.slug, &row.status, &model, &row.residency); err != nil {
				return err
			}
			row.model = tenancy.IsolationModel(model)
			fresh[id] = row
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return fresh, nil
}

// TargetsFor resolves one tenant's isolation targets.
//
// A quarantined tenant (D-62) is refused here, before any target is
// resolved, so every store routed through this router — Postgres schema,
// each ClickHouse plane, object prefix, request-side bus lane — fails closed
// for it alone. The one exemption is the quarantine supervisor's own audit
// notice (tenancy.InTenantQuarantineNotice), and only for Postgres: it gets
// the schema, never a ClickHouse target.
func (r *Router) TargetsFor(ctx context.Context, tenantID string) (tenancy.Targets, error) {
	notice := tenancy.QuarantineNoticeContext(ctx)
	if !notice {
		if err := r.quarantined(tenantID); err != nil {
			return tenancy.Targets{}, err
		}
	}
	reg, err := r.load(ctx)
	if err != nil {
		return tenancy.Targets{}, err
	}
	row, ok := reg[tenantID]
	if !ok {
		// Under the registry-backed router, every routable tenant must have an
		// explicit registry row. Pooled tenants are represented as pooled rows;
		// absence is a lifecycle/routing error and must fail closed.
		return tenancy.Targets{}, fmt.Errorf("%w: %s", ErrUnknownTenant, tenantID)
	}
	t := tenancy.Targets{Model: row.model, Residency: row.residency}
	switch row.model {
	case tenancy.IsolationSiloed:
		t.PGSchema = SchemaName(tenantID)
		t.CHDatabase = CHDatabase(tenantID)
		t.BusNamespace = BusNamespace(row.slug)
		t.ObjectPrefix = ObjectPrefix(tenantID)
	case tenancy.IsolationHybrid:
		t.CHDatabase = CHDatabase(tenantID)
		t.BusNamespace = BusNamespace(row.slug)
		t.ObjectPrefix = ObjectPrefix(tenantID)
	default:
		return tenancy.Targets{Model: tenancy.IsolationPooled, Residency: row.residency}, nil
	}
	if notice {
		// The notice writes the tenant's Postgres audit chain only.
		return tenancy.Targets{Model: row.model, Residency: row.residency, PGSchema: t.PGSchema}, nil
	}
	if plane, ok := r.planes[row.residency]; ok {
		t.CHBaseURL = plane.CHURL
		t.StorePlacement = plane.Placement()
	}
	return t, nil
}

// Residency returns tenantID's residency plane from the registry ("" when
// unpinned). Unlike TargetsFor it does not refuse a quarantined tenant, so
// erasure can still reach a quarantined tenant's plane store; an unknown
// tenant fails closed.
func (r *Router) Residency(ctx context.Context, tenantID string) (string, error) {
	reg, err := r.load(ctx)
	if err != nil {
		return "", err
	}
	row, ok := reg[tenantID]
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrUnknownTenant, tenantID)
	}
	return row.residency, nil
}

// PinnedResidency returns the residency plane that holds a tenant's data: its
// residency for a siloed or hybrid tenant, "" for a pooled one. It reads the
// registry without the quarantine gate, so erasure and refusals still find a
// quarantined tenant's plane; an unknown tenant fails closed.
func (r *Router) PinnedResidency(ctx context.Context, tenantID string) (string, error) {
	reg, err := r.load(ctx)
	if err != nil {
		return "", err
	}
	row, ok := reg[tenantID]
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrUnknownTenant, tenantID)
	}
	if row.model != tenancy.IsolationSiloed && row.model != tenancy.IsolationHybrid {
		return "", nil
	}
	return row.residency, nil
}

// NamespaceResidencies maps every registered tenant's bus namespace to the
// residency plane its lanes run on, whatever its status, so a lane is placed
// the same way while its tenant is quarantined or offboarding. Residency pins
// siloed and hybrid tenants only; a pooled tenant's lanes stay on the default
// bus ("").
func (r *Router) NamespaceResidencies(ctx context.Context) (map[string]string, error) {
	reg, err := r.load(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(reg))
	for _, row := range reg {
		residency := row.residency
		if row.model != tenancy.IsolationSiloed && row.model != tenancy.IsolationHybrid {
			residency = ""
		}
		out[BusNamespace(row.slug)] = residency
	}
	return out, nil
}

// BusNamespaceTenants maps the bus namespace of every tenant that is not
// offboarding, deleted or quarantined, pooled tenants included, to its tenant
// id (TENANT-101: the lane is the consumer's authoritative
// tenant source for agent-published planes).
func (r *Router) BusNamespaceTenants(ctx context.Context) (map[string]string, error) {
	reg, err := r.load(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for id, row := range reg {
		if row.status == "offboarding" || row.status == "deleted" {
			continue
		}
		if r.quarantined(id) != nil {
			continue // D-62: see BusNamespaces
		}
		out[BusNamespace(row.slug)] = id
	}
	return out, nil
}

// BusNamespaces lists the lanes of the same tenants (consumer fan-out at
// startup).
func (r *Router) BusNamespaces(ctx context.Context) ([]string, error) {
	reg, err := r.load(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for id, row := range reg {
		// DPR-049: pooled tenants own a lane too — strict-lane mode refuses
		// agent-published planes on the shared lane for every tenant.
		if row.status == "offboarding" || row.status == "deleted" {
			continue
		}
		// D-62: a quarantined tenant's lanes are not consumed. Its records
		// stay on the bus (uncommitted) instead of being refused record by
		// record into the dead-letter queue, and the lane supervisor resumes
		// them from the committed offset once the tenant is released.
		if r.quarantined(id) != nil {
			continue
		}
		out = append(out, BusNamespace(row.slug))
	}
	sort.Strings(out)
	return out, nil
}
