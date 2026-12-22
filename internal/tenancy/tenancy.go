// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package tenancy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ID is a tenant identifier (a UUID string).
type ID string

// String returns the identifier as a string.
func (id ID) String() string { return string(id) }

// DefaultTenantID is the seeded default tenant — the single-tenant / dev case is
// just this one tenant (no separate code path; F50).
const DefaultTenantID ID = "00000000-0000-0000-0000-000000000001"

// AppRole is the least-privilege Postgres role assumed for every tenant-scoped
// transaction so RLS is enforced regardless of the connecting role.
const AppRole = "probectl_app"

// AuditMaintenanceRole is the role the audit clean-up worker does all its work
// as. It reaches the audit streams, the list of tenants and how long each keeps
// its records, and nothing else: no telemetry, no users, no settings.
const AuditMaintenanceRole = "probectl_audit_pruner"

type auditMaintenanceKey struct{}

// WithAuditMaintenance makes the tenant and provider transactions opened under
// ctx assume AuditMaintenanceRole in place of AppRole and ProviderRole. Tenant
// binding, silo routing and the row policies apply as before, so this can only
// narrow what a transaction reaches.
func WithAuditMaintenance(ctx context.Context) context.Context {
	return context.WithValue(ctx, auditMaintenanceKey{}, true)
}

// WithoutAuditMaintenance undoes WithAuditMaintenance for a lookup that the
// clean-up depends on but its role may not read, such as where a tenant's data
// lives. The caller names what it reads; nothing of it reaches the clean-up's own
// transactions.
func WithoutAuditMaintenance(ctx context.Context) context.Context {
	return context.WithValue(ctx, auditMaintenanceKey{}, false)
}

func roleFor(ctx context.Context, role string) string {
	if on, _ := ctx.Value(auditMaintenanceKey{}).(bool); on {
		return AuditMaintenanceRole
	}
	return role
}

// ErrNoTenant is returned (fail closed) when a tenant-scoped operation is
// attempted without a tenant in context.
var ErrNoTenant = errors.New("tenancy: no tenant in context")

type ctxKey struct{}

// WithTenant returns a context carrying the tenant identity.
func WithTenant(ctx context.Context, id ID) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

// FromContext returns the tenant identity in ctx, if present and non-empty.
func FromContext(ctx context.Context) (ID, bool) {
	id, ok := ctx.Value(ctxKey{}).(ID)
	return id, ok && id != ""
}

// Querier is the data-access surface a tenant-scoped repository uses. It is the
// pgx transaction opened by InTenant; repositories cannot commit or roll it back.
type Querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Scope is a tenant-bound data-access handle passed to repositories.
type Scope struct {
	Tenant ID
	Q      Querier
}

// ProviderRole is the least-privilege Postgres role the provider/management
// plane assumes (S-T1). Its grants are deliberately minimal: aggregate fleet
// views, the tenant registry, and the provider-plane tables. It has no raw
// agents grant and can NEVER read tests, results, incidents, or any
// telemetry table — the storage layer itself confines the provider plane to
// operational metadata (docs/guardrails.md G7-1).
const ProviderRole = "probectl_provider"

// InProvider runs fn inside a transaction bound to the provider plane's
// restricted role. It is the ONLY sanctioned cross-tenant data path, and it is
// cross-tenant solely for the tables that role is granted (fleet/lifecycle
// metadata). No tenant GUC is set: the tenant_isolation policies correctly
// match nothing, and only the explicit provider policies apply.
func InProvider(ctx context.Context, pool *pgxpool.Pool, fn func(context.Context, Querier) error) error {
	tx, err := BeginProvider(ctx, pool)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op once committed

	if err := fn(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit provider tx: %w", err)
	}
	return nil
}

// BeginProvider opens a transaction already bound to the provider role, for a
// provider-domain caller that manages its own commit (multi-step audit-chain
// work). The serve login can assume the role but never inherits it, so every
// provider-domain statement runs inside such a transaction (TEN-01). The
// caller must Commit or Rollback.
func BeginProvider(ctx context.Context, pool *pgxpool.Pool) (pgx.Tx, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin provider tx: %w", err)
	}
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+pgx.Identifier{roleFor(ctx, ProviderRole)}.Sanitize()); err != nil {
		_ = tx.Rollback(ctx)
		return nil, fmt.Errorf("assume provider role: %w", err)
	}
	if err := runTxGuard(ctx, tx); err != nil {
		_ = tx.Rollback(ctx)
		return nil, err
	}
	return tx, nil
}

// InTenant runs fn inside a transaction bound to the tenant resolved from ctx. It
// assumes the least-privilege AppRole and sets the probectl.tenant_id GUC so
// Postgres Row-Level Security scopes every statement to this tenant. It fails
// closed when no tenant is in context (docs/guardrails.md G7-1).
func InTenant(ctx context.Context, pool *pgxpool.Pool, fn func(context.Context, Scope) error) error {
	return inTenantTx(ctx, pool, pgx.TxOptions{}, fn)
}

// InTenantReadSnapshot binds the same tenant, role and silo routing as
// InTenant, then gives a caller one read-only REPEATABLE READ view. FX-3 tag
// loaders use it so a vocabulary edit cannot mix two revisions while loading
// definitions, rules and assignments for one query snapshot. It holds ACCESS
// SHARE on silo tables across those statements so a concurrent schema change
// cannot make a later unqualified read fall through to the pooled tables.
func InTenantReadSnapshot(ctx context.Context, pool *pgxpool.Pool, fn func(context.Context, Scope) error) error {
	return inTenantTx(WithSiloTableLock(ctx), pool, pgx.TxOptions{
		IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly,
	}, fn)
}

// InTenantWriteSnapshot preserves the tenant, lifecycle and silo guards while
// allowing an audited write based on one consistent view of current authority.
// Remote source I/O must finish before entering this transaction.
func InTenantWriteSnapshot(ctx context.Context, pool *pgxpool.Pool, fn func(context.Context, Scope) error) error {
	return inTenantTx(WithSiloTableLock(ctx), pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, fn)
}

func inTenantTx(ctx context.Context, pool *pgxpool.Pool, options pgx.TxOptions,
	fn func(context.Context, Scope) error) error {
	id, ok := FromContext(ctx)
	if !ok {
		return ErrNoTenant
	}
	// D-62: a quarantined tenant's transaction is refused before it begins
	// (the silo router refuses it too; this holds even under another router).
	if err := pgQuarantineCheck(ctx, id.String()); err != nil {
		return err
	}

	// Resolve the tenant's isolation targets FIRST (fail closed: a siloed
	// tenant must never silently fall through to the pooled schema — S-T2).
	schema, err := pgSchemaFor(ctx, id.String())
	if err != nil {
		return err
	}

	tx, err := pool.BeginTx(ctx, options)
	if err != nil {
		return fmt.Errorf("begin tenant tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op once committed

	// Drop to the restricted role so RLS applies, then bind the tenant. The role
	// name is a constant; quote it as an identifier for safety.
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+pgx.Identifier{roleFor(ctx, AppRole)}.Sanitize()); err != nil {
		return fmt.Errorf("assume app role: %w", err)
	}
	// Siloed tenants (S-T2): route tenant-owned tables to the tenant's own
	// schema. public stays on the path for the GLOBAL tables (permissions,
	// tenants); the tenant schema shadows every tenant-owned table, and the
	// recreated RLS policies + the GUC below keep even a mis-routed query
	// scoped (defense-in-depth on top of physical separation, not instead).
	if schema != "" {
		// DPR-368: Postgres accepts a missing schema on search_path, so an
		// absent silo would resolve every unqualified tenant table to public.
		if err := requireSiloSchema(ctx, tx, id.String(), schema, guardedSiloTables(ctx)); err != nil {
			return err
		}
		if err := lockSiloTables(ctx, tx, schema); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			"SET LOCAL search_path TO "+pgx.Identifier{schema}.Sanitize()+", public"); err != nil {
			return fmt.Errorf("route tenant schema: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, "SELECT set_config('probectl.tenant_id', $1, true), set_config('probectl.report_artifact_format', '1', true)", id.String()); err != nil {
		return fmt.Errorf("bind tenant scope: %w", err)
	}

	// The singleton guard takes a row lock to fence publication. PostgreSQL
	// enforces READ ONLY for source snapshots and rejects that row lock there.
	if options.AccessMode != pgx.ReadOnly {
		if err := runTxGuard(ctx, tx); err != nil {
			return err
		}
		if err := runTenantTxGuard(ctx, Scope{Tenant: id, Q: tx}); err != nil {
			return err
		}
	}
	if err := fn(ctx, Scope{Tenant: id, Q: tx}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit tenant tx: %w", err)
	}
	return nil
}

// InTenantProviderMaintenance runs one narrowly-scoped storage-maintenance
// transaction in the tenant's actual PostgreSQL target as the least-privilege
// provider role. It binds routing and the tenant GUC before dropping privilege,
// so pooled and siloed tables enforce the same storage-layer tenant boundary.
//
// This is not a handler/repository escape hatch. It exists for controlled
// maintenance of app-append-only rows (currently audit retention) where the
// mutation and its mandatory tenant audit receipt must share one transaction.
// The callback still uses explicit tenant predicates as defense in depth and
// assumes probectl_app before appending the receipt.
func InTenantProviderMaintenance(
	ctx context.Context,
	pool *pgxpool.Pool,
	fn func(context.Context, Scope) error,
) error {
	id, ok := FromContext(ctx)
	if !ok {
		return ErrNoTenant
	}
	if err := pgQuarantineCheck(ctx, id.String()); err != nil {
		return err
	}
	schema, err := pgSchemaFor(ctx, id.String())
	if err != nil {
		return err
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin tenant provider-maintenance tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if schema != "" {
		if err := requireSiloSchema(ctx, tx, id.String(), schema, guardedSiloTables(ctx)); err != nil {
			return err
		}
		if _, err := tx.Exec(
			ctx,
			"SET LOCAL search_path TO "+pgx.Identifier{schema}.Sanitize()+", public",
		); err != nil {
			return fmt.Errorf("route tenant provider-maintenance schema: %w", err)
		}
	}
	if _, err := tx.Exec(
		ctx,
		"SELECT set_config('probectl.tenant_id', $1, true), set_config('probectl.report_artifact_format', '1', true)",
		id.String(),
	); err != nil {
		return fmt.Errorf("bind tenant provider-maintenance scope: %w", err)
	}
	if _, err := tx.Exec(
		ctx,
		"SET LOCAL ROLE "+pgx.Identifier{ProviderRole}.Sanitize(),
	); err != nil {
		return fmt.Errorf("assume provider role for tenant maintenance: %w", err)
	}
	if schema != "" {
		// Locked as the role that does the maintenance (D-73).
		if err := lockSiloTables(ctx, tx, schema); err != nil {
			return err
		}
	}
	if err := runTxGuard(ctx, tx); err != nil {
		return err
	}
	if err := fn(ctx, Scope{Tenant: id, Q: tx}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit tenant provider-maintenance tx: %w", err)
	}
	return nil
}

// ErrSiloSchemaMissing refuses a siloed tenant's transaction whose routed
// Postgres schema (or a table the caller requires in it) does not exist
// (DPR-368). Postgres accepts a missing schema on search_path and resolves
// every unqualified table to the next entry, public, so without this check
// such a transaction would read and write the POOLED tables under the
// tenant's id — the S-T2 fall-through the router exists to prevent.
var ErrSiloSchemaMissing = errors.New("tenancy: the tenant's isolated Postgres schema is missing or incomplete")

// requireSiloSchema checks, inside the tenant transaction, that schema exists
// and holds every table in tables.
func requireSiloSchema(ctx context.Context, tx pgx.Tx, tenantID, schema string, tables []string) error {
	if tables == nil {
		tables = []string{}
	}
	var schemaOK bool
	var missing []string
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = $1),
		       COALESCE((SELECT array_agg(want.t ORDER BY want.t) FROM unnest($2::text[]) AS want(t)
		                  WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class c
		                                      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		                                     WHERE n.nspname = $1 AND c.relname = want.t
		                                       AND c.relkind IN ('r', 'p'))), '{}')`,
		schema, tables).Scan(&schemaOK, &missing); err != nil {
		return fmt.Errorf("verify tenant schema: %w", err)
	}
	switch {
	case !schemaOK:
		return fmt.Errorf("%w: tenant %s is routed to schema %s, which does not exist (refusing rather than falling through to public)", ErrSiloSchemaMissing, tenantID, schema)
	case len(missing) > 0:
		return fmt.Errorf("%w: tenant %s's schema %s lacks %v (refusing rather than falling through to public)", ErrSiloSchemaMissing, tenantID, schema, missing)
	}
	return nil
}

var siloRequiredTables atomic.Pointer[[]string]

// SetSiloRequiredTables installs the tenant-owned tables every silo schema
// must carry (DPR-385) — derived by ee/silo from the same catalog the silo
// provisioner and catch-up use. Every siloed InTenant transaction then
// checks, in the same round trip as the schema check, that its schema holds
// all of them: a table missing from a silo would otherwise resolve, through
// search_path, to the pooled public table of the same name.
func SetSiloRequiredTables(tables []string) {
	cp := append([]string(nil), tables...)
	siloRequiredTables.Store(&cp)
}

// guardedSiloTables are the tables the current siloed transaction requires:
// the quarantine notice needs only its audit table (it writes nothing else);
// every other transaction needs the whole tenant-owned set.
func guardedSiloTables(ctx context.Context) []string {
	if QuarantineNoticeContext(ctx) {
		return noticeTables(ctx)
	}
	if p := siloRequiredTables.Load(); p != nil {
		return *p
	}
	return nil
}

type siloTableLockKey struct{}

// WithSiloTableLock marks ctx for long-running, multi-statement tenant
// transactions — export, erasure, multi-statement maintenance (D-73,
// DPR-401). A siloed tenant's transaction under it takes ACCESS SHARE on
// every tenant-owned table of its silo at the start, so a concurrent DROP
// TABLE (or DROP SCHEMA) blocks until the transaction ends. Without it a
// table dropped after the start-of-transaction guard would make the
// transaction's LATER statements on that table resolve, through
// search_path, to the pooled public table. ACCESS SHARE conflicts only with
// ACCESS EXCLUSIVE, so reads and writes of the tenant are not slowed; the
// request path does not take it (one statement per transaction there).
func WithSiloTableLock(ctx context.Context) context.Context {
	return context.WithValue(ctx, siloTableLockKey{}, true)
}

// SiloTableLockContext reports whether ctx asks for the silo table locks.
func SiloTableLockContext(ctx context.Context) bool {
	v, _ := ctx.Value(siloTableLockKey{}).(bool)
	return v
}

// lockSiloTables takes ACCESS SHARE on the silo's tenant-owned tables the
// transaction's role can use, when ctx asks for it. A table the role holds
// no privilege on cannot be read or written by this transaction either, and
// LOCK would be refused for it.
func lockSiloTables(ctx context.Context, tx pgx.Tx, schema string) error {
	if !SiloTableLockContext(ctx) {
		return nil
	}
	tables := guardedSiloTables(ctx)
	if len(tables) == 0 {
		return nil
	}
	var lockable []string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(array_agg(want.t ORDER BY want.t), '{}')
		  FROM unnest($2::text[]) AS want(t)
		  JOIN pg_catalog.pg_class c ON c.relname = want.t AND c.relkind IN ('r', 'p')
		  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace AND n.nspname = $1
		 WHERE has_table_privilege(c.oid, 'SELECT')`, schema, tables).Scan(&lockable); err != nil {
		return fmt.Errorf("list silo tables to lock: %w", err)
	}
	if len(lockable) == 0 {
		return nil
	}
	quoted := make([]string, len(lockable))
	for i, t := range lockable {
		quoted[i] = pgx.Identifier{schema, t}.Sanitize()
	}
	if _, err := tx.Exec(ctx, "LOCK TABLE "+strings.Join(quoted, ", ")+" IN ACCESS SHARE MODE"); err != nil {
		return fmt.Errorf("lock the tenant's silo tables: %w", err)
	}
	return nil
}
