// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/objectstore"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/tenantlife"
)

type auditMaintenanceConfig struct {
	databaseURL, password                         string
	wormDir, wormKey, wormKeyFile, irPublicKeyDir string
	window, floor                                 time.Duration
	siemIdentity                                  string
	pruneMasked                                   bool
}

func loadAuditMaintenanceConfig(getenv func(string) string) (auditMaintenanceConfig, error) {
	var c auditMaintenanceConfig
	c.databaseURL = strings.TrimSpace(getenv("PROBECTL_AUDIT_MAINTENANCE_DATABASE_URL"))
	c.password = getenv("PROBECTL_AUDIT_MAINTENANCE_PASSWORD")
	if c.databaseURL == "" || c.password == "" {
		return c, errors.New("audit maintenance requires a separate database URL and password")
	}
	u, err := url.Parse(c.databaseURL)
	if err != nil || u.Scheme != "postgres" && u.Scheme != "postgresql" || u.Hostname() == "" || u.User == nil {
		return c, errors.New("audit maintenance database URL must be a PostgreSQL URL with a host and user")
	}
	if _, present := u.User.Password(); present || u.User.Username() != "probectl_audit_maintenance" || u.Fragment != "" {
		return c, errors.New("audit maintenance database URL must use probectl_audit_maintenance with no embedded password or fragment")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return c, errors.New("audit maintenance database URL has an invalid query")
	}
	for name, values := range q {
		if len(values) != 1 || name != "sslmode" && name != "sslrootcert" {
			return c, fmt.Errorf("audit maintenance database URL rejects %s query override", name)
		}
	}
	if q.Get("sslmode") != "verify-full" || q.Get("sslrootcert") == "" {
		return c, errors.New("audit maintenance database URL requires sslmode=verify-full and sslrootcert")
	}
	c.wormDir = strings.TrimSpace(getenv("PROBECTL_AUDIT_WORM_DIR"))
	c.wormKey = strings.TrimSpace(getenv("PROBECTL_WORM_SIGNING_KEY"))
	c.wormKeyFile = strings.TrimSpace(getenv("PROBECTL_WORM_SIGNING_KEY_FILE"))
	c.irPublicKeyDir = strings.TrimSpace(getenv("PROBECTL_IR_PUBLIC_KEY_DIR"))
	if c.wormDir == "" || c.wormKey == "" && c.wormKeyFile == "" {
		return c, errors.New("audit maintenance requires durable WORM storage and its signing key")
	}
	window := strings.TrimSpace(getenv("PROBECTL_AUDIT_RETENTION"))
	if window == "" {
		window = "8760h"
	}
	c.window, err = time.ParseDuration(window)
	if err != nil || c.window <= 0 {
		return c, errors.New("audit maintenance requires positive PROBECTL_AUDIT_RETENTION")
	}
	floor := strings.TrimSpace(getenv("PROBECTL_AUDIT_RETENTION_MIN"))
	if floor == "" {
		floor = "720h"
	}
	c.floor, err = time.ParseDuration(floor)
	if err != nil || c.floor < 0 {
		return c, errors.New("audit maintenance requires non-negative PROBECTL_AUDIT_RETENTION_MIN")
	}
	c.siemIdentity = strings.TrimSpace(getenv("PROBECTL_SIEM_AUDIT_IDENTITY"))
	if c.siemIdentity == "" {
		c.siemIdentity = "clear"
	}
	if c.siemIdentity != "clear" && c.siemIdentity != "pseudonymize" {
		return c, errors.New("audit maintenance SIEM identity must be clear or pseudonymize")
	}
	masked := strings.TrimSpace(getenv("PROBECTL_SIEM_AUDIT_PRUNE_MASKED"))
	if masked != "" && masked != "true" && masked != "false" {
		return c, errors.New("audit maintenance masked-prune flag must be true or false")
	}
	c.pruneMasked = masked == "true"
	return c, nil
}

func runAuditMaintenanceCommand(cmd string, getenv func(string) string) error {
	cfg, err := loadAuditMaintenanceConfig(getenv)
	if err != nil {
		return err
	}
	parsed, err := pgxpool.ParseConfig(cfg.databaseURL)
	if err != nil {
		return fmt.Errorf("parse audit maintenance database URL: %w", err)
	}
	parsed.ConnConfig.Password = cfg.password
	parsed.MaxConns = 3
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pool, err := pgxpool.NewWithConfig(ctx, parsed)
	if err != nil {
		return fmt.Errorf("open audit maintenance database: %w", err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("ping audit maintenance database: %w", err)
	}
	if ctx, err = prepareAuditMaintenance(ctx, pool, slog.Default()); err != nil {
		return err
	}
	if cmd == "audit-retention-check" {
		return audit.RetentionWorkerHealthy(ctx, pool, cfg.window, cfg.floor, cfg.siemIdentity, cfg.pruneMasked)
	}
	return runAuditRetention(ctx, cfg, pool, slog.Default())
}

// prepareAuditMaintenance checks the login and returns the context under which
// every transaction of this process assumes the clean-up role.
func prepareAuditMaintenance(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger) (context.Context, error) {
	ctx = tenancy.WithAuditMaintenance(ctx)
	if err := auditMaintenanceLoginPosture(ctx, pool, log); err != nil {
		return ctx, err
	}
	tenancy.SetRouter(auditTenantRouter{pool: pool})
	tenancy.SetSiloRequiredTables([]string{"audit_events", "siem_delivery"})
	return ctx, nil
}

// auditTenantRouter finds the schema that holds a tenant's audit tables. The
// worker runs without the isolation router of the control plane, and a siloed
// tenant's records are not in the shared schema.
type auditTenantRouter struct {
	tenancy.PooledRouter
	pool *pgxpool.Pool
}

func (r auditTenantRouter) TargetsFor(ctx context.Context, tenantID string) (tenancy.Targets, error) {
	var schema *string
	err := tenancy.InProvider(tenancy.WithAuditMaintenance(ctx), r.pool, func(ctx context.Context, q tenancy.Querier) error {
		return q.QueryRow(ctx, `SELECT public.probectl_tenant_audit_schema($1::uuid)`, tenantID).Scan(&schema)
	})
	switch {
	case err != nil:
		return tenancy.Targets{}, fmt.Errorf("find the tenant's audit schema: %w", err)
	case schema == nil:
		return tenancy.Targets{}, fmt.Errorf("tenant %s is not registered", tenantID)
	case *schema == "public":
		return tenancy.Targets{Model: tenancy.IsolationPooled}, nil
	}
	return tenancy.Targets{Model: tenancy.IsolationSiloed, PGSchema: *schema}, nil
}

func auditMaintenanceLoginPosture(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger) error {
	if err := tenancy.AssertLoginRolePosture(ctx, pool, false); err != nil {
		return fmt.Errorf("audit maintenance login posture: %w", err)
	}
	var login string
	var app, provider, pruner, inherited bool
	err := pool.QueryRow(ctx, `SELECT session_user,
		pg_has_role(session_user, 'probectl_app', 'SET'),
		pg_has_role(session_user, 'probectl_provider', 'SET'),
		pg_has_role(session_user, 'probectl_audit_pruner', 'SET'),
		pg_has_role(session_user, 'probectl_audit_pruner', 'USAGE')`).Scan(&login, &app, &provider, &pruner, &inherited)
	if err != nil {
		return fmt.Errorf("inspect audit maintenance memberships: %w", err)
	}
	if login != "probectl_audit_maintenance" || !pruner || inherited {
		return errors.New("audit maintenance login must be able to assume probectl_audit_pruner, and must not inherit it")
	}
	if app || provider {
		log.Warn("the audit maintenance login can still assume probectl_app or probectl_provider, which it no longer needs: REVOKE probectl_app, probectl_provider FROM probectl_audit_maintenance")
	}
	if err := tenancy.AssertIsolationPosture(ctx, pool); err != nil {
		return fmt.Errorf("audit maintenance tenant isolation posture: %w", err)
	}
	return nil
}

// runAuditRetention is a separate process. Its password is never projected
// into a request-serving container, and failures stop its heartbeat.
func runAuditRetention(ctx context.Context, cfg auditMaintenanceConfig, pool *pgxpool.Pool, log *slog.Logger) error {
	objects, err := objectstore.NewFS(cfg.wormDir)
	if err != nil {
		return fmt.Errorf("audit maintenance WORM store: %w", err)
	}
	if cfg.wormKeyFile != "" && cfg.wormKey == "" {
		if _, err := os.Stat(cfg.wormKeyFile); err != nil {
			return fmt.Errorf("audit maintenance WORM key is unavailable: %w", err)
		}
	}
	priv, pub, generated, err := audit.ResolveWormSigningKey(cfg.wormKey, cfg.wormKeyFile, true)
	if err != nil {
		return err
	}
	if generated {
		return errors.New("audit maintenance refuses to generate a WORM signing key")
	}
	if err := audit.ConfigureTenantHeadAnchor(priv, pub); err != nil {
		return err
	}
	worm, err := audit.NewWormExporterPG(pool, objects, priv, pub, log)
	if err != nil {
		return err
	}
	if cfg.irPublicKeyDir != "" {
		keys, err := audit.NewLocalIRPublicKeyResolver(cfg.irPublicKeyDir)
		if err != nil {
			return fmt.Errorf("audit maintenance IR public keys: %w", err)
		}
		sidecar, err := audit.NewIRStagePG(pool, keys, priv, pub)
		if err != nil {
			return err
		}
		// The control plane repairs an unfinished coverage record. Here the proof
		// taken before each prune holds pruning back until it has.
		worm.WithIRWORMDurability(sidecar)
	}
	if err := worm.ReconcileProviderHead(ctx, pool); err != nil {
		return err
	}
	life := tenantlife.NewWithBackupRetention(pool, nil, nil, nil, nil, "", 0, log).
		WithAuditRetentionMaximum(cfg.window)
	runner := audit.NewRetentionRunnerPG(pool, audit.RetentionPolicy{Window: cfg.window}, nil, log).
		WithProviderRetentionProof(worm.RetentionProof).
		WithTenantRetentionWindow(life.ProviderAuditRetentionWindowFor).
		WithRetentionFloor(cfg.floor).
		WithTenantExportAttributable(cfg.siemIdentity != "pseudonymize" || cfg.pruneMasked)
	for {
		sum, err := runner.Tick(ctx)
		if err != nil {
			return fmt.Errorf("audit retention tick: %w", err)
		}
		if err := audit.RecordRetentionWorkerSuccess(ctx, pool, cfg.window, cfg.floor, cfg.siemIdentity, cfg.pruneMasked); err != nil {
			return fmt.Errorf("audit retention heartbeat: %w", err)
		}
		log.Info("audit retention tick healthy", "tenants_checked", sum.TenantsChecked,
			"tenant_pruned", sum.TenantPruned, "provider_pruned", sum.ProviderPruned)
		timer := time.NewTimer(time.Hour)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return nil
		case <-timer.C:
		}
	}
}

// auditKeyInit makes the signing key of the write-once audit export, once, and
// puts its public half beside the export. The retention worker may only read
// there, and starts before anybody else writes.
func auditKeyInit(ctx context.Context, keyFile, wormDir string) error {
	priv, pub, _, err := audit.ResolveWormSigningKey("", keyFile, true)
	if err != nil || wormDir == "" {
		return err
	}
	objects, err := objectstore.NewFS(wormDir)
	if err != nil {
		return fmt.Errorf("audit-key-init: %w", err)
	}
	return audit.PublishWormPublicKey(ctx, objects, priv, pub)
}
