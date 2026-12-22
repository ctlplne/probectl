// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

//go:build integration

package provider

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/ee/billing"
	"github.com/ctlplne/probectl/ee/silo"
	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/fairness"
	"github.com/ctlplne/probectl/internal/license"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/migrate"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/migrations"
)

type failingPGAudit struct{}

func (failingPGAudit) Append(context.Context, string, string, string, map[string]any) error {
	return errAuditUnavailable
}

func (failingPGAudit) AppendBreakGlass(
	context.Context,
	string,
	string,
	string,
	map[string]any,
	audit.IRAttribution,
) error {
	return errAuditUnavailable
}

func (failingPGAudit) AppendTx(
	ctx context.Context,
	q tenancy.Querier,
	actor, action, target string,
	_ map[string]any,
) error {
	// Exercise the real transaction-bound audit implementation, but force a
	// deterministic serialization failure before its insert.
	_, err := audit.ProviderAppendTx(ctx, q, actor, action, target, map[string]any{
		"unencodable": make(chan struct{}),
	})
	if err == nil {
		return errors.New("provider audit failure injection unexpectedly succeeded")
	}
	return fmt.Errorf("%w: %v", errAuditUnavailable, err)
}

func (failingPGAudit) AppendBreakGlassTx(
	context.Context,
	tenancy.Querier,
	string,
	string,
	string,
	map[string]any,
	audit.IRAttribution,
) error {
	return errAuditUnavailable
}

// The PG-backed provider store against the real test stack (Kafka-less: only
// Postgres is needed). Proves: the 0024 schema works end-to-end, the
// probectl_provider role can run the whole lifecycle, and — the storage-layer
// guardrail — that role CANNOT read telemetry tables at all.
func pgPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := testsupport.PostgresDSN()
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		testsupport.SkipOrFatal(t, "postgres unavailable: %v", err)
	}
	if err := pool.Ping(context.Background()); err != nil {
		testsupport.SkipOrFatal(t, "postgres unavailable: %v", err)
	}
	if _, err := migrate.New(migrations.FS, nil).Apply(context.Background(), pool); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return pool
}

type integrationIRWrapKeys struct {
	provider crypto.KeyProvider
}

func (k integrationIRWrapKeys) WrapProviderForTenant(
	context.Context,
	string,
) (crypto.KeyProvider, error) {
	return k.provider, nil
}

func newIntegrationProviderAudit(t *testing.T, pool *pgxpool.Pool) *providerAudit {
	t.Helper()
	_, publicPEM, err := crypto.GenerateRSAOAEPKeyPEM()
	if err != nil {
		t.Fatalf("generate integration IR wrapping key: %v", err)
	}
	provider, err := crypto.NewRSAOAEPWrapProviderPEM(publicPEM)
	if err != nil {
		t.Fatalf("build integration IR wrapping provider: %v", err)
	}
	signingPrivate, signingPublic, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatalf("generate integration IR signing key: %v", err)
	}
	stage, err := audit.NewIRStagePG(
		pool,
		integrationIRWrapKeys{provider: provider},
		signingPrivate,
		signingPublic,
	)
	if err != nil {
		t.Fatalf("build integration IR attribution sidecar: %v", err)
	}
	return &providerAudit{pool: pool, ir: stage}
}

func isolatedBootstrapPGPool(t *testing.T) (*pgxpool.Pool, string, string) {
	t.Helper()
	ctx := context.Background()
	admin := pgPool(t)
	t.Cleanup(admin.Close)

	stamp := time.Now().UTC().UnixNano()
	schema := fmt.Sprintf("provider_bootstrap_%d", stamp)
	quotedSchema := pgx.Identifier{schema}.Sanitize()
	for _, statement := range []string{
		`CREATE SCHEMA ` + quotedSchema,
		`CREATE TABLE ` + quotedSchema + `.provider_operators
			(LIKE public.provider_operators INCLUDING ALL)`,
		`CREATE TABLE ` + quotedSchema + `.provider_audit_events
			(LIKE public.provider_audit_events INCLUDING ALL)`,
		`CREATE TABLE ` + quotedSchema + `.provider_audit_stream_head
			(LIKE public.provider_audit_stream_head INCLUDING ALL)`,
		`GRANT USAGE ON SCHEMA ` + quotedSchema + ` TO probectl_provider`,
		`GRANT SELECT, INSERT, UPDATE ON ` + quotedSchema + `.provider_operators TO probectl_provider`,
		`GRANT SELECT, INSERT ON ` + quotedSchema + `.provider_audit_events TO probectl_provider`,
		`GRANT SELECT, INSERT, UPDATE ON ` + quotedSchema + `.provider_audit_stream_head TO probectl_provider`,
	} {
		if _, err := admin.Exec(ctx, statement); err != nil {
			t.Fatalf("prepare isolated provider bootstrap schema: %v", err)
		}
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(context.Background(), `DROP SCHEMA `+quotedSchema+` CASCADE`); err != nil {
			t.Errorf("drop isolated provider bootstrap schema: %v", err)
		}
	})

	cfg, err := pgxpool.ParseConfig(testsupport.PostgresDSN())
	if err != nil {
		t.Fatal(err)
	}
	applicationName := fmt.Sprintf("provider-bootstrap-%d", stamp)
	cfg.ConnConfig.RuntimeParams["search_path"] = schema + ",public"
	cfg.ConnConfig.RuntimeParams["application_name"] = applicationName
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	return pool, schema, applicationName
}

func bootstrapLockWaiters(
	t *testing.T,
	pool *pgxpool.Pool,
	schema, applicationName string,
) (int, int) {
	t.Helper()
	var relationWaiters, advisoryWaiters int
	if err := pool.QueryRow(context.Background(), `
		SELECT count(*) FILTER (
			WHERE l.locktype = 'relation'
			  AND l.relation = to_regclass($2)
		),
		count(*) FILTER (WHERE l.locktype = 'advisory')
		  FROM pg_locks l
		  JOIN pg_stat_activity a USING (pid)
		 WHERE NOT l.granted
		   AND a.application_name = $1`,
		applicationName, schema+".provider_operators",
	).Scan(&relationWaiters, &advisoryWaiters); err != nil {
		t.Fatal(err)
	}
	return relationWaiters, advisoryWaiters
}

func awaitBootstrapLockShape(
	t *testing.T,
	pool *pgxpool.Pool,
	schema, applicationName string,
	want func(relationWaiters, advisoryWaiters int) bool,
) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		relationWaiters, advisoryWaiters := bootstrapLockWaiters(t, pool, schema, applicationName)
		if want(relationWaiters, advisoryWaiters) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf(
				"timed out waiting for bootstrap lock shape: relation_waiters=%d advisory_waiters=%d",
				relationWaiters,
				advisoryWaiters,
			)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestPGBootstrapConcurrentRequestsSerializeInitialOperatorAndRetry(t *testing.T) {
	ctx := context.Background()
	pool, schema, applicationName := isolatedBootstrapPGPool(t)
	store := NewPGStore(pool)
	sink := newIntegrationProviderAudit(t, pool)
	svc, err := NewService(
		store,
		sink,
		licenseManager(t, license.TierMSP, 0, 90*24*time.Hour),
		fakeTelemetry{},
		testEnvelope(t),
		4*time.Hour,
	)
	if err != nil {
		t.Fatal(err)
	}

	// A SHARE table lock lets both vulnerable transactions observe an empty
	// roster before either INSERT can land. With the bootstrap advisory lock,
	// only the winner reaches INSERT; the loser waits at the deployment-global
	// decision lock and then observes the committed operator.
	blocker, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(ctx) }()
	if _, err := blocker.Exec(ctx, `LOCK TABLE provider_operators IN SHARE MODE`); err != nil {
		t.Fatal(err)
	}

	start := func(email string) <-chan bootstrapResult {
		out := make(chan bootstrapResult, 1)
		go func() {
			op, token, err := svc.Bootstrap(ctx, bootToken, bootToken, email, "PG Bootstrap Race")
			out <- bootstrapResult{email: email, op: op, token: token, err: err}
		}()
		return out
	}
	await := func(result <-chan bootstrapResult) bootstrapResult {
		t.Helper()
		select {
		case got := <-result:
			return got
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for PostgreSQL bootstrap result")
			return bootstrapResult{}
		}
	}

	first := start("pg-bootstrap-first@msp.example")
	awaitBootstrapLockShape(t, pool, schema, applicationName, func(relationWaiters, _ int) bool {
		return relationWaiters == 1
	})
	second := start("pg-bootstrap-second@msp.example")
	awaitBootstrapLockShape(t, pool, schema, applicationName, func(relationWaiters, advisoryWaiters int) bool {
		return relationWaiters == 1 && advisoryWaiters == 1
	})
	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	results := []bootstrapResult{await(first), await(second)}
	successes, conflicts := 0, 0
	loserEmail := ""
	for _, got := range results {
		switch {
		case got.err == nil:
			successes++
			if got.op.Email != got.email || got.token == "" {
				t.Fatalf("successful PostgreSQL bootstrap = %+v token_empty=%t", got.op, got.token == "")
			}
		case errors.Is(got.err, ErrConflict):
			conflicts++
			loserEmail = got.email
			if got.op.ID != "" || got.token != "" {
				t.Fatalf("conflicting PostgreSQL bootstrap leaked success material: op=%+v token=%q", got.op, got.token)
			}
		default:
			t.Fatalf("PostgreSQL bootstrap %q error = %v, want success or %v", got.email, got.err, ErrConflict)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("PostgreSQL bootstrap successes/conflicts = %d/%d, want 1/1", successes, conflicts)
	}
	if roster, err := store.ListOperators(ctx); err != nil {
		t.Fatal(err)
	} else if len(roster) != 1 {
		t.Fatalf("PostgreSQL operators after concurrent bootstrap = %d, want 1", len(roster))
	}

	countAudits := func() int {
		var count int
		if err := tenancy.InProvider(ctx, pool, func(ctx context.Context, q tenancy.Querier) error {
			return q.QueryRow(ctx,
				`SELECT count(*) FROM provider_audit_events WHERE action = 'provider.bootstrap'`,
			).Scan(&count)
		}); err != nil {
			t.Fatal(err)
		}
		return count
	}
	if got := countAudits(); got != 1 {
		t.Fatalf("PostgreSQL bootstrap success audits = %d, want 1", got)
	}

	// AUTHZ-24: a retry once bootstrap is CLOSED answers with the uniform
	// ErrForbidden (not the old ErrConflict), so the response cannot confirm the
	// bootstrap token after the first admin exists. The concurrent loser above
	// still observed an empty roster and so still got ErrConflict.
	op, token, err := svc.Bootstrap(ctx, bootToken, bootToken, loserEmail, "PG Bootstrap Retry")
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("PostgreSQL bootstrap retry error = %v, want %v", err, ErrForbidden)
	}
	if op.ID != "" || token != "" {
		t.Fatalf("PostgreSQL bootstrap retry leaked success material: op=%+v token=%q", op, token)
	}
	if got := countAudits(); got != 1 {
		t.Fatalf("PostgreSQL bootstrap success audits after retry = %d, want 1", got)
	}

	// The winner never enrolled and their token ran out: bootstrap opens again
	// and replaces them. A second operator who missed their token is reissued one,
	// even with an authenticator already bound; an enrolled operator is not.
	expire := func() {
		t.Helper()
		if err := tenancy.InProvider(ctx, pool, func(ctx context.Context, q tenancy.Querier) error {
			_, err := q.Exec(ctx, `UPDATE provider_operators SET enroll_expires_at = now() - interval '1 minute' WHERE password_hash=''`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	expire()
	if _, _, err := svc.Bootstrap(ctx, bootToken, bootToken, "pg-bootstrap-again@msp.example", "PG Bootstrap Again"); err != nil {
		t.Fatalf("PostgreSQL bootstrap after an expired first token: %v", err)
	}
	late, stale, err := svc.CreateOperator(ctx, "root", "pg-late@msp.example", "Late", RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := svc.EnrollStart(ctx, stale); err != nil {
		t.Fatal(err)
	}
	expire()
	_, fresh, err := svc.ReissueEnrollment(ctx, "root", late.ID)
	if err != nil {
		t.Fatalf("PostgreSQL reissue: %v", err)
	}
	if _, _, _, err := svc.EnrollStart(ctx, stale); !errors.Is(err, ErrForbidden) {
		t.Fatalf("the replaced token = %v, want %v", err, ErrForbidden)
	}
	if _, _, _, err := svc.EnrollStart(ctx, fresh); err != nil {
		t.Fatalf("the reissued token: %v", err)
	}
	if err := store.ActivateOperator(ctx, late.ID, "test-only"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.ReissueEnrollment(ctx, "root", late.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("reissue for an enrolled operator = %v, want %v", err, ErrConflict)
	}
	if _, _, err := svc.ReissueEnrollment(ctx, "root", "00000000-0000-0000-0000-000000000000"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("reissue for nobody = %v, want %v", err, ErrNotFound)
	}
	roster, err := store.ListOperators(ctx)
	if err != nil || len(roster) != 2 {
		t.Fatalf("PostgreSQL operators = %+v, %v; want the new first admin and the late operator", roster, err)
	}
}

type pgBreakGlassRaceFixture struct {
	pool      *pgxpool.Pool
	store     *PGStore
	pausing   *pauseFirstMutationStore
	service   *Service
	telemetry *countingTelemetry
	operator  Operator
	grant     Grant
	now       *time.Time
}

func newPGBreakGlassRaceFixture(t *testing.T) *pgBreakGlassRaceFixture {
	t.Helper()
	pool := pgPool(t)
	t.Cleanup(pool.Close)
	ctx := context.Background()
	store := NewPGStore(pool)
	pausing := newPauseFirstMutationStore(store)
	t.Cleanup(func() {
		select {
		case <-pausing.resume:
		default:
			close(pausing.resume)
		}
	})
	telemetry := &countingTelemetry{}
	now := time.Now().UTC()
	stamp := now.UnixNano()

	operator, err := store.CreateOperator(ctx, Operator{
		Email: fmt.Sprintf("breakglass-race-%d@msp.example", stamp),
		Name:  "Break-glass Race Operator",
		Role:  RoleOperator,
	}, crypto.Hash([]byte(fmt.Sprintf("race-enrollment-%d", stamp))))
	if err != nil {
		t.Fatal(err)
	}
	tenant, err := store.CreateTenant(
		ctx,
		fmt.Sprintf("breakglass-race-%d", stamp),
		"Break-glass Race Tenant",
		"pooled",
		"",
		0,
	)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := store.CreateGrant(ctx, Grant{
		OperatorID: operator.ID,
		TenantID:   tenant.ID,
		Reason:     "real PostgreSQL authorization-race regression",
		Scope:      "read",
		GrantedBy:  operator.Email,
		GrantedAt:  now.Add(-time.Minute),
		ExpiresAt:  now.Add(time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ConsentGrant(ctx, grant.ID, "tenant-admin@example.test", now.Add(-30*time.Second)); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(
		pausing,
		newIntegrationProviderAudit(t, pool),
		licenseManager(t, license.TierMSP, 0, 90*24*time.Hour),
		telemetry,
		testEnvelope(t),
		4*time.Hour,
	)
	if err != nil {
		t.Fatal(err)
	}
	service.withClock(func() time.Time { return now })

	return &pgBreakGlassRaceFixture{
		pool:      pool,
		store:     store,
		pausing:   pausing,
		service:   service,
		telemetry: telemetry,
		operator:  operator,
		grant:     grant,
		now:       &now,
	}
}

func (f *pgBreakGlassRaceFixture) startAccess() <-chan breakGlassRaceResult {
	out := make(chan breakGlassRaceResult, 1)
	go func() {
		data, err := f.service.BreakGlassResults(context.Background(), f.operator, f.grant.ID)
		out <- breakGlassRaceResult{data: data, err: err}
	}()
	return out
}

func (f *pgBreakGlassRaceFixture) assertDeniedWithoutUse(t *testing.T, result breakGlassRaceResult) {
	t.Helper()
	if !errors.Is(result.err, ErrNotConsented) {
		t.Fatalf("BreakGlassResults error = %v, want %v", result.err, ErrNotConsented)
	}
	if result.data != nil {
		t.Fatalf("BreakGlassResults data = %#v, want nil", result.data)
	}
	if f.telemetry.calls != 0 {
		t.Fatalf("telemetry reads = %d, want 0", f.telemetry.calls)
	}
	stored, err := f.store.GetGrant(context.Background(), f.grant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.UseCount != 0 {
		t.Fatalf("grant use_count = %d, want 0", stored.UseCount)
	}
	var accessAudits int
	if err := tenancy.InProvider(context.Background(), f.pool, func(ctx context.Context, q tenancy.Querier) error {
		return q.QueryRow(ctx,
			`SELECT count(*) FROM provider_audit_events WHERE action = $1 AND target = $2`,
			"provider.breakglass_access", f.grant.ID,
		).Scan(&accessAudits)
	}); err != nil {
		t.Fatal(err)
	}
	if accessAudits != 0 {
		t.Fatalf("break-glass access audits = %d, want 0", accessAudits)
	}
}

func TestPGBreakGlassAccessLosesRevokeRace(t *testing.T) {
	f := newPGBreakGlassRaceFixture(t)
	result := f.startAccess()
	awaitBreakGlassRaceSignal(t, f.pausing.entered)

	if _, err := f.service.Revoke(context.Background(), "incident-commander@msp.example", f.grant.ID); err != nil {
		t.Fatal(err)
	}
	close(f.pausing.resume)

	f.assertDeniedWithoutUse(t, awaitBreakGlassRaceResult(t, result))
}

func TestPGBreakGlassAccessLosesExpiryRace(t *testing.T) {
	f := newPGBreakGlassRaceFixture(t)
	result := f.startAccess()
	awaitBreakGlassRaceSignal(t, f.pausing.entered)

	*f.now = f.grant.ExpiresAt
	close(f.pausing.resume)

	f.assertDeniedWithoutUse(t, awaitBreakGlassRaceResult(t, result))
}

func TestPGSiloProvisionFailureIsNonRoutableAndResumable(t *testing.T) {
	pool := pgPool(t)
	defer pool.Close()
	ctx := context.Background()
	store := NewPGStore(pool)
	router := silo.NewRouter(pool, nil, time.Hour)
	siloOps := &fakeSilo{}
	service, err := NewService(
		store,
		newIntegrationProviderAudit(t, pool),
		licenseManager(t, license.TierMSP, 0, 90*24*time.Hour),
		fakeTelemetry{},
		testEnvelope(t),
		4*time.Hour,
	)
	if err != nil {
		t.Fatal(err)
	}
	service.WithSilo(siloOps, router.Invalidate)
	stamp := time.Now().UTC().UnixNano()

	published, err := service.Provision(
		ctx,
		"operator@msp.example",
		fmt.Sprintf("pg-published-%d", stamp),
		"Published Control",
		"siloed",
		"",
	)
	if err != nil {
		t.Fatal(err)
	}
	siloOps.mu.Lock()
	siloOps.failNext = true
	siloOps.mu.Unlock()
	pendingSlug := fmt.Sprintf("pg-pending-%d", stamp)
	if _, err := service.Provision(
		ctx,
		"operator@msp.example",
		pendingSlug,
		"Pending Control",
		"siloed",
		"",
	); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("first pending provision error = %v, want deadline exceeded", err)
	}
	pending, err := store.TenantBySlug(ctx, pendingSlug)
	if err != nil {
		t.Fatal(err)
	}
	if pending.Status != "provisioning" {
		t.Fatalf("pending status = %q, want provisioning", pending.Status)
	}

	if targets, err := router.TargetsFor(ctx, published.ID); err != nil {
		t.Fatalf("published tenant routing: %v", err)
	} else if targets.Model != tenancy.IsolationSiloed {
		t.Fatalf("published tenant targets = %+v", targets)
	}
	if _, err := router.TargetsFor(ctx, pending.ID); !errors.Is(err, silo.ErrUnknownTenant) {
		t.Fatalf("pending tenant routing error = %v, want ErrUnknownTenant", err)
	}
	fleet, err := store.FleetSummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fleetIDs := map[string]bool{}
	for _, tenant := range fleet {
		fleetIDs[tenant.TenantID] = true
	}
	if !fleetIDs[published.ID] || fleetIDs[pending.ID] {
		t.Fatalf("fleet publication published=%v pending=%v, want true/false", fleetIDs[published.ID], fleetIDs[pending.ID])
	}
	var registryRows, stagingRows int
	if err := tenancy.InProvider(ctx, pool, func(ctx context.Context, q tenancy.Querier) error {
		if err := q.QueryRow(ctx, `SELECT count(*) FROM tenants WHERE id = $1`, pending.ID).Scan(&registryRows); err != nil {
			return err
		}
		return q.QueryRow(ctx,
			`SELECT count(*) FROM tenant_provisioning WHERE id = $1`, pending.ID).Scan(&stagingRows)
	}); err != nil {
		t.Fatal(err)
	}
	if registryRows != 0 || stagingRows != 1 {
		t.Fatalf("pending publication registry=%d staging=%d, want 0/1", registryRows, stagingRows)
	}

	completed, err := service.Provision(
		ctx,
		"operator@msp.example",
		pendingSlug,
		"Pending Control",
		"siloed",
		"",
	)
	if err != nil {
		t.Fatal(err)
	}
	if completed.ID != pending.ID || completed.Status != "active" {
		t.Fatalf("completed tenant = %+v, want same id %q active", completed, pending.ID)
	}
	if targets, err := router.TargetsFor(ctx, pending.ID); err != nil {
		t.Fatalf("completed tenant routing: %v", err)
	} else if targets.Model != tenancy.IsolationSiloed {
		t.Fatalf("completed tenant targets = %+v", targets)
	}
	fleet, err = store.FleetSummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fleetIDs = map[string]bool{}
	for _, tenant := range fleet {
		fleetIDs[tenant.TenantID] = true
	}
	if !fleetIDs[published.ID] || !fleetIDs[pending.ID] {
		t.Fatalf("completed fleet publication published=%v resumed=%v, want true/true", fleetIDs[published.ID], fleetIDs[pending.ID])
	}

	registryRows, stagingRows = 0, 0
	if err := tenancy.InProvider(ctx, pool, func(ctx context.Context, q tenancy.Querier) error {
		if err := q.QueryRow(ctx, `SELECT count(*) FROM tenants WHERE id = $1`, pending.ID).Scan(&registryRows); err != nil {
			return err
		}
		return q.QueryRow(ctx,
			`SELECT count(*) FROM tenant_provisioning WHERE id = $1`, pending.ID).Scan(&stagingRows)
	}); err != nil {
		t.Fatal(err)
	}
	if registryRows != 1 || stagingRows != 0 {
		t.Fatalf("completed publication registry=%d staging=%d, want 1/0", registryRows, stagingRows)
	}
}

func TestPGSiloConcurrentCompletionHonorsTenantBand(t *testing.T) {
	pool := pgPool(t)
	defer pool.Close()
	ctx := context.Background()
	store := NewPGStore(pool)
	baseline, err := store.CountActiveTenants(ctx)
	if err != nil {
		t.Fatal(err)
	}
	barrier := newBarrierSilo()
	service, err := NewService(
		store,
		newIntegrationProviderAudit(t, pool),
		licenseManager(t, license.TierMSP, baseline+1, 90*24*time.Hour),
		fakeTelemetry{},
		testEnvelope(t),
		4*time.Hour,
	)
	if err != nil {
		t.Fatal(err)
	}
	service.WithSilo(barrier, nil)
	stamp := time.Now().UTC().UnixNano()
	slugs := []string{
		fmt.Sprintf("pg-band-a-%d", stamp),
		fmt.Sprintf("pg-band-b-%d", stamp),
	}

	type result struct {
		tenant Tenant
		err    error
	}
	results := make(chan result, 2)
	for _, slug := range slugs {
		go func(slug string) {
			tenant, err := service.Provision(ctx, "operator@msp.example", slug, slug, "siloed", "")
			results <- result{tenant: tenant, err: err}
		}(slug)
	}
	for range 2 {
		select {
		case <-barrier.entered:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for PostgreSQL band-race provisioning")
		}
	}
	close(barrier.release)

	successes, bandFailures := 0, 0
	for range 2 {
		select {
		case got := <-results:
			switch {
			case got.err == nil:
				successes++
			case errors.Is(got.err, ErrBandExhausted):
				bandFailures++
			default:
				t.Fatalf("PostgreSQL concurrent provision error = %v", got.err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for PostgreSQL band-race results")
		}
	}
	if successes != 1 || bandFailures != 1 {
		t.Fatalf("PostgreSQL concurrent results success=%d band_exhausted=%d, want 1/1", successes, bandFailures)
	}
	active, err := store.CountActiveTenants(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if active != baseline+1 {
		t.Fatalf("active tenant count = %d, want baseline+1 (%d)", active, baseline+1)
	}
	statuses := map[string]int{}
	for _, slug := range slugs {
		tenant, err := store.TenantBySlug(ctx, slug)
		if err != nil {
			t.Fatal(err)
		}
		statuses[tenant.Status]++
	}
	if statuses["active"] != 1 || statuses["provisioning"] != 1 {
		t.Fatalf("PostgreSQL publication states = %v, want active=1 provisioning=1", statuses)
	}
}

func TestPGProviderMutationAndAuditAreAtomic(t *testing.T) {
	pool := pgPool(t)
	defer pool.Close()
	ctx := context.Background()
	store := NewPGStore(pool)
	stamp := time.Now().UTC().UnixNano()

	target, err := store.CreateTenant(
		ctx,
		fmt.Sprintf("audit-target-%d", stamp),
		"Target Before",
		"pooled",
		"",
		0,
	)
	if err != nil {
		t.Fatal(err)
	}
	bystander, err := store.CreateTenant(
		ctx,
		fmt.Sprintf("audit-bystander-%d", stamp),
		"Bystander Before",
		"pooled",
		"",
		0,
	)
	if err != nil {
		t.Fatal(err)
	}

	svc, err := NewService(
		store,
		failingPGAudit{},
		licenseManager(t, license.TierMSP, 0, 90*24*time.Hour),
		fakeTelemetry{},
		testEnvelope(t),
		4*time.Hour,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Configure(ctx, "admin@msp.example", target.ID, "Target Changed"); !errors.Is(err, errAuditUnavailable) {
		t.Fatalf("Configure error = %v, want %v", err, errAuditUnavailable)
	}

	tenants, err := store.ListTenants(ctx)
	if err != nil {
		t.Fatal(err)
	}
	names := make(map[string]string, len(tenants))
	for _, tenant := range tenants {
		names[tenant.ID] = tenant.Name
	}
	if got := names[target.ID]; got != "Target Before" {
		t.Fatalf("target name after failed audit = %q, want %q", got, "Target Before")
	}
	if got := names[bystander.ID]; got != "Bystander Before" {
		t.Fatalf("bystander name after target rollback = %q, want %q", got, "Bystander Before")
	}

	var auditRows int
	if err := tenancy.InProvider(ctx, pool, func(ctx context.Context, q tenancy.Querier) error {
		return q.QueryRow(ctx,
			`SELECT count(*) FROM provider_audit_events WHERE action = $1 AND target = $2`,
			"provider.tenant_configure", target.ID,
		).Scan(&auditRows)
	}); err != nil {
		t.Fatal(err)
	}
	if auditRows != 0 {
		t.Fatalf("audit rows for rolled-back mutation = %d, want 0", auditRows)
	}

	productionService, err := NewService(
		store,
		newIntegrationProviderAudit(t, pool),
		licenseManager(t, license.TierMSP, 0, 90*24*time.Hour),
		fakeTelemetry{},
		testEnvelope(t),
		4*time.Hour,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := productionService.Configure(ctx, "admin@msp.example", target.ID, "Target After"); err != nil {
		t.Fatalf("production Configure: %v", err)
	}

	tenants, err = store.ListTenants(ctx)
	if err != nil {
		t.Fatal(err)
	}
	names = make(map[string]string, len(tenants))
	for _, tenant := range tenants {
		names[tenant.ID] = tenant.Name
	}
	if got := names[target.ID]; got != "Target After" {
		t.Fatalf("target name after successful audited mutation = %q, want %q", got, "Target After")
	}
	if got := names[bystander.ID]; got != "Bystander Before" {
		t.Fatalf("bystander name after successful target mutation = %q, want %q", got, "Bystander Before")
	}
	if err := tenancy.InProvider(ctx, pool, func(ctx context.Context, q tenancy.Querier) error {
		return q.QueryRow(ctx,
			`SELECT count(*) FROM provider_audit_events WHERE action = $1 AND target = $2`,
			"provider.tenant_configure", target.ID,
		).Scan(&auditRows)
	}); err != nil {
		t.Fatal(err)
	}
	if auditRows != 1 {
		t.Fatalf("audit rows for committed mutation = %d, want 1", auditRows)
	}
}

func TestPGFairnessAndQuotaAuditFailureRollsBackOnlyTarget(t *testing.T) {
	pool := pgPool(t)
	defer pool.Close()
	ctx := context.Background()
	providerStore := NewPGStore(pool)
	stamp := time.Now().UTC().UnixNano()
	target, err := providerStore.CreateTenant(ctx, fmt.Sprintf("audit-policy-target-%d", stamp), "Target", "pooled", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	bystander, err := providerStore.CreateTenant(ctx, fmt.Sprintf("audit-policy-bystander-%d", stamp), "Bystander", "pooled", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	fairnessStore := fairness.NewPGStore(pool)
	quotaStore := billing.NewPGStore(pool)
	for _, tenant := range []string{target.ID, bystander.ID} {
		if err := fairnessStore.Upsert(ctx, tenant, fairness.Policy{ResultsPerSec: 5}, "setup"); err != nil {
			t.Fatal(err)
		}
		five := 5
		if err := quotaStore.SetQuota(ctx, billing.Quota{TenantID: tenant, MaxAgents: &five, UpdatedBy: "setup"}); err != nil {
			t.Fatal(err)
		}
	}
	service, err := NewService(providerStore, failingPGAudit{}, licenseManager(t, license.TierMSP, 0, 90*24*time.Hour), fakeTelemetry{}, testEnvelope(t), 4*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	policy := fairness.Policy{ResultsPerSec: 7}
	if err := fairnessStore.UpsertAudited(ctx, target.ID, policy, "admin@msp.example", func(ctx context.Context, q tenancy.Querier) error {
		return service.AppendFairnessAuditTx(ctx, q, "admin@msp.example", target.ID, policy)
	}); !errors.Is(err, errAuditUnavailable) {
		t.Fatalf("fairness audit failure = %v", err)
	}
	seven := 7
	if err := quotaStore.SetQuotaAudited(ctx, billing.Quota{TenantID: target.ID, MaxAgents: &seven, UpdatedBy: "admin@msp.example"}, func(ctx context.Context, q tenancy.Querier) error {
		return service.AppendQuotaAuditTx(ctx, q, "admin@msp.example", target.ID, &seven, nil)
	}); !errors.Is(err, errAuditUnavailable) {
		t.Fatalf("quota audit failure = %v", err)
	}
	for _, tenant := range []string{target.ID, bystander.ID} {
		storedPolicy, found, err := fairnessStore.PolicyFor(ctx, tenant)
		if err != nil || !found || storedPolicy.ResultsPerSec != 5 {
			t.Fatalf("tenant %s fairness changed after audit failure: %+v found=%t err=%v", tenant, storedPolicy, found, err)
		}
		storedQuota, err := quotaStore.QuotaFor(ctx, tenant)
		if err != nil || storedQuota.MaxAgents == nil || *storedQuota.MaxAgents != 5 {
			t.Fatalf("tenant %s quota changed after audit failure: %+v err=%v", tenant, storedQuota, err)
		}
	}
	var rows int
	if err := tenancy.InProvider(ctx, pool, func(ctx context.Context, q tenancy.Querier) error {
		return q.QueryRow(ctx, `SELECT count(*) FROM provider_audit_events WHERE target = $1 AND action IN ('provider.fairness_set', 'provider.quota_set')`, target.ID).Scan(&rows)
	}); err != nil || rows != 0 {
		t.Fatalf("failed mutations left audit rows: rows=%d err=%v", rows, err)
	}

	service.audit = newIntegrationProviderAudit(t, pool)
	if err := fairnessStore.UpsertAudited(ctx, target.ID, policy, "admin@msp.example", func(ctx context.Context, q tenancy.Querier) error {
		return service.AppendFairnessAuditTx(ctx, q, "admin@msp.example", target.ID, policy)
	}); err != nil {
		t.Fatalf("audited fairness commit: %v", err)
	}
	if err := quotaStore.SetQuotaAudited(ctx, billing.Quota{TenantID: target.ID, MaxAgents: &seven, UpdatedBy: "admin@msp.example"}, func(ctx context.Context, q tenancy.Querier) error {
		return service.AppendQuotaAuditTx(ctx, q, "admin@msp.example", target.ID, &seven, nil)
	}); err != nil {
		t.Fatalf("audited quota commit: %v", err)
	}
	storedPolicy, found, err := fairnessStore.PolicyFor(ctx, target.ID)
	if err != nil || !found || storedPolicy.ResultsPerSec != 7 {
		t.Fatalf("committed fairness missing: %+v found=%t err=%v", storedPolicy, found, err)
	}
	storedQuota, err := quotaStore.QuotaFor(ctx, target.ID)
	if err != nil || storedQuota.MaxAgents == nil || *storedQuota.MaxAgents != 7 {
		t.Fatalf("committed quota missing: %+v err=%v", storedQuota, err)
	}
	if err := tenancy.InProvider(ctx, pool, func(ctx context.Context, q tenancy.Querier) error {
		return q.QueryRow(ctx, `SELECT count(*) FROM provider_audit_events WHERE target = $1 AND action IN ('provider.fairness_set', 'provider.quota_set')`, target.ID).Scan(&rows)
	}); err != nil || rows != 2 {
		t.Fatalf("committed audit rows: rows=%d err=%v", rows, err)
	}
}

func TestPGEnrollStartTOTPAndAuditAreAtomic(t *testing.T) {
	pool := pgPool(t)
	defer pool.Close()
	ctx := context.Background()
	store := NewPGStore(pool)
	stamp := time.Now().UTC().UnixNano()
	enrollToken := fmt.Sprintf("audit-atomic-enrollment-token-%d", stamp)
	op, err := store.CreateOperator(ctx, Operator{
		Email: fmt.Sprintf("enroll-audit-%d@msp.example", stamp),
		Name:  "Enroll Audit",
		Role:  RoleOperator,
	}, crypto.Hash([]byte(enrollToken)))
	if err != nil {
		t.Fatal(err)
	}

	failingService, err := NewService(
		store,
		failingPGAudit{},
		licenseManager(t, license.TierMSP, 0, 90*24*time.Hour),
		fakeTelemetry{},
		testEnvelope(t),
		4*time.Hour,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := failingService.EnrollStart(ctx, enrollToken); !errors.Is(err, errAuditUnavailable) {
		t.Fatalf("EnrollStart error = %v, want %v", err, errAuditUnavailable)
	}
	_, cred, err := store.OperatorByEmail(ctx, op.Email)
	if err != nil {
		t.Fatal(err)
	}
	if cred.TOTP.KeyID != "" || len(cred.TOTP.WrappedDEK) != 0 || len(cred.TOTP.Ciphertext) != 0 {
		t.Fatalf("TOTP credential survived failed audit: %+v", cred.TOTP)
	}

	const action = "provider.operator_totp_bound"
	var auditRows int
	if err := tenancy.InProvider(ctx, pool, func(ctx context.Context, q tenancy.Querier) error {
		return q.QueryRow(ctx,
			`SELECT count(*) FROM provider_audit_events WHERE action = $1 AND target = $2`,
			action, op.ID,
		).Scan(&auditRows)
	}); err != nil {
		t.Fatal(err)
	}
	if auditRows != 0 {
		t.Fatalf("audit rows for rolled-back TOTP mutation = %d, want 0", auditRows)
	}

	productionService, err := NewService(
		store,
		newIntegrationProviderAudit(t, pool),
		licenseManager(t, license.TierMSP, 0, 90*24*time.Hour),
		fakeTelemetry{},
		testEnvelope(t),
		4*time.Hour,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, secret, _, err := productionService.EnrollStart(ctx, enrollToken); err != nil {
		t.Fatalf("production EnrollStart: %v", err)
	} else if secret == "" {
		t.Fatal("production EnrollStart returned an empty TOTP secret")
	}
	_, cred, err = store.OperatorByEmail(ctx, op.Email)
	if err != nil {
		t.Fatal(err)
	}
	if cred.TOTP.KeyID == "" || len(cred.TOTP.WrappedDEK) == 0 || len(cred.TOTP.Ciphertext) == 0 {
		t.Fatalf("committed TOTP credential is incomplete: %+v", cred.TOTP)
	}
	if err := tenancy.InProvider(ctx, pool, func(ctx context.Context, q tenancy.Querier) error {
		return q.QueryRow(ctx,
			`SELECT count(*) FROM provider_audit_events WHERE action = $1 AND target = $2`,
			action, op.ID,
		).Scan(&auditRows)
	}); err != nil {
		t.Fatal(err)
	}
	if auditRows != 1 {
		t.Fatalf("audit rows for committed TOTP mutation = %d, want 1", auditRows)
	}
}

func TestPGEnrollmentTokenTransitionsAreOneShot(t *testing.T) {
	pool := pgPool(t)
	defer pool.Close()
	ctx := context.Background()
	store := NewPGStore(pool)
	tokenHash := crypto.Hash([]byte(fmt.Sprintf("one-shot-%d", time.Now().UnixNano())))
	op, err := store.CreateOperator(ctx, Operator{
		Email: fmt.Sprintf("one-shot-%d@msp.example", time.Now().UnixNano()),
		Name:  "One Shot", Role: RoleOperator,
	}, tokenHash)
	if err != nil {
		t.Fatal(err)
	}

	// Both callers present a token that was valid at lookup time. The row
	// mutation, not that stale lookup, decides which TOTP binding survives.
	var start sync.WaitGroup
	ready := make(chan struct{})
	bindings := make(chan error, 2)
	for i := 0; i < 2; i++ {
		start.Add(1)
		go func(i int) {
			defer start.Done()
			<-ready
			bindings <- store.BindEnrollmentTOTP(ctx, op.ID, tokenHash, crypto.Sealed{
				KeyID: fmt.Sprintf("test-%d", i), WrappedDEK: []byte{1}, Ciphertext: []byte{2},
			})
		}(i)
	}
	close(ready)
	start.Wait()
	close(bindings)
	assertOneEnrollmentWinner := func(stage string, results <-chan error) {
		t.Helper()
		var won, refused int
		for err := range results {
			switch {
			case err == nil:
				won++
			case errors.Is(err, ErrForbidden):
				refused++
			default:
				t.Fatalf("%s returned unexpected error: %v", stage, err)
			}
		}
		if won != 1 || refused != 1 {
			t.Fatalf("%s winners=%d refused=%d, want one each", stage, won, refused)
		}
	}
	assertOneEnrollmentWinner("TOTP bind", bindings)

	ready = make(chan struct{})
	completions := make(chan error, 2)
	for i := 0; i < 2; i++ {
		start.Add(1)
		go func(i int) {
			defer start.Done()
			<-ready
			completions <- store.CompleteEnrollment(ctx, op.ID, tokenHash, fmt.Sprintf("test-password-%d", i))
		}(i)
	}
	close(ready)
	start.Wait()
	close(completions)
	assertOneEnrollmentWinner("activation", completions)
	got, cred, err := store.OperatorByEmail(ctx, op.Email)
	if err != nil || !got.Enrolled || got.Status != "active" || cred.PasswordHash == "" {
		t.Fatalf("one-shot enrollment did not activate exactly one credential: operator=%+v error=%v", got, err)
	}
	if _, err := store.OperatorByEnrollHash(ctx, tokenHash); !errors.Is(err, ErrNotFound) {
		t.Fatalf("consumed enrollment token remained valid: %v", err)
	}
}

func TestPGStoreLifecycle(t *testing.T) {
	pool := pgPool(t)
	defer pool.Close()
	st := NewPGStore(pool)
	ctx := context.Background()

	// Operator round-trip incl. sealed TOTP columns.
	tok := crypto.Hash([]byte("enroll-integration"))
	op, err := st.CreateOperator(ctx, Operator{Email: "it@msp.example", Name: "IT", Role: RoleAdmin}, tok)
	if err != nil && err != ErrConflict {
		t.Fatalf("create operator: %v", err)
	}
	if err == ErrConflict { // idempotent re-runs
		o, _, e := st.OperatorByEmail(ctx, "it@msp.example")
		if e != nil {
			t.Fatal(e)
		}
		op = *o
	}
	if _, err := st.OperatorByEnrollHash(ctx, tok); err != nil && !op.Enrolled {
		t.Fatalf("enroll hash lookup: %v", err)
	}
	sealed := crypto.Sealed{KeyID: "it", WrappedDEK: []byte{1, 2}, Ciphertext: []byte{3, 4}}
	if err := st.SetOperatorTOTP(ctx, op.ID, sealed); err != nil {
		t.Fatal(err)
	}
	if err := st.ActivateOperator(ctx, op.ID, "pbkdf2$sha256$600000$x$y"); err != nil {
		t.Fatal(err)
	}
	got, cred, err := st.OperatorByEmail(ctx, "it@msp.example")
	if err != nil || !got.Enrolled || cred.TOTP.KeyID != "it" {
		t.Fatalf("operator readback: %+v %+v %v", got, cred, err)
	}

	// Tenant lifecycle.
	slug := "it-" + time.Now().UTC().Format("150405")
	tn, err := st.CreateTenant(ctx, slug, "Integration Tenant", "pooled", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetTenantStatus(ctx, tn.ID, []string{"active"}, "suspended"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetTenantStatus(ctx, tn.ID, []string{"active", "suspended"}, "offboarding"); err != nil {
		t.Fatal(err)
	}
	// Offboarding is one-way: the storage layer refuses to bring it back.
	if _, err := st.SetTenantStatus(ctx, tn.ID, []string{"suspended"}, "active"); !errors.Is(err, ErrConflict) {
		t.Fatalf("resuming an offboarding tenant = %v, want ErrConflict", err)
	}

	// Grants.
	g, err := st.CreateGrant(ctx, Grant{
		OperatorID: op.ID, TenantID: tn.ID, Reason: "integration", Scope: "read",
		GrantedBy: op.Email, GrantedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConsentGrant(ctx, g.ID, "admin@tenant", time.Now()); err != nil {
		t.Fatal(err)
	}
	used, err := st.UseGrant(ctx, g.ID, op.ID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if used.UseCount != 1 {
		t.Fatalf("used grant count = %d, want 1", used.UseCount)
	}
	back, err := st.GetGrant(ctx, g.ID)
	if err != nil || back.UseCount != 1 || back.ConsentedAt == nil {
		t.Fatalf("grant readback: %+v %v", back, err)
	}

	// An id that is not a UUID is the caller's mistake (400), not an
	// internal failure (500).
	var bad errValidation
	if _, err := st.GetGrant(ctx, "not-a-uuid"); !errors.As(err, &bad) {
		t.Fatalf("malformed grant id = %v, want a validation error", err)
	}
	if _, err := st.SetTenantStatus(ctx, "not-a-uuid", []string{"active"}, "suspended"); !errors.As(err, &bad) {
		t.Fatalf("malformed tenant id = %v, want a validation error", err)
	}

	// Fleet aggregation runs (rows depend on the shared DB's agents).
	if _, err := st.FleetSummary(ctx); err != nil {
		t.Fatalf("fleet: %v", err)
	}
}

// TestProviderRoleCannotReadTelemetry is the storage-layer guardrail test:
// the probectl_provider role has NO grant on results/tests/agent rows — a
// direct read fails no matter what the Go code does. Fleet summaries remain
// available only through the sanctioned aggregate views.
func TestProviderRoleCannotReadTelemetry(t *testing.T) {
	pool := pgPool(t)
	defer pool.Close()
	err := tenancy.InProvider(context.Background(), pool, func(ctx context.Context, q tenancy.Querier) error {
		var n int
		return q.QueryRow(ctx, `SELECT count(*) FROM results`).Scan(&n)
	})
	if err == nil {
		t.Fatal("probectl_provider must NOT be able to read the results table")
	}
	err = tenancy.InProvider(context.Background(), pool, func(ctx context.Context, q tenancy.Querier) error {
		var n int
		return q.QueryRow(ctx, `SELECT count(*) FROM tests`).Scan(&n)
	})
	if err == nil {
		t.Fatal("probectl_provider must NOT be able to read the tests table")
	}
	// Raw agent identity/hostname/labels remain tenant telemetry and are denied.
	err = tenancy.InProvider(context.Background(), pool, func(ctx context.Context, q tenancy.Querier) error {
		var n int
		return q.QueryRow(ctx, `SELECT count(*) FROM agents`).Scan(&n)
	})
	if err == nil {
		t.Fatal("probectl_provider must NOT be able to read raw agent rows")
	}
	// The deliberately aggregate-only provider capabilities still work.
	for _, view := range []string{"provider_agent_fleet_counts", "provider_agent_fleet_versions"} {
		err = tenancy.InProvider(context.Background(), pool, func(ctx context.Context, q tenancy.Querier) error {
			var n int
			return q.QueryRow(ctx, `SELECT count(*) FROM `+view).Scan(&n)
		})
		if err != nil {
			t.Fatalf("provider aggregate view %s must be readable: %v", view, err)
		}
	}
}

type integrationPermissionLoader struct{}

func (integrationPermissionLoader) ForUser(context.Context, string, string) ([]auth.PermissionGrant, error) {
	return auth.TenantPermissionGrants([]string{consentPermission}), nil
}

// TestCoreTenantAuthAuthorizationContextIsTenantScoped exercises the production
// consent adapter against real FORCE-RLS stores. Tenant A's subject and deny
// policy must be returned only for tenant A; tenant B remains authorized, and a
// tenant-A session cannot load tenant B's user by ID.
func TestCoreTenantAuthAuthorizationContextIsTenantScoped(t *testing.T) {
	pool := pgPool(t)
	defer pool.Close()
	ctx := context.Background()
	st := NewPGStore(pool)
	stamp := time.Now().UTC().UnixNano()

	tenantA, err := st.CreateTenant(ctx, fmt.Sprintf("bg-abac-a-%d", stamp), "Break-glass ABAC A", "pooled", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	tenantB, err := st.CreateTenant(ctx, fmt.Sprintf("bg-abac-b-%d", stamp), "Break-glass ABAC B", "pooled", "", 0)
	if err != nil {
		t.Fatal(err)
	}

	seed := func(t *testing.T, tenantID, department, policyName string) *store.User {
		t.Helper()
		var user *store.User
		err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), pool, func(ctx context.Context, sc tenancy.Scope) error {
			var err error
			user, err = (store.Users{}).CreateSCIM(ctx, sc, store.User{
				Email:      fmt.Sprintf("%s-%d@example.test", department, stamp),
				UserName:   fmt.Sprintf("%s-%d", department, stamp),
				Attributes: map[string]string{"department": department},
			})
			if err != nil {
				return err
			}
			_, err = (store.ABACPolicies{}).Create(ctx, sc, auth.Policy{
				Name:       policyName,
				Effect:     auth.PolicyDeny,
				Permission: consentPermission,
				Subject:    map[string]string{"department": "contractor"},
				Priority:   100,
				Enabled:    true,
			})
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return user
	}

	userA := seed(t, tenantA.ID, "contractor", "tenant-a-contractor-deny")
	userB := seed(t, tenantB.ID, "employee", "tenant-b-contractor-deny")
	adapter := coreTenantAuth{perms: integrationPermissionLoader{}, pool: pool}

	principalA, policiesA, err := adapter.AuthorizationContext(ctx, &auth.Session{
		TenantID: tenantA.ID, UserID: userA.ID, Email: userA.Email, MFASatisfied: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if principalA.TenantID != tenantA.ID || principalA.Attributes["department"] != "contractor" ||
		len(policiesA) != 1 || policiesA[0].Name != "tenant-a-contractor-deny" {
		t.Fatalf("tenant A authorization context crossed scope: principal=%+v policies=%+v", principalA, policiesA)
	}
	if auth.Authorize(principalA, consentPermission, policiesA,
		map[string]string{auth.ResourceTenantKey: tenantA.ID}) {
		t.Fatal("tenant A contractor deny policy did not override directory.write")
	}

	principalB, policiesB, err := adapter.AuthorizationContext(ctx, &auth.Session{
		TenantID: tenantB.ID, UserID: userB.ID, Email: userB.Email, MFASatisfied: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if principalB.TenantID != tenantB.ID || principalB.Attributes["department"] != "employee" ||
		len(policiesB) != 1 || policiesB[0].Name != "tenant-b-contractor-deny" {
		t.Fatalf("tenant B authorization context crossed scope: principal=%+v policies=%+v", principalB, policiesB)
	}
	if !auth.Authorize(principalB, consentPermission, policiesB,
		map[string]string{auth.ResourceTenantKey: tenantB.ID}) {
		t.Fatal("tenant A's matching subject/policy state affected tenant B")
	}

	if _, _, err := adapter.AuthorizationContext(ctx, &auth.Session{
		TenantID: tenantA.ID, UserID: userB.ID, Email: userB.Email,
	}); err == nil {
		t.Fatal("tenant A scope loaded tenant B's subject by ID")
	}
}

// TestFleetFreshnessCountsStayTenantScoped verifies heartbeat-based counts while
// the provider remains limited to aggregate views, not tenant agent rows.
func TestFleetFreshnessCountsStayTenantScoped(t *testing.T) {
	pool := pgPool(t)
	defer pool.Close()
	ctx := context.Background()
	st := NewPGStore(pool)
	stamp := time.Now().UnixNano()
	a, err := st.CreateTenant(ctx, fmt.Sprintf("fleet-fresh-a-%d", stamp), "Fleet A", "pooled", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.CreateTenant(ctx, fmt.Sprintf("fleet-fresh-b-%d", stamp), "Fleet B", "pooled", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	fresh, stale := time.Now().Add(-time.Minute), time.Now().Add(-10*time.Minute)
	for i, row := range []struct {
		tenant, status string
		seen           *time.Time
	}{
		{a.ID, "online", &fresh}, {a.ID, "online", &stale}, {a.ID, "online", nil},
		{a.ID, "offline", &fresh}, {a.ID, "registered", nil},
		{b.ID, "online", &fresh}, {b.ID, "online", &fresh}, {b.ID, "online", &stale},
	} {
		_, err := pool.Exec(ctx, `INSERT INTO agents (tenant_id,name,status,last_seen_at) VALUES ($1,$2,$3,$4)`, row.tenant, fmt.Sprintf("fleet-agent-%d", i), row.status, row.seen)
		if err != nil {
			t.Fatal(err)
		}
	}
	fleet, err := st.FleetSummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]TenantFleet{}
	for _, row := range fleet {
		found[row.TenantID] = row
	}
	for _, tc := range []struct {
		tenant               string
		total, online, stale int
	}{{a.ID, 5, 1, 1}, {b.ID, 3, 2, 1}} {
		got := found[tc.tenant]
		if got.AgentsTotal != tc.total || got.AgentsOnline != tc.online || got.AgentsStale != tc.stale {
			t.Errorf("tenant %s counts = %d/%d/%d, want %d/%d/%d", tc.tenant, got.AgentsTotal, got.AgentsOnline, got.AgentsStale, tc.total, tc.online, tc.stale)
		}
		err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tc.tenant)), pool, func(ctx context.Context, sc tenancy.Scope) error {
			var total, foreign int
			if err := sc.Q.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE tenant_id <> $1) FROM agents`, tc.tenant).Scan(&total, &foreign); err != nil {
				return err
			}
			if total != tc.total || foreign != 0 {
				t.Errorf("tenant query counts=%d foreign=%d", total, foreign)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
