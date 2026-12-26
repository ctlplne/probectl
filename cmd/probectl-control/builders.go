// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

// CODE-005: run() had grown to ~940 lines doing everything inline. This file
// holds per-subsystem builder/registration helpers split out of it, so run()
// reads as a sequence of named steps and each subsystem's wiring is testable
// and findable on its own. (Decomposition is incremental — more blocks move
// here over time; the goal is that run() never again becomes the one place
// every wiring detail hides.)

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/a2a"
	"github.com/ctlplne/probectl/internal/agenttransport"
	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/breaker"
	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/cluster"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/control"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/enroll"
	"github.com/ctlplne/probectl/internal/fairness"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/license"
	"github.com/ctlplne/probectl/internal/lifecycle"
	"github.com/ctlplne/probectl/internal/metrics"
	"github.com/ctlplne/probectl/internal/objectstore"
	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/otel/otlp"
	"github.com/ctlplne/probectl/internal/pipeline"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/secrets"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/chclient"
	"github.com/ctlplne/probectl/internal/store/ebpfstore"
	"github.com/ctlplne/probectl/internal/store/endpointstore"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/store/otelstore"
	"github.com/ctlplne/probectl/internal/store/pathstore"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/tenantcrypto"
	"github.com/ctlplne/probectl/internal/tenantlife"
	"github.com/ctlplne/probectl/internal/testsync"
	"github.com/ctlplne/probectl/internal/threat/dnstap"
	"github.com/ctlplne/probectl/internal/topology"
	"github.com/ctlplne/probectl/internal/version"

	"golang.org/x/sync/errgroup"
)

// serveStores holds the message bus + the per-plane stores the serve path wires
// up, plus a single aggregate closer so run() retires its long defer chain.
// pathCH is the concrete *pathstore.ClickHouse kept BEFORE the batching wrapper
// (TENANT-001: the ee silo router installs on it; the wrapper shares the pointer).
type serveStores struct {
	resultBus     bus.Bus
	tsdbWriter    tsdb.Writer
	promUpstream  *promapi.Upstream
	ingestWriter  tsdb.Writer
	pathStore     pathstore.Store
	pathCH        *pathstore.ClickHouse
	otelStore     otelstore.Store
	flowStore     flowstore.Store
	ebpfStore     ebpfstore.Store
	endpointStore endpointstore.Store
	objectStore   objectstore.Store
	// subsystemProbes are the external-backend reachability probes the API
	// server's deep-health checks call (PLAT-09). Built from the live clients
	// below so an outage of the bus/TSDB/ClickHouse/object store is visible on
	// /v1/diagnostics instead of silently reported healthy.
	subsystemProbes control.SubsystemProbes
}

var devAuthAvailable = control.DevModeAvailable

func buildResultPipelineConsumer(
	cfg *config.Config,
	resultBus bus.Bus,
	ingestWriter tsdb.Writer,
	log *slog.Logger,
	busNamespaces []string,
	nsTenants map[string]string,
	tenantBinding pipeline.TenantBinding,
	fairGate *fairness.Gate,
	reg *metrics.Registry,
) *pipeline.Consumer {
	return pipeline.NewConsumer(resultBus, ingestWriter, pipeline.DefaultGroup, log).
		WithNamespaces(busNamespaces).
		WithNamespaceTenants(nsTenants).
		WithTenantBinding(tenantBinding).                   // TENANT-101: endpoint lane verified
		WithStrictTenantLanes(cfg.IngestStrictTenantLanes). // WIRE-001
		WithFairness(fairGate).
		WithMetrics(reg).
		WithCardinalityCaps(cfg.IngestMaxSeriesPerAgent, cfg.IngestMaxSeriesPerTenant). // U-017
		WithWriteWorkers(cfg.IngestWriteWorkers).                                       // SCALE-005
		WithWriteQueueDepth(cfg.IngestWriteQueue)                                       // SCALE-005
}

// errDevAuthNotCompiled is the one dev-auth refusal that depends on nothing but
// the binary itself, so it has exactly one wording wherever it is raised.
func errDevAuthNotCompiled() error {
	return errors.New("PROBECTL_AUTH_MODE=dev refused: dev auth is not compiled into this binary (release build). " +
		"For local evaluation build with -tags devauth (make build-devauth); production uses the default \"session\" mode")
}

// refuseDevAuthOnReleaseBuild answers the dev-auth lock that needs NO
// configuration: a release binary simply does not contain the code, and that is
// true before any environment variable is validated.
//
// DPR-206: it used to be checked only inside validateDevAuthMode, which takes a
// loaded *config.Config — so `PROBECTL_AUTH_MODE=dev` on a release binary with
// nothing else set refused with "load config: PROBECTL_DATABASE_URL is
// required". Correct to refuse, wrong thing to say: the operator fixes the
// database URL, restarts, and only then learns that dev auth was never going to
// work in this build. The other two locks (the typed acknowledgment and the
// loopback bind) still need config and stay where they are.
func refuseDevAuthOnReleaseBuild(getenv func(string) string) error {
	if getenv("PROBECTL_AUTH_MODE") != "dev" || devAuthAvailable() {
		return nil
	}
	return errDevAuthNotCompiled()
}

// validateDevAuthMode is the RED-001/SEC-001 startup gate for the explicit
// local-evaluation auth mode. In ELI5 terms: if the operator asks for the
// "pretend every request is admin" mode, three locks must all be open:
// the binary was built with that dev-only code, the operator typed the ack,
// and the listener only binds loopback. Any missing lock fails closed.
func validateDevAuthMode(cfg *config.Config) error {
	if cfg.AuthMode != "dev" {
		return nil
	}
	if !devAuthAvailable() {
		return errDevAuthNotCompiled()
	}
	if os.Getenv("PROBECTL_DEV_AUTH_ACK") != "i-understand" {
		return fmt.Errorf("PROBECTL_AUTH_MODE=dev refused: set PROBECTL_DEV_AUTH_ACK=i-understand to acknowledge that " +
			"EVERY request will receive an all-permissions principal with no authentication (local evaluation only)")
	}
	if !loopbackOnly(cfg.HTTPAddr) {
		return fmt.Errorf("PROBECTL_AUTH_MODE=dev refused: dev auth requires a loopback bind (got %q) — "+
			"set PROBECTL_HTTP_ADDR=127.0.0.1:<port>; never expose an unauthenticated all-permissions API on a network interface", cfg.HTTPAddr)
	}
	return nil
}

// verifyServePosture runs the DB-backed startup checks that must pass before
// the API can serve traffic. Keeping these checks together makes the fail-closed
// tenant boundary visible: migrations may run, then RLS/profile posture are
// verified at the storage/query layer before any listener starts.
func verifyServePosture(ctx context.Context, cfg *config.Config, db *store.DB, log *slog.Logger) error {
	if err := waitForDatabase(ctx, db.Pool().Ping, databaseStartupWait, databaseStartupLook, log); err != nil {
		return fmt.Errorf("reach the database: %w", err)
	}
	if cfg.MigrateOnBoot {
		if err := runMigrations(ctx, cfg, db, log); err != nil {
			return err
		}
	}

	// TEN-01: the serve LOGIN role must not be a superuser / BYPASSRLS, or RLS is
	// off on every bare-pool path. Checked before the assumed-role posture so the
	// most dangerous misconfiguration (serving as a superuser login) is named
	// first; fails closed unless the operator set the dangerous sandbox override.
	if err := tenancy.AssertLoginRolePosture(ctx, db.Pool(), cfg.AllowSuperuserDB); err != nil {
		return fmt.Errorf("tenant isolation self-check failed: %w", err)
	}

	if err := tenancy.AssertIsolationPosture(ctx, db.Pool()); err != nil {
		return fmt.Errorf("tenant isolation self-check failed: %w", err)
	}
	logServePostureResult(log, cfg.AllowSuperuserDB)
	if cfg.AuditRetention > 0 {
		var canAssumePruner, canExecutePrune, canDeleteProviderAudit bool
		if err := db.Pool().QueryRow(ctx, `SELECT
			pg_has_role(session_user, 'probectl_audit_pruner', 'SET'),
			has_function_privilege(session_user,
			'public.probectl_prune_tenant_audit_prefix(uuid,bigint,timestamptz,text)', 'EXECUTE'),
			has_table_privilege(session_user, 'public.provider_audit_events', 'DELETE')`).
			Scan(&canAssumePruner, &canExecutePrune, &canDeleteProviderAudit); err != nil {
			return fmt.Errorf("audit retention serve-login posture: %w", err)
		}
		if canAssumePruner || canExecutePrune || canDeleteProviderAudit {
			return fmt.Errorf("request-serving database login can invoke audit retention prune; use the separate maintenance login")
		}
		if err := audit.RetentionWorkerHealthy(ctx, db.Pool(), cfg.AuditRetention,
			cfg.AuditRetentionMin, cfg.SIEMAuditIdentity, cfg.SIEMAuditPruneMasked); err != nil {
			return fmt.Errorf("audit retention maintenance unavailable: %w", err)
		}
	}

	chScoped := cfg.TenantScopingComplete()
	// The tenant registry is readable only as the provider role; the serve
	// login assumes it (TEN-01 grants it assume-only).
	if err := tenancy.InProvider(ctx, db.Pool(), func(ctx context.Context, q tenancy.Querier) error {
		return tenancy.AssertDeploymentProfilePosture(ctx, q, cfg.DeploymentProfile, chScoped)
	}); err != nil {
		return fmt.Errorf("deployment profile self-check failed: %w", err)
	}
	log.Info("deployment profile posture verified", "profile", cfg.DeploymentProfile, "ch_tenant_scoped", chScoped)
	return nil
}

// logServePostureResult must not claim a non-bypass serve login when the
// explicit sandbox override skipped that check (docs/guardrails.md G7-1).
func logServePostureResult(log *slog.Logger, allowSuperuserDB bool) {
	if allowSuperuserDB {
		log.Warn("tenant isolation app-role posture verified; dangerous serve-login override enabled (bare-pool paths may bypass RLS)")
	} else {
		log.Info("tenant isolation posture verified (RLS forced, serve login + app role non-bypass)")
	}
}

// buildServeStores constructs the bus + every datastore the serve path needs,
// applies per-plane DB-level tenant reader scoping, and returns the bundle plus
// a single closer that tears every store down in reverse construction order.
// On ANY construction error it closes whatever it already opened (no leak on an
// early return — the CODE-001 closer-on-error guarantee) and returns the error.
// Extracted verbatim from run()'s store-construction phase (CODE-001).
// warnVolatileStores (PLAT-01/RTO-04) logs a loud boot WARN for every
// memory-backed telemetry plane. Production-like profiles already refuse this
// at config load; the default "single" profile may run volatile but never
// SILENTLY (the same list drives /readyz, /v1/diagnostics and preflight). An
// explicit PROBECTL_ALLOW_VOLATILE acknowledgment is still warned — it only
// records that the data-loss behavior was understood.
func warnVolatileStores(cfg *config.Config, log *slog.Logger) {
	volatile := cfg.VolatileStores()
	if len(volatile) == 0 {
		return
	}
	msg := "VOLATILE TELEMETRY STORES: " + strings.Join(volatile, ", ") +
		" — every synthetic result, metric, path, flow, OTLP trace/log, eBPF edge and endpoint event lives ONLY in memory and is ERASED on any restart, upgrade, OOM or node drain. " +
		"Configure durable modes (NATS/Kafka bus; Prometheus/VictoriaMetrics TSDB; ClickHouse stores) for any deployment whose history must survive — see docs/install.md."
	if cfg.VolatileAcknowledged() {
		log.Warn(msg + " (acknowledged via PROBECTL_ALLOW_VOLATILE)")
	} else {
		log.Warn(msg + " Acknowledge a deliberate dev/test choice with PROBECTL_ALLOW_VOLATILE=" + config.VolatileAckPhrase + ".")
	}
}

func buildServeStores(cfg *config.Config, log *slog.Logger) (*serveStores, func(), error) {
	s := &serveStores{}
	// Reverse-order teardown, accumulated as each store opens.
	var closers []func()
	closeAll := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
	}
	fail := func(err error) (*serveStores, func(), error) {
		closeAll()
		return nil, nil, err
	}
	warnVolatileStores(cfg, log)
	tsdbAuth, err := datastoreBasicAuthFactory(cfg.TSDBMode == "prometheus", cfg.TSDBBasicAuthFile)
	if err != nil {
		return fail(fmt.Errorf("tsdb credentials: %w", err))
	}
	clickHouseAuth, err := datastoreBasicAuthFactory(clickHouseStoreEnabled(cfg), cfg.ClickHouseBasicAuthFile)
	if err == nil {
		err = attachDataPlaneCredentials(clickHouseAuth, cfg.DataPlanes, cfg.DataPlaneBasicAuthFiles)
	}
	if err != nil {
		return fail(fmt.Errorf("clickhouse credentials: %w", err))
	}
	readerAuth, err := clickHouseReaderFactory(cfg, clickHouseAuth)
	if err != nil {
		return fail(fmt.Errorf("clickhouse reader credentials: %w", err))
	}

	resultBus, err := openResultBus(context.Background(), cfg, log)
	if err != nil {
		return fail(err)
	}
	s.resultBus = resultBus
	closers = append(closers, func() { _ = resultBus.Close() })

	tsdbWriter, promUpstream, err := openTSDB(cfg, tsdbAuth)
	if err != nil {
		return fail(err)
	}
	s.tsdbWriter, s.promUpstream = tsdbWriter, promUpstream
	closers = append(closers, func() { _ = tsdbWriter.Close() })

	// SCALE-001: the INGEST write path coalesces concurrent remote-writes into
	// one POST (per window/size), preserving per-message DLQ attribution.
	// Batching is ON by default in prometheus mode (see config). Only the write
	// path is wrapped — read/query paths keep the concrete writer so their type
	// assertions (alerting, snapshot, breaker gauges) hold.
	ingestWriter, ingestWriterClose := buildIngestWriter(cfg, tsdbWriter)
	if ingestWriterClose != nil {
		closers = append(closers, func() { _ = ingestWriterClose() })
		log.Info("remote-write batching enabled (ingest path)", "max_series", cfg.RemoteWriteBatchSeries, "max_wait", cfg.RemoteWriteBatchWait.String())
	}
	s.ingestWriter = ingestWriter

	pathClient, err := datastoreBasicAuthClient(cfg.PathStoreMode == "clickhouse", cfg.PathStoreURL, clickHouseAuth)
	if err != nil {
		return fail(fmt.Errorf("path store credentials: %w", err))
	}
	pathStore, err := pathstore.NewRetainedWithClient(cfg.PathStoreMode, cfg.PathStoreURL, cfg.PathRetentionDays, pathClient)
	if err != nil {
		return fail(fmt.Errorf("path store: %w", err))
	}
	// TENANT-001: keep the concrete *pathstore.ClickHouse (before the batching
	// wrapper) so the ee silo router can be installed on it — the wrapper shares
	// the same pointer, so routing applies to all path writes/reads.
	s.pathCH, _ = pathStore.(*pathstore.ClickHouse)
	pathCH := s.pathCH
	// TENANT-004: DB-level reader scoping on the path plane (applied before the
	// batching wrapper). Defaults ON under multi-tenant/regulated.
	if err := installCHReaderPolicy(chReaderSpec{scopingOn: cfg.PathCHTenantScoping, readerUser: cfg.PathCHReaderUser,
		storeURL: cfg.PathStoreURL, plane: "pathstore", readerAuth: readerAuth}, log,
		func(reader *http.Client) (chReaderLane, bool) {
			if pathCH == nil {
				return nil, false
			}
			return pathCH.WithTenantScoping(true).WithReader(reader), true
		}); err != nil {
		_ = pathStore.Close()
		return fail(err)
	}
	if cfg.PathStoreMode == "clickhouse" {
		// SCALE-009: cross-path batching window — N discoveries inside the
		// window cost one insert per table instead of a pair each.
		pathStore = pathstore.NewBatchingSaver(pathStore, log, 0, 0)
	}
	s.pathStore = pathStore
	closers = append(closers, func() { _ = pathStore.Close() })

	// OTLP traces + logs store (ARCH-001): memory in lightweight mode,
	// ClickHouse in production (tenant_id-led partition + retention TTL).
	otelClient, err := datastoreBasicAuthClient(cfg.OTelStoreMode == "clickhouse", cfg.OTelStoreURL, clickHouseAuth)
	if err != nil {
		return fail(fmt.Errorf("otelstore credentials: %w", err))
	}
	otelStore, err := otelstore.NewWithClient(cfg.OTelStoreMode, cfg.OTelStoreURL, cfg.OTelRetentionDays, otelClient)
	if err != nil {
		return fail(fmt.Errorf("otelstore: %w", err))
	}
	s.otelStore = otelStore
	closers = append(closers, func() { _ = otelStore.Close() })
	// TENANT-003/004: DB-level reader scoping on the PII-heaviest plane. Under
	// the multi-tenant/regulated profile this defaults ON (defense-in-depth
	// above app WHERE scoping). EnsureReaderRowPolicy installs the
	// setting-scoped policy on the reader user so the query path cannot cross
	// tenants even if the WHERE is bypassed.
	if err := installCHReaderPolicy(chReaderSpec{scopingOn: cfg.OTelCHTenantScoping, readerUser: cfg.OTelCHReaderUser,
		storeURL: cfg.OTelStoreURL, plane: "otelstore", readerAuth: readerAuth}, log,
		func(reader *http.Client) (chReaderLane, bool) {
			ch, ok := otelStore.(*otelstore.ClickHouse)
			if !ok {
				return nil, false
			}
			return ch.WithTenantScoping(true).WithReader(reader), true
		}); err != nil {
		return fail(err)
	}

	flowClient, err := datastoreBasicAuthClient(cfg.FlowStoreMode == "clickhouse", cfg.FlowStoreURL, clickHouseAuth)
	if err != nil {
		return fail(fmt.Errorf("flow store credentials: %w", err))
	}
	flowStore, err := flowstore.NewWithClient(cfg.FlowStoreMode, cfg.FlowStoreURL, cfg.FlowRetentionDays, flowClient)
	if err != nil {
		return fail(fmt.Errorf("flow store: %w", err))
	}
	s.flowStore = flowStore
	closers = append(closers, func() { _ = flowStore.Close() })
	if memory, ok := flowStore.(*flowstore.Memory); ok && (cfg.DeviceCounterTenantMemoryBytes != 0 || cfg.DeviceCounterTotalMemoryBytes != 0) {
		if err := memory.WithCounterMemoryBudget(int64(cfg.DeviceCounterTenantMemoryBytes), int64(cfg.DeviceCounterTotalMemoryBytes)); err != nil {
			return fail(fmt.Errorf("counter memory admission: %w", err))
		}
	}
	// SCALE-016: flow is the platform's highest-volume table. Keep-forever is a
	// legitimate choice (compliance) but must be a LOUD, explicit one — never
	// the silent default that grows the store unbounded.
	if cfg.FlowRetentionDays == 0 {
		log.Warn("FLOW RETENTION DISABLED: PROBECTL_FLOW_RETENTION_DAYS=0 — flows are kept FOREVER and the flow table will grow without bound. Set a finite value (default 90) unless you have an explicit retention requirement.")
	}
	if err := scopeConfiguredFlowReads(cfg, log, readerAuth, flowStore); err != nil {
		return fail(err)
	}

	// ARCH-008: durable eBPF flow/L7 aggregate store — the differentiator plane
	// gets history + restart survival instead of an in-RAM-only service map.
	ebpfClient, err := datastoreBasicAuthClient(cfg.EBPFStoreMode == "clickhouse", cfg.EBPFStoreURL, clickHouseAuth)
	if err != nil {
		return fail(fmt.Errorf("ebpf store credentials: %w", err))
	}
	ebpfStore, err := ebpfstore.NewWithClient(cfg.EBPFStoreMode, cfg.EBPFStoreURL, cfg.EBPFRetentionDays, ebpfClient)
	if err != nil {
		return fail(fmt.Errorf("ebpf store: %w", err))
	}
	s.ebpfStore = ebpfStore
	closers = append(closers, func() { _ = ebpfStore.Close() })
	// TENANT-004: DB-level reader scoping on the eBPF L7 edge plane. Defaults ON
	// under multi-tenant/regulated.
	if err := installCHReaderPolicy(chReaderSpec{scopingOn: cfg.EBPFCHTenantScoping, readerUser: cfg.EBPFCHReaderUser,
		storeURL: cfg.EBPFStoreURL, plane: "ebpfstore", readerAuth: readerAuth}, log,
		func(reader *http.Client) (chReaderLane, bool) {
			ch, ok := ebpfStore.(*ebpfstore.ClickHouse)
			if !ok {
				return nil, false
			}
			return ch.WithTenantScoping(true).WithReader(reader), true
		}); err != nil {
		return fail(err)
	}

	// W3: endpoint metrics already use the TSDB; event-shaped DEM attributes
	// need their own durable ClickHouse history so /v1/endpoints survives a
	// control-plane restart.
	endpointClient, err := datastoreBasicAuthClient(cfg.EndpointStoreMode == "clickhouse", cfg.EndpointStoreURL, clickHouseAuth)
	if err != nil {
		return fail(fmt.Errorf("endpointstore credentials: %w", err))
	}
	endpointStore, err := endpointstore.NewWithClient(cfg.EndpointStoreMode, cfg.EndpointStoreURL, cfg.EndpointRetentionDays, endpointClient)
	if err != nil {
		return fail(fmt.Errorf("endpointstore: %w", err))
	}
	s.endpointStore = endpointStore
	closers = append(closers, func() { _ = endpointStore.Close() })
	if err := installCHReaderPolicy(chReaderSpec{scopingOn: cfg.EndpointCHTenantScoping, readerUser: cfg.EndpointCHReaderUser,
		storeURL: cfg.EndpointStoreURL, plane: "endpointstore", readerAuth: readerAuth}, log,
		func(reader *http.Client) (chReaderLane, bool) {
			ch, ok := endpointStore.(*endpointstore.ClickHouse)
			if !ok {
				return nil, false
			}
			return ch.WithTenantScoping(true).WithReader(reader), true
		}); err != nil {
		return fail(err)
	}

	objectStore, err := openObjectStore(cfg, log)
	if err != nil {
		return fail(err)
	}
	s.objectStore = objectStore

	// PLAT-09: wire the deep-health reachability probes from the live clients, so
	// /v1/diagnostics surfaces a bus/TSDB/ClickHouse/object-store outage instead
	// of silently reporting them healthy. Memory-mode volatility needs no probe
	// (the checks read it from config); only external backends are probed here.
	s.subsystemProbes = control.SubsystemProbes{
		Bus:         busReachabilityProbe(resultBus),
		TSDB:        tsdbReachabilityProbe(s.promUpstream),
		EventStore:  clickHouseReachabilityProbe(cfg, flowClient, otelClient, ebpfClient, endpointClient, pathClient),
		ObjectStore: objectStoreReachabilityProbe(cfg, s.objectStore),
	}

	return s, closeAll, nil
}

// openObjectStore builds the per-tenant object store from config: S3 when
// configured, a filesystem directory as the fallback, or nil (no object store)
// when neither is set. Extracted from buildServeStores to keep that builder
// under the production complexity budget (internal/cipolicy). A construction
// failure is returned wrapped; the caller unwinds its other stores.
func openObjectStore(cfg *config.Config, log *slog.Logger) (objectstore.Store, error) {
	switch {
	case cfg.ObjectStoreMode == "s3":
		store, err := objectstore.NewS3(objectstore.S3Config{
			Endpoint: cfg.ObjectStoreS3Endpoint, Bucket: cfg.ObjectStoreS3Bucket,
			Region: cfg.ObjectStoreS3Region, AccessKey: cfg.ObjectStoreS3AccessKey,
			SecretKey: cfg.ObjectStoreS3SecretKey, SessionToken: cfg.ObjectStoreS3SessionToken,
			Prefix: cfg.ObjectStoreS3Prefix,
		})
		if err != nil {
			return nil, fmt.Errorf("object store: %w", err)
		}
		log.Info("tenant object store enabled", "mode", "s3", "bucket", cfg.ObjectStoreS3Bucket)
		return objectstore.Routed(store), nil
	case cfg.ObjectStoreDir != "":
		store, err := objectstore.NewFS(cfg.ObjectStoreDir)
		if err != nil {
			return nil, fmt.Errorf("object store: %w", err)
		}
		log.Info("tenant object store enabled", "mode", "filesystem", "dir", cfg.ObjectStoreDir)
		return objectstore.Routed(store), nil
	}
	return nil, nil
}

// objectStoreHealthKey is the key the object-store reachability probe stats. A
// missing object is "reachable" (not an error); only a transport/credential
// failure surfaces as unreachable.
const objectStoreHealthKey = "probectl-health-probe"

// openResultBus opens the result pipeline's bus: the control plane consumes
// it and writes to the TSDB, and the agent transport publishes to it. Each
// pinned tenant's lanes go to its residency plane's brokers once the silo
// attach installs the namespace router (FX-48, F34), and the shared lanes
// exist before the first agent batch is flushed (DPR-047).
func openResultBus(ctx context.Context, cfg *config.Config, log *slog.Logger) (bus.Bus, error) {
	memOpts := []bus.MemoryOption{bus.WithBuffer(cfg.BusMemoryBuffer)}
	if cfg.BusMemoryOverflow == "drop" {
		memOpts = append(memOpts, bus.WithOverflowDrop())
	}
	resultBus, err := bus.New(cfg.BusMode, cfg.BusBrokers, cfg.BusSecurity(), memOpts...)
	if err != nil {
		return nil, fmt.Errorf("result bus: %w", err)
	}
	switch b := resultBus.(type) {
	case *bus.Kafka:
		// SCALE-001: key-sharded parallel consume per subscription.
		b.WithSubscribeWorkers(cfg.BusWorkers)
	case *bus.NATS:
		b.WithSubscribeWorkers(cfg.BusWorkers)
	}
	if cfg.DataPlaneBusBrokers != "" {
		resultBus = bus.Routed(resultBus)
	}
	if err := ensureBusTopics(ctx, resultBus, cfg, log, busSharedTopics()); err != nil {
		_ = resultBus.Close()
		return nil, err
	}
	installLaneTopicEnsurer(resultBus, cfg, log)
	return resultBus, nil
}

// busReachabilityProbe returns a probe for an external (NATS/Kafka) result bus,
// or nil for the in-memory bus (memory-mode volatility is reported from config).
func busReachabilityProbe(b bus.Bus) func(context.Context) error {
	switch t := b.(type) {
	case *bus.Kafka:
		return t.Healthy
	case *bus.NATS:
		return t.Healthy
	case interface{ Healthy(context.Context) error }:
		return t.Healthy // a routed bus probes every plane's brokers too
	default:
		return nil
	}
}

// openTSDB opens the metrics store: its writer and, in prometheus mode, the
// PromQL upstream that answers reads. With per-plane TSDBs configured the
// writer routes each tenant's series to its residency plane's TSDB once the
// silo attach installs the router, and the upstream routes reads the same
// way (FX-48, F34).
func openTSDB(cfg *config.Config, tsdbAuth *crypto.BasicAuthClientFactory) (tsdb.Writer, *promapi.Upstream, error) {
	tsdbClient, err := datastoreBasicAuthClient(cfg.TSDBMode == "prometheus", cfg.TSDBURL, tsdbAuth)
	if err != nil {
		return nil, nil, fmt.Errorf("tsdb credentials: %w", err)
	}
	writer, err := tsdb.NewWithLimitsAndClient(cfg.TSDBMode, cfg.TSDBURL, cfg.TSDBMemoryRetention, int64(cfg.TSDBMemoryMaxBytes), tsdbClient) // U-018 bounds
	if err != nil {
		return nil, nil, fmt.Errorf("tsdb: %w", err)
	}
	var upstream *promapi.Upstream
	if cfg.TSDBMode == "prometheus" {
		upstream = promapi.NewUpstreamWithClient(cfg.TSDBURL, tsdbClient)
	}
	if cfg.DataPlaneTSDBURLs != "" {
		writer = tsdb.Routed(writer)
	}
	return writer, upstream, nil
}

// tsdbReachabilityProbe returns a probe for the upstream TSDB in prometheus
// mode, or nil when the metrics store is in memory mode (no upstream). It also
// probes each residency plane's TSDB and names one that does not answer.
func tsdbReachabilityProbe(up *promapi.Upstream) func(context.Context) error {
	if up == nil {
		return nil
	}
	return up.PingAll
}

// clickHouseReachabilityProbe returns a probe for the ClickHouse event store,
// pinging the first ClickHouse-backed plane's origin through the same hardened,
// origin-bound client the stores use. nil when no plane is ClickHouse-backed.
func clickHouseReachabilityProbe(cfg *config.Config, flowClient, otelClient, ebpfClient, endpointClient, pathClient *http.Client) func(context.Context) error {
	for _, lane := range []struct {
		mode, url string
		client    *http.Client
	}{
		{cfg.FlowStoreMode, cfg.FlowStoreURL, flowClient},
		{cfg.OTelStoreMode, cfg.OTelStoreURL, otelClient},
		{cfg.EBPFStoreMode, cfg.EBPFStoreURL, ebpfClient},
		{cfg.EndpointStoreMode, cfg.EndpointStoreURL, endpointClient},
		{cfg.PathStoreMode, cfg.PathStoreURL, pathClient},
	} {
		if lane.mode != "clickhouse" || strings.TrimSpace(lane.url) == "" {
			continue
		}
		conn := chclient.NewWithClient(lane.client)
		chURL := lane.url
		return func(ctx context.Context) error { return conn.Ping(ctx, chURL) }
	}
	return nil
}

// objectStoreReachabilityProbe returns a probe for an external (S3/MinIO) object
// store, or nil for a filesystem/unconfigured store (local, always reachable).
func objectStoreReachabilityProbe(cfg *config.Config, objStore objectstore.Store) func(context.Context) error {
	if cfg.ObjectStoreMode != "s3" || objStore == nil {
		return nil
	}
	return func(ctx context.Context) error {
		_, _, err := objStore.Stat(ctx, objectStoreHealthKey)
		return err
	}
}

// datastoreBasicAuthFactory loads one owner-only credential file exactly once
// per process startup. Multiple ClickHouse planes derive clients from this
// immutable snapshot, so an atomic rotation cannot mix generations.
func datastoreBasicAuthFactory(enabled bool, credentialFile string) (*crypto.BasicAuthClientFactory, error) {
	if !enabled || strings.TrimSpace(credentialFile) == "" {
		return nil, nil
	}
	return crypto.LoadBasicAuthClientFactory(credentialFile)
}

// attachDataPlaneCredentials (DPR-044) pins each residency data plane's
// credential file to that plane's ClickHouse origin on the shared factory, so
// the clients every ClickHouse-backed store derives from it reach a routed
// silo origin with the plane's own credential and never with the pooled one.
// Config validation already required a file per non-loopback plane; a plane
// without one here is a loopback development target that stays
// unauthenticated on purpose.
func attachDataPlaneCredentials(factory *crypto.BasicAuthClientFactory, dataPlanes string, files map[string]string) error {
	if factory == nil || strings.TrimSpace(dataPlanes) == "" {
		return nil
	}
	for _, item := range strings.Split(dataPlanes, ";") {
		name, endpoint, ok := strings.Cut(strings.TrimSpace(item), "=")
		name, endpoint = strings.TrimSpace(name), strings.TrimSpace(endpoint)
		if !ok || name == "" || endpoint == "" {
			continue
		}
		file, ok := files[name]
		if !ok {
			continue
		}
		if err := factory.WithOriginCredentialFile(endpoint, file); err != nil {
			return fmt.Errorf("data plane %q credential: %w", name, err)
		}
	}
	return nil
}

// datastoreBasicAuthClient derives a path/origin-bound client from the shared
// immutable credential snapshot. A nil factory preserves each store's hardened
// unauthenticated default.
func datastoreBasicAuthClient(enabled bool, endpoint string, factory *crypto.BasicAuthClientFactory) (*http.Client, error) {
	if !enabled || factory == nil {
		return nil, nil
	}
	if strings.TrimSpace(endpoint) == "" {
		return nil, fmt.Errorf("credential file configured without a datastore endpoint")
	}
	return factory.HTTPClient(30*time.Second, endpoint)
}

func clickHouseStoreEnabled(cfg *config.Config) bool {
	return cfg.PathStoreMode == "clickhouse" || cfg.FlowStoreMode == "clickhouse" ||
		cfg.OTelStoreMode == "clickhouse" || cfg.EBPFStoreMode == "clickhouse" || cfg.EndpointStoreMode == "clickhouse"
}

// chReaderLane is the reader-scoping surface of a ClickHouse-backed store.
type chReaderLane interface {
	EnsureReaderRowPolicy(ctx context.Context, readerUser string) error
	VerifyReaderIsolation(ctx context.Context, readerUser string) error
}

// chReaderSpec is one telemetry plane's reader-scoping configuration.
type chReaderSpec struct {
	scopingOn                   bool
	readerUser, storeURL, plane string
	// readerAuth is the reader login's credential snapshot
	// (PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE, DPR-285).
	readerAuth *crypto.BasicAuthClientFactory
}

// installCHReaderPolicy applies DB-level tenant reader scoping to a
// ClickHouse-backed store when the plane's scoping flag is on (DPR-285):
//
//  1. it attaches the reader lane, an origin-pinned client authenticated as
//     the reader login, so every tenant-scoped pooled read runs as that
//     login with the per-request tenant setting, never as the control login;
//  2. it installs the setting-scoped row policy on that reader user;
//  3. it proves, against the live server, that the reader credential is
//     that user, cannot write, and sees no rows outside the tenant it is
//     scoped to (VerifyReaderIsolation) — and refuses to start otherwise.
//
// A store that is not ClickHouse-backed (memory mode) is a no-op. enable
// receives the reader client (nil when no reader credential is configured,
// which the verification then refuses) and returns the store's lane.
func installCHReaderPolicy(spec chReaderSpec, log *slog.Logger, enable func(readerClient *http.Client) (chReaderLane, bool)) error {
	if !spec.scopingOn {
		return nil
	}
	readerClient, clientErr := clickHouseReaderClient(spec.readerAuth, spec.storeURL)
	lane, ok := enable(readerClient)
	if !ok {
		return nil // not ClickHouse-backed (e.g. memory mode) — nothing to scope
	}
	if clientErr != nil {
		return fmt.Errorf("%s reader credential: %w", spec.plane, clientErr)
	}
	readerUser := strings.TrimSpace(spec.readerUser)
	if readerUser == "" {
		return fmt.Errorf("%s reader policy: tenant scoping is on but reader user is unset (refusing to start)", spec.plane)
	}
	if spec.readerAuth != nil && spec.readerAuth.Username() != readerUser {
		return fmt.Errorf("%s reader policy: PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE authenticates as %q but the row policy binds %q; they must name the same ClickHouse user (refusing to start)",
			spec.plane, spec.readerAuth.Username(), readerUser)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := lane.EnsureReaderRowPolicy(ctx, readerUser); err != nil {
		return fmt.Errorf("%s reader policy: %w", spec.plane, err)
	}
	if err := lane.VerifyReaderIsolation(ctx, readerUser); err != nil {
		return fmt.Errorf("%s reader isolation (refusing to start): %w", spec.plane, err)
	}
	log.Info(spec.plane+": ClickHouse tenant reads run as the policy-bound reader login", "reader_user", readerUser)
	return nil
}

// clickHouseReaderFactory (DPR-285) loads the reader login's credential once
// per process start. The reader must be a separate login from the control
// credential: the row policy binds only the reader, so tenant reads sent as
// the control login would not be filtered at all.
func clickHouseReaderFactory(cfg *config.Config, control *crypto.BasicAuthClientFactory) (*crypto.BasicAuthClientFactory, error) {
	if !clickHouseStoreEnabled(cfg) || strings.TrimSpace(cfg.ClickHouseReaderBasicAuthFile) == "" {
		return nil, nil
	}
	reader, err := crypto.LoadBasicAuthClientFactory(cfg.ClickHouseReaderBasicAuthFile)
	if err != nil {
		return nil, err
	}
	if control != nil && control.Username() == reader.Username() {
		return nil, fmt.Errorf("PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE authenticates as the control login %q; the reader must be a separate least-privilege login", reader.Username())
	}
	if err := attachDataPlaneReaderCredentials(reader, control, cfg.DataPlanes, cfg.DataPlaneReaderBasicAuthFiles); err != nil {
		return nil, err
	}
	return reader, nil
}

// attachDataPlaneReaderCredentials (DPR-323) pins the reader login's
// credential for each residency plane to that plane's origin, so a siloed or
// hybrid tenant's reads there run as the reader too. The reader row policy on
// every per-tenant table binds ONE login name, so each plane's reader must
// authenticate as that same name, and never as the plane's control login.
func attachDataPlaneReaderCredentials(reader, control *crypto.BasicAuthClientFactory, dataPlanes string, files map[string]string) error {
	if err := attachDataPlaneCredentials(reader, dataPlanes, files); err != nil {
		return fmt.Errorf("reader %w", err)
	}
	for _, item := range strings.Split(dataPlanes, ";") {
		name, endpoint, ok := strings.Cut(strings.TrimSpace(item), "=")
		if !ok {
			continue
		}
		name, endpoint = strings.TrimSpace(name), strings.TrimSpace(endpoint)
		user, pinned := reader.OriginUsername(endpoint, "")
		if !pinned {
			continue // the pooled origin: the reader's own credential applies
		}
		if user != reader.Username() {
			return fmt.Errorf("data plane %q reader credential authenticates as %q but the reader row policy binds %q; every plane's reader must be the same login", name, user, reader.Username())
		}
		if controlUser, ok := control.OriginUsername(endpoint, ""); ok && controlUser == user {
			return fmt.Errorf("data plane %q reader credential is that plane's control login %q; the reader must be a separate least-privilege login", name, user)
		}
	}
	return nil
}

// clickHouseReaderClient derives the reader lane's client for one store URL.
// URL userinfo is dropped first: the reader credential comes from its own file,
// never from a control-login URL. A nil factory yields no client, so a scoped
// store's reads fail closed instead of running unauthenticated.
func clickHouseReaderClient(factory *crypto.BasicAuthClientFactory, storeURL string) (*http.Client, error) {
	if factory == nil {
		return nil, nil
	}
	if strings.TrimSpace(storeURL) == "" {
		return nil, fmt.Errorf("reader credential configured without a datastore endpoint")
	}
	return factory.HTTPClient(30*time.Second, chclient.StripUserinfo(storeURL))
}

// dispatchEarlyCommand handles the subcommands that need NO database or config
// (version/gen-cert/ready/stage-binary/support-bundle/preflight/backup-*/bgp-analyzer)
// plus the unknown-command error. It returns handled=false for `serve` and the
// DB-backed subcommands so run() falls through to the configured path.
// Extracted verbatim from run()'s leading switch (CODE-001) — behavior is
// identical, including the exact usage string.
func dispatchEarlyCommand(cmd string) (handled bool, err error) {
	switch cmd {
	case "version", "-version", "--version":
		fmt.Println("probectl-control", version.Get())
		// DPR-001: a keyless build cannot verify any license file; make that
		// visible before an operator reaches for PROBECTL_LICENSE_FILE.
		fmt.Printf("license trust anchors: %d\n", license.TrustAnchorCount())
		return true, nil
	case "gen-cert":
		// Self-signed TLS cert for the HTTPS-by-default quickstart; no DB needed.
		return true, genCert(os.Args[2:])
	case "ready":
		// The container's health check: the image has no shell and no curl.
		return true, runReady(os.Getenv)
	case "stage-binary":
		// Shell-free distroless init-container helper for backup/restore Jobs.
		return true, stageBinary(os.Args[2:])
	case "stage-credentials":
		// DPR-030: shell-free init-container helper that turns a projected
		// Secret volume into private 0600 regular credential files.
		return true, stageCredentials(os.Args[2:])
	case "ir-key-install":
		// DPR-036: install a tenant's IR public key into the break-glass
		// keyring from stdin (works through kubectl exec -i on distroless).
		return true, irKeyInstall(os.Args[2:], os.Stdin, os.Getenv, os.Stdout)
	case "support-bundle":
		// S-EE4: offline, secret-stripped diagnostics bundle.
		return true, supportBundle(os.Args[2:])
	case "preflight":
		// Sprint 8 (SEC-002/COMPLY-004): deployment self-check — envelope key
		// + operator storage-encryption duties (docs/hardening.md).
		return true, runPreflight(os.Args[2:])
	case "backup-seal":
		// OPS-002: stdin→stdout envelope-encryption filter for backup dumps.
		return true, backupSeal(os.Args[2:])
	case "backup-open":
		// OPS-002: decrypt an encrypted backup container for restore.
		return true, backupOpen(os.Args[2:])
	case "backup-rewrap":
		// KEYS-002: stream an old backup through open+seal so its header
		// carries the active deployment KEK id and no plaintext lands on disk.
		return true, backupRewrap(os.Args[2:])
	case "restore-control-state":
		// RTO-16: write the sealed control-state (evidence-signing key, KEK id,
		// agent-CA bundle) onto a fresh controldata volume before boot. Needs
		// only the KEK, like backup-open — no database.
		return true, restoreControlState(os.Args[2:], os.Stdin)
	case "bgp-analyzer":
		// W1: optional Python analyzer supervisor + tenant-bound Kafka bridge.
		return true, runBGPAnalyzer(os.Getenv)
	case "public-mrt-fetch":
		return true, runPublicMRTFetch(context.Background(), os.Args[2:], os.Stdout)
	case "audit-key-init":
		path := os.Getenv("PROBECTL_WORM_SIGNING_KEY_FILE")
		if path == "" {
			return true, fmt.Errorf("audit-key-init requires PROBECTL_WORM_SIGNING_KEY_FILE")
		}
		return true, auditKeyInit(context.Background(), path, os.Getenv("PROBECTL_AUDIT_WORM_DIR"))
	case "testsync":
		// G9: print the test-bundle public key agents verify with.
		return true, runTestSync(os.Args[2:], os.Getenv, os.Stdout)
	case "quickstart":
		// G8 (blind test): one existing PostgreSQL to a startable control
		// plane with this binary alone; it runs the other subcommands itself.
		return true, runQuickstart(os.Args[2:], os.Stdout)
	case "serve", "migrate", "audit-retention", "audit-retention-check", "mcp-stdio", "mcp-token", "scim-token", "bootstrap-admin", "agent-ca", "enroll-token", "revoke-agent", "revoke-enroll-token", "register-collector", "replay-deadletter", "envelope-rewrap", "backup-control-state", "metrics-snapshot", "sync-cloud-topology":
		// fall through to the configured path in run()
		return false, nil
	default:
		return true, fmt.Errorf("unknown command %q (want: serve | migrate | audit-retention | audit-retention-check | audit-key-init | mcp-stdio | mcp-token | scim-token | bootstrap-admin | agent-ca | enroll-token | revoke-agent | revoke-enroll-token | register-collector | replay-deadletter | envelope-rewrap | bgp-analyzer | public-mrt-fetch | testsync | quickstart | gen-cert | ready | stage-binary | stage-credentials | ir-key-install | support-bundle | preflight | backup-seal | backup-open | backup-rewrap | backup-control-state | restore-control-state | metrics-snapshot | sync-cloud-topology | version)", cmd)
	}
}

// dispatchDBCommand handles the one-shot subcommands that need the database but
// not the full serving stack (migrate, mcp-*, agent-ca, *-token, revoke-*,
// register-collector, replay-deadletter). It returns handled=false for `serve`
// (and anything else) so run() continues into the serving wiring. The DB is
// owned by run() (its `defer db.Close()` fires after this returns). Extracted
// verbatim from run()'s second switch (CODE-001).
func dispatchDBCommand(cmd string, cfg *config.Config, db *store.DB, log *slog.Logger, resolver *secrets.Resolver) (handled bool, err error) {
	if cmd == "migrate" {
		return true, runMigrations(context.Background(), cfg, db, log)
	}
	// DPR-045: every other DB-backed one-shot command must see siloed tenants
	// exactly as the serving process does, or its rows land in the wrong schema.
	if err := attachEETenancyRouter(cfg, db.Pool(), log); err != nil {
		return true, fmt.Errorf("tenancy router: %w", err)
	}
	switch cmd {
	case "sync-cloud-topology":
		return true, runSyncCloudTopology(context.Background(), db, resolver, log, os.Args[2:])
	case "mcp-stdio":
		return true, runMCPStdio(cfg, log, db)
	case "mcp-token":
		return true, runMCPToken(log, db, os.Args[2:])
	case "agent-ca":
		// Sprint 11: `agent-ca init` generates the enrollment hierarchy once,
		// `agent-ca renew` replaces the issuing intermediate from the offline root,
		// `agent-ca export <file>` writes the public trust bundle (root +
		// intermediate) for PROBECTL_AGENT_TLS_CA_FILE.
		if len(os.Args) < 3 {
			return true, fmt.Errorf("usage: probectl-control agent-ca <init|renew|export>")
		}
		switch os.Args[2] {
		case "init":
			return true, runAgentCAInit(context.Background(), db, os.Args[3:])
		case "renew":
			// DPR-177: the issuing intermediate lives a year; this is how it is
			// replaced, signed by the offline root the operator brings back.
			// DPR-191: stdin is wired through so `-root-key -` works over
			// `kubectl exec -i` — the only way in on a distroless image.
			return true, runAgentCARenew(context.Background(), db, os.Args[3:], os.Stdin)
		case "export":
			return true, runAgentCAExport(context.Background(), db, os.Args[3:])
		default:
			return true, fmt.Errorf("usage: probectl-control agent-ca <init|renew|export>")
		}
	case "enroll-token":
		return true, runEnrollToken(context.Background(), cfg, db, os.Args[2:])
	case "revoke-agent":
		// Sprint 12 (WIRE-003): persisted revocation; the RUNNING control
		// plane picks it up via its periodic deny-list refresh.
		return true, runRevokeAgent(context.Background(), db, os.Args[2:])
	case "revoke-enroll-token":
		// Voids an unredeemed join token early (redemption checks
		// revoked_at, so this takes effect immediately, no restart).
		return true, runRevokeEnrollToken(context.Background(), db, os.Args[2:])
	case "scim-token":
		return true, runSCIMToken(log, db, os.Args[2:])
	case "bootstrap-admin":
		// DPR-013: the first explicit role grant on a fresh deployment.
		return true, runBootstrapAdmin(context.Background(), db, log, os.Args[2:])
	case "register-collector":
		// ARCH-011: register a bus-publishing collector (eBPF/flow/device) and
		// print its UUID identity; no cert (bus auth is separate).
		return true, runRegisterCollector(context.Background(), cfg, db, log, os.Args[2:])
	case "replay-deadletter":
		// ARCH-001: drain a probectl.deadletter.* topic and re-ingest each parked
		// record onto its source topic (operator-driven recovery after a store
		// outage outlived the retry budget).
		return true, runReplayDeadLetter(cfg, db, log, os.Args[2:])
	case "envelope-rewrap":
		// KEYS-002: deployment envelope KEK rotation completion workflow.
		return true, runEnvelopeRewrap(context.Background(), cfg, db, log, os.Args[2:])
	case "backup-control-state":
		// RTO-16: seal the control-state key material (evidence-signing key, KEK
		// id, agent-CA public bundle) the store backups do not carry, so a
		// fresh-host restore boots with no manual steps and an unchanged
		// evidence-signing fingerprint.
		return true, backupControlState(context.Background(), cfg, db)
	case "metrics-snapshot":
		return true, metricsSnapshot(context.Background(), cfg, os.Stdout)
	}
	return false, nil
}

// metricsSnapshot has the measurements store copy itself for a backup, while it
// goes on running, and prints the name of the copy (tsdb.Prometheus.Snapshot).
func metricsSnapshot(ctx context.Context, cfg *config.Config, out io.Writer) error {
	auth, err := datastoreBasicAuthFactory(cfg.TSDBMode == "prometheus", cfg.TSDBBasicAuthFile)
	if err != nil {
		return fmt.Errorf("tsdb credentials: %w", err)
	}
	client, err := datastoreBasicAuthClient(cfg.TSDBMode == "prometheus", cfg.TSDBURL, auth)
	if err != nil {
		return fmt.Errorf("tsdb credentials: %w", err)
	}
	if cfg.TSDBMode != "prometheus" {
		return fmt.Errorf("metrics-snapshot: the measurements are in %s mode, which has nothing to copy", cfg.TSDBMode)
	}
	name, err := tsdb.NewPrometheusWithClient(cfg.TSDBURL, client).Snapshot(ctx)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, name)
	return err
}

// loadCommandConfig loads what a command needs. Only serve and the stdio MCP
// server hold sessions; the others can run without the session key.
func loadCommandConfig(cmd string, getenv func(string) string) (*config.Config, error) {
	if cmd == "serve" || cmd == "mcp-stdio" {
		return config.Load(getenv)
	}
	return config.LoadOneShot(getenv)
}

// setupCommandSecrets is setupSecretsAndEnvelope, less the envelope for the two
// commands that seal and open nothing: migrate, and the export of the agent
// CA's public certificates. An operator can run them with a database URL alone.
func setupCommandSecrets(cmd string, args []string, cfg *config.Config) (*secrets.Resolver, bool, error) {
	if cmd == "migrate" || cmd == "agent-ca" && len(args) > 1 && args[1] == "export" {
		resolver, err := resolveSecretRefs(cfg)
		return resolver, false, err
	}
	return setupSecretsAndEnvelope(cfg)
}

// resolveSecretRefs resolves secret-reference config through the configured
// backends (S41 — fail closed on a partial credential set).
func resolveSecretRefs(cfg *config.Config) (*secrets.Resolver, error) {
	resolver, err := secrets.FromEnv(0)
	if err != nil {
		return nil, fmt.Errorf("secret backends: %w", err)
	}
	if err := cfg.ResolveSecretRefs(context.Background(), resolver.Resolve); err != nil {
		return nil, err
	}
	return resolver, nil
}

// setupSecretsAndEnvelope resolves the secret references and installs the
// deployment envelope as the at-rest sealer (SEC-002/S-T6/TENANT-106). It
// returns the resolver (for backend-health + the ee/ attach seam) and whether
// the envelope key was generated on first boot. Extracted from run()
// (CODE-005).
func setupSecretsAndEnvelope(cfg *config.Config) (*secrets.Resolver, bool, error) {
	resolver, err := resolveSecretRefs(cfg)
	if err != nil {
		return nil, false, err
	}
	envelopeGenerated := false
	if cfg.EnvelopeKey == "" && cfg.EnvelopeKeyFile != "" {
		// SEC-002: encryption-by-default — load the deployment KEK from the file,
		// generating + persisting one on first boot. An explicit env key wins.
		kek, generated, kerr := tenantcrypto.LoadOrGenerateKeyFile(cfg.EnvelopeKeyFile)
		if kerr != nil {
			return nil, false, fmt.Errorf("envelope key file: %w", kerr)
		}
		cfg.EnvelopeKey = kek
		if cfg.EnvelopeKeyID == "dev" {
			cfg.EnvelopeKeyID = "file"
		}
		// RTO-16: pin/reload the resolved KEK id in a sidecar beside the key file
		// so a fresh-host restore seals and opens under the SAME id — never a
		// silently renumbered one that cannot open the restored database's dv1
		// values. The sidecar rides the controldata volume and the control-state
		// backup artifact alongside the key material it describes.
		keyID, iderr := tenantcrypto.LoadOrPersistKeyID(cfg.EnvelopeKeyFile, cfg.EnvelopeKeyID)
		if iderr != nil {
			return nil, false, fmt.Errorf("envelope key id: %w", iderr)
		}
		cfg.EnvelopeKeyID = keyID
		envelopeGenerated = generated
	}
	if cfg.EnvelopeKey != "" {
		openerKeys, perr := parseEnvelopeOpenerKeys(cfg.EnvelopeOpenerKeys)
		if perr != nil {
			return nil, false, perr
		}
		sealer, serr := tenantcrypto.NewEnvelopeKeyringSealer(cfg.EnvelopeKeyID, cfg.EnvelopeKey, openerKeys)
		if serr != nil {
			return nil, false, fmt.Errorf("envelope sealer: %w", serr)
		}
		tenantcrypto.SetPrimary(sealer)
	} else if !cfg.AllowKeylessDev {
		// KEYS-001/TENANT-106: fail closed — refuse to start rather than
		// silently write tenant secrets in plaintext. Local keyless runs must
		// opt into the red-tagged dev mode by name.
		return nil, false, fmt.Errorf("no envelope key is resolvable (set PROBECTL_ENVELOPE_KEY or " +
			"PROBECTL_ENVELOPE_KEY_FILE; for throwaway local dev only set " +
			"PROBECTL_ALLOW_KEYLESS_DEV=true) — refusing to start with plaintext at-rest storage")
	}
	return resolver, envelopeGenerated, nil
}

// revocationLister reads the persisted agent revocation state (revoked
// certificate serials and SPIFFE IDs). *enroll.Service satisfies it; tests
// inject a fake to exercise the mandatory boot-time load.
type revocationLister interface {
	ListRevoked(ctx context.Context) (serials, spiffeIDs []string, err error)
}

const (
	// initialRevocationAttempts/Backoff bound the mandatory first deny-list load
	// (AUTHZ-26). Production retries a few times over a short window so a
	// transient database blip at boot does not fail closed unnecessarily.
	initialRevocationAttempts = 5
	initialRevocationBackoff  = 2 * time.Second
)

// loadInitialRevocation performs the MANDATORY first revocation deny-list load
// before the agent listener serves (AUTHZ-26 / G7-4). The boot-time deny-list is
// empty, so serving after a failed load would accept a revoked agent — fail
// open. It retries with backoff and, if the persisted revocation state is still
// unreadable, returns an error so the caller refuses to start agent traffic
// (fail closed). The running refresh loop keeps the last good list on later
// transient failures; only this first load is allowed to block serving.
func loadInitialRevocation(ctx context.Context, lister revocationLister, apply func(serials, ids []string), attempts int, backoff time.Duration, log *slog.Logger) error {
	var lastErr error
	for i := 0; i < attempts; i++ {
		serials, ids, err := lister.ListRevoked(ctx)
		if err == nil {
			apply(serials, ids)
			return nil
		}
		lastErr = err
		log.Error("mandatory initial agent revocation load failed; retrying before serving (fail closed)",
			"attempt", i+1, "attempts", attempts, "error", err.Error())
		if i == attempts-1 {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
	}
	return fmt.Errorf("agent revocation deny-list could not be loaded after %d attempts (refusing agent traffic, fail closed): %w", attempts, lastErr)
}

// startAgentTransport wires the optional mTLS agent listener and its revocation
// refresh loop. It stays disabled unless the agent TLS config is complete; when
// enabled, every handshake is tenant-bound and checked against the persisted
// revocation list before agent traffic reaches the bus.
func startAgentTransport(
	ctx context.Context,
	g *errgroup.Group,
	cfg *config.Config,
	db *store.DB,
	resultBus bus.Bus,
	a2aBroker *a2a.Broker,
	srv *control.Server,
	enrollSvc *enroll.Service,
	fairGate *fairness.Gate,
	correlator *incident.Correlator,
	incidentObserver incident.Observer,
	writerFence tenancy.WriterFence,
	testBundles agenttransport.TestBundles,
	ipEnricher *opendata.Enricher,
	log *slog.Logger,
) error {
	if !cfg.AgentTransportEnabled() {
		return nil
	}
	grpcSrv, err := agenttransport.New(cfg.AgentTLSCertFile, cfg.AgentTLSKeyFile, cfg.AgentTLSCAFile, db.Pool(), resultBus, a2aBroker, log,
		agenttransport.WithRoutingLimits(store.BGPRoutingBudget{MemoryBytes: int64(cfg.PublicRoutingMemoryBytes), WorkUnits: int64(cfg.PublicRoutingWorkUnits), StateBytes: int64(cfg.BGPRoutingStateBytes), LeaseDuration: cfg.PublicRoutingMaxAge}, cfg.PublicRoutingMaxAge, cfg.AgentMaxReceiveBytes),
		agenttransport.WithRoutingCaptureStateBytes(int64(cfg.BGPRoutingCaptureStateBytes)),
		agenttransport.WithDeviceCounterStateBytes(int64(cfg.DeviceCounterCaptureStateBytes)),
		agenttransport.WithRPKIEnrichment(ipEnricher))
	if err != nil {
		return fmt.Errorf("agent transport: %w", err)
	}
	if enrollSvc != nil {
		grpcSrv.WithAgentDoor(enrollSvc.DoorCertificate)
	}
	grpcSrv.WithWriterFence(writerFence)
	grpcSrv.WithFairness(fairGate)
	grpcSrv.WithFaultCorrelator(correlator)
	if srv != nil && srv.A2AMeshScheduler() != nil {
		grpcSrv.WithA2AMeshResults(srv.A2AMeshScheduler(), control.A2AMeshSignalWriter(cfg.IncidentWindow, log, incidentObserver))
	}
	if cfg.BMPSessionSignalsEnabled {
		grpcSrv.WithBMPSessionSignals(store.BMPSessionSignalPolicy{LossEnabled: true, FlapThreshold: cfg.BMPSessionFlapThreshold,
			FlapWindow: time.Duration(cfg.BMPSessionFlapWindowMinutes) * time.Minute},
			control.BMPSessionSignalWriter(cfg.IncidentWindow, log, incidentObserver))
	}
	grpcSrv.WithResolverDNSPressure(dnstap.PressurePolicy{
		Enabled: cfg.NDREnabled && cfg.DNSTapPressureEnabled,
		Rule: dnstap.PressureRule{MinResponses: cfg.DNSTapMinimumResponses, MinErrors: cfg.DNSTapMinimumErrors,
			ErrorShareBasisPoints: cfg.DNSTapErrorShareBP},
	})
	if srv != nil {
		grpcSrv.WithMetrics(srv.Metrics())
		grpcSrv.WithEndpointPackages(srv.StreamEndpointRolloutPackage)
		grpcSrv.WithResolverDNSLookups(srv.ResolverLookupSink()) // FX-48 (F37): nil while NDR is off
	}
	// G9 (D-41): agents pull their tenant's signed test set over this mTLS
	// listener; nil keeps central test distribution off.
	grpcSrv.WithTestBundles(testBundles)
	// Agent path vantages (blind test G1): agents report their own traces,
	// and each stored round is evaluated for confirmed path changes (FX-47b).
	grpcSrv.WithPathStore(srv.PathStore())
	if srv != nil {
		grpcSrv.WithPathRoundObserver(srv.ObserveAgentPathRound)
		// The routers beside the agents tell their routes over this same listener.
		grpcSrv.WithRouteFeeds(control.NewRouterFeeds(db.Pool(), srv.RouterWatch(), resultBus, log))
	}
	if source, ok := testBundles.(*testsync.Source); ok && source != nil && srv != nil && cfg.FairnessInstantTestAgentsPerSec > 0 {
		grpcSrv.WithInstantTestPull(func(ctx context.Context, tenant, agent, serial string) ([]byte, error) {
			return srv.PullInstantTestForAgent(ctx, source, tenant, agent, serial)
		})
	}
	// D-43: eBPF agents fetch their tenant's L7 capture redaction floor and
	// report their capture posture over this same listener (no new one).
	grpcSrv.WithL7Policy(agenttransport.NewL7Policy(db.Pool(), cfg.DeploymentProfile == "regulated"))
	grpcSrv.WithVersionPolicy(lifecycle.Policy{Window: cfg.AgentSkewWindow, Min: cfg.AgentMinVersion})

	if enrollSvc != nil {
		reload := func() {
			serials, ids, rerr := enrollSvc.ListRevoked(ctx)
			if rerr != nil {
				log.Error("revocation reload failed (keeping the previous deny-list)", "error", rerr.Error())
				return
			}
			grpcSrv.RevocationList().Replace(serials, ids)
		}
		// DPR-194: `agent-ca renew` writes the new issuing intermediate to the
		// DATABASE, and nothing told this process. Every replica went on signing
		// from the superseded certificate and went on reporting its window on
		// /v1/diagnostics, so the renewal took effect only if somebody happened
		// to restart the deployment. It rides the same ticker as the deny-list
		// for the same reason: one periodic re-read of the enrollment state the
		// operator can change from outside the process.
		refreshCA := func() {
			changed, cerr := enrollSvc.Refresh(ctx)
			if cerr != nil {
				log.Error("agent CA refresh failed (keeping the current issuing intermediate)", "error", cerr.Error())
				return
			}
			if changed {
				log.Info("agent CA renewal picked up without a restart")
			}
		}
		// AUTHZ-26 / G7-4: the first deny-list load is mandatory and fails closed
		// — refuse to serve the agent listener with the empty boot-time list,
		// which would accept a revoked agent. The periodic reload() below keeps
		// the last good list on later transient failures.
		if err := loadInitialRevocation(ctx, enrollSvc, func(serials, ids []string) {
			grpcSrv.RevocationList().Replace(serials, ids)
		}, initialRevocationAttempts, initialRevocationBackoff, log); err != nil {
			return fmt.Errorf("agent transport: %w", err)
		}
		srv.SetAgentRevocationPush(func(serials, ids []string) {
			for _, s := range serials {
				grpcSrv.RevocationList().RevokeSerial(s)
			}
			for _, id := range ids {
				grpcSrv.RevocationList().RevokeID(id)
			}
		})
		g.Go(func() error {
			t := time.NewTicker(30 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return nil
				case <-t.C:
					reload()
					refreshCA()
				}
			}
		})
	}
	g.Go(func() error { return grpcSrv.Serve(ctx, cfg.AgentGRPCAddr) })
	return nil
}

// startOTLPSubsystems wires the TLS-only authenticated receiver when enabled,
// and starts outbound export consumers independently when export is configured.
// Receiver ingest keeps the existing fairness, metrics, and DLQ semantics.
func startOTLPSubsystems(
	ctx context.Context,
	g *errgroup.Group,
	cfg *config.Config,
	db *store.DB,
	resultBus bus.Bus,
	ingestWriter tsdb.Writer,
	otelStore otelstore.Store,
	fairGate *fairness.Gate,
	srv *control.Server,
	log *slog.Logger,
) error {
	if !cfg.OTLPEnabled() {
		return startOTLPExportSubsystems(ctx, g, cfg, db, resultBus, log)
	}
	tlsCfg, err := crypto.ServerTLSConfig(cfg.OTLPTLSCertFile, cfg.OTLPTLSKeyFile)
	if err != nil {
		return fmt.Errorf("otlp tls: %w", err)
	}
	otlpAuth := otlp.NewDBTokenAuthenticator(store.NewOTLPTokens(db.Pool()), cfg.OTLPTokens, log)
	srv.WithOTLPTokenAuth(otlpAuth)

	// The bus publishes asynchronously (Kafka Publish returns before the broker
	// accepts the record), so a batch over the broker's max message size would be
	// acked 200 and dropped later. The sinks reject an oversized marshaled batch
	// BEFORE publish with a retryable 503/UNAVAILABLE instead (ING-13).
	busMaxMsg := cfg.BusMaxMessageBytes
	sinks := otlp.Sinks{
		Metrics: otlp.NewBusSinkWithLimit(busMaxMsg, func(ctx context.Context, tenant, entropy string, payload []byte) error {
			return publishOTLPBus(ctx, resultBus, bus.OTLPMetricsTopic, tenant, entropy, payload)
		}),
		Traces: otlp.NewBusTraceSinkWithLimit(busMaxMsg, func(ctx context.Context, tenant, entropy string, payload []byte) error {
			return publishOTLPBus(ctx, resultBus, bus.OTLPTracesTopic, tenant, entropy, payload)
		}),
		Logs: otlp.NewBusLogSinkWithLimit(busMaxMsg, func(ctx context.Context, tenant, entropy string, payload []byte) error {
			return publishOTLPBus(ctx, resultBus, bus.OTLPLogsTopic, tenant, entropy, payload)
		}),
	}
	otlpSrv, err := otlp.NewServer(
		otlp.ServerConfig{
			GRPCAddr:  cfg.OTLPGRPCAddr,
			HTTPAddr:  cfg.OTLPHTTPAddr,
			Freshness: otlp.NewFreshnessVerifier(cfg.OTLPFreshnessHMACKey, cfg.OTLPFreshnessWindow),
		},
		tlsCfg, otlpAuth, sinks, log)
	if err != nil {
		return fmt.Errorf("otlp receiver: %w", err)
	}
	g.Go(func() error {
		return superviseRestart(ctx, "otlp-receiver", log, func(ctx context.Context) error {
			return otlpSrv.Run(ctx)
		})
	})
	g.Go(func() error {
		return superviseBusLaneRestart(ctx, "otlp-metrics-consumer", log, func(ctx context.Context, snap busLaneSnapshot) error {
			return pipeline.NewOTLPConsumer(resultBus, ingestWriter, log).
				WithMetrics(srv.Metrics()).
				WithFairness(fairGate).
				WithCardinalityCaps(cfg.IngestMaxSeriesPerTenant).
				WithNamespaceTenants(snap.tenants).
				Run(ctx)
		})
	})

	if err := startOTLPExportSubsystems(ctx, g, cfg, db, resultBus, log); err != nil {
		return err
	}

	g.Go(func() error {
		return superviseBusLaneRestart(ctx, "otlp-traces-consumer", log, func(ctx context.Context, snap busLaneSnapshot) error {
			return pipeline.NewOTLPTraceConsumer(resultBus, otelStore, log).
				WithMetrics(srv.Metrics()).
				WithFairness(fairGate).
				WithNamespaceTenants(snap.tenants).
				Run(ctx)
		})
	})
	g.Go(func() error {
		return superviseBusLaneRestart(ctx, "otlp-logs-consumer", log, func(ctx context.Context, snap busLaneSnapshot) error {
			return pipeline.NewOTLPLogConsumer(resultBus, otelStore, log).
				WithMetrics(srv.Metrics()).
				WithFairness(fairGate).
				WithNamespaceTenants(snap.tenants).
				Run(ctx)
		})
	})
	return nil
}

// startOTLPExportSubsystems starts the four export consumers independently of
// the inbound OTLP receiver. Probe-result and bus-origin telemetry can be
// exported without opening an OTLP listener.
func startOTLPExportSubsystems(ctx context.Context, g *errgroup.Group, cfg *config.Config, db *store.DB, resultBus bus.Bus, log *slog.Logger) error {
	if !cfg.OTLPExportEnabled() {
		return nil
	}
	// RTP-06: the single/sovereign profile re-exports every (one-tenant) signal
	// to one shared endpoint; the multi-tenant/regulated profiles refuse a
	// shared endpoint at config time and export PER TENANT — each tenant's
	// telemetry only ever reaches that tenant's own collector, and a tenant
	// with no configured endpoint is dropped closed by the consumers.
	var exp signalExporter
	var router *pipeline.TenantExportRouter
	if len(cfg.OTLPExportTenantEndpoints) > 0 {
		r, rerr := buildOTLPExportRouter(cfg)
		if rerr != nil {
			return fmt.Errorf("otlp export (per-tenant): %w", rerr)
		}
		router = r
	} else {
		e, eerr := buildOTLPExporter(cfg)
		if eerr != nil {
			return fmt.Errorf("otlp export: %w", eerr)
		}
		exp = e
	}
	auditOTLPExportConfig(ctx, db, cfg, log)
	withRouter := func(apply func(*pipeline.TenantExportRouter)) {
		if router != nil {
			apply(router)
		}
	}
	g.Go(func() error {
		return superviseBusLaneRestart(ctx, "otlp-export", log, func(ctx context.Context, snap busLaneSnapshot) error {
			c := pipeline.NewOTLPExportConsumer(resultBus, exp, log).WithNamespaceTenants(snap.tenants)
			withRouter(func(r *pipeline.TenantExportRouter) { c.WithTenantRouter(r) })
			return c.Run(ctx)
		})
	})
	g.Go(func() error {
		return superviseBusLaneRestart(ctx, "otlp-trace-export", log, func(ctx context.Context, snap busLaneSnapshot) error {
			c := pipeline.NewOTLPTraceExportConsumer(resultBus, exp, log).WithNamespaceTenants(snap.tenants)
			withRouter(func(r *pipeline.TenantExportRouter) { c.WithTenantRouter(r) })
			return c.Run(ctx)
		})
	})
	g.Go(func() error {
		return superviseBusLaneRestart(ctx, "otlp-log-export", log, func(ctx context.Context, snap busLaneSnapshot) error {
			c := pipeline.NewOTLPLogExportConsumer(resultBus, exp, log).WithNamespaceTenants(snap.tenants)
			withRouter(func(r *pipeline.TenantExportRouter) { c.WithTenantRouter(r) })
			return c.Run(ctx)
		})
	})
	// RTP-07: re-export probectl's OWN probe results as OTLP metrics so the
	// self-observability signals (probectl.probe.success / .duration) reach
	// the collector — a live export path, not a dormant doc claim. Reuses the
	// same exporter/router and result bus as the sibling signal exporters.
	g.Go(func() error {
		return superviseBusLaneRestart(ctx, "result-otlp-export", log, func(ctx context.Context, snap busLaneSnapshot) error {
			c := pipeline.NewResultOTLPExportConsumer(resultBus, exp, log).WithNamespaceTenants(snap.tenants)
			withRouter(func(r *pipeline.TenantExportRouter) { c.WithTenantRouter(r) })
			return c.Run(ctx)
		})
	})
	if router != nil {
		log.Info("otlp export enabled (metrics+traces+logs) + probe-results", "mode", "per-tenant", "tenants", router.Len())
	} else {
		log.Info("otlp export enabled (metrics+traces+logs) + probe-results", "mode", "shared", "endpoint", cfg.OTLPExportEndpoint, "protocol", cfg.OTLPExportProtocol)
	}
	return nil
}

// auditOTLPExportConfig records the OTLP re-export configuration to the provider
// audit stream (RTP-06, guardrail 7): export egresses tenant telemetry off the
// deployment, so the shape of that egress — shared vs per-tenant, each collector
// endpoint, the TLS posture — is an auditable configuration decision. Tokens are
// NEVER recorded (guardrail 6). It is best-effort: an audit-write failure is
// logged but does not wedge startup, because the egress posture itself is already
// enforced fail-closed by config validation before this point.
func auditOTLPExportConfig(ctx context.Context, db *store.DB, cfg *config.Config, log *slog.Logger) {
	data := map[string]any{"profile": cfg.DeploymentProfile}
	if len(cfg.OTLPExportTenantEndpoints) > 0 {
		data["mode"] = "per-tenant"
		data["tenant_count"] = len(cfg.OTLPExportTenantEndpoints)
		eps := make(map[string]any, len(cfg.OTLPExportTenantEndpoints))
		for tenant, tgt := range cfg.OTLPExportTenantEndpoints {
			proto := tgt.Protocol
			if proto == "" {
				proto = "grpc"
			}
			eps[tenant] = map[string]any{"endpoint": tgt.Endpoint, "protocol": proto, "insecure": tgt.Insecure}
		}
		data["tenant_endpoints"] = eps
	} else {
		data["mode"] = "shared"
		data["endpoint"] = cfg.OTLPExportEndpoint
		data["protocol"] = cfg.OTLPExportProtocol
		data["insecure"] = cfg.OTLPExportInsecure
	}
	if _, err := audit.ProviderAppend(ctx, db.Pool(), "system", "otlp.export.configure", "deployment-otlp-export", data); err != nil {
		log.Warn("otlp export: provider audit of export configuration failed (continuing; egress posture is already config-gated)", "error", err.Error())
	}
}

func publishOTLPBus(ctx context.Context, resultBus bus.Bus, baseTopic, tenant, entropy string, payload []byte) error {
	if tenant == "" {
		return tenancy.ErrNoTenant
	}
	targets, err := tenancy.CurrentRouter().TargetsFor(ctx, tenant)
	if err != nil {
		return fmt.Errorf("otlp: resolve isolation targets for tenant %s: %w", tenant, err)
	}
	topic, err := bus.TopicFor(targets.BusNamespace, baseTopic)
	if err != nil {
		return fmt.Errorf("otlp: route topic for tenant %s: %w", tenant, err)
	}
	return resultBus.Publish(ctx, topic, bus.TenantKey(tenant, entropy), payload)
}

// startHAAndTenantLifecycle wires the optional multi-region fence plus the core
// tenant lifecycle engine. These are grouped because both are platform-safety
// services around the API: one decides when writes are safe, the other proves
// tenant export/deletion/retention and provider-audit durability.
func startHAAndTenantLifecycle(
	ctx context.Context,
	g *errgroup.Group,
	cfg *config.Config,
	db *store.DB,
	log *slog.Logger,
	srv *control.Server,
	singletons *cluster.Coordinator,
	tsdbWriter tsdb.Writer,
	flowStore flowstore.Store,
	pathStore pathstore.Store,
	topoStore topology.Store,
	otelStore otelstore.Store,
	ebpfStore ebpfstore.Store,
	objectStore objectstore.Store,
) (*tenantlife.Engine, *audit.WormExporter, error) {
	if cfg.Region != "" {
		topo := cluster.Topology{
			Region: cfg.Region, Regions: cfg.Regions, Residency: cfg.Residency,
			ReplicationMode: cluster.ReplicationMode(cfg.ReplicationMode), RTOSeconds: cfg.RTOSeconds,
		}
		if cfg.RPOSeconds >= 0 {
			topo.RPOSeconds = &cfg.RPOSeconds
		}
		if cfg.RPOSeconds == 0 && topo.ReplicationMode == cluster.ReplicationAsync {
			log.Warn("PROBECTL_RPO_SECONDS=0 states no data loss, which asynchronous replication cannot promise; state the loss you accept, or replicate synchronously and set PROBECTL_REPLICATION_MODE=sync")
		}
		var readProbe cluster.Prober
		if db.ReadPool() != db.Pool() {
			readProbe = cluster.NewPGProber(db.ReadPool())
		}
		// DPR-089: the writer pool is fenced read-only while the endpoint is a
		// stale ex-primary, so background writers fail closed like the API.
		clusterMgr := cluster.NewManager(topo, cluster.NewPGProber(db.Pool()), readProbe).
			WithWriteFencer(db).WithLogger(log).WithProbeTimeout(cfg.ClusterProbeTimeout)
		srv.WithCluster(clusterMgr)
		g.Go(func() error { clusterMgr.Run(ctx, 5*time.Second); return nil })
		g.Go(func() error { cluster.RunMetrics(ctx, tsdbWriter, clusterMgr, 30*time.Second, log); return nil })
		log.Info("multi-region HA active", "region", cfg.Region,
			"regions", cfg.Regions, "replication", cfg.ReplicationMode, "read_replica", readProbe != nil)
	}

	lifeEngine := tenantlife.NewWithBackupRetention(db.Pool(), flowStore, objectStore, tsdbWriter,
		func(ctx context.Context, actor, action, target string, data map[string]any) error {
			_, err := audit.ProviderAppend(ctx, db.Pool(), actor, action, target, data)
			return err
		}, cfg.BackupRetentionNote, cfg.BackupRetentionDays, log).
		WithAuditRetentionMaximum(cfg.AuditRetention)
	if pd, ok := pathStore.(tenantlife.PathDeleter); ok {
		lifeEngine.WithPaths(pd)
	}
	if td, ok := topoStore.(tenantlife.TopologyDeleter); ok {
		lifeEngine.WithTopology(td)
	}
	lifeEngine.WithDerivedIdentityRetentionDays(cfg.DerivedIdentityRetentionDays).WithReportRetentionDays(cfg.ReportRetentionDays)
	lifeEngine.WithKubernetesInventoryRetention(store.NewKubernetesInventoryPruner(db.Pool()))
	lifeEngine.WithRouteEvidenceRetention(store.NewRouteEvidencePruner(db.Pool()), cfg.FlowRetentionDays)
	if history, ok := flowstore.CounterHistoryOf(flowStore); ok {
		lifeEngine.WithCounterHistory(history, cfg.FlowRetentionDays)
	}
	lifeEngine.WithSessionRetention(store.NewSessions(db.Pool()), cfg.SessionTTL)
	if od, ok := otelStore.(tenantlife.OtelDeleter); ok {
		lifeEngine.WithOtel(od)
	}
	if ed, ok := ebpfStore.(tenantlife.EBPFDeleter); ok {
		lifeEngine.WithEBPF(ed)
	}
	srv.WithTenantLife(lifeEngine)
	if err := singletons.Register("tenant-retention", func(ctx context.Context, token cluster.LeaseToken) error {
		// PLAT-19: every write this task opens verifies it still holds the lease
		// epoch, transactionally, before committing.
		lifeEngine.RunRetention(tenancy.WithTxGuard(ctx, cluster.LeaseGuard(token)), 24*time.Hour)
		return nil
	}); err != nil {
		return nil, nil, err
	}

	var worm *audit.WormExporter
	if cfg.AuditWORMDir != "" {
		builtWORM, werr := buildReconciledAuditWORM(ctx, cfg, db, log)
		if werr != nil {
			return nil, nil, werr
		}
		worm = builtWORM
		worm.WithMetrics(srv.Metrics())
		if err := singletons.Register("audit-worm-export", func(ctx context.Context, token cluster.LeaseToken) error {
			worm.Run(tenancy.WithTxGuard(ctx, cluster.LeaseGuard(token)), cfg.AuditWORMInterval)
			return nil
		}); err != nil {
			return nil, nil, err
		}
		log.Info("audit WORM export enabled", "dir", cfg.AuditWORMDir, "interval", cfg.AuditWORMInterval.String())
	}
	srv.WithTenantStatus(control.NewTenantStatusCache(db.Pool(), 0))
	return lifeEngine, worm, nil
}

func buildReconciledAuditWORM(
	ctx context.Context,
	cfg *config.Config,
	db *store.DB,
	log *slog.Logger,
) (*audit.WormExporter, error) {
	if cfg == nil || db == nil || cfg.AuditWORMDir == "" {
		return nil, fmt.Errorf("audit WORM reconciliation requires configured storage and database")
	}
	wormStore, err := objectstore.NewFS(cfg.AuditWORMDir)
	if err != nil {
		return nil, fmt.Errorf("audit worm store: %w", err)
	}
	wormPriv, wormPub, wormKeyGen, err := audit.ResolveWormSigningKey(
		cfg.WormSigningKey,
		cfg.WormSigningKeyFile,
		cfg.RequireAtRestEncryption,
	)
	if err != nil {
		return nil, fmt.Errorf("audit worm signing key: %w", err)
	}
	if wormKeyGen {
		log.Warn("GENERATED a new WORM audit signing key — back this file up like any key material; losing it forfeits cross-restart verification of the exported chain",
			"key_file", cfg.WormSigningKeyFile)
	}
	// AUD-01: anchor every tenant audit stream head with the SAME offline WORM
	// Ed25519 key. The private half stays here, in the control plane; only the
	// per-head signature bytes reach the database (docs/guardrails.md G7-7). With
	// this configured, TenantVerify rejects a head that a DB writer rewrote and
	// re-chained, because that writer cannot forge the signature.
	if err := audit.ConfigureTenantHeadAnchor(wormPriv, wormPub); err != nil {
		return nil, fmt.Errorf("audit tenant head anchor: %w", err)
	}
	worm, err := audit.NewWormExporterPG(
		db.Pool(),
		wormStore,
		wormPriv,
		wormPub,
		log,
	)
	if err != nil {
		return nil, fmt.Errorf("audit worm exporter: %w", err)
	}
	if err := worm.ReconcileProviderHead(ctx, db.Pool()); err != nil {
		return nil, fmt.Errorf("audit worm startup reconciliation: %w", err)
	}
	return worm, nil
}

// buildIngestWriter selects the tsdb.Writer used by the INGEST consumers.
// SCALE-001: when remote-write batching is enabled (default ON in prometheus
// mode), it wraps the raw writer in a BatchingWriter so concurrent results
// coalesce into one POST instead of one POST per result. Only the ingest path
// is wrapped — read/query/gauge paths keep the concrete tsdbWriter so their
// type assertions (e.g. *tsdb.Prometheus in registerLossGauges) still hold.
// Returns the writer to feed consumers and an optional closer for the wrapper.
func buildIngestWriter(cfg *config.Config, tsdbWriter tsdb.Writer) (tsdb.Writer, func() error) {
	if !cfg.RemoteWriteBatchEnabled {
		return tsdbWriter, nil
	}
	bw := tsdb.NewBatchingWriter(tsdbWriter, cfg.RemoteWriteBatchSeries, cfg.RemoteWriteBatchWait)
	return bw, bw.Close
}

// registerLossGauges exposes the pipeline/bus/clock-skew loss counts on
// /metrics (CORRECT-009) — probectl observes
// probectl (§8), so operators can alert on data loss instead of it being
// invisible until a customer notices missing data. Safe to call once at boot.
func registerLossGauges(m *metrics.Registry, resultBus bus.Bus, tsdbWriter tsdb.Writer) {
	m.Gauge("probectl_pipeline_future_clamped",
		"Samples clamped because their timestamp was implausibly far in the future (agent clock skew).",
		func() float64 { return float64(pipeline.FutureClamped()) })
	m.Gauge("probectl_pipeline_span_start_normalized_total",
		"OTLP spans whose missing or unusable start timestamp was normalized to ingest time.",
		func() float64 { return float64(pipeline.SpanStartNormalized()) })
	m.Gauge("probectl_pipeline_max_future_skew_ms",
		"Largest future clock skew observed across all samples, in milliseconds.",
		func() float64 { return float64(pipeline.MaxObservedFutureSkewMillis()) })
	m.Gauge("probectl_pipeline_span_start_normalized_total",
		"OTLP spans missing a usable start timestamp and normalized to ingest time.",
		func() float64 { return float64(pipeline.SpanStartNormalized()) })
	// WIRE-001: cross-tenant injection attempts dropped fail-closed by tenant
	// verification across every bus-published plane — surfaced so the
	// tenant-isolation dashboard can alert on it instead of it hiding in logs.
	m.Gauge("probectl_pipeline_tenant_rejected_total",
		"Records dropped fail-closed by tenant verification (cross-tenant injection attempts / shared-lane refusals).",
		func() float64 { return float64(pipeline.TenantRejectedTotal()) })
	m.CounterFunc("probectl_coverage_evidence_retry_total",
		"Exact-test coverage records kept pending for broker redelivery after a tenant-binding or PostgreSQL failure.",
		func() float64 { return float64(control.CoverageEvidenceRetryTotal()) })
	registerQuarantineGauges(m)
	m.CounterFunc("probectl_pipeline_quarantine_dropped_total",
		"Shared-lane records of quarantined tenants acknowledged without being processed; their own lanes are left unconsumed instead.",
		func() float64 { return float64(pipeline.QuarantineDroppedTotal()) })
	// Every transport that can report its counters reports them, not just
	// Kafka: an operator who moves to the durable lightweight bus keeps the
	// same dashboard (DPR-119).
	if sb, ok := resultBus.(bus.StatsReporter); ok {
		m.CounterFunc("probectl_bus_produced", "Broker-acked records published to the bus.",
			func() float64 { return float64(sb.Stats().Produced) })
		m.CounterFunc("probectl_bus_failed", "Records accepted into the producer buffer that failed asynchronously after retries.",
			func() float64 { return float64(sb.Stats().Failed) })
		m.CounterFunc("probectl_bus_shed", "Records shed at the full in-flight buffer (broker degraded backpressure drop).",
			func() float64 { return float64(sb.Stats().Shed) })
		m.CounterFunc("probectl_bus_handler_errors", "Consumed records whose handler errored, leaving the record unacknowledged for redelivery.",
			func() float64 { return float64(sb.Stats().HandlerErrors) })
		m.CounterFunc("probectl_bus_ack_confirmation_errors_total", "JetStream ACK confirmation attempts that failed after a handler succeeded; zero for other transports.",
			func() float64 { return float64(sb.Stats().AckErrors) })
		m.CounterFunc("probectl_bus_ack_unconfirmed_total", "Processed JetStream messages left for durable redelivery after bounded ACK confirmation retries, cumulative even after recovery; zero for other transports.",
			func() float64 { return float64(sb.Stats().AckUnconfirmed) })
		m.CounterFunc("probectl_bus_nak_errors_total", "JetStream negative-acknowledgement sends that failed after a handler error; zero for other transports.",
			func() float64 { return float64(sb.Stats().NakErrors) })
		m.CounterFunc("probectl_bus_nak_unconfirmed_total", "Handler-error JetStream messages left for AckWait after bounded NAK send retries, cumulative even after recovery; zero for other transports.",
			func() float64 { return float64(sb.Stats().NakUnconfirmed) })
		m.Gauge("probectl_bus_buffered", "Records currently buffered in the async producer (in flight).",
			func() float64 { return float64(sb.Stats().Buffered) })
	}
	// DPR-141: every other integrity counter describes records the consumer
	// RECEIVED, so a consumer that has stopped consuming flatlines all of them —
	// indistinguishable from a quiet system. Lag is the one number that tells
	// "nothing to do" from "falling behind". The unavailable gauge exists so a
	// transport that cannot report lag says so, instead of a zero reading as
	// healthy.
	if lr, ok := resultBus.(bus.LagReporter); ok {
		m.Gauge("probectl_bus_consumer_lag_max",
			"Largest backlog of any consumer in this process, as the broker counts it, so a consumer that hangs shows too. Alert on this, not on throughput.",
			func() float64 { lag, _, _ := lr.ConsumerLag(); return float64(lag) })
		m.Gauge("probectl_bus_consumer_lag_assignments",
			"Assignments the lag number covers. Zero means nothing was measured, so a zero lag says nothing.",
			func() float64 { _, n, _ := lr.ConsumerLag(); return float64(n) })
		m.Gauge("probectl_bus_consumer_lag_unavailable",
			"1 while the broker has not said how far behind one of this process's consumers is.",
			func() float64 {
				if _, _, ok := lr.ConsumerLag(); ok {
					return 0
				}
				return 1
			})
	} else {
		m.Gauge("probectl_bus_consumer_lag_unavailable",
			"1 because this transport cannot report consumer lag at all.",
			func() float64 { return 1 })
	}
	// RESIL-002: the lightweight in-memory bus defaults to backpressure. If an
	// operator explicitly selects drop isolation, drops are counted and Publish
	// returns an error so upstream agent ACKs fail closed rather than deleting
	// buffered frames.
	if mb, ok := resultBus.(*bus.Memory); ok {
		m.CounterFunc("probectl_bus_memory_dropped", "Messages dropped by the explicit in-memory bus drop policy when a subscriber buffer was full. Nonzero also means Publish returned an error.",
			func() float64 { return float64(mb.Dropped()) })
		m.CounterFunc("probectl_bus_memory_handler_lost", "Records dropped after the in-memory bus exhausted its redelivery budget (a permanently-failing handler).",
			func() float64 { return float64(mb.HandlerLost()) })
		m.CounterFunc("probectl_bus_memory_handler_errors", "Consumed records whose handler returned an error on the in-memory bus.",
			func() float64 { return float64(mb.HandlerErrors()) })
		m.CounterFunc("probectl_bus_memory_handler_panics", "Consumed records whose handler PANICKED and was recovered on the in-memory bus — counted and routed through redelivery, never a process crash.",
			func() float64 { return float64(mb.HandlerPanics()) })
		m.CounterFunc("probectl_bus_memory_no_subscriber", "Records the in-memory bus discarded because the topic had NO subscriber at publish time — a live pub/sub has no backlog, so this is real telemetry loss, not a silent success.",
			func() float64 { return float64(mb.NoSubscriberDrops()) })
	}
	var rejected func() uint64
	switch p := tsdbWriter.(type) {
	case *tsdb.Prometheus:
		rejected = p.RejectedPermanent
	case interface{ RejectedPermanent() uint64 }:
		rejected = p.RejectedPermanent // the residency-routed writer sums every plane's TSDB (FX-48, F34)
	}
	if rejected != nil {
		m.Gauge("probectl_tsdb_remote_write_rejected", "Samples permanently rejected by the remote-write upstream with a 4xx (out-of-order/too-old).",
			func() float64 { return float64(rejected()) })
	}
}

const agentRegistryGaugeCacheFor = 10 * time.Second

type agentRegistryGaugeSource struct {
	pool     *pgxpool.Pool
	cacheFor time.Duration

	mu       sync.Mutex
	cachedAt time.Time
	expected float64
	fresh    float64
}

func registerAgentRegistryGauges(m *metrics.Registry, pool *pgxpool.Pool) {
	if m == nil || pool == nil {
		return
	}
	src := &agentRegistryGaugeSource{
		pool:     pool,
		cacheFor: agentRegistryGaugeCacheFor,
	}
	m.Gauge("probectl_agent_registry_expected",
		"Aggregate registered-agent count used for dark-fleet alerting; no tenant labels or hostnames.",
		func() float64 {
			expected, _ := src.sample()
			return expected
		})
	m.Gauge("probectl_agent_registry_heartbeat_fresh",
		"Aggregate registered agents with a heartbeat fresher than the control-plane dark-fleet window; no tenant labels or hostnames.",
		func() float64 {
			_, fresh := src.sample()
			return fresh
		})
	m.Gauge("probectl_agent_registry_dark_fraction",
		"Fraction of registered agents whose heartbeat is stale across the aggregate fleet; no tenant labels or hostnames.",
		func() float64 {
			expected, fresh := src.sample()
			if expected <= 0 {
				return 0
			}
			dark := expected - fresh
			if dark < 0 {
				return 0
			}
			return dark / expected
		})
}

func (s *agentRegistryGaugeSource) sample() (float64, float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.cachedAt.IsZero() && time.Since(s.cachedAt) < s.cacheFor {
		return s.expected, s.fresh
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var expected, fresh int64
	err := tenancy.InProvider(ctx, s.pool, func(ctx context.Context, q tenancy.Querier) error {
		// The provider role cannot read agent rows (migration 0088); it reads
		// the aggregate-only view, whose agents_online already means "online
		// with a heartbeat inside the five-minute window" (migration 0131).
		return q.QueryRow(ctx, `
			SELECT coalesce(sum(agents_total), 0)::bigint,
			       coalesce(sum(agents_online), 0)::bigint
			  FROM provider_agent_fleet_counts`).Scan(&expected, &fresh)
	})
	if err != nil {
		return s.expected, s.fresh
	}
	s.expected = float64(expected)
	s.fresh = float64(fresh)
	s.cachedAt = time.Now()
	return s.expected, s.fresh
}

type breakerStatsSource interface {
	BreakerStats() breaker.Stats
}

func registerClickHouseBreakerGauges(m *metrics.Registry, pathCH *pathstore.ClickHouse, flowStore flowstore.Store) {
	if m == nil {
		return
	}
	if pathCH != nil {
		registerClickHouseBreakerGaugeSet(m, "path", pathCH)
	}
	flowBreakerStore := flowStore
	if ch, ok := flowstore.ClickHouseStore(flowStore); ok {
		flowBreakerStore = ch
	}
	if src, ok := flowBreakerStore.(breakerStatsSource); ok {
		registerClickHouseBreakerGaugeSet(m, "flow", src)
	}
}

func registerClickHouseBreakerGaugeSet(m *metrics.Registry, plane string, src breakerStatsSource) {
	prefix := "probectl_clickhouse_" + plane + "_breaker_"
	m.Gauge(prefix+"open", "Whether the "+plane+" ClickHouse circuit breaker is open or half-open (1) instead of closed (0).",
		func() float64 {
			if src.BreakerStats().State == breaker.StateClosed {
				return 0
			}
			return 1
		})
	m.CounterFunc(prefix+"trips_total", "ClickHouse circuit-breaker trips observed by the "+plane+" store.",
		func() float64 { return float64(src.BreakerStats().Trips) })
	m.CounterFunc(prefix+"short_circuits_total", "ClickHouse calls short-circuited by the "+plane+" store breaker.",
		func() float64 { return float64(src.BreakerStats().ShortCircuits) })
}

// registerQuarantineGauges exposes per-tenant quarantine (D-62) on /metrics:
// how many tenants this replica holds quarantined, by reason (never by
// tenant), and how many transitions it has made. ProbectlTenantQuarantined
// alerts on the first.
func registerQuarantineGauges(m *metrics.Registry) {
	reasons := make([]string, 0, len(tenancy.QuarantineReasons()))
	for _, r := range tenancy.QuarantineReasons() {
		reasons = append(reasons, string(r))
	}
	m.LabeledGauge("probectl_tenant_quarantined",
		"Tenants this replica holds quarantined (every read and write refused) because an isolation precondition failed, by reason.",
		"reason", reasons, func(reason string) float64 {
			return float64(tenancy.CurrentQuarantine().CountByReason()[tenancy.QuarantineReason(reason)])
		})
	m.CounterFunc("probectl_tenant_quarantine_entered_total",
		"Tenants this replica has quarantined since it started.",
		func() float64 { entered, _ := tenancy.CurrentQuarantine().Transitions(); return float64(entered) })
	m.CounterFunc("probectl_tenant_quarantine_notices_dropped_total",
		"Tenant-chain quarantine receipts given up after their bounded retries and recorded on the provider stream only.",
		func() float64 { return float64(tenancy.CurrentQuarantine().NoticesDropped()) })
	m.CounterFunc("probectl_tenant_quarantine_released_total",
		"Tenants this replica has released from quarantine since it started, once their checks passed again.",
		func() float64 { _, released := tenancy.CurrentQuarantine().Transitions(); return float64(released) })
}
