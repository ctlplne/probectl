// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/ctlplne/probectl/internal/a2a"
	"github.com/ctlplne/probectl/internal/agenttransport"
	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/carbon"
	"github.com/ctlplne/probectl/internal/cluster"
	"github.com/ctlplne/probectl/internal/cmdb"
	"github.com/ctlplne/probectl/internal/compliance"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/control"
	"github.com/ctlplne/probectl/internal/cost"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/endpoint"
	"github.com/ctlplne/probectl/internal/enroll"
	"github.com/ctlplne/probectl/internal/fairness"
	"github.com/ctlplne/probectl/internal/flow"
	"github.com/ctlplne/probectl/internal/govern"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/inventory"
	"github.com/ctlplne/probectl/internal/license"
	"github.com/ctlplne/probectl/internal/notify"
	"github.com/ctlplne/probectl/internal/objectstore"
	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/outage"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/pipeline"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/publicdata"
	"github.com/ctlplne/probectl/internal/rum"
	"github.com/ctlplne/probectl/internal/secrets"
	"github.com/ctlplne/probectl/internal/slo"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/ebpfstore"
	"github.com/ctlplne/probectl/internal/store/endpointstore"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/store/otelstore"
	"github.com/ctlplne/probectl/internal/store/pathstore"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/support"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/tenantlife"
	"github.com/ctlplne/probectl/internal/testsync"
	"github.com/ctlplne/probectl/internal/threat"
	"github.com/ctlplne/probectl/internal/topology"
	"github.com/ctlplne/probectl/internal/webui"
)

type serveRuntime struct {
	// l7strip is the D-43 control-plane ingest strip every eBPF consumer
	// decodes through (one instance, so the floor cache and counter are shared).
	l7strip     *control.L7IngestStrip
	l7stripOnce sync.Once

	cfg             *config.Config
	db              *store.DB
	log             *slog.Logger
	secretsResolver *secrets.Resolver

	resultBus        bus.Bus
	tsdbWriter       tsdb.Writer
	promUpstream     *promapi.Upstream
	tenantTSDBWriter tsdb.Writer
	ingestWriter     tsdb.Writer
	pathStore        pathstore.Store
	pathCH           *pathstore.ClickHouse
	otelStore        otelstore.Store
	flowStore        flowstore.Store
	flowQualityStore flow.QualityStore
	ebpfStore        ebpfstore.Store
	endpointStore    endpointstore.Store
	objectStore      objectstore.Store
	subsystemProbes  control.SubsystemProbes
	writerFence      tenancy.WriterFence

	ctx  context.Context
	stop context.CancelFunc
	g    *errgroup.Group
	gctx context.Context

	flowEnricher pipeline.FlowEnricher
	ipEnricher   *opendata.Enricher
	publicData   *publicdata.Board
	a2aBroker    *a2a.Broker
	testSync     *testsync.Source

	dispatcher    *notify.Dispatcher
	cmdbResolver  *cmdb.Resolver
	correlator    *incident.Correlator
	causes        *control.CauseFinder
	tenantBinding pipeline.TenantBinding
	topoStore     topology.Store
	neighborStore device.NeighborStore
	outcomeStore  device.CollectionOutcomeStore
	trapStore     device.TrapEventStore

	costEngine       *cost.Engine
	carbonEngine     *carbon.Engine
	sloEngine        *slo.Engine
	complianceEngine *compliance.Engine
	// auditorFrameworks are the operator's framework mappings for the auditor
	// bundle (FX-48, F43); nil keeps the built-in ones.
	auditorFrameworks []compliance.FrameworkMapping
	lic               *license.Manager

	outageRefresher *outage.Refresher
	outageEngine    *outage.Engine
	outageOn        bool
	outageFeedsOn   bool

	rumEngine *rum.Engine
	rumApps   map[string]control.RUMApp
	rumOn     bool

	tlsPostures   *threat.PostureStore
	endpointViews *endpoint.Repository
	latestResults *control.LatestResults
	hopGeo        *path.GeoTable
	enrollSvc     *enroll.Service

	srv             *control.Server
	fairGate        *fairness.Gate
	lifeEngine      *tenantlife.Engine
	resultSinks     []control.ResultSink
	resultViewSinks []control.ResultSink
	siemSink        control.SIEMSink // nil without SIEM export
	iocStore        *opendata.IOCStore
	iocRefresher    *opendata.IntelRefresher
	threatIntelOn   bool
	alertingActive  bool
	nsTenants       map[string]string
	singletons      *cluster.Coordinator
}

func runServe(cfg *config.Config, db *store.DB, log *slog.Logger, st *serveStores, secretsResolver *secrets.Resolver) error {
	rt := newServeRuntime(cfg, db, log, st, secretsResolver)
	defer rt.stop()

	rt.startPublicData()
	if err := rt.configureFlowEnrichment(); err != nil {
		return err
	}
	if err := rt.buildServeEngines(); err != nil {
		return err
	}
	rt.configureThreatIntel()
	if err := rt.buildAPIServer(); err != nil {
		return err
	}
	if err := rt.startLifecycleAndServe(); err != nil {
		return err
	}
	rt.startIngestConsumers()
	if err := rt.startSignalConsumers(); err != nil {
		return err
	}
	rt.g.Go(func() error { return rt.singletons.Run(rt.gctx) })
	if err := rt.startEdgeTransports(); err != nil {
		return err
	}
	return rt.g.Wait()
}

func newServeRuntime(cfg *config.Config, db *store.DB, log *slog.Logger, st *serveStores, secretsResolver *secrets.Resolver) *serveRuntime {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	g, gctx := errgroup.WithContext(ctx)
	writerFence := tenancy.NewPostgresWriterFence(db.Pool())
	collectionFence := tenancy.NewPostgresCollectionWriterFence(db.Pool())
	flowStore := flowstore.WithTenantWriteFence(
		st.flowStore,
		collectionFence,
	)
	endpointStore := endpointstore.WithTenantWriteFence(
		st.endpointStore,
		collectionFence,
	)
	ebpfStore := ebpfstore.WithTenantWriteFence(
		st.ebpfStore,
		collectionFence,
	)
	otelStore := otelstore.WithTenantWriteFence(
		st.otelStore,
		collectionFence,
	)
	pathStore := pathstore.WithTenantWriteFence(
		st.pathStore,
		collectionFence,
	)
	tenantTSDBWriter := tsdb.WithTenantWriteFence(
		st.tsdbWriter,
		collectionFence,
	)
	ingestWriter := tsdb.WithTenantWriteFence(
		st.ingestWriter,
		collectionFence,
	)
	return &serveRuntime{
		cfg: cfg, db: db, log: log, secretsResolver: secretsResolver,
		resultBus: st.resultBus, tsdbWriter: st.tsdbWriter, promUpstream: st.promUpstream,
		tenantTSDBWriter: tenantTSDBWriter, ingestWriter: ingestWriter,
		pathStore: pathStore, pathCH: st.pathCH, otelStore: otelStore,
		flowStore: flowStore, ebpfStore: ebpfStore, endpointStore: endpointStore, objectStore: st.objectStore,
		subsystemProbes: st.subsystemProbes,
		writerFence:     writerFence,
		ctx:             ctx, stop: stop, g: g, gctx: gctx,
		a2aBroker: a2a.NewBroker(),
	}
}

func (rt *serveRuntime) configureFlowEnrichment() error {
	en, ok := control.BuildEnrichment(rt.cfg, rt.log)
	if !ok {
		if !rt.cfg.PublicDataConsole && !rt.cfg.RPKIListEnabled {
			return nil
		}
		en = opendata.NewEnricher(rt.log, opendata.WithCacheMaxEntries(rt.cfg.FlowEnrichCacheMax))
	}
	if err := rt.followNetworkSources(en); err != nil {
		return err
	}
	async := pipeline.NewAsyncEnricher(en, rt.log)
	rt.flowEnricher = async
	rt.ipEnricher = en
	rt.g.Go(func() error { return async.Run(rt.gctx) })
	rt.g.Go(func() error { return control.FollowRPKIFile(rt.gctx, time.Minute, en, rt.cfg, rt.log) })
	if ok {
		rt.log.Info("open-data enrichment enabled", "mode", "async")
	}
	return nil
}

func (rt *serveRuntime) buildServeEngines() error {
	rt.dispatcher, _ = control.BuildDispatcher(rt.cfg, rt.db.Pool(), rt.log)
	rt.cmdbResolver = control.BuildCMDB(rt.cfg, rt.log)
	rt.tenantBinding = pipeline.NewRegistryBinding(rt.db.Pool())
	rt.neighborStore = store.NewDeviceNeighbors(rt.db.Pool())
	rt.outcomeStore = store.NewDeviceCollectionOutcomes(rt.db.Pool())
	rt.trapStore = store.NewDeviceTraps(rt.db.Pool())
	rt.flowQualityStore = store.NewFlowQualityReceipts(rt.db.Pool())

	var corrOpts []incident.Option
	if rt.dispatcher != nil {
		corrOpts = append(corrOpts, incident.WithObserver(control.NotifyObserver(rt.dispatcher, rt.log)))
		rt.log.Info("on-call/itsm integration enabled", "connectors", len(rt.cfg.NotifyConnectors))
	}
	rt.correlator = control.BuildCorrelator(rt.db.Pool(), rt.cfg.IncidentWindow, rt.log, corrOpts...)

	if rt.cfg.TopologyEngine == "memory" {
		rt.topoStore = topology.NewMemoryStore()
	} else {
		rt.topoStore = topology.NewIndexedStore()
	}
	rt.topoStore = topology.WithTenantWriteFence(rt.topoStore, rt.writerFence)
	rt.log.Info("topology graph enabled", "engine", rt.cfg.TopologyEngine, "ebpf_store", rt.cfg.EBPFStoreMode)

	var costOn, carbonOn, sloOn, complianceOn bool
	var err error
	rt.costEngine, costOn, err = control.BuildCost(rt.cfg, rt.log)
	if err != nil {
		return err
	}
	rt.carbonEngine, carbonOn, err = control.BuildCarbon(rt.cfg, rt.log)
	if err != nil {
		return err
	}
	rt.sloEngine, sloOn, err = control.BuildSLO(rt.cfg, rt.log)
	if err != nil {
		return err
	}
	rt.complianceEngine, complianceOn, err = control.BuildCompliance(rt.cfg, rt.log)
	if err != nil {
		return err
	}
	if rt.auditorFrameworks, err = compliance.LoadFrameworkMappings(rt.cfg.ComplianceFrameworksFile); err != nil {
		return fmt.Errorf("PROBECTL_COMPLIANCE_FRAMEWORKS_FILE: %w", err)
	}
	rt.lic, err = control.BuildLicense(rt.cfg, rt.log)
	if err != nil {
		return err
	}

	outageStore, outageRefresher, outageFeedsOn := control.BuildOutageFeeds(rt.buildable(), rt.log)
	rt.outageRefresher, rt.outageFeedsOn = outageRefresher, outageFeedsOn
	rt.outageEngine, rt.outageOn = control.BuildOutage(rt.cfg, outageStore, rt.ipEnricher, rt.log)
	if rt.outageFeedsOn {
		rt.publicData.Watch(publicdata.Outages, control.OutageFeedsHealth(rt.outageRefresher))
		rt.loop(func(ctx context.Context) error {
			return rt.outageRefresher.Run(ctx, rt.publicData.Switch(publicdata.Outages))
		})
	}
	if rt.outageOn {
		rt.log.Info("outage view enabled", "feeds", rt.publicData.Switch(publicdata.Outages).On(), "scope_resolution", rt.ipEnricher.NamesNetworks())
	}

	rt.rumEngine, rt.rumApps, rt.rumOn, err = control.BuildRUM(rt.cfg, rt.log)
	if err != nil {
		return err
	}
	if rt.rumOn {
		rt.log.Info("rum convergence enabled", "apps", len(rt.rumApps))
	}

	rt.tlsPostures = threat.NewPostureStore(0)
	rt.endpointViews = endpoint.NewRepository(rt.endpointStore, endpoint.NewSnapshotStore(0))
	rt.latestResults = control.NewLatestResults(0)
	rt.causes = control.NewCauseFinder(rt.db.Pool(), rt.latestResults, rt.log)
	// Hop geolocation is exclusively operator-supplied (never fetched): a
	// malformed table fails closed to "no enrichment" with a loud log.
	if rt.cfg.HopGeoFile != "" {
		table, geoErr := path.LoadGeoTable(rt.cfg.HopGeoFile)
		if geoErr != nil {
			rt.log.Warn("hop geo table disabled", "file", rt.cfg.HopGeoFile, "error", geoErr)
		} else {
			rt.hopGeo = table
			rt.log.Info("hop geo table loaded", "file", rt.cfg.HopGeoFile)
		}
	}
	rt.alertingActive = false
	_ = costOn
	_ = carbonOn
	_ = sloOn
	_ = complianceOn
	return rt.loadEnrollment()
}

func (rt *serveRuntime) loadEnrollment() error {
	enrollSvc, enrollErr := enroll.Load(context.Background(), rt.db.Pool(), rt.log)
	switch {
	case enrollErr == nil:
		rt.enrollSvc = enrollSvc
		rt.log.Info("agent enrollment enabled (SVID issuance active)", "leaf_ttl", enroll.DefaultLeafTTL.String())
	case errors.Is(enrollErr, store.ErrAgentCANotInitialized):
		rt.log.Info("agent enrollment not configured (run: probectl-control agent-ca init)")
	default:
		return fmt.Errorf("load agent enrollment service: %w", enrollErr)
	}
	return nil
}

// warnIfUIPlaceholder says at startup when the binary carries only the
// placeholder page at /ui/, which is what a from-source build embeds until the
// web bundle is built into it.
func warnIfUIPlaceholder(log *slog.Logger, bundled bool) {
	if bundled {
		return
	}
	log.Warn("web UI is not bundled in this binary: /ui/ serves a placeholder page; " +
		"run `make ui` and rebuild the control plane to embed the real UI (the API at /v1 works either way)")
}

func (rt *serveRuntime) buildAPIServer() error {
	warnIfUIPlaceholder(rt.log, webui.Bundled())
	rt.srv = control.New(rt.cfg, rt.log, rt.db, rt.db.Pool(), rt.pathStore, nil).
		WithDispatcher(rt.dispatcher).
		WithEndpointPackageStore(rt.objectStore).
		WithFlowStore(rt.flowStore).
		WithFlowQualityReceipts(rt.flowQualityStore).
		WithOTelStore(rt.otelStore).
		WithTSDB(rt.tsdbWriter).
		WithPromUpstream(rt.promUpstream).
		WithTSDBIngest(rt.tenantTSDBWriter).
		WithCMDB(rt.cmdbResolver).
		WithTLSPosture(rt.tlsPostures).
		WithOpenDataStatus(rt.ipEnricher, rt.iocStore, rt.iocRefresher).
		WithPublicData(rt.publicData).
		WithEndpointViews(rt.endpointViews).
		WithLatestResults(rt.latestResults).
		WithCauseFinder(rt.causes).
		WithCoverageEvidence().
		WithHopGeo(rt.hopGeo).
		WithHopIdentity(rt.ipEnricher, rt.cfg.PathRDNS).
		WithOwnNames(rt.cfg.OwnRDNS).
		WithPathChangeObserver(control.NotifyObserver(rt.dispatcher, rt.log)).
		WithRouterWatch(control.NotifyObserver(rt.dispatcher, rt.log)).
		WithSecrets(rt.secretsResolver).
		WithTopology(rt.topoStore).
		WithDeviceNeighbors(rt.neighborStore).
		WithDeviceCollectionOutcomes(rt.outcomeStore).
		WithDeviceTraps(rt.trapStore).
		WithDeviceInventoryReferences(buildDeviceInventoryReferences(rt.gctx, rt.cfg, rt.log)).
		WithEBPFStore(rt.ebpfStore).
		// PLAT-06/RTP-08/WEB-26: durable device syslog + config archive + inventory
		// saved views (survive restart, shared across replicas) instead of the
		// process-memory defaults.
		WithDeviceOps(device.NewPostgresOpsStore(rt.db.Pool())).
		WithInventoryViews(inventory.NewPostgresViewStore(rt.db.Pool())).
		WithFlowQueryFilters(flow.NewPostgresQueryFilterStore(rt.db.Pool(), rt.cfg.FlowQueryLibraryBytes, audit.TenantRecord)).
		WithFlowQueryViews(flow.NewPostgresQueryViewStore(rt.db.Pool(), rt.cfg.FlowQueryLibraryBytes, audit.TenantRecord)).
		WithCost(rt.costEngine).
		WithCarbon(rt.carbonEngine).
		// PLAT-09: external-backend reachability probes so an outage of the bus,
		// TSDB, ClickHouse event store or object store is visible on
		// /v1/diagnostics instead of silently reported healthy.
		WithSubsystemProbes(rt.subsystemProbes)
	if rt.sloEngine != nil {
		rt.srv.WithSLO(rt.sloEngine)
	}
	if ch, ok := otelstore.ClickHouseStore(rt.otelStore); ok {
		ch.WithMetrics(rt.srv.Metrics())
	}
	if rt.ipEnricher != nil {
		rt.ipEnricher.WithMetrics(rt.srv.Metrics())
	}
	if rt.enrollSvc != nil {
		rt.srv.SetEnrollService(rt.enrollSvc)
	}
	singletons, err := cluster.NewSingletonCoordinator(rt.db.Pool(), "control-background",
		rt.cfg.SingletonLeaseInterval, rt.log)
	if err != nil {
		return fmt.Errorf("cluster singleton coordinator: %w", err)
	}
	rt.singletons = singletons.WithMetrics(rt.srv.Metrics())
	if rt.complianceEngine != nil {
		rt.srv.WithCompliance(rt.complianceEngine)
	}
	rt.srv.WithAuditorFrameworks(rt.auditorFrameworks)
	if rt.outageOn {
		rt.srv.WithOutage(rt.outageEngine)
	}
	if rt.outageFeedsOn {
		rt.srv.WithOutageFeeds(rt.outageRefresher)
	}
	if rt.rumOn {
		rt.srv.WithRUM(rt.rumEngine, rt.rumApps, rt.publishRUMEvent, rt.cfg.RUMRatePerMin)
	}
	rt.srv.WithLicense(rt.lic)
	// DPR-101: sensitive-read audit events deferred during a failover are
	// appended once the writer is usable again. FX-48 (F33): with a spool
	// directory they are durable first, and what a crashed process left is
	// replayed.
	if rt.cfg.AuditSpoolDir != "" {
		if err := rt.srv.WithAuditSpool(rt.gctx, rt.cfg.AuditSpoolDir); err != nil {
			return fmt.Errorf("audit spool: %w", err)
		}
	}
	rt.g.Go(func() error { rt.srv.RunDeferredAudit(rt.gctx); return nil })
	// DPR-109: the per-replica view consumer groups abandoned by processes that
	// are gone (every restart and every rolling upgrade leaves a full set) are
	// deleted, so they stop piling up on the broker and stop reading as huge
	// permanent backlogs on every consumer-lag view.
	rt.g.Go(func() error {
		control.RunViewGroupSweep(rt.gctx, rt.resultBus, rt.cfg.ViewGroupSweep, rt.srv.Metrics(), rt.log)
		return nil
	})
	// DPR-102: the loaded license and every state transition (active -> grace
	// -> read-only, or a swapped file) land in the provider audit stream.
	rt.g.Go(func() error {
		control.RunLicenseAudit(rt.gctx, rt.lic, func(ctx context.Context, action, target string, data map[string]any) error {
			_, err := audit.ProviderAppend(ctx, rt.db.Pool(), "system", action, target, data)
			return err
		}, 0, rt.log)
		return nil
	})
	rt.configureFairness()
	rt.srv.WithA2ABroker(rt.a2aBroker)
	if err := rt.configureTestSync(); err != nil {
		return err
	}
	if err := rt.configureEvidenceSigning(); err != nil {
		return err
	}
	if hn, herr := os.Hostname(); herr == nil && hn != "" {
		control.SetInstanceGroupSuffix(hn)
	}
	registerLossGauges(rt.srv.Metrics(), rt.resultBus, rt.tsdbWriter)
	registerAgentRegistryGauges(rt.srv.Metrics(), rt.db.Pool())
	registerClickHouseBreakerGauges(rt.srv.Metrics(), rt.pathCH, rt.flowStore)
	rt.g.Go(func() error {
		fairness.RunMetrics(rt.gctx, rt.tenantTSDBWriter, rt.fairGate, 30*time.Second, rt.log)
		return nil
	})
	// probectl_agent_up feeds the default "Agent offline" rule: the 0 has to
	// be written, because a series that stops arriving keeps its last value.
	rt.g.Go(func() error {
		control.RunAgentLiveness(rt.gctx, rt.db.Pool(), rt.tenantTSDBWriter, 30*time.Second, rt.log)
		return nil
	})
	supportStart := time.Now()
	rt.g.Go(func() error {
		support.RunSelfMetrics(rt.gctx, rt.tsdbWriter, supportStart, 30*time.Second, rt.log)
		return nil
	})
	return nil
}

// l7IngestStrip returns the deployment's one D-43 ingest strip: each tenant's
// floor read from its governance row (cached), the regulated profile clamping
// every floor to at least metadata, every strip counted on /metrics.
func (rt *serveRuntime) l7IngestStrip() *control.L7IngestStrip {
	// Consumers are built inside their supervised goroutines: build once.
	rt.l7stripOnce.Do(func() {
		var floors *govern.PolicyStore
		if rt.db != nil && rt.db.Pool() != nil {
			floors = govern.NewPolicyStore(rt.db.Pool())
		}
		rt.l7strip = control.NewL7IngestStrip(floors, rt.cfg.DeploymentProfile == "regulated", rt.log).
			WithMetrics(rt.srv.Metrics())
		if rt.tenantBinding != nil {
			// S10: a pooled-lane record's floor is read only once its
			// (tenant, agent) pair verifies.
			rt.l7strip.WithTenantBinding(rt.tenantBinding)
		}
		rt.srv.WithL7IngestStrip(rt.l7strip)
	})
	return rt.l7strip
}

func (rt *serveRuntime) startTopologyConsumer() {
	rt.g.Go(func() error { return control.NewRouterMap(rt.db.Pool(), rt.topoStore, rt.log).Run(rt.gctx) })
	rt.g.Go(func() error {
		return superviseBusLaneRestart(rt.gctx, "topology-consumer", rt.log, func(ctx context.Context, snap busLaneSnapshot) error {
			return control.NewTopologyConsumer(rt.resultBus, rt.topoStore, rt.log).
				WithTenantBinding(rt.tenantBinding).
				WithNamespaceTenants(snap.tenants).
				WithEBPFStore(rt.ebpfStore).
				WithL7IngestStrip(rt.l7IngestStrip()).
				WithDeviceNeighborStore(rt.neighborStore).
				WithDeviceCollectionOutcomeStore(rt.outcomeStore).
				WithStrictTenantLanes(rt.cfg.IngestStrictTenantLanes).
				WithMetrics(rt.srv.Metrics()).
				Run(ctx)
		})
	})
}

func (rt *serveRuntime) publishRUMEvent(ctx context.Context, tenant string, payload []byte) error {
	t, rerr := tenancy.CurrentRouter().TargetsFor(ctx, tenant)
	if rerr != nil {
		return fmt.Errorf("isolation routing unavailable (fail closed): %w", rerr)
	}
	topic, terr := bus.TopicFor(t.BusNamespace, bus.RUMEventsTopic)
	if terr != nil {
		return terr
	}
	return rt.resultBus.Publish(ctx, topic, []byte(tenant), payload)
}

func (rt *serveRuntime) configureFairness() {
	rt.fairGate = newFairnessGate(rt.cfg, rt.db.Pool())
	rt.srv.WithFairness(rt.fairGate)
}

func (rt *serveRuntime) configureTestSync() error {
	tsPriv, tsPub, generated, from, err := loadTestSyncSigningKey(rt.cfg)
	if err != nil || tsPriv == nil {
		return err
	}
	src, err := testsync.NewSource(rt.db.Pool(), tsPriv)
	if err != nil {
		return err
	}
	rt.testSync = src
	rt.srv.WithTestSync(src)
	if generated {
		rt.log.Warn("generated the test-bundle signing key; back it up — agents enrolled against it verify bundles with its public half",
			"key_file", rt.cfg.TestSyncSigningKeyFile)
	}
	rt.log.Info("central test distribution enabled (signed bundles, agent pull over mTLS)",
		"key_source", from,
		"public_key_fingerprint", fmt.Sprintf("sha256:%x", crypto.Hash(tsPub)))
	return nil
}

// loadTestSyncSigningKey resolves the test-bundle signing key (G9): the
// inline, secret-injected PROBECTL_TESTSYNC_SIGNING_KEY (base64 PKCS#8 PEM, one
// identity for every HA replica) wins over the single-node
// PROBECTL_TESTSYNC_SIGNING_KEY_FILE, which is generated on first boot. Neither
// set returns a nil key: central test distribution stays off. from names the
// source for the startup log, never the key.
func loadTestSyncSigningKey(cfg *config.Config) (priv, pub []byte, generated bool, from string, err error) {
	switch {
	case strings.TrimSpace(cfg.TestSyncSigningKey) != "":
		priv, err = base64.StdEncoding.DecodeString(strings.TrimSpace(cfg.TestSyncSigningKey))
		if err != nil {
			return nil, nil, false, "", fmt.Errorf("testsync signing key (PROBECTL_TESTSYNC_SIGNING_KEY) is not valid base64: %w", err)
		}
		pub, err = crypto.PublicPEMFromPrivate(priv)
		if err != nil {
			return nil, nil, false, "", fmt.Errorf("testsync signing key (PROBECTL_TESTSYNC_SIGNING_KEY): %w", err)
		}
		return priv, pub, false, "PROBECTL_TESTSYNC_SIGNING_KEY", nil
	case cfg.TestSyncSigningKeyFile != "":
		priv, pub, generated, err = crypto.LoadOrGenerateEd25519KeyFile(cfg.TestSyncSigningKeyFile)
		if err != nil {
			return nil, nil, false, "", fmt.Errorf("testsync signing key: %w", err)
		}
		return priv, pub, generated, cfg.TestSyncSigningKeyFile, nil
	default:
		return nil, nil, false, "", nil
	}
}

// testBundles is the agent transport's view of the test-sync source; a typed
// nil must not become a non-nil interface (that would turn "distribution off"
// into a nil-pointer panic on the first pull).
func (rt *serveRuntime) testBundles() agenttransport.TestBundles {
	if rt.testSync == nil {
		return nil
	}
	return rt.testSync
}

func (rt *serveRuntime) configureEvidenceSigning() error {
	var privatePEM []byte
	var publicPEM []byte
	var generated bool
	var err error
	switch {
	case strings.TrimSpace(rt.cfg.EvidenceSigningKey) != "":
		privatePEM, err = base64.StdEncoding.DecodeString(strings.TrimSpace(rt.cfg.EvidenceSigningKey))
		if err != nil {
			return fmt.Errorf("evidence signing key is not valid base64: %w", err)
		}
		publicPEM, err = crypto.PublicPEMFromPrivate(privatePEM)
	case rt.cfg.EvidenceSigningKeyFile != "":
		privatePEM, publicPEM, generated, err = crypto.LoadOrGenerateEd25519KeyFile(rt.cfg.EvidenceSigningKeyFile)
	default:
		return nil
	}
	if err != nil {
		return fmt.Errorf("evidence signing key: %w", err)
	}
	rt.srv.WithEvidenceSigningKey(privatePEM)
	if generated {
		rt.log.Warn("generated incident-evidence signing key; back up and publish its public fingerprint",
			"key_file", rt.cfg.EvidenceSigningKeyFile)
	}
	rt.log.Info("offline-verifiable incident evidence export enabled",
		"public_key_fingerprint", fmt.Sprintf("sha256:%x", crypto.Hash(publicPEM)))
	return nil
}

func (rt *serveRuntime) startLifecycleAndServe() error {
	lifeEngine, worm, err := startHAAndTenantLifecycle(rt.gctx, rt.g, rt.cfg, rt.db, rt.log,
		rt.srv, rt.singletons, rt.tsdbWriter, rt.flowStore, rt.lifecyclePathStore(), rt.topoStore, rt.lifecycleOTLPStore(), rt.lifecycleEBPFStore(), rt.objectStore)
	if err != nil {
		return err
	}
	rt.lifeEngine = lifeEngine
	rt.lifeEngine.WithEndpointRetention(rt.endpointViews)
	rt.lifeEngine.WithEndpointEvents(rt.endpointStore)
	// DPR-200: give the tamper-evident audit export an operator-facing state.
	// Before this it had a Prometheus counter and a log line, and a deployment
	// whose WORM volume was 100% full reported `overall: ok`.
	if worm != nil {
		rt.srv.WithAuditWORMStatus(worm.ExportStatus)
	}
	if err := attachEE(rt.gctx, rt.srv, rt.cfg, rt.log, rt.lic, rt.db.Pool(), rt.latestResults,
		rt.flowStore, rt.pathCH, rt.ebpfStore, rt.otelStore, rt.endpointStore, rt.lifeEngine,
		worm, rt.secretsResolver, rt.fairGate, rt.topoStore, rt.singletons); err != nil {
		return err
	}
	cache, err := configuredFlowSnapshotCache(rt.cfg)
	if err != nil {
		return err
	}
	// Resolve the final edition/isolation router after attachEE installs it.
	rt.srv.WithFlowSnapshotStorage(control.FlowSnapshotStorage{
		Pool: rt.db.Pool(), Objects: rt.objectStore, Router: tenancy.CurrentRouter(),
		Fence: rt.writerFence, DeploymentRetentionDays: rt.cfg.FlowRetentionDays, Cache: cache,
	})
	if err := rt.singletons.Register("flow-snapshot-expiry", func(ctx context.Context, token cluster.LeaseToken) error {
		rt.lifeEngine.RunFlowSnapshotExpiry(tenancy.WithTxGuard(ctx, cluster.LeaseGuard(token)), time.Minute)
		return nil
	}); err != nil {
		return err
	}
	channelDeps, err := control.BuildAlertChannelDeps(rt.cfg, rt.secretsResolver.Resolve, rt.log)
	if err != nil {
		return err
	}
	channelDeps.Brand = rt.srv.OutputBrand
	channelDeps.About = rt.srv.AlertAbout
	channelDeps.InternalClient = control.AlertInternalClient(rt.db.Pool(), rt.cfg.AlertWebhookCAFile)
	rt.srv.WithAlertChannelDeps(channelDeps)
	if sup, ok := control.BuildAlertEvaluatorSupervisor(rt.db.Pool(), rt.tsdbWriter, channelDeps,
		rt.cfg.AlertEvalInterval, control.AlertSink(rt.correlator, rt.log, rt.causes, control.ProbeAlertDescriber(rt.db.Pool(), rt.latestResults, rt.topoStore, rt.endpointViews)), rt.log,
		func(tenant string, src control.AlertStateSource) { rt.srv.WithAlertState(tenant, src) },
		func(tenant string) { rt.srv.WithoutAlertState(tenant) },
		control.AlertTagDependencies{Gate: rt.fairGate, FlowStore: rt.flowStore, Queries: rt.srv, IncidentWindow: rt.cfg.IncidentWindow, IncidentObserver: control.NotifyObserver(rt.dispatcher, rt.log)}); ok {
		rt.alertingActive = true
		if err := rt.singletons.Register("alert-evaluator", func(ctx context.Context, _ cluster.LeaseToken) error {
			// The default rules about lost packets, poor calls and slow ways judge what this writes.
			go control.RunConnectionQuality(ctx, rt.db.Pool(), rt.latestResults, rt.tenantTSDBWriter, 30*time.Second, rt.log)
			sup.Run(ctx)
			return nil
		}); err != nil {
			return err
		}
	} else {
		rt.log.Warn("ALERTING INACTIVE: no query backend wired in this profile — stored rules will NOT evaluate")
	}
	if err := rt.registerIncidentJobs(channelDeps); err != nil {
		return err
	}
	if reports, ok := control.BuildDashboardReportSupervisor(rt.db.Pool(), time.Minute, rt.log); ok {
		reports.WithReportSources(rt.srv)
		if err := rt.singletons.Register("dashboard-report-scheduler", func(ctx context.Context, token cluster.LeaseToken) error {
			reports.Run(tenancy.WithTxGuard(ctx, cluster.LeaseGuard(token)))
			return nil
		}); err != nil {
			return err
		}
	}
	rt.srv.WithAlertingActive(rt.alertingActive)
	rt.srv.WithCorrelationActive(rt.correlator != nil)
	if rt.dispatcher != nil {
		// Recovery runs immediately. Edition assembly has now attached the
		// customer brand resolver and installed the tenant isolation router.
		rt.g.Go(func() error {
			rt.dispatcher.RunReconciler(rt.gctx, time.Minute)
			return nil
		})
	}
	rt.g.Go(func() error { return rt.srv.Run(rt.gctx) })
	return nil
}

// lifecycleEBPFStore exposes the concrete backend only to lifecycle capability
// discovery. Ingest, API, and edition wiring continue to use rt.ebpfStore so
// every production Insert remains protected by the durable writer fence.
// registerIncidentJobs tells the tenants' channels about incidents, sends them their
// summaries, sends test results to the tenants' OpenTelemetry receivers, and ends the
// incidents in which everything is over.
func (rt *serveRuntime) registerIncidentJobs(channels alert.ChannelDeps) error {
	jobs := map[string]func(context.Context) error{
		"incident-messages": control.NewIncidentMessenger(rt.db.Pool(), channels, rt.log).Run,
		"channel-summaries": control.NewChannelSummaries(rt.srv, channels, rt.log).Run,
		"otlp-exports":      control.NewOTLPExporter(rt.srv, channels, rt.log).Run,
		"router-watch":      rt.srv.RouterWatch().Run,
	}
	if rt.cfg.IncidentQuietAfter > 0 {
		ended := func(ctx context.Context, inc incident.Incident) {
			if rt.dispatcher != nil {
				rt.dispatcher.Resolved(ctx, inc, "probectl")
			}
		}
		jobs["incident-endings"] = control.NewIncidentEnder(rt.db.Pool(), rt.cfg.IncidentWindow, rt.cfg.IncidentQuietAfter, ended, rt.log).Run
	}
	for name, run := range jobs {
		if err := rt.singletons.Register(name, func(ctx context.Context, token cluster.LeaseToken) error {
			return run(tenancy.WithTxGuard(ctx, cluster.LeaseGuard(token)))
		}); err != nil {
			return err
		}
	}
	return nil
}

func (rt *serveRuntime) lifecycleEBPFStore() ebpfstore.Store {
	return ebpfstore.UnderlyingStore(rt.ebpfStore)
}

// lifecycleOTLPStore exposes the concrete backend only to lifecycle capability
// discovery. Ingest, API, and edition wiring continue to use rt.otelStore so
// every production span and log write remains protected by the writer fence.
func (rt *serveRuntime) lifecycleOTLPStore() otelstore.Store {
	return otelstore.UnderlyingStore(rt.otelStore)
}

// lifecyclePathStore exposes the concrete backend only to lifecycle capability
// discovery. API, MCP, and result ingestion retain rt.pathStore so every direct
// or batched backend write remains protected by the writer fence.
func (rt *serveRuntime) lifecyclePathStore() pathstore.Store {
	return pathstore.UnderlyingStore(rt.pathStore)
}

func (rt *serveRuntime) startIngestConsumers() {
	rt.g.Go(rt.runDeviceCounterConsumer)
	if snap, err := loadBusLaneSnapshot(rt.gctx); err == nil {
		rt.nsTenants = snap.tenants
		if len(snap.namespaces) > 0 {
			rt.log.Info("isolation: consuming namespaced result lanes", "namespaces", snap.namespaces)
		}
	} else {
		rt.log.Warn("isolation: bus namespaces unavailable; consuming shared lanes only", "error", err.Error())
	}
	rt.g.Go(func() error {
		return superviseBusLaneRestart(rt.gctx, "result-pipeline", rt.log, func(ctx context.Context, snap busLaneSnapshot) error {
			rt.awaitMetricsStore(ctx, "results")
			return buildResultPipelineConsumer(rt.cfg, rt.resultBus, rt.ingestWriter, rt.log,
				snap.namespaces, snap.tenants, rt.tenantBinding, rt.fairGate, rt.srv.Metrics()).Run(ctx)
		})
	})
	rt.g.Go(func() error {
		return superviseBusLaneRestart(rt.gctx, "flow-pipeline", rt.log, func(ctx context.Context, snap busLaneSnapshot) error {
			return pipeline.NewFlowConsumer(rt.resultBus, rt.flowStore, rt.flowEnricher, rt.log).
				WithServiceRanges(rt.ipEnricher, int64(rt.cfg.FlowEnrichServiceMemoryBytes)).
				WithRoutingCaptureStore(rt.db.Pool(), store.BGPRoutingBudget{MemoryBytes: int64(rt.cfg.PublicRoutingMemoryBytes), WorkUnits: int64(rt.cfg.PublicRoutingWorkUnits), StateBytes: int64(rt.cfg.BGPRoutingCaptureStateBytes), LeaseDuration: time.Minute, PublicSourceMaxAge: rt.cfg.PublicRoutingMaxAge}, rt.ipEnricher).
				WithTenantBinding(rt.tenantBinding).
				WithNamespaceTenants(snap.tenants).
				WithStrictTenantLanes(rt.cfg.IngestStrictTenantLanes).
				WithFairness(rt.fairGate).
				WithMetrics(rt.srv.Metrics()).
				Run(ctx)
		})
	})
	rt.g.Go(func() error {
		return superviseBusLaneRestart(rt.gctx, "flow-quality-pipeline", rt.log, func(ctx context.Context, snap busLaneSnapshot) error {
			return pipeline.NewFlowQualityConsumer(rt.resultBus, rt.flowQualityStore, rt.log).
				WithTenantBinding(rt.tenantBinding).
				WithNamespaceTenants(snap.tenants).
				WithStrictTenantLanes(rt.cfg.IngestStrictTenantLanes).
				WithMetrics(rt.srv.Metrics()).
				Run(ctx)
		})
	})
	rt.g.Go(func() error {
		// D-60: the durable SNMP trap read model (GET /v1/device/traps).
		return superviseBusLaneRestart(rt.gctx, "device-traps", rt.log, func(ctx context.Context, snap busLaneSnapshot) error {
			return pipeline.NewDeviceTrapConsumer(rt.resultBus, rt.trapStore, rt.log).
				WithTenantBinding(rt.tenantBinding).
				WithNamespaceTenants(snap.tenants).
				WithStrictTenantLanes(rt.cfg.IngestStrictTenantLanes).
				WithMetrics(rt.srv.Metrics()).
				Run(ctx)
		})
	})
	var lines pipeline.LineSpeeds
	if rt.db != nil && rt.db.Pool() != nil {
		lines = control.NewLineSpeeds(rt.db.Pool(), rt.log)
	}
	rt.g.Go(func() error {
		return superviseBusLaneRestart(rt.gctx, "device-pipeline", rt.log, func(ctx context.Context, snap busLaneSnapshot) error {
			rt.awaitMetricsStore(ctx, "device")
			return pipeline.NewDeviceConsumer(rt.resultBus, rt.ingestWriter, rt.log).
				WithLineSpeeds(lines).
				WithFairness(rt.fairGate).
				WithCardinalityCaps(rt.cfg.IngestMaxSeriesPerAgent, rt.cfg.IngestMaxSeriesPerTenant).
				WithMetrics(rt.srv.Metrics()).
				WithTenantBinding(rt.tenantBinding).
				WithNamespaceTenants(snap.tenants).
				WithStrictTenantLanes(rt.cfg.IngestStrictTenantLanes).
				Run(ctx)
		})
	})
	rt.g.Go(func() error {
		return superviseBusLaneRestart(rt.gctx, "endpoint-view", rt.log, func(ctx context.Context, snap busLaneSnapshot) error {
			return control.NewEndpointViewConsumer(rt.resultBus, rt.endpointViews, rt.log).
				WithTenantBinding(rt.tenantBinding).
				WithStrictTenantLanes(rt.cfg.IngestStrictTenantLanes).
				WithNamespaceTenants(snap.tenants).
				Run(ctx)
		})
	})
	rt.g.Go(func() error {
		return superviseBusLaneRestart(rt.gctx, "endpoint-events", rt.log, func(ctx context.Context, snap busLaneSnapshot) error {
			return control.NewEndpointEventConsumer(rt.resultBus, rt.endpointViews, rt.log).
				WithTenantBinding(rt.tenantBinding).
				WithStrictTenantLanes(rt.cfg.IngestStrictTenantLanes).
				WithNamespaceTenants(snap.tenants).
				Run(ctx)
		})
	})
	rt.resultViewSinks = append(rt.resultViewSinks, control.ResultSink{
		Name: "result-view", Fn: control.NewResultViewConsumer(rt.resultBus, rt.latestResults, rt.log).SinkResult})
}

func (rt *serveRuntime) awaitMetricsStore(ctx context.Context, lane string) {
	awaitMetricsStore(ctx, rt.log, lane, tsdbReachabilityProbe(rt.promUpstream), metricsStoreWaitLimit, metricsStoreWaitPause)
}

func (rt *serveRuntime) startSLOAndComplianceConsumers() {
	if rt.sloEngine != nil {
		rt.g.Go(func() error {
			return superviseBusLaneRestart(rt.gctx, "slo-consumer", rt.log, func(ctx context.Context, snap busLaneSnapshot) error {
				return control.NewSLOConsumer(rt.resultBus, rt.sloEngine, rt.correlator, rt.log).
					WithNamespaceTenants(snap.tenants).
					Run(ctx)
			})
		})
		if rt.db != nil && rt.db.Pool() != nil {
			// FX-48 (F42): keep tenant-authored SLOs in step on this replica.
			refresher := control.NewSLODefinitionRefresher(rt.db.Pool(), rt.sloEngine, rt.log).
				WithHistoryRestore(rt.srv.RestoreSLO).                  // a restart keeps each SLO's window
				WithMetricSource(rt.srv.MetricSLOReader(rt.correlator)) // SLOs over the tenant's own counters
			rt.g.Go(func() error { return refresher.Run(rt.gctx) })
		}
	}
	if rt.complianceEngine != nil {
		withDB := rt.db != nil && rt.db.Pool() != nil
		// FX-48 (F43): fix the restore handover before the first observation counts.
		restore := withDB && rt.srv.EnableComplianceRestore()
		rt.g.Go(func() error {
			return superviseBusLaneRestart(rt.gctx, "compliance-consumer", rt.log, func(ctx context.Context, snap busLaneSnapshot) error {
				cc := control.NewComplianceConsumer(rt.resultBus, rt.complianceEngine, rt.correlator, rt.log).
					WithSIEM(rt.siemSink).
					WithTenantBinding(rt.tenantBinding).
					WithStrictTenantLanes(rt.cfg.IngestStrictTenantLanes).
					WithL7IngestStrip(rt.l7IngestStrip()).
					WithNamespaceTenants(snap.tenants)
				if rt.db != nil && rt.db.Pool() != nil {
					cc = cc.WithAlertGate(control.NewPGComplianceGate(rt.db.Pool(), rt.cfg.ComplianceRealert)) // DPR-073, DPR-110
				}
				return cc.Run(ctx)
			})
		})
		if withDB {
			rebuild := rt.srv.RestoreCompliance // a restart or a new policy keeps the verdicts on past traffic
			if !restore {
				rebuild = nil
			}
			refresher := control.NewComplianceRefresher(rt.db.Pool(), rt.complianceEngine, rebuild, rt.log)
			rt.g.Go(func() error { return refresher.Run(rt.gctx) })
		}
	}
}

func (rt *serveRuntime) startCostCarbonConsumers() {
	once := flowstore.NewOnceLive(rt.flowStore, rt.log)
	if rt.costEngine != nil {
		withDB := rt.db != nil && rt.db.Pool() != nil
		// FX-48 (F41): fix the restore handover before the first flow counts.
		restore := withDB && rt.srv.EnableCostRestore()
		rt.g.Go(func() error {
			return superviseBusLaneRestart(rt.gctx, "cost-consumer", rt.log, func(ctx context.Context, snap busLaneSnapshot) error {
				cc := control.NewCostConsumer(rt.resultBus, rt.costEngine, rt.correlator, rt.log).
					WithOnce(once).
					WithTenantBinding(rt.tenantBinding).
					WithStrictTenantLanes(rt.cfg.IngestStrictTenantLanes).
					WithNamespaceTenants(snap.tenants)
				if rt.db != nil && rt.db.Pool() != nil {
					cc = cc.WithBudgetGate(control.NewPGCostBudgetGate(rt.db.Pool())) // DPR-080
				}
				return cc.Run(ctx)
			})
		})
		if withDB {
			// FX-48 (F41): keep tenants' own cost maps in step on this replica.
			refresher := control.NewCostMapsRefresher(rt.db.Pool(), rt.costEngine, rt.log)
			if restore {
				refresher = refresher.WithHistoryRestore(rt.srv.RestoreCost) // a restart keeps month-to-date totals
			}
			rt.g.Go(func() error { return refresher.Run(rt.gctx) })
		}
	}
	if rt.carbonEngine != nil {
		rt.g.Go(func() error {
			return superviseBusLaneRestart(rt.gctx, "carbon-consumer", rt.log, func(ctx context.Context, snap busLaneSnapshot) error {
				return control.NewCarbonConsumer(rt.resultBus, rt.carbonEngine, rt.log).
					WithOnce(once).
					WithTenantBinding(rt.tenantBinding).
					WithStrictTenantLanes(rt.cfg.IngestStrictTenantLanes).
					WithNamespaceTenants(snap.tenants).
					Run(ctx)
			})
		})
	}
}

func (rt *serveRuntime) startOutageRUMConsumers() {
	if rt.outageOn {
		oc := control.NewOutageConsumer(rt.resultBus, rt.outageEngine, rt.correlator, rt.log).
			WithNamespaceTenants(rt.nsTenants)
		rt.resultSinks = append(rt.resultSinks, control.ResultSink{Name: "outage-vantage", Fn: oc.SinkResult})
	}
	if rt.rumOn {
		rc := control.NewRUMConsumer(rt.resultBus, rt.rumEngine, rt.correlator, rt.log)
		rt.resultSinks = append(rt.resultSinks, control.ResultSink{Name: "rum-synthetic", Fn: rc.SinkResult})
		rt.g.Go(func() error {
			return superviseBusLaneRestart(rt.gctx, "rum-views", rt.log, func(ctx context.Context, snap busLaneSnapshot) error {
				return control.NewRUMConsumer(rt.resultBus, rt.rumEngine, rt.correlator, rt.log).
					WithNamespaceTenants(snap.tenants).
					RunViews(ctx)
			})
		})
	}
}

func (rt *serveRuntime) startBGPIncidentConsumer() {
	rt.g.Go(func() error {
		return superviseBusLaneRestart(rt.gctx, "bgp-incident-consumer", rt.log, func(ctx context.Context, snap busLaneSnapshot) error {
			return control.NewBGPIncidentConsumer(rt.resultBus, rt.correlator, rt.log).
				WithSIEM(rt.siemSink). // DPR-079
				WithNamespaceTenants(snap.tenants).
				WithStrictTenantLanes(rt.cfg.IngestStrictTenantLanes).
				Run(ctx)
		})
	})
}

func (rt *serveRuntime) startSignalConsumers() error {
	if err := rt.startSIEM(); err != nil {
		return err
	}
	if err := rt.startPublicRoutes(); err != nil {
		return err
	}
	rt.startThreatIntel()
	rt.startTopologyConsumer()
	rt.startCostCarbonConsumers()
	rt.startOutageRUMConsumers()
	rt.startBGPIncidentConsumer()
	rt.startSLOAndComplianceConsumers()
	if err := rt.startNDR(); err != nil {
		return err
	}
	rt.startTLSPostureSinks()
	rt.g.Go(func() error {
		return superviseBusLaneRestart(rt.gctx, "result-fan", rt.log, func(ctx context.Context, snap busLaneSnapshot) error {
			return control.NewResultFan(rt.resultBus, rt.log, rt.resultSinks...).
				WithNamespaceTenants(snap.tenants).
				Run(ctx)
		})
	})
	rt.g.Go(func() error {
		return superviseBusLaneRestart(rt.gctx, "result-read-views", rt.log, func(ctx context.Context, snap busLaneSnapshot) error {
			return control.NewResultFan(rt.resultBus, rt.log, rt.resultViewSinks...).
				WithViewGroup("result-read-views").
				WithNamespaceTenants(snap.tenants).
				Run(ctx)
		})
	})
	rt.g.Go(func() error {
		return superviseBusLaneRestart(rt.gctx, "coverage-evidence", rt.log, func(ctx context.Context, snap busLaneSnapshot) error {
			return control.NewCoverageEvidenceConsumer(rt.resultBus, rt.db.Pool(), rt.tenantBinding,
				rt.log).WithNamespaceTenants(snap.tenants).Run(ctx)
		})
	})
	return nil
}

func (rt *serveRuntime) startSIEM() error {
	if err := rt.startProviderSIEM(); err != nil {
		return err
	}
	fwd, siemOn := control.BuildSIEM(rt.cfg, rt.log)
	if !siemOn {
		return nil
	}
	queue := control.NewSIEMQueue(rt.db.Pool(), fwd, rt.cfg.SIEMBufferSize, rt.log)
	queue.RegisterMetrics(rt.srv.Metrics())
	rt.siemSink = queue
	rt.srv.WithSIEMRunningProbe(queue.Running)
	rt.srv.WithSIEMFailingProbe(fwd.Failing)
	rt.g.Go(func() error { return fwd.Run(rt.gctx) }) // events the database could not take
	rt.g.Go(func() error { return queue.Run(rt.gctx) })
	poller := control.NewSIEMAuditPoller(rt.db.Pool(), fwd, rt.cfg.SIEMRedactKeys, rt.cfg.SIEMAuditIdentity != "pseudonymize", rt.cfg.SIEMPollInterval, rt.log).
		WithQueue(queue)
	poller.RegisterMetrics(rt.srv.Metrics()) // AUD-16: per-tenant export backlog (aggregate, OPS-005).
	if err := rt.singletons.Register("siem-audit-poller", func(ctx context.Context, _ cluster.LeaseToken) error {
		return poller.Run(ctx)
	}); err != nil {
		return err
	}
	rt.log.Info("siem export enabled", "preset", rt.cfg.SIEMPreset, "poll", rt.cfg.SIEMPollInterval)
	return nil
}

// startProviderSIEM exports the provider's own audit stream when the operator
// named a destination for it.
func (rt *serveRuntime) startProviderSIEM() error {
	poller, err := control.BuildProviderSIEM(rt.cfg, rt.db.Pool(), rt.log)
	if err != nil || poller == nil {
		return err
	}
	poller.RegisterMetrics(rt.srv.Metrics())
	rt.log.Info("provider audit export enabled", "preset", rt.cfg.SIEMProviderPreset, "poll", rt.cfg.SIEMPollInterval)
	return rt.singletons.Register("siem-provider-poller", func(ctx context.Context, _ cluster.LeaseToken) error {
		return poller.Run(ctx)
	})
}

func (rt *serveRuntime) startThreatIntel() {
	if !rt.threatIntelOn {
		return
	}
	rt.publicData.Watch(publicdata.Threats, control.ThreatFeedsHealth(rt.iocRefresher))
	rt.loop(func(ctx context.Context) error {
		return rt.iocRefresher.Run(ctx, rt.publicData.Switch(publicdata.Threats))
	})
	ioc := control.NewIOCConsumer(rt.resultBus, rt.correlator, rt.iocStore, rt.log).
		WithSIEM(rt.siemSink).
		WithMutes(store.NewDetectionMuted(rt.db.Pool()))
	rt.resultSinks = append(rt.resultSinks, control.ResultSink{Name: "threat-intel-ip", Fn: ioc.SinkResult})
	if rt.publicData.Switch(publicdata.Threats).On() {
		rt.log.Info("threat-intel enrichment enabled", "refresh", rt.cfg.ThreatIntelRefresh)
	}
}

func (rt *serveRuntime) configureThreatIntel() {
	rt.iocStore, rt.iocRefresher, rt.threatIntelOn = control.BuildThreatIntel(rt.buildable(), rt.log)
}

func (rt *serveRuntime) startNDR() error {
	ndrEngine, ndrOn, err := control.BuildNDR(rt.cfg, intelSourceOrNil(rt.iocStore), rt.topoStore, rt.log)
	if err != nil {
		return err
	}
	if !ndrOn {
		return nil
	}
	rt.srv.WithThreatRules(ndrEngine.AllRules, rt.cfg.NDRRulesDir) // DPR-075: the live rule set is an API answer, not a log line
	ndrc := control.NewNDRConsumer(rt.resultBus, ndrEngine, rt.correlator, rt.log).
		WithTenantBinding(rt.tenantBinding).
		WithNamespaceTenants(rt.nsTenants).
		WithStrictTenantLanes(rt.cfg.IngestStrictTenantLanes).
		WithFairness(rt.fairGate).
		WithL7IngestStrip(rt.l7IngestStrip()).
		WithSIEM(rt.siemSink).
		WithMutes(store.NewDetectionMuted(rt.db.Pool()))
	rt.resultSinks = append(rt.resultSinks, control.ResultSink{Name: "ndr-dns", Fn: ndrc.SinkResult})
	rt.srv.WithResolverLookupSink(ndrc.ObserveResolverLookups) // FX-48 (F37): resolver lookups over mTLS
	rt.g.Go(func() error {
		return superviseBusLaneRestart(rt.gctx, "ndr-flow-lanes", rt.log, func(ctx context.Context, snap busLaneSnapshot) error {
			return ndrc.WithNamespaceTenants(snap.tenants).RunFlowLanes(ctx)
		})
	})
	return nil
}

func (rt *serveRuntime) startTLSPostureSinks() {
	tlsAnalyzer := control.BuildTLSAnalyzerWithMetrics(rt.cfg, rt.srv.Metrics())
	if rt.iocStore != nil {
		tlsAnalyzer.WithIntel(rt.iocStore)
	}
	control.RegisterDetectionMetrics(rt.srv.Metrics())
	tlsc := control.NewTLSPostureConsumer(rt.resultBus, rt.correlator, tlsAnalyzer, rt.log).
		WithSIEM(rt.siemSink).
		WithMutes(store.NewDetectionMuted(rt.db.Pool()))
	rt.resultSinks = append(rt.resultSinks, control.ResultSink{Name: "tls-posture", Fn: tlsc.SinkResult})
	tlsView := control.NewTLSPostureConsumer(rt.resultBus, nil, tlsAnalyzer, rt.log).
		WithPostureStore(rt.tlsPostures)
	rt.resultViewSinks = append(rt.resultViewSinks, control.ResultSink{Name: "tls-posture-view", Fn: tlsView.SinkPosture})
	ebpfTLSView := control.NewEBPFTLSPostureConsumer(rt.resultBus, rt.tlsPostures, tlsAnalyzer, rt.log).
		WithL7IngestStrip(rt.l7IngestStrip()).
		WithTenantBinding(rt.tenantBinding).
		WithNamespaceTenants(rt.nsTenants).
		WithStrictTenantLanes(rt.cfg.IngestStrictTenantLanes)
	rt.g.Go(func() error {
		return superviseBusLaneRestart(rt.gctx, "tls-posture-ebpf-lanes", rt.log, func(ctx context.Context, snap busLaneSnapshot) error {
			return ebpfTLSView.WithNamespaceTenants(snap.tenants).Run(ctx)
		})
	})
}

func (rt *serveRuntime) startEdgeTransports() error {
	if err := startAgentTransport(rt.gctx, rt.g, rt.cfg, rt.db, rt.resultBus, rt.a2aBroker, rt.srv, rt.enrollSvc, rt.fairGate, rt.correlator, control.NotifyObserver(rt.dispatcher, rt.log), rt.writerFence, rt.testBundles(), rt.ipEnricher, rt.log); err != nil {
		return err
	}
	if err := startOTLPSubsystems(rt.gctx, rt.g, rt.cfg, rt.db, rt.resultBus, rt.ingestWriter, rt.otelStore, rt.fairGate, rt.srv, rt.log); err != nil {
		return err
	}
	if err := startSyslogSubsystem(rt.gctx, rt.g, rt.cfg, rt.srv, control.NotifyObserver(rt.dispatcher, rt.log), rt.log); err != nil {
		return err
	}
	if !rt.cfg.MCPEnabled() {
		return nil
	}
	tlsCfg, err := crypto.ServerTLSConfig(rt.cfg.MCPTLSCertFile, rt.cfg.MCPTLSKeyFile)
	if err != nil {
		return fmt.Errorf("mcp tls: %w", err)
	}
	mcpSrv := control.NewMCPServerWithPolicyLoader(rt.cfg, rt.log, rt.db.Pool(), rt.pathStore, rt.cfg.MCPRatePerMin,
		rt.srv.AIEgressGate(), rt.fairGate, rt.srv.RemediationService(),
		rt.srv.MCPPolicyLoader(),
		control.AISources{Metrics: rt.tsdbWriter, Flow: rt.flowStore, Topology: rt.topoStore, NativeFlow: rt.srv})
	handler := mcpSrv.HTTPHandler(rt.srv.MCPAuthenticator())
	rt.g.Go(func() error { return serveMCPHTTP(rt.gctx, rt.cfg.MCPHTTPAddr, tlsCfg, handler, rt.log) })
	return nil
}
