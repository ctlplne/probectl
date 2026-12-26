// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/a2a"
	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/ai/author"
	"github.com/ctlplne/probectl/internal/ai/mcp"
	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/branding"
	"github.com/ctlplne/probectl/internal/carbon"
	"github.com/ctlplne/probectl/internal/cluster"
	"github.com/ctlplne/probectl/internal/cmdb"
	"github.com/ctlplne/probectl/internal/compliance"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/cost"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/endpoint"
	"github.com/ctlplne/probectl/internal/fairness"
	"github.com/ctlplne/probectl/internal/flow"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/inventory"
	"github.com/ctlplne/probectl/internal/license"
	"github.com/ctlplne/probectl/internal/metrics"
	"github.com/ctlplne/probectl/internal/notify"
	"github.com/ctlplne/probectl/internal/objectstore"
	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/outage"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/publicdata"
	"github.com/ctlplne/probectl/internal/remediation"
	"github.com/ctlplne/probectl/internal/rum"
	"github.com/ctlplne/probectl/internal/siem"
	"github.com/ctlplne/probectl/internal/slo"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/ebpfstore"
	"github.com/ctlplne/probectl/internal/store/flowsnapshot"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/store/otelstore"
	"github.com/ctlplne/probectl/internal/store/pathstore"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/tenantcrypto"
	"github.com/ctlplne/probectl/internal/testsync"
	"github.com/ctlplne/probectl/internal/threat"
	"github.com/ctlplne/probectl/internal/topology"
	"github.com/ctlplne/probectl/internal/version"
	"github.com/ctlplne/probectl/internal/webui"
)

// Discoverer runs a path discovery. The default is path.Run; tests inject a fake.
type Discoverer func(ctx context.Context, cfg path.Config) (*path.Path, error)

type customerBrandResolver interface {
	ForTenant(context.Context, string) (branding.Branding, error)
	ForHost(context.Context, string) (string, branding.Branding, error)
	TenantForHost(context.Context, string) (string, error)
	HostForTenant(context.Context, string) (string, error)
}

// Server is the probectl control-plane HTTP API server. It is stateless: all
// durable state lives in the datastores, so instances are interchangeable.
type Server struct {
	providerReportTriggers   bool
	prospectProviderRequests chan prospectProviderRequest
	cfg                      *config.Config
	log                      *slog.Logger
	pinger                   store.Pinger
	pool                     *pgxpool.Pool
	pathStore                pathstore.Store
	pathChangeObserver       incident.Observer
	routerWatch              *RouterWatch
	privateNames             *reverseNames // nil: PROBECTL_OWN_RDNS is off
	discover                 Discoverer
	hopGeo                   *path.GeoTable // nil = no operator geo table; hops stay unlocated
	hopIdentity              *hopIdentity   // nil = hops served without network or reverse-DNS names
	http                     *http.Server
	// siemWorkerRunning is the local async threat sender's live state. The audit
	// poller is a separate cluster singleton, so this is not a delivery receipt.
	siemWorkerRunning func() bool
	// siemFailing is why the SIEM took nothing of late, or nil.
	siemFailing func() *siem.Failing

	// Identity & access (S18). sessions + authn are nil when pool is nil (unit
	// tests of operational endpoints); providers is always set (the SSO seam).
	sessions  *auth.Manager
	authn     *auth.Authenticator
	providers auth.ProviderFactory
	// authLimiter throttles the auth endpoints per IP + per account (U-024).
	authLimiter *auth.Limiter
	// repeatedReads counts what a page asks for again and again, for the audit trail.
	repeatedReads repeatedReads
	// routerPrefixes keeps how many prefixes each neighbor of an own router gave.
	routerPrefixes routerPrefixes
	// enrollSvc issues agent SVIDs (Sprint 11); nil = enrollment unconfigured.
	enrollSvc enrollmentService
	// auditWORMStatus reports the tamper-evident audit export's own view of
	// itself (DPR-200). nil when WORM export is not configured, which is a
	// deployment choice and not a fault.
	auditWORMStatus func() audit.WormExportStatus
	// enrollmentFailureAudit receives an already-redacted, bounded failure
	// event. New wires the tamper-evident tenant/provider audit implementation;
	// the seam keeps rejection behavior unit-testable without a database.
	enrollmentFailureAudit func(context.Context, enrollmentFailureEvent) error
	// identityAudit records an SVID issuance or rotation in the tenant's audit
	// stream (DPR-098), inside the transaction that issues it: credentials
	// being minted for an agent is exactly the kind of event guardrail 7 wants
	// tamper-evident. Tests inject a recorder; shipping wiring appends to the
	// tenant chain.
	identityAudit func(ctx context.Context, sc tenancy.Scope, actor, action, target string, data map[string]any) error
	// routeAudit / routeAuditReplay are the wrapped-route audit seams (DPR-101):
	// nil = the tenant chain; tests inject recorders. deferredAudit holds the
	// sensitive-read events that could not be appended during a failover.
	routeAudit       func(r *http.Request, action, target string, data map[string]any) error
	routeAuditReplay func(ctx context.Context, tenantID, actor, action, target string, data map[string]any) error
	deferredAudit    deferredAuditQueue
	// auditSpool, when configured, makes deferredAudit durable (FX-48, F33).
	auditSpool *auditSpool
	// revokePush feeds the live handshake deny-list (Sprint 12, WIRE-003).
	revokePush func(serials, spiffeIDs []string)

	// AI assistant (S24). The RCA analyzer over the S23 query engine; always set
	// (built-in air-gapped model + incidents evidence when a pool is present).
	analyzer               *ai.Analyzer
	egressGate             *ai.EgressGate
	flowQuestionPlanner    ai.FlowQuestionPlanner
	flowQuestionPlannerErr error

	// AI test authoring + auto-discovery (S26). Always set (heuristic by default,
	// model-backed when configured).
	authorEngine *author.Engine

	// ABAC policy cache (S31). nil when pool is nil (operational-only tests). The
	// per-request deny-override check (requirePermission) reads tenant policies here.
	abac *abacCache
	// abacDenials bounds the audit trail of policy denials (DPR-043): one
	// abac.denied row per tenant/user/permission per window, so a looping
	// client cannot grow the tamper-evident chain without limit.
	abacDenials sync.Map

	// On-call/ITSM dispatcher (S33). nil unless connectors are configured; set via
	// WithDispatcher so the inbound status-sync webhook + the resolve handler can
	// sync the operator's tooling.
	dispatcher *notify.Dispatcher
	// discoveryInventorySync is attached by the MSP edition seam.
	discoveryInventorySync      inventorySyncStart
	discoveryInventoryAvailable func(string) bool
	customerBranding            customerBrandResolver

	// Flow analytics store (S38). Defaults to in-memory; main attaches the
	// configured store (ClickHouse in production) via WithFlowStore.
	flowStore                 flowstore.Store
	flowRenderBudget          mcp.NativeFlowRenderBudget
	flowSnapshots             *flowsnapshot.Service
	flowSnapshotSource        *flowSnapshotSource
	flowQuality               flow.QualityStore
	otelStore                 otelstore.Store
	deviceOps                 device.OpsStore
	deviceNeighbors           device.NeighborStore
	deviceOutcomes            device.CollectionOutcomeStore
	deviceTraps               device.TrapEventStore
	deviceInventoryReferences *device.InventoryReferences

	// Prometheus-compatible surfaces (S40): the metrics writer, queried locally
	// when it can snapshot (memory mode) or proxied upstream (prometheus mode).
	// Set via WithTSDB; nil answers 503 on the Grafana/federate/write endpoints.
	tsdbWriter       tsdb.Writer
	tsdbIngestWriter tsdb.Writer
	promUpstream     *promapi.Upstream

	// CMDB resolver (S40). nil unless a provider is configured (endpoints answer
	// 503); set via WithCMDB.
	cmdb *cmdb.Resolver

	// Active-alert state sources (S-FE1), keyed by tenant ID — each tenant's
	// evaluator engine. Set via WithAlertState; a missing tenant fails closed
	// (empty list / 503 on actions).
	alertStateMu sync.RWMutex
	alertState   map[string]AlertStateSource
	// alertActionAudit is a failure-injection seam for the transaction that
	// persists an operator action and its tenant audit event. Nil uses the
	// production hash-chain append.
	alertActionAudit func(context.Context, tenancy.Scope, string, string, string, map[string]any) (audit.Event, error)

	// Alert-channel dependencies shared with the evaluator (mail sender,
	// webhook client). Set via WithAlertChannelDeps so the channel-test
	// endpoint exercises the SAME delivery path the evaluator uses; the zero
	// value keeps email honestly unconfigured.
	alertChannelDeps alert.ChannelDeps

	// TLS/cert posture inventory (S-FE2): the store the TLS consumer maintains.
	// Set via WithTLSPosture; nil reports collector_running=false.
	tlsPostures *threat.PostureStore

	// Threat detections (S-FE3): HA deployments serve attributed detections from
	// the durable incident_signals table via pool/RLS. WithDetections remains as
	// the lightweight in-memory fallback for tests and DB-less profiles.
	detections *threat.DetectionStore
	// DPR-075: the live NDR rule set (defaults + overlay) for GET /v1/threat/rules.
	threatRules    func() []threat.DetectionRule
	threatRulesDir string

	// Open-data / threat-intel AUP + health matrix (THREAT-003). External feeds
	// are shared infrastructure, so this status is operator metadata, not tenant
	// telemetry; the route is still tenant-authenticated and threat.read guarded.
	openDataEnricher *opendata.Enricher
	iocStore         *opendata.IOCStore
	intelRefresher   *opendata.IntelRefresher

	// Endpoint DEM views (S-FE4): the snapshot store the endpoint-view consumer
	// maintains. Set via WithEndpointViews; nil reports collector_running=false.
	endpointViews    endpoint.ViewReader
	inventoryViews   inventory.ViewStore
	flowQueryFilters flow.QueryFilterStore
	flowQueryViews   flow.QueryViewStore

	// Latest synthetic results (S-FE5): newest full result per (type, target,
	// agent). Set via WithLatestResults; nil reports collector_running=false.
	latestResults *LatestResults
	// causes finds what several troubles have in common; nil leaves them apart.
	causes *CauseFinder
	// Coverage evidence is an RLS-enforced PostgreSQL projection shared across
	// replicas. A nil reader makes the coverage endpoints unavailable.
	coverageEvidence coverageEvidenceReader

	// Secret-backend health (S41): the secrets resolver's operational
	// snapshot. Set via WithSecrets; nil reports resolver_running=false.
	secretsHealth SecretsHealthSource

	// Topology graph + what-if (S43): the dependency-graph store. Set via
	// WithTopology; nil reports topology_running=false.
	topo topology.Store
	// eBPF aggregate store (ARCH-008): durable service-edge/L7 aggregates.
	// Set via WithEBPFStore; nil lets /v1/ebpf/service-map fall back to the
	// live topology graph and report ebpf_running=false when neither is wired.
	ebpfStore ebpfstore.Store

	// FinOps cost engine (S44). Set via WithCost; nil reports
	// cost_running=false.
	costEngine *cost.Engine

	// SLO engine (S45). Set via WithSLO; nil reports slo_running=false.
	sloEngine *slo.Engine

	// alertingActive reports whether the alert evaluator is actually running in
	// this deployment profile (ARCH-002/CORRECT-006). When false, stored rules
	// are NEVER evaluated; the alerts API surfaces that loudly instead of
	// silently accepting dead rules. Set via WithAlertingActive.
	alertingActive bool

	// correlationActive reports whether cross-plane incident correlation is
	// actually running in this deployment profile. When false, /v1/incidents
	// can only ever be empty, and the response says so rather than letting an
	// empty list read as a quiet tenant. Set via WithCorrelationActive.
	correlationActive bool
	// sharedAlerts overrides the Postgres-backed shared alert state (DPR-067);
	// tests inject a fake, production uses the pool.
	sharedAlerts sharedAlertStore

	// a2aBroker brokers agent-to-agent measurement sessions (ARCH-009). Set via
	// WithA2ABroker; nil makes POST /v1/a2a/sessions and /v1/a2a/mesh report 503.
	a2aBroker *a2a.Broker
	a2aMesh   *a2a.MeshScheduler

	// resolverLookups is the NDR consumer's entry for a bound resolver's
	// reduced client lookups (FX-48, F37), shared with the agent mTLS
	// transport. nil (NDR off) leaves lookups refused.
	resolverLookups func(context.Context, string, string, []threat.DNSObservation) int
	// The resolver-name recorder's counters (FX-48, F45), registered once.
	resolverNameMetricsOnce sync.Once
	resolverNameMinutes     map[string]*metrics.Counter
	resolverNamesLeft       *metrics.Counter

	// testSync signs the tenant's central test set (G9, D-41). Set via
	// WithTestSync; nil leaves GET /v1/tests/bundle reporting 503, the
	// enrollment response without a test-bundle public key, and GET /v1/agents
	// without a test_set block.
	testSync *testsync.Source
	// evidenceSigningKey signs immutable probectl-evidence/v1 packages. It is
	// injected at the runtime build seam from a stable operator-owned key;
	// empty means the export route fails closed rather than self-signing with an
	// ephemeral identity.
	evidenceSigningKey []byte

	// rollouts holds active staged-rollout plans (OPS-002), lazily created.
	rollouts             *rolloutManager
	rolloutsOnce         sync.Once
	endpointPackageStore objectstore.Store
	endpointPackageSlots chan struct{}

	// Compliance validator (S46). Set via WithCompliance; nil reports
	// compliance_running=false.
	complianceEngine *compliance.Engine
	// auditorFrameworks are the operator's framework mappings for the auditor
	// bundle (PROBECTL_COMPLIANCE_FRAMEWORKS_FILE); nil keeps the defaults.
	auditorFrameworks []compliance.FrameworkMapping

	// Collective internet-outage view (S47a). Set via WithOutage /
	// WithOutageFeeds; nil engine reports outage_running=false, nil feeds
	// reports feeds_enabled=false.
	outageEngine *outage.Engine
	outageFeeds  *outage.Refresher
	// publicData holds the switches of the shared public data sources. publicRoutes reads the
	// public route tables on the replica that owns the job; nil elsewhere.
	publicData   *publicdata.Board
	publicRoutes atomic.Pointer[BGPVisibilitySupervisor]
	// peeringDirectory answers where networks meet; it is asked only while
	// peeringDirectoryOn says so.
	peeringDirectory *opendata.PeeringDirectory

	// RUM convergence (S47b). Set via WithRUM; nil engine = ingest answers
	// 503 and /v1/rum reports rum_running=false. rumApps maps app keys to
	// their VERIFIED (tenant, app) binding; rumPublish writes accepted
	// beacons to the bus; rumLimiter rate-bounds each key; rumDedupe drops
	// short-lived beacon-id replays per tenant/app.
	rumEngine  *rum.Engine
	rumApps    map[string]RUMApp
	rumPublish RUMPublisher
	rumLimiter *keyLimiter
	rumDedupe  *rumDedupe
	// Fixed reason labels keep deployment-level RUM refusal metrics bounded;
	// no public app key, tenant or payload becomes a Prometheus label.
	rumRefusalCounters  map[rum.RejectReason]*metrics.Counter
	rumDuplicateCounter *metrics.Counter

	// Carbon/power estimation (S48). Set via WithCarbon; nil reports
	// carbon_running=false.
	carbonEngine *carbon.Engine

	// Editions / license (S-T0). Set via WithLicense; nil = Community
	// (default-open). Read by /v1/editions; ee/ feature gating happens at
	// the main.go Build* seams, never in handlers.
	license *license.Manager

	// Provider/management plane (S-T1, ee/). A plain http.Handler so core
	// never imports ee/: the licensed build attaches it at the main.go attach
	// seam; nil (community / unlicensed) leaves /provider/* a plain 404 — the
	// hidden-unlicensed UX. The handler owns its own authn (operator sessions,
	// a privilege domain distinct from tenant users) and its own audit stream.
	providerPlane http.Handler

	// Tenant lifecycle source (S-T1): requirePermission rejects users of
	// suspended/offboarded tenants. nil skips the check (unit tests / dev).
	tenantStatus TenantStatusSource

	// Tenant lifecycle engine (S-T5, core): export / retention / verifiable
	// erasure. Set via WithTenantLife; nil answers 503 not wired.
	tenantLife tenantLifecycleEngine

	// Per-tenant key management (S-T6, ee-backed): set via WithKeyManager at
	// the attach seam; nil = the /v1/security/keys surface hides (404).
	keyManager tenantcrypto.KeyManager

	// Encrypted incident-response attribution reveal. It is attached only at
	// the licensed runtime seam; ordinary audit reads never receive this
	// investigation-only capability.
	irInvestigator IRInvestigator
	// Admitted investigation attempts are bounded per tenant before they can
	// append retention-surviving intent/result evidence.
	irRevealLimiter *keyLimiter

	// OTLP token admin (WIRE-008): DB-backed, rotatable OTLP bearer tokens.
	// Set via WithOTLPTokenAuth; nil authenticator = /v1/otlp-tokens hides (404).
	// The store is accessed via s.pool (same pattern as scim/mcp tokens).
	otlpTokenAuth OTLPTokenAuthManager

	// SCIM provisioning controls (SEC/COVER-020): each bearer token gets its own
	// rate bucket, and every tenant has hard directory growth caps. The caps are
	// enforced in the store write statements; the limiter protects the pre-tenant
	// SCIM surface before it can do unbounded work.
	scimLimiter   *keyLimiter
	scimMaxUsers  int
	scimMaxGroups int

	// Fairness gate (S-T7, core): per-tenant ingest bounds + query-cost
	// guards. Set via WithFairness; nil = no enforcement (small/dev
	// deployments), self-view reports enforcing=false.
	fairnessGate *fairness.Gate
	// panelPatience is how long a panel of a Grafana dashboard waits for its turn.
	panelPatience time.Duration

	// Cluster manager (S-EE2, multi-region HA): the split-brain write fence +
	// region/health status. Set via WithCluster; nil = single-region (writes
	// always allowed, no cluster status).
	cluster *cluster.Manager

	// Guarded remediation (S-EE5, ee-backed): the AI-proposes/human-approves
	// workflow. Set via WithRemediation; nil = the `remediation` feature is
	// unlicensed and the surface 404s. probectl NEVER executes.
	remediation remediation.Service

	// Tenant governance policy management (S-EE3, ee-gated via `governance`):
	// the tenant admin's self-service read/update of its OWN governance policy
	// (incl ai_remote_egress consent), audited in the tenant chain (AUD-12). Set
	// via WithGovernance at the main.go Build* seam when the `governance` feature
	// is licensed; nil = unlicensed and the surface 404s (hidden-unlicensed).
	governance governancePolicyStore
	// l7strip is the deployment's D-43 ingest strip, read for its counters
	// by the support bundle (nil = no counts reported).
	l7strip *L7IngestStrip
	// l7policies overrides the core L7 capture policy store (unit tests);
	// nil = govern.PolicyStore over the pool.
	l7policies l7CapturePolicyStore
	// aiconsents overrides the core AI consent store the same way.
	aiconsents aiConsentStore

	// startedAt is the process start (S-EE4): the support bundle reports uptime.
	startedAt time.Time

	// cmdbKeyOwner overrides the tenant-ownership check for CMDB lookups
	// (DPR-118); nil uses the store-backed check.
	cmdbKeyOwner func(*http.Request, string) (bool, error)

	// metrics is the self-observability registry exposed at /metrics
	// (OPS-005). Process/aggregate health only — never tenant data.
	metrics              *metrics.Registry
	flowOperationMetrics map[string]*flowOperationMetrics

	// requireMFA (SEC-005): when set (PROBECTL_REQUIRE_MFA), requirePermission
	// refuses any session the IdP did not assert a second factor for. Default
	// off — single-factor deployments are unaffected.
	requireMFA bool

	// subsystemProbes are the optional external-backend reachability probes for
	// the bus/tsdb/event_store/object_store deep-health checks (PLAT-09). Set via
	// WithSubsystemProbes at the serve seam; the zero value leaves each check
	// with a cfg-only view (volatile warnings still fire; external backends read
	// as configured-but-not-probed).
	subsystemProbes SubsystemProbes
	// Test seam for the worker-only audit retention heartbeat. Production reads
	// the protected database row through audit.RetentionWorkerHealthy.
	auditRetentionWorkerCheck func(context.Context) error

	// listener, when set, is served instead of binding cfg.HTTPAddr (tests).
	listener net.Listener
	// draining flips true at the start of a graceful shutdown so /readyz reports 503
	// and the load balancer drains this replica before it exits (S34 zero-downtime).
	draining atomic.Bool
}

// WithProviderPlane mounts the provider/management plane (S-T1) under
// /provider/. The handler is opaque to core (it lives in ee/ and is attached
// only by a licensed build at the main.go seam); nil is a no-op, leaving
// /provider/* 404 — commercial surfaces stay hidden when unlicensed.
func (s *Server) WithProviderPlane(h http.Handler) *Server {
	if h != nil {
		s.providerPlane = h
	}
	return s
}

// SessionManager exposes the tenant session manager for the ee/ attach seam
// (the provider plane's tenant-consent leg resolves tenant sessions through
// it). nil when no database is configured.
func (s *Server) SessionManager() *auth.Manager { return s.sessions }

// Metrics returns the self-observability registry exposed at /metrics
// (OPS-005), so background workers (e.g. the OTLP consumers) can surface their
// dead-letter/drop counters there. Process/aggregate health only.
func (s *Server) Metrics() *metrics.Registry { return s.metrics }

// PermissionLoader exposes the tenant RBAC loader for the ee/ attach seam.
// nil when no database is configured.
func (s *Server) PermissionLoader() auth.PermissionLoader {
	if s.pool == nil {
		return nil
	}
	return permLoader{pool: s.pool}
}

// WithCMDB attaches the CMDB resolver (S40) backing /v1/cmdb/* and the
// incident/agent CI-correlation endpoints. nil is a no-op (the feature stays
// off and the endpoints answer 503). Returns the server for chaining.
func (s *Server) WithCMDB(r *cmdb.Resolver) *Server {
	if r != nil {
		s.cmdb = r
	}
	return s
}

// WithDispatcher attaches the on-call/ITSM dispatcher (S33) so the inbound
// status-sync webhook and the incident-resolve handler can mirror the operator's
// tooling. nil is a no-op (the feature stays off). Returns the server for chaining.
func (s *Server) WithDispatcher(d *notify.Dispatcher) *Server {
	s.dispatcher = d
	return s
}

// WithEvidenceSigningKey attaches the stable Ed25519 key used for incident
// evidence exports. The copy prevents a caller from mutating key bytes after
// the server has started.
func (s *Server) WithEvidenceSigningKey(privatePEM []byte) *Server {
	if len(privatePEM) > 0 {
		s.evidenceSigningKey = append([]byte(nil), privatePEM...)
	}
	return s
}

// WithOTelStore attaches the OTLP traces+logs store (ARCH-001, Sprint 22)
// backing /v1/otlp/*.
func (s *Server) WithOTelStore(st otelstore.Store) *Server {
	if st != nil {
		s.otelStore = st
	}
	return s
}

// WithInventoryViews attaches the tenant-scoped inventory saved-view store
// (PLAT-06: durable Postgres-backed on the serve path; in-memory default for the
// pool-less/lightweight mode + tests).
func (s *Server) WithInventoryViews(st inventory.ViewStore) *Server {
	if st != nil {
		s.inventoryViews = st
	}
	return s
}

// WithDeviceOps attaches the tenant-scoped device syslog/config archive store
// (PLAT-06/RTP-08/WEB-26: the serve path wires a durable Postgres-backed store;
// the default is the in-memory one for the pool-less/lightweight mode + tests).
func (s *Server) WithDeviceOps(st device.OpsStore) *Server {
	if st != nil {
		s.deviceOps = st
		s.rebuildAnalyzer()
	}
	return s
}

// DeviceOps returns the tenant-scoped device ops store the API reads at
// GET /v1/device/syslog. The authenticated TLS syslog receiver (RTP-09) writes
// accepted events into THIS store via NewDeviceSyslogSink, so ingested lines
// surface on the same read path.
func (s *Server) DeviceOps() device.OpsStore { return s.deviceOps }

// WithDeviceNeighbors attaches bounded tenant-scoped LLDP/CDP current
// evidence. nil keeps the endpoint honest with collection_running=false.
func (s *Server) WithDeviceNeighbors(st device.NeighborStore) *Server {
	if st != nil {
		s.deviceNeighbors = st
	}
	return s
}

// WithDeviceCollectionOutcomes attaches bounded tenant-scoped LLDP/CDP
// readiness receipts. nil keeps the endpoint honest with collection_running=false.
func (s *Server) WithDeviceCollectionOutcomes(st device.CollectionOutcomeStore) *Server {
	if st != nil {
		s.deviceOutcomes = st
	}
	return s
}

// WithDeviceTraps attaches the durable SNMP trap read model (D-60) backing
// GET /v1/device/traps. nil keeps the endpoint honest with
// collection_running=false.
func (s *Server) WithDeviceTraps(st device.TrapEventStore) *Server {
	if st != nil {
		s.deviceTraps = st
	}
	return s
}

// WithDeviceInventoryReferences attaches the deployment's read-only local
// reference snapshots for already authorized physical inventory.
func (s *Server) WithDeviceInventoryReferences(references *device.InventoryReferences) *Server {
	s.deviceInventoryReferences = references
	return s
}

// WithFlowStore attaches the flow-analytics store (S38) backing /v1/flows/*.
// nil is a no-op (the in-memory default from New stays). Returns the server
// for chaining.
func (s *Server) WithFlowStore(fs flowstore.Store) *Server {
	if fs != nil {
		s.flowStore = fs
		flowstore.AttachExplorerInterfaces(fs, explorerDeviceInterfaces{server: s})
		s.rebuildAnalyzer()
	}
	return s
}

// WithFlowQualityReceipts attaches bounded tenant-scoped flow ingest quality
// receipts. nil keeps the endpoint honest with collection_running=false.
func (s *Server) WithFlowQualityReceipts(store flow.QualityStore) *Server {
	if store != nil {
		s.flowQuality = store
	}
	return s
}

// New builds a Server. pinger backs the readiness probe and pool backs the
// tenant-scoped /v1 resource handlers (both typically the same *store.DB); pool
// may be nil in unit tests that only exercise the operational endpoints or
// request validation. pathStore and discover back the path-viz API; a nil
// pathStore defaults to an in-memory store and a nil discover to path.Run.
func New(cfg *config.Config, log *slog.Logger, pinger store.Pinger, pool *pgxpool.Pool, pathStore pathstore.Store, discover Discoverer) *Server {
	if pathStore == nil {
		pathStore = pathstore.NewMemory()
	}
	if discover == nil {
		discover = path.Run
	}
	v := version.Get()
	s := &Server{cfg: cfg, log: log, pinger: pinger, pool: pool, pathStore: pathStore, discover: discover,
		flowStore: flowstore.NewMemory(), otelStore: otelstore.NewMemory(), deviceOps: device.NewMemoryOpsStore(), inventoryViews: inventory.NewMemoryViewStore(), flowQueryFilters: flow.NewMemoryQueryFilterStore(cfg.FlowQueryLibraryBytes), startedAt: time.Now(),
		requireMFA: cfg.RequireMFA, metrics: metrics.New(v.Version, v.Commit), peeringDirectory: opendata.NewPeeringDirectory(nil),
		scimLimiter: newKeyLimiter(scimDefaultRatePerMin), scimMaxUsers: scimDefaultMaxUsersPerTenant,
		scimMaxGroups:   scimDefaultMaxGroupsPerTenant,
		irRevealLimiter: newKeyLimiter(3), panelPatience: 20 * time.Second}
	s.flowQueryViews = flow.NewMemoryQueryViewStore(flowViewFilterReader{s}, cfg.FlowQueryLibraryBytes)
	s.flowRenderBudget = configuredNativeFlowRenderBudget(cfg)
	flowstore.AttachExplorerInterfaces(s.flowStore, explorerDeviceInterfaces{server: s})
	s.registerAuditRetentionMetrics()
	s.registerEnrollmentFailureMetrics()
	s.registerSelfObservabilityMetrics()
	s.registerFlowQueryMetrics()
	s.enrollmentFailureAudit = s.persistEnrollmentFailure
	s.identityAudit = appendTenantAudit

	// Identity & access (S18). The SSO provider factory is always present; the
	// session manager + authenticator need a DB (nil in operational-only tests).
	s.providers = newOIDCFactory(cfg, pool)
	s.authLimiter = s.newAuthLimiter(cfg)
	if pool != nil {
		s.sessions = auth.NewManager(store.NewSessions(pool), cfg.SessionTTL, cfg.CookieSecure(), cfg.SessionHMACKey).
			WithIdleTimeout(cfg.SessionIdleTimeout)
		s.authn = auth.NewAuthenticator(s.sessions, permLoader{pool: pool})
		// ABAC policy cache (S31): the per-request deny-override check reads from here.
		s.abac = newABACCache(pool)
	}

	// Dev auth actually serving must be unmissable (RED-001/SEC-001): an
	// error-level log and an audit event on the default tenant's
	// tamper-evident chain (best-effort). main has already enforced
	// build-tag + ack + loopback.
	if cfg.AuthMode == "dev" && DevModeAvailable() {
		log.Error("DEV AUTH ACTIVE: every request receives an all-permissions principal with NO authentication — " +
			"local evaluation ONLY (this required a -tags devauth build, PROBECTL_DEV_AUTH_ACK, and a loopback bind)")
		if pool != nil {
			go func() {
				if err := tenancy.InTenant(tenancy.WithTenant(context.Background(), tenancy.DefaultTenantID), pool,
					func(ctx context.Context, sc tenancy.Scope) error {
						_, err := audit.TenantAppend(ctx, sc, "system", "auth.dev_mode_active", "control-plane",
							map[string]any{"ack": "i-understand", "bind": cfg.HTTPAddr})
						return err
					}); err != nil {
					// CODE-002: surface the dev-mode audit failure (the active
					// dev-auth posture must be recorded; never drop it silently).
					log.Warn("failed to persist auth.dev_mode_active audit record", "error", err.Error())
				}
			}()
		}
	}

	// THE external-AI egress gate (AIRCA-001/005): one instance — consent,
	// redaction, audit — shared by RCA, test authoring, and (via
	// NewMCPServer) the MCP surface in the HTTP control-plane process.
	s.egressGate = NewAIEgressGate(cfg, log, pool)
	s.flowQuestionPlanner, s.flowQuestionPlannerErr = BuildFlowQuestionPlanner(cfg, log, s.egressGate)

	// AI assistant (S24): RCA analyzer over the S23 query engine, grounded in the
	// tenant-scoped incident store and synthesized by the configured model.
	s.analyzer = buildAnalyzerWithPolicyLoader(
		cfg, log, pool, s.egressGate, s.aiPolicyLoader(), s.aiSources())

	// AI test authoring (S26): heuristic by default, model-backed when configured —
	// the model path rides the egress gate (AIRCA-005).
	s.authorEngine = buildAuthor(cfg, log, s.egressGate)

	s.http = &http.Server{
		Addr:        cfg.HTTPAddr,
		Handler:     s.routes(),
		ReadTimeout: cfg.ReadTimeout,
		// WEB-04: an explicit header deadline bounds slow-header (slowloris)
		// attacks independently of ReadTimeout (which also covers body reads).
		ReadHeaderTimeout: cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelError),
	}
	return s
}

// Write-deadline budgets for long-running responses (WEB-04). The server's
// absolute WriteTimeout (default 15s) would otherwise reset path discovery,
// remote-model AI answers, and large/slow exports mid-response while the work
// keeps running server-side.
const (
	pathDiscoveryWriteBudget = 150 * time.Second // 120s discovery budget + margin
	aiAnswerMargin           = 30 * time.Second  // beyond the time that the model has
	exportWriteBudget        = 15 * time.Minute  // large tar.gz over slow WAN/VPN
	// eraseWriteBudget: a verified erasure waits on every store's synchronous
	// delete; its attestation is the receipt the caller came for.
	eraseWriteBudget = 15 * time.Minute
)

// extendWriteDeadline lifts the server's absolute WriteTimeout for one
// long-running response, so it is not reset at the short global deadline
// (WEB-04). A positive d sets the deadline to now+d; it is best-effort — a
// ResponseWriter whose chain does not support a write deadline (e.g. httptest)
// is left unchanged. Ordinary routes keep the short global deadline.
func extendWriteDeadline(w http.ResponseWriter, d time.Duration) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(d))
}

// Handler returns the fully wired HTTP handler (used by httptest in unit tests).
func (s *Server) Handler() http.Handler { return s.http.Handler }

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /healthz", apiHandler(s.handleHealthz))
	mux.Handle("GET /readyz", apiHandler(s.handleReadyz))
	mux.Handle("GET /version", apiHandler(s.handleVersion))
	// OPS-005: Prometheus self-metrics (process/aggregate health only — never
	// tenant data). AUTHZ-25: the exposition still carries build provenance
	// (probectl_build_info{version,commit}) and pipeline counters, so on the
	// public listener it is gated by a scrape credential — an anonymous scrape
	// gets 401, not a fingerprint. requireMetricsScrape keeps a legitimate
	// ServiceMonitor working via PROBECTL_METRICS_SCRAPE_TOKEN; NetworkPolicy +
	// ServiceMonitor scoping (values-strict.yaml) remains defense in depth.
	mux.Handle("GET /metrics", s.requireMetricsScrape(s.metrics.Handler()))
	mux.Handle("GET /openapi.json", apiHandler(s.handleOpenAPI))
	mux.Handle("GET /.well-known/security.txt", apiHandler(s.handleSecurityTxt))

	// Public presentation and optional customer sign-in identity.
	mux.Handle("GET /branding", apiHandler(s.handleBranding))

	// ARCH-004: serve the embedded web UI behind the same CSP + security headers
	// as the rest of the surface (this mux is wrapped by securityHeaders). "/"
	// redirects to the app; "/ui/" serves the SPA (with history-API fallback).
	// When no bundle is embedded, the placeholder explains how to build it.
	mux.Handle("GET /ui/", webui.Handler("/ui/"))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ui/", http.StatusFound)
	})

	// SSO login endpoints (S18) — public: they establish the session that the
	// rest of the API requires.
	mux.Handle("GET /auth/login", s.throttleAuth(s.handleLogin))
	mux.Handle("GET /auth/callback", s.throttleAuth(s.handleCallback))
	mux.Handle("POST /auth/logout", apiHandler(s.handleLogout))
	mux.Handle("POST /auth/screen", s.throttleScreen(s.handleScreenSignIn))
	mux.Handle("GET /auth/saml/{tenant}/login", s.throttleAuth(s.handleSAMLLogin))
	mux.Handle("POST /auth/saml/{tenant}/acs", s.throttleAuth(s.handleSAMLACS))
	mux.Handle("GET /auth/saml/{tenant}/metadata", apiHandler(s.handleSAMLMetadata))

	// Agent enrollment (Sprint 11) — PRE-IDENTITY by design, so it mounts
	// OFF /v1 (the /v1 surface ≡ the RBAC'd route table; this is a bootstrap
	// surface like /auth): /enroll/agent is authenticated by the one-time
	// join token, /enroll/agent/rotate by proof of the current SVID. Both
	// ride the U-024 per-IP throttle.
	mux.Handle("POST /enroll/agent", s.throttleAuth(s.handleAgentEnroll))
	mux.Handle("POST /enroll/agent/rotate", s.throttleAuth(s.handleAgentRotate))

	// Change-event ingest (S29) — NOT session-authenticated: it authenticates each
	// delivery itself by verifying the provider's HMAC/token signature, then binds
	// the event to the credential's tenant (never the payload). Mounted off /v1 (an
	// ingest surface, like the OTLP receiver), so it bypasses the session-RBAC chain.
	mux.Handle("POST /ingest/changes/{provider}/{id}", s.throttleWebhook(s.handleChangeWebhook))

	// ITSM/on-call status-sync ingest (S33) — same model as the change webhook: it
	// verifies the connector's HMAC/token signature, binds to the credential's
	// tenant, and resolves the linked incident (then loop-protected cross-sync).
	mux.Handle("POST /ingest/itsm/{provider}/{id}", s.throttleWebhook(s.handleITSMWebhook))

	// RUM beacon ingest (S47b) — mounted off /v1, but the app key is a public
	// routing key, not authentication. The server binds to the KEY's tenant
	// (never the payload's), enforces optional origin allow-lists, and applies
	// consent + redaction before anything is published. OPTIONS serves CORS
	// preflight for browser beacons (write-only, credential-less).
	mux.Handle("POST /ingest/rum", apiHandler(s.handleRUMBeacon))
	mux.Handle("OPTIONS /ingest/rum", apiHandler(s.handleRUMPreflight))

	// SCIM 2.0 (S31) — an IdP provisioning surface mounted off /v1; each request is
	// authenticated by a per-tenant SCIM bearer token (pre-tenant, like sessions),
	// and responses use the SCIM media type + error envelope. Deprovision revokes a
	// user's sessions/tokens immediately.
	mux.Handle("GET /scim/v2/ServiceProviderConfig", s.scim(s.scimServiceProviderConfig))
	mux.Handle("POST /scim/v2/Users", s.scim(s.scimCreateUser))
	mux.Handle("GET /scim/v2/Users", s.scim(s.scimListUsers))
	mux.Handle("GET /scim/v2/Users/{id}", s.scim(s.scimGetUser))
	mux.Handle("PUT /scim/v2/Users/{id}", s.scim(s.scimPutUser))
	mux.Handle("PATCH /scim/v2/Users/{id}", s.scim(s.scimPatchUser))
	mux.Handle("DELETE /scim/v2/Users/{id}", s.scim(s.scimDeleteUser))
	mux.Handle("POST /scim/v2/Groups", s.scim(s.scimCreateGroup))
	mux.Handle("GET /scim/v2/Groups", s.scim(s.scimListGroups))
	mux.Handle("GET /scim/v2/Groups/{id}", s.scim(s.scimGetGroup))
	mux.Handle("PATCH /scim/v2/Groups/{id}", s.scim(s.scimPatchGroup))
	mux.Handle("DELETE /scim/v2/Groups/{id}", s.scim(s.scimDeleteGroup))

	// Versioned resource routes (S9). One table → routing + the
	// OpenAPI-matches-handlers check + per-route RBAC enforcement (S18): the
	// tenant boundary is checked first (the principal carries one tenant), then
	// the route's required permission.
	for _, rt := range s.apiRoutes() {
		h := rt.Handler
		if p, ok := auditPolicyFor(rt.Method, rt.Pattern); ok && p.Mode == auditModeWrapped {
			h = s.auditRoute(rt, p, h)
		}
		switch {
		case rt.Method == http.MethodPost && rt.Pattern == irRevealRoutePattern:
			h = s.requireIRInvestigator(h)
		case hierarchyRouteAcceptsScopedGrant(rt.Method, rt.Pattern):
			h = s.requireAnyPermission(rt.Permission, h)
		default:
			h = s.requirePermission(rt.Permission, h)
		}
		if acceptsExpectedTenant(rt.Pattern) {
			h = requireMatchingTenantHint(h)
		}
		h = requireCustomerHost(h)
		if lifecycle, ok := apiLifecycleFor(rt.Method, rt.Pattern); ok {
			h = lifecycle.wrap(h)
		}
		mux.Handle(rt.Method+" "+rt.Pattern, h)
	}

	// Provider/management plane (S-T1) — dispatched per-request so the ee/
	// handler can be attached AFTER New (the main.go seam). It performs its
	// OWN operator authn (a distinct privilege domain; tenant sessions and the
	// dev principal mean nothing here) and writes the separate provider audit
	// stream. Unattached (community / unlicensed) = a plain 404,
	// indistinguishable from any unknown path: unlicensed surfaces stay hidden.
	mux.Handle("/provider/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.providerPlane == nil {
			http.NotFound(w, r)
			return
		}
		s.providerPlane.ServeHTTP(w, r)
	}))

	// Outermost first: security headers, request context (id + logger), access
	// logging, panic recovery, then authentication closest to the mux so every
	// handler sees a resolved principal in its context.
	return chain(mux,
		securityHeaders(s.cfg),
		requestContext(s.log),
		s.accessLog,
		recoverer,
		s.authenticate,
		s.csrfGuard,  // AUTHZ-05: refuse cross-origin cookie-authenticated mutations
		s.writeFence, // S-EE2: fence mutating requests during a failover / split-brain
	)
}

// Run starts the server and blocks until ctx is canceled, then gracefully drains
// in-flight requests within the configured ShutdownTimeout.
func (s *Server) Run(ctx context.Context) error {
	tlsEnabled := s.cfg.TLSEnabled()
	if !tlsEnabled {
		// WIRE-004: TLS is the DEFAULT. A plaintext listener is allowed only
		// bound to loopback (local dev) or with the explicit, loud opt-in
		// (PROBECTL_ALLOW_PLAINTEXT_HTTP — the behind-TLS-ingress posture).
		if err := plaintextAllowed(s.cfg.HTTPAddr, s.cfg.AllowPlaintextHTTP); err != nil {
			return err
		}
		s.log.Warn("PLAINTEXT HTTP listener (no TLS on this process) — acceptable ONLY behind a TLS-terminating ingress or on loopback",
			"addr", s.cfg.HTTPAddr, "opt_in", s.cfg.AllowPlaintextHTTP)
	}
	if tlsEnabled {
		// Apply the hardened TLS config (the only crypto routes through
		// internal/crypto; control imports no crypto package directly).
		if err := crypto.ConfigureServerTLS(s.http, s.cfg.TLSCertFile, s.cfg.TLSKeyFile); err != nil {
			return fmt.Errorf("configure tls: %w", err)
		}
		if s.cfg.TLSInternalCertFile != "" {
			if err := crypto.AddServerCertificate(s.http.TLSConfig, s.cfg.TLSInternalCertFile, s.cfg.TLSInternalKeyFile); err != nil {
				return fmt.Errorf("configure the internal certificate: %w", err)
			}
		}
		if door, ok := s.enrollSvc.(crypto.AgentDoorSource); ok { // agents renew their identity here, each day
			crypto.AddAgentDoor(s.http.TLSConfig, door.DoorCertificate)
		}
	}

	// AI-01: a background janitor releases A2A broker/mesh state whose agents
	// never polled, so "empty after the TTL" holds even for a tenant that stops
	// calling or while only other tenants are active (lazy on-call eviction alone
	// cannot). Bounded by ctx; a no-op when A2A is not attached.
	if s.a2aBroker != nil || s.a2aMesh != nil {
		go s.runA2AJanitor(ctx)
	}

	errCh := make(chan error, 1)
	go func() {
		s.log.Info("control-plane listening", "addr", s.cfg.HTTPAddr, "tls", tlsEnabled)
		var err error
		switch {
		case s.listener != nil:
			// A caller-owned socket (tests, embedders): the TLS posture is
			// whatever the listener carries.
			err = s.http.Serve(s.listener)
		case tlsEnabled:
			// Certificates live in TLSConfig, so the file arguments are empty.
			// The server listens HTTPS only — plaintext is refused.
			err = s.http.ListenAndServeTLS("", "")
		default:
			err = s.http.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		// Flip readiness to draining FIRST so the load balancer stops routing new
		// requests here, then drain in-flight requests within the timeout (S34).
		s.draining.Store(true)
		// DPR-103: keep the listener open for the drain grace so a fresh
		// readiness probe actually observes the 503 (healthz stays 200) and the
		// load balancer removes this replica BEFORE connections are refused;
		// closing the listener in the same instant made the drain unobservable.
		if grace := s.drainGrace(); grace > 0 {
			s.log.Info("draining: readiness reports 503 while the listener stays open", "grace", grace.String(), "timeout", s.cfg.ShutdownTimeout.String())
			time.Sleep(grace)
		}
		s.log.Info("draining and shutting down", "timeout", s.cfg.ShutdownTimeout.String())
		shutdownCtx, cancel := context.WithTimeout(context.Background(), s.cfg.ShutdownTimeout)
		defer cancel()
		return s.http.Shutdown(shutdownCtx)
	}
}

// WithListener serves on ln instead of binding cfg.HTTPAddr (tests and
// embedders that own the socket).
func (s *Server) WithListener(ln net.Listener) *Server {
	s.listener = ln
	return s
}

// drainGrace bounds the configured drain window to half the shutdown timeout
// so in-flight requests always keep at least half of it.
func (s *Server) drainGrace() time.Duration {
	g := s.cfg.DrainGrace
	if g <= 0 {
		return 0
	}
	if limit := s.cfg.ShutdownTimeout / 2; limit > 0 && g > limit {
		return limit
	}
	return g
}

// plaintextAllowed decides whether a non-TLS control listener may start
// (WIRE-004): loopback binds are fine (local dev); anything else needs the
// explicit PROBECTL_ALLOW_PLAINTEXT_HTTP opt-in. Default = refuse.
func plaintextAllowed(addr string, optIn bool) error {
	if optIn || loopbackAddr(addr) {
		return nil
	}
	return fmt.Errorf("refusing to serve the control API over PLAINTEXT on %q: configure TLS "+
		"(PROBECTL_TLS_CERT_FILE/KEY_FILE), bind loopback, or set PROBECTL_ALLOW_PLAINTEXT_HTTP=true "+
		"ONLY behind a TLS-terminating ingress", addr)
}

// loopbackAddr reports whether addr binds only the loopback interface.
func loopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	switch host {
	case "localhost", "127.0.0.1", "::1", "[::1]":
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// WithFlowQueryFilters binds tenant-scoped reusable flow configuration. The
// durable implementation uses FORCE RLS and the lifecycle writer fence.
func (s *Server) WithFlowQueryFilters(store flow.QueryFilterStore) *Server {
	if store != nil {
		s.flowQueryFilters = store
	}
	return s
}

// WithFlowQueryViews binds durable complete-query configuration. The production
// store enforces tenant scope, visibility and ownership before decoding plans.
func (s *Server) WithFlowQueryViews(store flow.QueryViewStore) *Server {
	if store != nil {
		s.flowQueryViews = store
	}
	return s
}
