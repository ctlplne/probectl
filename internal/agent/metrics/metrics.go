// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Package agentmetrics provides the shared, tenant-agnostic Prometheus surface
// used by every probectl collector binary. It deliberately exports process and
// aggregate pipeline health only: tenant ids, targets, devices, and payload
// attributes never become labels.
package agentmetrics

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/ctlplne/probectl/internal/crypto"
	basemetrics "github.com/ctlplne/probectl/internal/metrics"
)

const (
	// Default TLS ports are distinct so several configured collectors can coexist.
	DefaultCanaryAddr   = "127.0.0.1:9464"
	DefaultFlowAddr     = "127.0.0.1:9465"
	DefaultDeviceAddr   = "127.0.0.1:9466"
	DefaultEBPFAddr     = "127.0.0.1:9467"
	DefaultEndpointAddr = "127.0.0.1:9468"
	DefaultBMPAddr      = "127.0.0.1:9469"
)

// Components is the complete shipped collector-binary set covered by H6.
var Components = []string{
	"probectl-agent",
	"probectl-flow-agent",
	"probectl-device-agent",
	"probectl-ebpf-agent",
	"probectl-endpoint",
	"probectl-bmp-listener",
}

// Config controls one agent's metrics listener. An empty configuration collects
// counters internally without opening a socket. Every enabled listener uses TLS.
type Config struct {
	Addr        string
	TLSCertFile string
	TLSKeyFile  string
}

// ConfigFromEnv reads PREFIX_METRICS_{ADDR,TLS_CERT_FILE,TLS_KEY_FILE}.
func ConfigFromEnv(getenv func(string) string, prefix, defaultAddr string) Config {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	addr := strings.TrimSpace(getenv(prefix + "_METRICS_ADDR"))
	cert := strings.TrimSpace(getenv(prefix + "_METRICS_TLS_CERT_FILE"))
	key := strings.TrimSpace(getenv(prefix + "_METRICS_TLS_KEY_FILE"))
	if addr == "" && (cert != "" || key != "") {
		addr = defaultAddr
	}
	return Config{
		Addr:        addr,
		TLSCertFile: cert,
		TLSKeyFile:  key,
	}
}

// Runtime owns both the metrics values and their HTTP(S) listener.
type Runtime struct {
	// reg is retained so a component can publish its own signals (WatchGauge).
	reg *basemetrics.Registry
	cfg Config
	srv *http.Server

	collections              *basemetrics.Counter
	published                *basemetrics.Counter
	errors                   *basemetrics.Counter
	timeouts                 *basemetrics.Counter
	rejections               *basemetrics.Counter
	quarantined              *basemetrics.Counter
	bmpUnsupp                *basemetrics.Counter
	entityEvidenceAccepted   *basemetrics.Counter
	entityEvidenceUnresolved *basemetrics.Counter
	entityEvidenceErrors     *basemetrics.Counter
	entityEvidenceQueueDrops *basemetrics.Counter
	entityFaultAccepted      *basemetrics.Counter
	entityFaultErrors        *basemetrics.Counter

	// Central test sync (G9): the applied version, failed pulls, and bundles or
	// tests refused by reason (fixed reason codes, never tenant data).
	testSyncVersion  atomic.Uint64
	testSyncFailures *basemetrics.Counter
	testSyncRefused  map[string]*basemetrics.Counter

	versionRefused atomic.Bool

	bufferDepth atomic.Int64
	active      atomic.Int64
	latencyBits atomic.Uint64

	ready     chan struct{}
	readyOnce sync.Once
	addrMu    sync.RWMutex
	addr      string
}

// New builds an agent metrics runtime. The listener is opened by Serve or
// RunTogether, so construction remains side-effect free.
func New(component, version, commit string, cfg Config) (*Runtime, error) {
	if !knownComponent(component) {
		return nil, fmt.Errorf("agent metrics: unknown component %q", component)
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	reg := basemetrics.New(version, commit)
	r := &Runtime{
		cfg:                      cfg,
		reg:                      reg,
		collections:              reg.Counter("probectl_agent_collections_total", "Probe or collector batches attempted by this agent process."),
		published:                reg.Counter("probectl_agent_published_total", "Results or batches accepted by this agent process's output transport."),
		errors:                   reg.Counter("probectl_agent_errors_total", "Probe, collection, buffer, or publish errors observed by this agent process."),
		timeouts:                 reg.Counter("probectl_agent_session_timeouts_total", "Inbound collector sessions closed after a bounded handshake or read timeout."),
		rejections:               reg.Counter("probectl_agent_session_rejections_total", "Inbound collector sessions rejected by the process-wide concurrency bound."),
		quarantined:              reg.Counter("probectl_agent_quarantined_total", "Undecodable buffered result frames sidelined to the quarantine sidecar so draining can resume."),
		bmpUnsupp:                reg.Counter("probectl_agent_bmp_unsupported_updates_total", "BMP updates rejected by the v4-unicast parser (ADD-PATH / IPv6 / withdrawal) instead of fabricating or dropping routes."),
		entityEvidenceAccepted:   reg.Counter("probectl_agent_entity_evidence_accepted_total", "Canonical evidence observations accepted by the restricted sender-bound mTLS RPC."),
		entityEvidenceUnresolved: reg.Counter("probectl_agent_entity_evidence_unresolved_total", "Evidence observations left unresolved by absent or ambiguous operator mappings."),
		entityEvidenceErrors:     reg.Counter("probectl_agent_entity_evidence_errors_total", "Restricted canonical evidence RPC attempts that failed; raw telemetry remains on its existing bus path."),
		entityEvidenceQueueDrops: reg.Counter("probectl_agent_entity_evidence_queue_drops_total", "Optional canonical evidence batches dropped before RPC admission without delaying raw telemetry."),
		entityFaultAccepted:      reg.Counter("probectl_agent_entity_faults_accepted_total", "Sender-bound fault observations accepted by the restricted mTLS evidence RPC."),
		entityFaultErrors:        reg.Counter("probectl_agent_entity_faults_errors_total", "Optional sender-bound fault RPC attempts that failed; raw telemetry remains independent."),
		testSyncFailures: reg.Counter("probectl_agent_testsync_fetch_failures_total",
			"Central test-bundle pulls that failed (transport or control-plane error); the agent kept its last verified set."),
		testSyncRefused: reg.LabeledCounter("probectl_agent_testsync_refused_total",
			"Central test bundles (or single tests in a bundle) the agent refused, by reason.", "reason", TestSyncRefusalReasons),
		ready: make(chan struct{}),
	}
	reg.Gauge("probectl_agent_testsync_version", "Central test-set version this agent verified and applied (0 = none).", func() float64 {
		return float64(r.testSyncVersion.Load())
	})
	reg.Gauge("probectl_agent_version_refused", "1 while the control plane refuses this agent's version and it needs an upgrade.", func() float64 {
		if r.versionRefused.Load() {
			return 1
		}
		return 0
	})
	reg.Gauge("probectl_agent_buffer_depth", "Results currently waiting in this agent process's local buffer or queue.", func() float64 {
		return float64(r.bufferDepth.Load())
	})
	reg.Gauge("probectl_agent_publish_latency_seconds", "Wall-clock seconds used by the most recently completed publish attempt.", func() float64 {
		return math.Float64frombits(r.latencyBits.Load())
	})
	reg.Gauge("probectl_agent_active_sessions", "Inbound collector sessions currently admitted by this process.", func() float64 {
		return float64(r.active.Load())
	})
	reg.Gauge("probectl_agent_metrics_tls", "Whether this agent metrics listener uses TLS (1 configured, 0 disabled).", func() float64 {
		if r.usesTLS() {
			return 1
		}
		return 0
	})

	mux := http.NewServeMux()
	mux.Handle("GET /metrics", reg.Handler())
	r.srv = &http.Server{
		Addr:              cfg.Addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	if cfg.Addr != "" {
		if err := crypto.ConfigureServerTLS(r.srv, cfg.TLSCertFile, cfg.TLSKeyFile); err != nil {
			return nil, fmt.Errorf("agent metrics: configure TLS: %w", err)
		}
	}
	return r, nil
}

func knownComponent(component string) bool {
	for _, candidate := range Components {
		if component == candidate {
			return true
		}
	}
	return false
}

func (c Config) validate() error {
	hasCert, hasKey := c.TLSCertFile != "", c.TLSKeyFile != ""
	if c.Addr == "" && !hasCert && !hasKey {
		return nil
	}
	if c.Addr == "" {
		return errors.New("agent metrics: listen address is required")
	}
	_, _, err := net.SplitHostPort(c.Addr)
	if err != nil {
		return fmt.Errorf("agent metrics: invalid listen address %q: %w", c.Addr, err)
	}
	if !hasCert || !hasKey {
		return fmt.Errorf("agent metrics: address %q requires both TLS certificate and key", c.Addr)
	}
	return nil
}

// WatchGauge publishes a component-specific signal on this agent's /metrics
// endpoint, read live at scrape time. The generic counters above describe any
// agent; this is how a component exports what only it knows — the eBPF agent's
// delivery-verification signals, for instance, which drive its readiness and
// were otherwise visible only in its logs. Call it before the runtime starts.
func (r *Runtime) WatchGauge(name, help string, read func() float64) {
	if r == nil || r.reg == nil || read == nil {
		return
	}
	r.reg.Gauge(name, help, read)
}

func (r *Runtime) usesTLS() bool { return r.cfg.TLSCertFile != "" }

// Collection records n completed probe/collector units. A publish-observing
// bus calls this once per batch; the synthetic agent calls it once per probe.
func (r *Runtime) Collection(n uint64) {
	if r != nil && n > 0 {
		r.collections.Add(n)
	}
}

// Error records one operational error without attaching tenant data.
func (r *Runtime) Error() {
	if r != nil {
		r.errors.Inc()
	}
}

// VersionRefused records whether the control plane turned this build away.
func (r *Runtime) VersionRefused(refused bool) {
	if r != nil {
		r.versionRefused.Store(refused)
	}
}

// EntityEvidence records the bounded evidence channel's outcome without
// address, source, tenant or canonical-entity labels (OTel sensitive IDs stay
// off metric dimensions). Raw bus publish counters remain independent.
func (r *Runtime) EntityEvidence(accepted, unresolved int, err error) {
	if r == nil {
		return
	}
	if err != nil {
		r.entityEvidenceErrors.Inc()
		return
	}
	if accepted > 0 {
		r.entityEvidenceAccepted.Add(uint64(accepted))
	}
	if unresolved > 0 {
		r.entityEvidenceUnresolved.Add(uint64(unresolved))
	}
}

// EntityFault records a fixed-outcome signal admission without identifying
// tenant, source, target or entity in a metric label.
func (r *Runtime) EntityFault(err error) {
	if r == nil {
		return
	}
	if err != nil {
		r.entityFaultErrors.Inc()
		return
	}
	r.entityFaultAccepted.Inc()
}

// EntityEvidenceQueueDrop counts optional join loss without tenant/source
// metric labels. Raw transport delivery remains a separate signal.
func (r *Runtime) EntityEvidenceQueueDrop() {
	if r != nil {
		r.entityEvidenceQueueDrops.Inc()
	}
}

// Publish records the outcome and duration of one publish attempt. n is the
// number of results/batches durably accepted; failures increment errors only.
func (r *Runtime) Publish(n uint64, latency time.Duration, err error) {
	if r == nil {
		return
	}
	r.latencyBits.Store(math.Float64bits(max(0, latency.Seconds())))
	if err != nil {
		r.errors.Inc()
		return
	}
	if n > 0 {
		r.published.Add(n)
	}
}

// SetBufferDepth updates the current bounded queue/backlog depth.
func (r *Runtime) SetBufferDepth(depth int) {
	if r == nil {
		return
	}
	if depth < 0 {
		depth = 0
	}
	r.bufferDepth.Store(int64(depth))
}

// Quarantine records one undecodable buffer frame moved to the quarantine
// sidecar so a poison head frame cannot wedge the store-and-forward drain
// (ING-28).
func (r *Runtime) Quarantine() {
	if r != nil {
		r.quarantined.Inc()
	}
}

// SessionTimeout records one inbound collector session closed by its bounded
// handshake or rolling read deadline.
func (r *Runtime) SessionTimeout() {
	if r != nil {
		r.timeouts.Inc()
	}
}

// SessionAdmissionRejected records one inbound session refused because the
// process-wide concurrency bound was already full.
func (r *Runtime) SessionAdmissionRejected() {
	if r != nil {
		r.rejections.Inc()
	}
}

// UnsupportedUpdate records one BMP update the v4-unicast parser rejected
// (ADD-PATH / IPv6 / withdrawal) rather than fabricating a phantom route or
// silently dropping it (ING-27).
func (r *Runtime) UnsupportedUpdate() {
	if r != nil {
		r.bmpUnsupp.Inc()
	}
}

// TestSyncRefusalReasons is the closed set of reasons a central test bundle or
// one of its tests can be refused for (G9). Whole-bundle reasons keep the last
// verified set; per-test reasons drop that test only.
var TestSyncRefusalReasons = []string{
	"bad_signature",         // bundle: signature does not verify against testsync.pub
	"malformed",             // bundle: undecodable
	"stale_version",         // bundle: version not newer than the applied one (replay/rollback)
	"foreign_tenant",        // bundle: names a tenant other than the certificate's
	"over_cap",              // bundle: more tests than test_sync.max_tests
	"type_not_allowed",      // test: canary type not compiled in or not in test_sync.allowed_types
	"private_target",        // test: private/loopback/link-local target not allowed by this agent
	"interval_below_floor",  // test: interval under test_sync.min_interval
	"peer_address_unknown",  // test: the agent it probes has not said where it is
	"call_port_unavailable", // test: this agent cannot listen on the port that others call it on
	"needs_browser",         // test: renders a page, and this agent has no browser
	"invalid_test",          // test: the canary refused its definition
}

// SetTestSyncVersion records the central test-set version now applied.
func (r *Runtime) SetTestSyncVersion(v uint64) {
	if r != nil {
		r.testSyncVersion.Store(v)
	}
}

// TestSyncFetchFailure records one failed central test-bundle pull.
func (r *Runtime) TestSyncFetchFailure() {
	if r != nil {
		r.testSyncFailures.Inc()
	}
}

// TestSyncRefused records one refusal; an undeclared reason is a programming
// error and is dropped rather than minted as a new series.
func (r *Runtime) TestSyncRefused(reason string) {
	if r == nil {
		return
	}
	if c, ok := r.testSyncRefused[reason]; ok {
		c.Inc()
	}
}

// SetActiveSessions updates the aggregate number of admitted inbound sessions.
// It deliberately carries no tenant or peer labels.
func (r *Runtime) SetActiveSessions(active int) {
	if r == nil {
		return
	}
	if active < 0 {
		active = 0
	}
	r.active.Store(int64(active))
}

// Serve opens the configured listener and blocks until it fails or ctx is
// canceled. TLS listeners use internal/crypto's TLS 1.3 server policy.
func (r *Runtime) Serve(ctx context.Context) error {
	if r == nil {
		return errors.New("agent metrics: nil runtime")
	}
	if r.cfg.Addr == "" {
		return errors.New("agent metrics: listener is disabled")
	}
	ln, err := net.Listen("tcp", r.cfg.Addr)
	if err != nil {
		return fmt.Errorf("agent metrics: listen %s: %w", r.cfg.Addr, err)
	}
	r.addrMu.Lock()
	r.addr = ln.Addr().String()
	r.addrMu.Unlock()
	r.readyOnce.Do(func() { close(r.ready) })

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = r.srv.Shutdown(shutdownCtx)
	}()
	err = r.srv.ServeTLS(ln, "", "")
	if err == nil || errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return fmt.Errorf("agent metrics: serve: %w", err)
}

// readyChan closes after the listener has bound successfully. It is a test/smoke
// synchronization seam, not a network health endpoint.
func (r *Runtime) readyChan() <-chan struct{} { return r.ready }

// boundAddr returns the actual bound address (useful when Config.addr uses port 0).
func (r *Runtime) boundAddr() string {
	r.addrMu.RLock()
	defer r.addrMu.RUnlock()
	return r.addr
}

// RunTogether supervises the metrics listener and the collector as one unit.
// Either failure cancels the other; a finite job (for example cloud-flow import)
// also shuts its metrics listener down cleanly when the job completes.
func (r *Runtime) RunTogether(ctx context.Context, workload func(context.Context) error) error {
	if workload == nil {
		return errors.New("agent metrics: workload is required")
	}
	if r == nil || r.cfg.Addr == "" {
		err := workload(ctx)
		if err != nil && !errors.Is(err, context.Canceled) {
			r.Error()
		}
		return err
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	g, gctx := errgroup.WithContext(runCtx)
	g.Go(func() error { return r.Serve(gctx) })
	g.Go(func() error {
		defer cancel()
		err := workload(gctx)
		if err != nil && !errors.Is(err, context.Canceled) {
			r.Error()
		}
		return err
	})
	return g.Wait()
}
