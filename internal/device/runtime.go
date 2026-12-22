// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package device

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ctlplne/probectl/internal/entity"
)

// Stats are the collector's monotonic counters (probectl observes probectl).
type Stats struct {
	Polls                        atomic.Uint64
	PollErrors                   atomic.Uint64
	Metrics                      atomic.Uint64
	EmitErrors                   atomic.Uint64
	ExactCounterBatches          atomic.Uint64
	ExactCounterSamples          atomic.Uint64
	ExactCounterEmitErrors       atomic.Uint64
	ExactCounterUnavailable      atomic.Uint64
	GNMIStreams                  atomic.Uint64
	CounterResets                atomic.Uint64 // CORRECT-001: counter resets detected and dropped
	NeighborSnapshots            atomic.Uint64
	Neighbors                    atomic.Uint64
	NeighborPollErrors           atomic.Uint64
	NeighborEmitErrors           atomic.Uint64
	CollectionOutcomes           atomic.Uint64
	CollectionOutcomeEmitErrors  atomic.Uint64
	EvidenceAccepted             atomic.Uint64
	EvidenceUnresolved           atomic.Uint64
	EvidenceErrors               atomic.Uint64
	InterfacePrefixSnapshots     atomic.Uint64
	InterfacePrefixUnavailable   atomic.Uint64
	PhysicalInventorySnapshots   atomic.Uint64
	PhysicalInventoryUnavailable atomic.Uint64
	// CredErrors counts per-cycle credential re-resolutions that failed (S41:
	// the cycle is SKIPPED — fail closed, never poll with stale material).
	CredErrors atomic.Uint64
}

// counterKey uniquely identifies one cumulative counter series within a device poll.
type counterKey struct {
	device  string
	ifIndex uint32
	name    string
}

// Runtime drives one collector process: an SNMP poll loop per SNMP device and
// a gNMI subscription loop per gNMI device, all feeding one Emitter and one
// correlator.
type Runtime struct {
	cfg   *Config
	creds CredentialSource
	emit  Emitter
	log   *slog.Logger

	exactCountersOff sync.Once // says once that exact counter history is off

	correlator            *Correlator
	traps                 TrapStore
	evidence              EvidenceEmitter
	stats                 Stats
	evidenceMu            sync.Mutex
	evidenceLast          map[string]entityEvidenceSnapshot
	physicalInventoryNext map[string]time.Time
	evidenceEpoch         uint64 // a rotation cannot be overwritten by an in-flight old-SVID RPC
	faultLast             map[string]time.Time
	faultPending          map[string]entity.FaultObservation

	// counterCache tracks the last emitted value of each cumulative counter
	// (CORRECT-001). When a device reboots, counters wrap to zero, producing a
	// huge apparent decrease. We detect this (current < previous) and drop the
	// reset cycle's counter metrics — the TSDB then sees a gap instead of a
	// huge negative rate spike. The cache is keyed per (device, ifIndex, metric)
	// and lives for the lifetime of the Runtime (one per device loop).
	counterMu    sync.Mutex
	counterCache map[counterKey]float64
	rates        interfaceRates

	outcomeMu          sync.Mutex
	outcomeLastSuccess map[collectionOutcomeKey]time.Time

	// dialSNMP and adjustGNMI are test seams (canned SNMP conns, bufconn gNMI).
	dialSNMP        func(Target, Credential) (snmpConn, error)
	adjustGNMI      func(*gnmiCollector)
	discoveryLink   DiscoveryLink
	discoveryProber DiscoveryProber
	managed         managedDevices
}

// New validates cfg and builds the runtime. creds defaults to the env source
// (the pre-S41 default); S41 swaps in Vault/CyberArk behind the same seam.
func New(cfg *Config, em Emitter, creds CredentialSource, log *slog.Logger) (*Runtime, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if em == nil {
		return nil, errors.New("device: emitter is required")
	}
	if creds == nil {
		creds = NewEnvCredentials(nil)
	}
	if log == nil {
		log = slog.Default()
	}
	return &Runtime{
		cfg:                cfg,
		creds:              creds,
		emit:               em,
		log:                log,
		correlator:         NewCorrelator(),
		traps:              NewMemoryTrapStore(0),
		counterCache:       make(map[counterKey]float64),
		outcomeLastSuccess: make(map[collectionOutcomeKey]time.Time),
		dialSNMP:           dialSNMP,
	}, nil
}

// correlator exposes the path/flow correlation index built from SNMP polls.
func (r *Runtime) deviceCorrelator() *Correlator { return r.correlator }

// StatsSnapshot returns a copy of the counters.
func (r *Runtime) StatsSnapshot() map[string]uint64 {
	return map[string]uint64{
		"polls":                          r.stats.Polls.Load(),
		"poll_errors":                    r.stats.PollErrors.Load(),
		"metrics":                        r.stats.Metrics.Load(),
		"emit_errors":                    r.stats.EmitErrors.Load(),
		"exact_counter_batches":          r.stats.ExactCounterBatches.Load(),
		"exact_counter_samples":          r.stats.ExactCounterSamples.Load(),
		"exact_counter_emit_errors":      r.stats.ExactCounterEmitErrors.Load(),
		"exact_counter_unavailable":      r.stats.ExactCounterUnavailable.Load(),
		"gnmi_streams":                   r.stats.GNMIStreams.Load(),
		"cred_errors":                    r.stats.CredErrors.Load(),
		"counter_resets":                 r.stats.CounterResets.Load(),
		"neighbor_snapshots":             r.stats.NeighborSnapshots.Load(),
		"neighbors":                      r.stats.Neighbors.Load(),
		"neighbor_poll_errors":           r.stats.NeighborPollErrors.Load(),
		"neighbor_emit_errors":           r.stats.NeighborEmitErrors.Load(),
		"collection_outcomes":            r.stats.CollectionOutcomes.Load(),
		"collection_outcome_emit_errors": r.stats.CollectionOutcomeEmitErrors.Load(),
		"entity_evidence_accepted":       r.stats.EvidenceAccepted.Load(),
		"entity_evidence_unresolved":     r.stats.EvidenceUnresolved.Load(),
		"entity_evidence_errors":         r.stats.EvidenceErrors.Load(),
		"interface_prefix_snapshots":     r.stats.InterfacePrefixSnapshots.Load(),
		"interface_prefix_unavailable":   r.stats.InterfacePrefixUnavailable.Load(),
		"physical_inventory_snapshots":   r.stats.PhysicalInventorySnapshots.Load(),
		"physical_inventory_unavailable": r.stats.PhysicalInventoryUnavailable.Load(),
	}
}

// Run blocks until ctx is canceled, supervising one loop per device.
func (r *Runtime) Run(ctx context.Context) error {
	// Resolve and validate every target before opening the trap listener or
	// starting a poll loop. A malformed rotated SNMPv3 credential must fail
	// closed at startup rather than appear as a healthy idle collector.
	for _, dev := range r.cfg.Devices {
		cred, err := r.creds.Resolve(dev.Credential)
		if err != nil {
			return err
		}
		if dev.Transport == TransportSNMPv3 {
			if err := validateSNMPv3Credential(dev, cred); err != nil {
				return err
			}
		}
	}
	var wg sync.WaitGroup
	if r.cfg.Traps.Enabled {
		receiver, err := r.trapReceiver()
		if err != nil {
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := receiver.Listen(ctx, r.cfg.Traps.Listen); err != nil && ctx.Err() == nil {
				r.log.Error("snmp trap listener stopped", "listen", r.cfg.Traps.Listen, "error", err.Error())
			}
		}()
	}
	for _, dev := range r.cfg.Devices {
		dev := dev
		// Re-resolve per cycle/connection (S41): the secrets backend's lease
		// cache makes this cheap, and rotated credentials are picked up
		// without an agent restart. A failing backend skips the cycle — fail
		// closed, never a stale credential.
		credFn := func() (Credential, error) { return r.creds.Resolve(dev.Credential) }
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.readLoop(ctx, dev, credFn)
		}()
	}
	if r.discoveryLink != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.discoveryLoop(ctx, &wg)
		}()
	}
	profile := string(r.cfg.CollectionProfile)
	if profile == "" {
		profile = "explicit"
	}
	r.log.Info(
		"device collector running",
		"devices", len(r.cfg.Devices),
		"tenant", r.cfg.TenantID,
		"collection_profile", profile,
	)

	statsTicker := time.NewTicker(60 * time.Second)
	defer statsTicker.Stop()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	for {
		select {
		case <-ctx.Done():
			<-done
			return nil
		case <-done:
			return nil
		case <-statsTicker.C:
			r.pruneCorrelator(time.Now())
			r.log.Info("device collector stats", "stats", r.StatsSnapshot(),
				"correlated_devices", r.correlator.Devices())
		}
	}
}

func (r *Runtime) trapReceiver() (*TrapReceiver, error) {
	sources := make([]TrapSource, 0, len(r.cfg.Traps.Sources))
	for _, src := range r.cfg.Traps.Sources {
		cred, err := r.creds.Resolve(src.Credential)
		if err != nil {
			return nil, err
		}
		sources = append(sources, TrapSource{
			Name:       src.Name,
			Address:    src.Address,
			Transport:  src.Transport,
			Credential: cred,
		})
	}
	// The production BusEmitter also implements TrapEventEmitter, so accepted
	// traps publish to the tenant's device.trap-events lane (RTP-10). A metric-
	// only emitter (older tests) simply leaves traps store-only.
	var trapEmitter TrapEventEmitter
	if e, ok := r.emit.(TrapEventEmitter); ok {
		trapEmitter = e
	}
	return NewTrapReceiver(TrapReceiverConfig{
		TenantID: r.cfg.TenantID,
		AgentID:  r.cfg.AgentID,
		Sources:  sources,
		Emitter:  trapEmitter,
		Log:      r.log,
	}, r.traps)
}

// readLoop reads one device until ctx ends: it streams a gNMI target and polls an
// SNMP one (the transport was validated).
func (r *Runtime) readLoop(ctx context.Context, dev Target, credFn func() (Credential, error)) {
	if dev.Transport != TransportGNMI {
		r.pollLoop(ctx, dev, credFn)
		return
	}
	r.stats.GNMIStreams.Add(1)
	c := &gnmiCollector{dev: dev, credFn: credFn, tenant: r.cfg.TenantID,
		agent: r.cfg.AgentID, emit: r.emit, log: r.log}
	if r.adjustGNMI != nil {
		r.adjustGNMI(c)
	}
	c.run(ctx)
}

// pollLoop polls one SNMP device on its interval: re-resolve credential ->
// dial -> poll -> emit -> correlate, redialing on every cycle (devices
// reboot; sessions go stale; credentials rotate — S41).
func (r *Runtime) pollLoop(ctx context.Context, dev Target, credFn func() (Credential, error)) {
	ticker := time.NewTicker(dev.Interval)
	defer ticker.Stop()
	if ctx.Err() != nil {
		return
	}
	r.emitNeverObservedOutcomes(ctx, dev)
	for ctx.Err() == nil {
		if cred, err := credFn(); err != nil {
			r.stats.CredErrors.Add(1)
			r.emitFailedOutcomes(ctx, dev, time.Now().UTC(), CollectionReasonCredentialUnavailable)
			r.log.Warn("device credential resolve failed; skipping cycle",
				"device", dev.Address, "error", err.Error())
		} else {
			r.pollOnce(ctx, dev, cred)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// pollOnce performs one dial+poll cycle.
func (r *Runtime) pollOnce(ctx context.Context, dev Target, cred Credential) {
	r.stats.Polls.Add(1)
	conn, err := r.dialSNMP(dev, cred)
	if err != nil {
		r.stats.PollErrors.Add(1)
		failedAt := time.Now().UTC()
		r.emitFailedOutcomes(ctx, dev, failedAt, CollectionReasonTransportUnreachable)
		r.emitSNMPFault(ctx, dev, failedAt)
		r.emitReachability(ctx, dev, failedAt, false)
		r.log.Warn("snmp dial failed", "device", dev.Address, "error", err.Error())
		return
	}
	defer conn.Close()

	observedAt := time.Now()
	metrics, inv, err := pollSNMP(ctx, conn, dev, r.cfg.TenantID, r.cfg.AgentID, observedAt)
	if err != nil {
		r.stats.PollErrors.Add(1)
		r.emitFailedOutcomes(ctx, dev, observedAt, CollectionReasonBasePollFailed)
		r.emitSNMPFault(ctx, dev, observedAt)
		r.emitReachability(ctx, dev, observedAt, false)
		r.log.Warn("snmp poll failed", "device", dev.Address, "error", err.Error())
		return
	}
	r.clearSNMPFault(dev.Address)
	if r.evidence != nil {
		r.collectSNMPPrefixEvidence(ctx, conn, &inv)
	}
	r.correlator.UpdateAt(inv, observedAt)
	r.pruneCorrelator(observedAt)

	var observedNeighbors []NeighborEvidence
	if dev.Neighbors {
		neighbors, attempts, err := pollSNMPNeighborAttempts(conn, dev, r.cfg.TenantID, r.cfg.AgentID, inv, observedAt)
		for _, attempt := range attempts {
			r.emitCollectionOutcome(ctx, dev, attempt.Protocol, attempt.State, attempt.Reason, attempt.RowCount, &observedAt)
		}
		if err != nil {
			r.stats.NeighborPollErrors.Add(1)
			r.log.Warn("device neighbor poll failed; preserving previous snapshot",
				"tenant_id", r.cfg.TenantID, "device", dev.Address, "error", err.Error())
		} else if emitter, ok := r.emit.(NeighborEmitter); ok {
			snapshot := NeighborSnapshot{
				TenantID: r.cfg.TenantID, AgentID: r.cfg.AgentID,
				DeviceAddress: dev.Address, DeviceName: inv.SysName,
				ObservedAt: observedAt, Neighbors: neighbors,
			}
			if err := emitter.EmitNeighbors(ctx, snapshot); err != nil {
				r.stats.NeighborEmitErrors.Add(1)
				r.log.Error("device neighbor snapshot emit failed",
					"device", dev.Address, "neighbors", len(neighbors), "error", err.Error())
			} else {
				r.stats.NeighborSnapshots.Add(1)
				r.stats.Neighbors.Add(uint64(len(neighbors)))
				observedNeighbors = neighbors
			}
		}
	}

	// Exact capacity history must see the original observations, including
	// decreases. A separate delivery never changes the legacy TSDB stream.
	r.emitExactCounters(ctx, metrics)

	// CORRECT-001: preserve the legacy float-series reset/gap policy. A decrease
	// alone cannot distinguish reset from wrap; exact billing evaluates the
	// original source/clock/width evidence separately and never guesses one.
	derived := r.rates.derive(metrics)
	metrics, increases := r.filterCountersAndErrorIncreases(metrics)
	metrics = append(metrics, increases...)
	metrics = append(metrics, derived...)
	metrics = append(metrics, r.reachabilityMetric(dev, inv.SysName, observedAt, true))

	if err := r.emit.Emit(ctx, metrics); err != nil {
		r.stats.EmitErrors.Add(1)
		r.log.Error("device emit failed", "device", dev.Address, "metrics", len(metrics), "error", err.Error())
		return
	}
	r.stats.Metrics.Add(uint64(len(metrics)))
	r.emitSNMPEntityEvidence(ctx, dev, inv, observedNeighbors, observedAt)
	r.emitSNMPPhysicalInventory(ctx, conn, dev, inv.peerAddress)
}

type collectionOutcomeKey struct {
	target   string
	protocol string
}

func (r *Runtime) emitNeverObservedOutcomes(ctx context.Context, dev Target) {
	if !dev.Neighbors {
		return
	}
	for _, protocol := range []string{NeighborProtocolLLDP, NeighborProtocolCDP} {
		r.emitCollectionOutcome(ctx, dev, protocol, CollectionStateNeverObserved,
			CollectionReasonNeverAttempted, 0, nil)
	}
}

func (r *Runtime) emitFailedOutcomes(ctx context.Context, dev Target, at time.Time, reason string) {
	if !dev.Neighbors {
		return
	}
	for _, protocol := range []string{NeighborProtocolLLDP, NeighborProtocolCDP} {
		r.emitCollectionOutcome(ctx, dev, protocol, CollectionStateFailed, reason, 0, &at)
	}
}

func (r *Runtime) emitCollectionOutcome(
	ctx context.Context,
	dev Target,
	protocol, state, reason string,
	rowCount int,
	attemptAt *time.Time,
) {
	emitter, ok := r.emit.(CollectionOutcomeEmitter)
	if !ok {
		return
	}
	key := collectionOutcomeKey{target: dev.Address, protocol: protocol}
	r.outcomeMu.Lock()
	var lastSuccess *time.Time
	if state == CollectionStateOKWithRows || state == CollectionStateHealthyEmpty {
		if attemptAt != nil {
			r.outcomeLastSuccess[key] = attemptAt.UTC()
		}
	}
	if success, ok := r.outcomeLastSuccess[key]; ok {
		value := success
		lastSuccess = &value
	}
	r.outcomeMu.Unlock()

	nextAction := CollectionActionVerifyLocalAccess
	switch state {
	case CollectionStateOKWithRows:
		nextAction = CollectionActionReviewEvidence
	case CollectionStateHealthyEmpty:
		nextAction = CollectionActionReviewConfiguration
	case CollectionStateUnsupported:
		nextAction = CollectionActionEnableProtocol
	case CollectionStateNeverObserved:
		nextAction = CollectionActionWaitForFirstAttempt
	}
	outcome := CollectionOutcome{
		TenantID: r.cfg.TenantID, AgentID: r.cfg.AgentID,
		ConfiguredTarget: dev.Address, Protocol: protocol,
		LastAttemptAt: attemptAt, LastSuccessAt: lastSuccess,
		State: state, Reason: reason, RowCount: rowCount, NextAction: nextAction,
	}
	if err := emitter.EmitCollectionOutcome(ctx, outcome); err != nil {
		r.stats.CollectionOutcomeEmitErrors.Add(1)
		r.log.Error("device collection outcome emit failed",
			"tenant_id", r.cfg.TenantID, "agent_id", r.cfg.AgentID,
			"configured_target", dev.Address, "protocol", protocol, "error", err.Error())
		return
	}
	r.stats.CollectionOutcomes.Add(1)
}

func (r *Runtime) pruneCorrelator(now time.Time) {
	if r.cfg.CorrelationRetention <= 0 {
		return
	}
	deleted := r.correlator.PruneBefore(now.Add(-r.cfg.CorrelationRetention))
	if deleted > 0 {
		r.log.Info("device correlation retention pruned",
			"deleted_devices", deleted, "retention", r.cfg.CorrelationRetention.String())
	}
}

// filterCounterResets inspects cumulative counter metrics, drops any that show
// a decrease vs the previous cycle (counter wrap on device reboot), and updates
// the cache. Non-counter metrics pass through unchanged.
func (r *Runtime) filterCounterResets(metrics []Metric) []Metric {
	out, _ := r.filterCountersAndErrorIncreases(metrics)
	return out
}

// filterCountersAndErrorIncreases is filterCounterResets that also returns
// one probectl.device.if.errors.increase sample per interface, derived from
// the same previous values the reset filter compares against.
func (r *Runtime) filterCountersAndErrorIncreases(metrics []Metric) ([]Metric, []Metric) {
	out := metrics[:0:len(metrics)] // reuse backing array; capacity unchanged
	errs := newErrorIncreases()
	r.counterMu.Lock()
	defer r.counterMu.Unlock()
	for _, m := range metrics {
		if !isCounter(m.Name) {
			out = append(out, m)
			continue
		}
		k := counterKey{device: m.Device, ifIndex: m.IfIndex, name: m.Name}
		prev, seen := r.counterCache[k]
		r.counterCache[k] = m.Value
		errs.observe(m, prev, seen)
		if seen && m.Value < prev {
			// Counter decreased: device reset or counter wrapped. Drop this
			// sample — the TSDB will see a gap, not a negative rate spike.
			// Log at Warn (one line per reset counter) so operators can
			// correlate the gap with a device reboot event.
			r.stats.CounterResets.Add(1)
			r.log.Warn("snmp counter reset detected — dropping sample (device reboot?)",
				"device", m.Device, "if", m.IfName, "metric", m.Name,
				"prev", fmt.Sprintf("%.0f", prev), "current", fmt.Sprintf("%.0f", m.Value))
			continue
		}
		out = append(out, m)
	}
	return out, errs.metrics()
}

// isCounter reports whether a metric name is a cumulative counter (vs a gauge
// or status). Only counters can exhibit reset-wrap; gauges (CPU %, oper-status,
// speed, temperature) are immune and must pass through unchanged.
func isCounter(name string) bool {
	switch name {
	case MetricIfInOctets, MetricIfOutOctets,
		MetricIfInErrors, MetricIfOutErrors,
		MetricIfInDiscards, MetricIfOutDiscards,
		MetricIfInFCSErrors, MetricIfInAlignmentErrors:
		return true
	}
	return false
}
