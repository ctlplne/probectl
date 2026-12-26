// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"runtime"
	"slices"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	agentmetrics "github.com/ctlplne/probectl/internal/agent/metrics"
	"github.com/ctlplne/probectl/internal/canary"
	"github.com/ctlplne/probectl/internal/crypto"
	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
	"github.com/ctlplne/probectl/internal/testspec"
	"github.com/ctlplne/probectl/internal/version"
)

const (
	drainInterval   = 2 * time.Second
	minBackoff      = time.Second
	maxBackoff      = 30 * time.Second
	registerTimeout = 10 * time.Second
)

var errUnsupportedResultEnvelopeVersion = errors.New("agent: unsupported result envelope schema version")

// Agent is the probectl agent runtime: a plugin host that always probes into a
// store-and-forward buffer, plus a forwarder that registers, heartbeats, and
// drains the buffer to the control plane — reconnecting with backoff so probing
// is never blocked by an outage.
type Agent struct {
	// pathOut queues agent-traced path rounds for the next session tick.
	pathOut           *pathQueue
	cfg               *Config
	log               *slog.Logger
	buffer            *Buffer
	host              *Host
	coordinator       *Coordinator
	metrics           *agentmetrics.Runtime
	siteEvidence      SiteEvidenceEmitter
	siteEvidenceReset chan struct{}
	siteAddresses     agentAddressCollector
	sitePollInterval  time.Duration // test seam; zero keeps the normal minute poll
	sync              *testSyncer   // central test sync (G9); nil = local canaries only
	reg               *canary.Registry
	// nextSyncProbe rate-limits looking for a test-bundle key that arrives
	// after start (delivered by an identity rotation); forward goroutine only.
	nextSyncProbe time.Time
	tenantID      string
	agentID       string
}

// New builds an agent. Its identity (tenant + id) comes from its client
// certificate's SPIFFE id.
func New(cfg *Config, reg *canary.Registry, log *slog.Logger) (*Agent, error) {
	id, err := crypto.SPIFFEIDFromCertFile(cfg.TLS.CertFile)
	if err != nil {
		return nil, fmt.Errorf("agent identity: %w", err)
	}
	buffer, err := OpenBufferWithBytes(cfg.Buffer.Dir, cfg.Buffer.MaxRecords, cfg.Buffer.MaxBytes)
	if err != nil {
		return nil, err
	}
	var sched []scheduled
	for _, cc := range cfg.Canaries {
		c, err := reg.New(canary.Config{
			Type: cc.Type, Target: cc.Target, Interval: cc.Interval.Std(), Timeout: cc.Timeout.Std(), Params: cc.Params,
			TenantID: id.TenantID,
		})
		if err != nil {
			return nil, err
		}
		digest := ""
		if cc.TestID != "" && cc.Interval.Std()%time.Second == 0 && cc.Timeout.Std()%time.Second == 0 {
			digest, err = testspec.DefinitionHash(testspec.ExecutableDefinition{ID: cc.TestID, Type: cc.Type,
				Target: cc.Target, IntervalSeconds: int(cc.Interval.Std() / time.Second),
				TimeoutSeconds: int(cc.Timeout.Std() / time.Second), Params: cc.Params})
			if err != nil {
				return nil, err
			}
		}
		sched = append(sched, scheduled{canary: c, interval: cc.Interval.Std(), testID: cc.TestID, definitionHash: digest, target: cc.Target, params: cc.Params})
	}
	host := &Host{scheduled: sched, buffer: buffer, tenantID: id.TenantID, agentID: id.AgentID, log: log}
	a := &Agent{cfg: cfg, log: log, buffer: buffer, host: host, reg: reg, tenantID: id.TenantID, agentID: id.AgentID, pathOut: &pathQueue{}}
	// G9: the tenant from the CERTIFICATE is the only tenant whose bundle the
	// agent accepts.
	a.sync, err = newTestSyncer(cfg.TestSync, id.TenantID, reg, host, log)
	if err != nil {
		return nil, err
	}
	if a.sync != nil {
		a.sync.restore()
	}
	if cfg.A2A.Enabled {
		a.coordinator = newCoordinator(cfg, buffer, id.TenantID, id.AgentID, log)
	}
	return a, nil
}

// WithMetrics connects the shared tenant-agnostic agent metrics surface. The
// store-and-forward depth is sampled after every enqueue/drain operation.
func (a *Agent) WithMetrics(m *agentmetrics.Runtime) *Agent {
	if a == nil {
		return a
	}
	a.metrics = m
	a.host.metrics = m
	if a.sync != nil {
		a.sync.metrics = m
	}
	if m != nil {
		m.SetBufferDepth(a.buffer.Len())
		m.SetTestSyncVersion(a.sync.appliedVersion())
	}
	return a
}

// Run starts probing and forwarding until ctx is canceled.
func (a *Agent) Run(ctx context.Context) error {
	a.log.Info("agent starting", "tenant", a.tenantID, "agent", a.agentID,
		"control_plane", a.cfg.ControlPlane.GRPCAddr, "canaries", len(a.cfg.Canaries),
		"central_tests", a.sync != nil, "central_test_version", a.sync.appliedVersion())
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error { a.host.Run(gctx); return nil })
	g.Go(func() error { return a.forward(gctx) })
	if a.host.probeEvidence != nil {
		g.Go(func() error { a.host.runProbeEvidence(gctx); return nil })
	}
	if a.siteEvidence != nil && a.cfg.Agent.Labels["site"] != "" {
		g.Go(func() error { a.runSiteEvidence(gctx); return nil })
	}
	if a.coordinator != nil {
		g.Go(func() error { return a.coordinator.Run(gctx) })
	}
	if a.cfg.Path.Enabled {
		g.Go(func() error { a.runPathVantage(gctx); return nil })
	}
	if a.cfg.Routes.Listen != "" {
		g.Go(func() error { a.runRoutes(gctx); return nil })
	}
	return g.Wait()
}

// forward maintains a control-plane session, reconnecting with backoff. Probing
// continues regardless, so results buffer during outages and drain on reconnect.
func (a *Agent) forward(ctx context.Context) error {
	backoff := minBackoff
	for ctx.Err() == nil {
		client, err := Dial(a.cfg.ControlPlane.GRPCAddr,
			a.cfg.TLS.CertFile, a.cfg.TLS.KeyFile, a.cfg.TLS.CAFile, a.cfg.TLS.ServerName)
		if err != nil {
			if a.metrics != nil {
				a.metrics.Error()
			}
			a.log.Warn("connect failed; buffering results", "error", err.Error())
		} else {
			err = a.session(ctx, client)
			_ = client.Close()
			if err == nil {
				return nil // ctx canceled, clean exit
			}
			if a.metrics != nil {
				a.metrics.Error()
			}
			if versionRefused(err) {
				// Asking again sooner changes nothing; only an upgrade does.
				backoff = maxBackoff
				a.metrics.VersionRefused(true)
				a.log.Error("the control plane refuses this agent version; upgrade the agent. Results are kept in its buffer until then",
					"agent_version", version.Get().Version, "error", err.Error())
			} else {
				a.log.Warn("control-plane session ended; will reconnect", "error", err.Error())
			}
		}
		// SCALE-008: jitter the backoff so a fleet does not reconnect in
		// lockstep after a control-plane restart (thundering herd). Sleep a
		// random 70–100% of the current backoff; the ceiling still grows
		// exponentially, but no two agents wake at the same instant.
		if !sleep(ctx, jittered(backoff)) {
			return nil
		}
		backoff = min(backoff*2, maxBackoff)
	}
	return nil
}

var errRegister = errors.New("register")

// versionRefused reports that the control plane turned this build away: its
// version is outside the range that control plane works with.
func versionRefused(err error) bool {
	return errors.Is(err, errRegister) && status.Code(err) == codes.FailedPrecondition
}

// jittered returns d reduced by a random 0–30% (full-jitter-style decorrelation
// of fleet timers, SCALE-008).
func jittered(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	return d - time.Duration(rand.Int64N(int64(d)*30/100+1))
}

// session registers, then heartbeats and drains until an RPC error or ctx done.
func (a *Agent) session(ctx context.Context, client *Client) error {
	capabilities := a.cfg.Agent.Capabilities
	syncEnabled := a.cfg.TestSync.Enabled == nil || *a.cfg.TestSync.Enabled
	if syncEnabled && !slices.Contains(capabilities, testspec.InstantTestCapability) {
		capabilities = append(slices.Clone(capabilities), testspec.InstantTestCapability)
	}
	if a.cfg.Routes.Listen != "" && !slices.Contains(capabilities, RoutesCapability) {
		capabilities = append(slices.Clone(capabilities), RoutesCapability)
	}
	executable := a.runningExecutable()
	rctx, cancel := context.WithTimeout(ctx, registerTimeout)
	resp, err := client.Register(rctx, &agentv1.RegisterRequest{
		Hostname: a.cfg.Agent.Hostname, AgentVersion: version.Get().Version,
		Capabilities: capabilities, Labels: a.cfg.Agent.Labels,
		Platform: runtime.GOOS + "/" + runtime.GOARCH, ExecutableDigest: executable,
		AdvertiseAddress: a.advertiseAddress(),
	})
	cancel()
	if err != nil {
		return fmt.Errorf("%w: %w", errRegister, err)
	}
	a.metrics.VersionRefused(false)
	a.log.Info("registered with control plane", "agent", resp.GetAgentId(), "tenant", resp.GetTenantId())

	instantEnabled := slices.Contains(resp.GetServerCapabilities(), instantTestCapability)
	instantCtx, stopInstant := context.WithCancel(ctx)
	var instantGroup errgroup.Group
	defer func() {
		stopInstant()
		_ = instantGroup.Wait()
	}()
	instantStarted := false
	syncScheduledTests := func() {
		now := time.Now()
		if a.maybeStartSync(now) {
			a.sync.resetSession()
		}
		syncer := a.sync
		if instantEnabled && !instantStarted && syncer != nil {
			instantStarted = true
			agentID := a.agentID
			instantGroup.Go(func() error {
				syncer.runInstantTests(instantCtx, client, agentID)
				return nil
			})
		}
		if syncer.due(now) {
			syncer.pull(ctx, client)
		}
	}

	hbInterval := a.cfg.Agent.HeartbeatInterval.Std()
	if s := resp.GetHeartbeatIntervalSeconds(); s > 0 {
		hbInterval = time.Duration(s) * time.Second
	}
	// G9: pull the tenant's central test set at once on every new session
	// (the control plane may have changed it while we were away), then on
	// the interval or when a heartbeat says it is newer.
	a.sync.resetSession()
	syncScheduledTests()
	ticker := time.NewTicker(drainInterval)
	defer ticker.Stop()
	lastHB := time.Now()
	// The version the control plane last heard from us; a newly applied set
	// is reported at the next tick instead of a full heartbeat interval later,
	// so the fleet view turns "in sync" promptly.
	reported := uint64(0)
	for {
		select {
		case <-ctx.Done():
			dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = a.drainOnce(dctx, client) // best-effort final drain
			dcancel()
			return nil
		case <-ticker.C:
			if applied := a.sync.appliedVersion(); time.Since(lastHB) >= hbInterval || applied != reported {
				req := &agentv1.HeartbeatRequest{AgentId: a.agentID, ConfigEpoch: applied, ExecutableDigest: executable}
				if applied != reported && applied != 0 {
					// The applied set changed (or this is the session's first
					// report): say which of its tests this agent refused.
					req.TestRefusals = a.sync.refusalReport()
				}
				hb, err := client.Heartbeat(ctx, req)
				if err != nil {
					return fmt.Errorf("heartbeat: %w", err)
				}
				if hb.GetConfigStale() {
					a.sync.nudge()
				}
				lastHB, reported = time.Now(), applied
			}
			syncScheduledTests()
			if err := a.drainOnce(ctx, client); err != nil {
				return fmt.Errorf("drain: %w", err)
			}
			a.sendPathReports(ctx, client)
		}
	}
}

// measuredExecutable digests the running executable once per process: the
// image a process runs cannot change under it, so every session reports the
// measurement taken at first use.
var measuredExecutable = sync.OnceValues(crypto.RunningExecutableDigest)

// runningExecutable returns the measured digest the agent reports with its
// registration and heartbeats, or "" when the image could not be read. An
// unmeasured agent still runs; it only cannot pass a rollout's executable
// check, which fails closed on missing evidence.
func (a *Agent) runningExecutable() string {
	digest, err := measuredExecutable()
	if err != nil {
		a.log.Warn("running executable could not be measured; staged rollouts will not verify this agent",
			"tenant_id", a.tenantID, "agent", a.agentID, "error", err.Error())
		return ""
	}
	a.log.Info("measured running executable", "tenant_id", a.tenantID, "agent", a.agentID,
		"platform", runtime.GOOS+"/"+runtime.GOARCH, "executable_digest", digest)
	return digest
}

// testSyncProbeInterval is how often an agent without central tests looks for
// a test-bundle public key that arrived after start.
const testSyncProbeInterval = 30 * time.Second

// maybeStartSync turns central test sync on when testsync.pub appears after
// start — an agent enrolled before distribution was on receives the key at its
// next identity rotation and starts pulling without a restart. It never
// overrides test_sync.enabled: false. Reports whether it just started.
func (a *Agent) maybeStartSync(now time.Time) bool {
	if a.sync != nil || a.reg == nil || now.Before(a.nextSyncProbe) {
		return false
	}
	a.nextSyncProbe = now.Add(testSyncProbeInterval)
	s, err := newTestSyncer(a.cfg.TestSync, a.tenantID, a.reg, a.host, a.log)
	if err != nil {
		a.log.Warn("test sync: a test-bundle key is present but unusable; central tests stay off", "error", err.Error())
		return false
	}
	if s == nil {
		return false
	}
	s.metrics = a.metrics
	a.sync = s
	a.log.Info("test sync: test-bundle public key is now present; central tests on", "public_key_file", a.cfg.TestSync.PublicKeyFile)
	return true
}

// drainOnce forwards one bounded FIFO chunk of buffered results in one client
// stream. At-least-once: records are removed only after the control plane acks
// the chunk (and that ack now follows broker durability — CORRECT-004), so a
// failure mid-chunk retains everything to retry. Retries CAN therefore
// redeliver a result. For the TSDB-backed results plane this is harmless:
// Prometheus remote-write is idempotent on (series, timestamp, value), so a
// redelivered identical sample is a no-op, not a double-count. (The earlier "S6
// handles dedup" claim was false — there is no dedup layer; the idempotent TSDB
// write is what makes redelivery safe here. Per-record-ID dedup for the
// append-only row stores is tracked in CORRECT-002.)
func (a *Agent) drainOnce(ctx context.Context, client resultStreamer) (retErr error) {
	maxRecords, maxBytes, pace := a.drainSettings()
	backlogRecords := a.buffer.Len()
	backlogBytes := a.buffer.Bytes()
	frames, err := a.buffer.PeekBatch(maxRecords, maxBytes)
	if err != nil {
		return err
	}
	if len(frames) == 0 {
		return nil
	}
	requests, firstBadIndex, firstBadErr := frameRequestsPrefix(frames)
	if firstBadErr != nil {
		// ING-28: a poison HEAD frame (firstBadIndex == 0) leaves the good
		// prefix empty, so the old `len(requests)==0 → return` made drainOnce a
		// no-op forever: nothing is removed, draining never progresses, and once
		// the buffer fills every new result is shed with ErrBufferFull. Quarantine
		// the undecodable head — sideline it to the quarantine sidecar, drop
		// exactly that one frame (FIFO), count it, and let the next cycle convert
		// the good frames behind it. Only a genuine decode failure is quarantined;
		// an unsupported (future) version is deliberately RETAINED so an older
		// binary never destroys data a newer agent wrote.
		if firstBadIndex == 0 && !errors.Is(firstBadErr, errUnsupportedResultEnvelopeVersion) {
			if err := a.quarantinePoisonHead(frames[0], firstBadErr); err != nil {
				return err
			}
			return nil
		}
		a.log.Error("retaining malformed buffered result",
			"frame_index", firstBadIndex,
			"converted_prefix", len(requests),
			"error", firstBadErr.Error())
	}
	if len(requests) == 0 {
		return nil
	}
	attempted := true
	started := time.Now()
	published := uint64(0)
	defer func() {
		if a.metrics != nil && attempted {
			a.metrics.Publish(published, time.Since(started), retErr)
			a.metrics.SetBufferDepth(a.buffer.Len())
		}
	}()
	stream, err := client.StreamResults(ctx)
	if err != nil {
		return err
	}
	for _, req := range requests {
		if err := stream.Send(req); err != nil {
			_, _ = stream.CloseAndRecv()
			return err
		}
	}
	ack, err := stream.CloseAndRecv()
	if err != nil {
		return err
	}
	acked := int(ack.GetAccepted())
	if acked > len(requests) {
		acked = len(requests)
	}
	if err := a.buffer.Remove(acked); err != nil {
		return err
	}
	published = uint64(acked)
	remainingRecords := a.buffer.Len()
	remainingBytes := a.buffer.Bytes()
	a.log.Debug("drained results",
		"count", len(requests),
		"accepted", ack.GetAccepted(),
		"removed", acked,
		"chunk_max_records", maxRecords,
		"chunk_max_bytes", maxBytes,
		"backlog_records", backlogRecords,
		"backlog_bytes", backlogBytes,
		"oldest_age", oldestRequestAge(requests, time.Now()),
		"remaining_records", remainingRecords,
		"remaining_bytes", remainingBytes,
		"retained_malformed_or_unsent", len(frames)-len(requests))
	if remainingRecords > 0 && pace > 0 {
		sleep(ctx, jittered(pace))
	}
	return nil
}

// quarantinePoisonHead sidelines an undecodable head frame out of the buffer so
// draining can make progress (ING-28). The sidecar persist + FIFO drop happen
// inside the buffer under its lock; here we only record the metric and log (no
// payload bytes — the frame failed to parse, so only its size and the decode
// error are emitted, never tenant data). A sidecar write failure is returned so
// the drain fails closed rather than silently losing the frame.
func (a *Agent) quarantinePoisonHead(frame []byte, cause error) error {
	n, err := a.buffer.QuarantineHead()
	if err != nil {
		return err
	}
	if a.metrics != nil {
		a.metrics.Quarantine()
		a.metrics.SetBufferDepth(a.buffer.Len())
	}
	a.log.Error("quarantined undecodable buffered result head frame",
		"frame_bytes", len(frame),
		"quarantined_bytes", n,
		"quarantined_total", a.buffer.Quarantined(),
		"remaining_records", a.buffer.Len(),
		"error", cause.Error())
	return nil
}

func (a *Agent) drainSettings() (int, int64, time.Duration) {
	if a == nil || a.cfg == nil {
		return defaultDrainMaxRecords, defaultDrainMaxBytes, defaultDrainPace
	}
	maxRecords := a.cfg.Buffer.DrainMaxRecords
	if maxRecords <= 0 {
		maxRecords = defaultDrainMaxRecords
	}
	maxBytes := a.cfg.Buffer.DrainMaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultDrainMaxBytes
	}
	pace := a.cfg.Buffer.DrainPace.Std()
	if pace <= 0 {
		pace = defaultDrainPace
	}
	return maxRecords, maxBytes, pace
}

func oldestRequestAge(requests []*agentv1.StreamResultsRequest, now time.Time) time.Duration {
	var oldest time.Time
	for _, req := range requests {
		if req.GetObservedUnixNanos() <= 0 {
			continue
		}
		t := time.Unix(0, req.GetObservedUnixNanos())
		if oldest.IsZero() || t.Before(oldest) {
			oldest = t
		}
	}
	if oldest.IsZero() || oldest.After(now) {
		return 0
	}
	return now.Sub(oldest)
}

// frameRequestsPrefix converts the contiguous FIFO prefix of decodable frames.
// The first malformed or future-version frame stops the prefix: later frames are
// retained behind it so an ACK can never delete data the agent did not convert
// and send.
func frameRequestsPrefix(frames [][]byte) ([]*agentv1.StreamResultsRequest, int, error) {
	requests := make([]*agentv1.StreamResultsRequest, 0, len(frames))
	for i, fr := range frames {
		req, err := frameToRequest(fr)
		if err != nil {
			return requests, i, err
		}
		requests = append(requests, req)
	}
	return requests, -1, nil
}

// frameToRequest converts a buffered JSON result envelope into a StreamResults
// request carrying the canonical OTel-aligned result (proto) as its payload. The
// disk buffer stays JSON; only the wire payload is the proto schema.
func frameToRequest(frame []byte) (*agentv1.StreamResultsRequest, error) {
	var env resultEnvelope
	if err := json.Unmarshal(frame, &env); err != nil {
		return nil, err
	}
	if err := validateResultEnvelopeVersion(env.SchemaVersion); err != nil {
		return nil, err
	}
	if report := env.MeshReport; report != nil {
		return &agentv1.StreamResultsRequest{
			Type:              env.Result.Type,
			Payload:           report.Payload,
			ObservedUnixNanos: unixNano(env.Result.StartedAt),
			A2AMeshProof:      &agentv1.A2AMeshResultProof{SessionId: report.SessionID, Mac: report.MAC},
		}, nil
	}
	payload, err := proto.Marshal(envToResult(&env))
	if err != nil {
		return nil, err
	}
	return &agentv1.StreamResultsRequest{
		Type:              env.Result.Type,
		Payload:           payload,
		ObservedUnixNanos: unixNano(env.Result.StartedAt),
	}, nil
}

func validateResultEnvelopeVersion(version uint32) error {
	switch version {
	case 0, resultEnvelopeSchemaVersion:
		return nil
	default:
		return fmt.Errorf("%w: %d", errUnsupportedResultEnvelopeVersion, version)
	}
}

// envToResult maps the agent's result envelope onto the canonical result schema.
// The control plane re-stamps tenant + agent from the mTLS certificate, so the
// identity here is advisory.
func envToResult(env *resultEnvelope) *resultv1.Result {
	r := env.Result
	return &resultv1.Result{
		TenantId:          env.TenantID,
		AgentId:           env.AgentID,
		AgentVersion:      version.Get().Version, // DPR-093
		ResultId:          env.ResultID,          // CORRECT-002: stable across retries (minted at probe time)
		CanaryType:        r.Type,
		ServerAddress:     r.Target,
		Success:           r.Success,
		ErrorMessage:      r.Error,
		StartTimeUnixNano: unixNano(r.StartedAt),
		DurationNano:      int64(r.Duration),
		Metrics:           r.Metrics,
		Attributes:        r.Attributes,
	}
}

// unixNano returns t in Unix nanoseconds, or 0 for the zero time (whose UnixNano
// is an unhelpful large negative number).
func unixNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

// sleep waits for d or until ctx is canceled; it returns false if canceled.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
