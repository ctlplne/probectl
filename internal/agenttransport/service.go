// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agenttransport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/a2a"
	"github.com/ctlplne/probectl/internal/agentlabel"
	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/endpoint/wire"
	"github.com/ctlplne/probectl/internal/fairness"
	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/lifecycle"
	"github.com/ctlplne/probectl/internal/metrics"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/pathstore"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testspec"
	"github.com/ctlplne/probectl/internal/threat/dnstap"
	"github.com/ctlplne/probectl/internal/usage"
)

const (
	heartbeatIntervalSeconds = 30
	agentProtocolVersion     = "probectl.agent.v1"
)

// EndpointResultsCapability identifies DEM frames on the existing mTLS
// result stream. The client requires it in Register and on the actual stream.
const EndpointResultsCapability = "agent.endpoint_results.v1"

// EndpointResultsMetadataKey negotiates endpoint routing before any frame is sent.
const EndpointResultsMetadataKey = "x-probectl-endpoint-results"

var errInvalidEndpointResult = errors.New("invalid endpoint result frame")

// Descriptor bounds (GAP-07): hostname/version/capability are agent-reported
// strings that fan out to the operator's CLI, the web console, audit records and
// cross-tenant provider listings. They are untrusted payload (the tenant comes
// from the cert, never the payload), so Register rejects any that
// carries a control rune (ANSI/terminal-escape injection) or exceeds a sane
// bound, fail-closed and before the agent joins the registry, mirroring
// agentlabel.Normalize. CONTRIBUTING.md.
const (
	maxHostnameBytes     = 253 // RFC 1035 DNS name ceiling
	maxAgentVersionBytes = 64
	maxAgentCapabilities = 64
	maxCapabilityBytes   = 64
)

// validateDescriptor rejects control characters and over-length values in the
// agent-reported hostname, version and capability list. A control rune anywhere
// — C0 (incl. CR/LF/TAB/NUL), DEL or C1 — fails closed with InvalidArgument so a
// crafted RegisterRequest can neither inject terminal escapes into downstream
// renderers nor smuggle unbounded data into the registry.
func validateDescriptor(hostname, version string, capabilities []string) error {
	if len(hostname) > maxHostnameBytes {
		return fmt.Errorf("hostname exceeds %d bytes", maxHostnameBytes)
	}
	if strings.ContainsFunc(hostname, unicode.IsControl) {
		return fmt.Errorf("hostname contains control characters")
	}
	if len(version) > maxAgentVersionBytes {
		return fmt.Errorf("agent_version exceeds %d bytes", maxAgentVersionBytes)
	}
	if strings.ContainsFunc(version, unicode.IsControl) {
		return fmt.Errorf("agent_version contains control characters")
	}
	if len(capabilities) > maxAgentCapabilities {
		return fmt.Errorf("capabilities exceed limit %d", maxAgentCapabilities)
	}
	for _, c := range capabilities {
		if len(c) > maxCapabilityBytes {
			return fmt.Errorf("capability exceeds %d bytes", maxCapabilityBytes)
		}
		if strings.ContainsFunc(c, unicode.IsControl) {
			return fmt.Errorf("capability contains control characters")
		}
	}
	return nil
}

var serverCapabilities = []string{
	"agent.register",
	"agent.attest",
	"agent.heartbeat",
	"agent.stream_results",
	"agent.poll_coordination",
	"agent.report_endpoint",
	"result.schema.v1",
	"tenant.identity.mtls.v1",
	"stream_results.freshness.v1",
}

var supportedAgentCapabilities = map[string]struct{}{
	"a2a":      {},
	"bgp":      {},
	"browser":  {},
	"dns":      {},
	"ebpf":     {},
	"endpoint": {},
	"flow":     {},
	"http":     {},
	"icmp":     {},
	"noop":     {},
	"sip":      {},
	"tcp":      {},
	"udp":      {},
	"voice":    {},
}

// service implements agentv1.AgentServiceServer.
type service struct {
	agentv1.UnimplementedAgentServiceServer
	pool     *pgxpool.Pool
	bus      bus.Bus
	broker   *a2a.Broker
	log      *slog.Logger
	agents   store.Agents
	shutdown <-chan struct{}
	// hb coalesces heartbeat UPDATEs (Sprint 14, SCALE-012); nil = sync.
	hb       *heartbeatBatcher
	accepted atomic.Uint64 // results accepted across all StreamResults calls
	// freshness refuses stale/replayed stream envelopes (Sprint 12, WIRE-006).
	freshness *nonceCache

	// Version-skew policy (S34): the control plane is the authority on agent↔control
	// compatibility. An agent outside the N/N-1 window is rejected at Register so a
	// rolling upgrade never lets an incompatible agent into the fleet.
	compat         lifecycle.Policy
	controlVersion string

	// fence is the deployment-wide erasure barrier for object-artifact ingest
	// (S-a9f9db46): INJECTED from the runtime like every other plane's — never
	// constructed ad hoc per call — so the write-fence inventory sees it.
	fence tenancy.WriterFence
	// paths stores agent-traced path rounds (blind test G1); nil = off.
	paths           pathstore.Store
	pathPacer       pathReportPacer
	pathRounds      func(context.Context, AgentPathRound)
	collectionFence tenancy.WriterFence
	// Evidence RPCs use a separate tenant bucket from raw result admission.
	// New() installs bounded defaults; the runtime injects its shared gate.
	fairness      *fairness.Gate
	routingLimits routingTransportLimits
	// Fixed-outcome counters only: no tenant, address or entity metric labels.
	entityEvidenceBatches      map[string]*metrics.Counter
	entityEvidenceObservations map[string]*metrics.Counter
	// The restricted evidence RPC may submit a bounded fault observation with
	// its live mTLS sender. It never trusts a bus payload for this identity.
	entityFaultCorrelator *incident.Correlator
	resolverDNSPressure   *dnstap.PressurePolicy
	// resolverLookups feeds a bound resolver's reduced client lookups to the
	// DNS detectors (FX-48, F37); nil refuses lookups. lookupReplays answers
	// a listener's retried minute without counting it twice.
	resolverLookups   ResolverLookupSink
	lookupReplays     *lookupReplayCache
	bmpSessionPolicy  store.BMPSessionSignalPolicy
	bmpSessionSignals func(context.Context, tenancy.Scope, []incident.Signal) (func(), error)
	a2aMesh           *a2a.MeshScheduler
	a2aMeshSignal     func(context.Context, tenancy.Scope, incident.Signal) (func(), error)
	a2aMeshReports    map[string]*metrics.Counter
	// routes takes what routers say (BMP) through the agents beside them. nil = StreamRoutes refuses.
	routes       RouteFeeds
	routeStreams routeStreams
	// executableMeasurements counts gRPC agent registrations by whether they
	// carried a measured running-executable digest.
	executableMeasurements map[string]*metrics.Counter

	// revocations is the SAME registry-driven mTLS deny-list the handshake
	// consults (U-038). mTLS checks it once, at connect; CRY-01 re-checks it on
	// every RPC so an agent revoked mid-stream is refused on its next
	// Attest/Heartbeat/StreamResults instead of surviving until cert expiry.
	// nil (minimal/test servers with no deny-list) = no recheck; the hot path
	// also short-circuits on an empty list.
	revocations *crypto.RevocationList

	// testBundles serves the tenant's signed central test set (G9, D-41).
	// nil = central test distribution off (FetchTestBundle refuses with
	// FailedPrecondition; heartbeats never report config_stale).
	testBundles     TestBundles
	instantTestPull InstantTestPull

	// l7policy serves the tenant's L7 capture redaction floor and records
	// each agent's capture posture (D-43). nil = both RPCs FailedPrecondition;
	// an agent that receives no floor applies metadata.
	l7policy L7Policy
	// postures rate-limits ReportL7Posture per agent (lazy, postureOnce).
	postures    *postureRateLimiter
	postureOnce sync.Once
}

// Register upserts the agent into its tenant's registry. The id and tenant are
// taken from the verified certificate, so this is always tenant-correct.
func (svc *service) Register(ctx context.Context, req *agentv1.RegisterRequest) (*agentv1.RegisterResponse, error) {
	id, err := svc.authenticate(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	process, err := managedProcessFromContext(ctx, true)
	if err != nil {
		return nil, err
	}
	// Descriptor sanitation (GAP-07): reject control characters / over-length in
	// the agent-reported hostname, version and capabilities before they enter the
	// registry and fan out to operator-facing renderers. Fail closed.
	if verr := validateDescriptor(req.GetHostname(), req.GetAgentVersion(), req.GetCapabilities()); verr != nil {
		svc.log.Warn("rejecting malformed agent descriptor",
			"tenant", id.TenantID, "agent", id.AgentID, "reason", verr.Error())
		return nil, status.Error(codes.InvalidArgument, verr.Error())
	}
	// Version-skew gate (S34): reject an agent outside the supported window before it
	// joins the registry. FailedPrecondition signals "upgrade required" (retrying
	// without upgrading won't help), distinct from a transient error.
	if ok, reason := svc.compat.Check(svc.controlVersion, req.GetAgentVersion()); !ok {
		svc.log.Warn("rejecting incompatible agent",
			"tenant", id.TenantID, "agent", id.AgentID,
			"agent_version", req.GetAgentVersion(), "control_version", svc.controlVersion, "reason", reason)
		return nil, status.Errorf(codes.FailedPrecondition,
			"agent version %q incompatible with control plane %q: %s", req.GetAgentVersion(), svc.controlVersion, reason)
	}
	// A rollout compares this measurement with the operator's expected digest,
	// so a malformed one is refused outright instead of being stored or dropped.
	platform, executable := req.GetPlatform(), req.GetExecutableDigest()
	if executable != "" && (process != nil || !store.ValidRunningExecutable(platform, executable)) {
		svc.countExecutableMeasurement("rejected")
		svc.log.Warn("rejecting malformed running-executable measurement", "tenant_id", id.TenantID, "agent", id.AgentID)
		return nil, status.Error(codes.InvalidArgument, "platform must be <os>/<arch> and executable_digest sha256:<64 hex>")
	}
	// The address peers probe in agent-to-agent tests rides the signed test
	// bundle to other agents, so a malformed one is refused, not stored.
	advertise := req.GetAdvertiseAddress()
	if advertise != "" && !testspec.ValidAdvertiseAddress(advertise) {
		svc.log.Warn("rejecting malformed agent advertise address", "tenant", id.TenantID, "agent", id.AgentID)
		return nil, status.Error(codes.InvalidArgument, "advertise_address must be an IP address or a hostname")
	}
	labels, err := agentlabel.Normalize(req.GetLabels())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	var agent *store.Agent
	var quotaErr error
	err = tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(id.TenantID)), svc.pool,
		func(ctx context.Context, s tenancy.Scope) error {
			// Per-tenant quota gate (S-T3): NEW agents only — an existing
			// agent re-registering (idempotent upsert) must never be rejected
			// at quota, or a running fleet would break on restart.
			if _, gerr := svc.agents.Get(ctx, s, id.AgentID); gerr != nil {
				if qerr := usage.AllowCreate(ctx, id.TenantID, usage.MeterAgents); qerr != nil {
					quotaErr = qerr
					return qerr
				}
			}
			a, e := svc.agents.Connect(ctx, s, id.AgentID, req.GetHostname(),
				req.GetAgentVersion(), id.String(), req.GetCapabilities(), labels, process)
			agent = a
			if e != nil {
				return e
			}
			if e := svc.agents.SetAdvertiseAddress(ctx, s, id.AgentID, advertise); e != nil {
				return e
			}
			return svc.agents.RecordRunningExecutable(ctx, s, id.AgentID, platform, executable)
		})
	if quotaErr != nil {
		svc.log.Warn("agent registration rejected at quota", "tenant", id.TenantID, "agent", id.AgentID, "error", quotaErr.Error())
		return nil, status.Error(codes.ResourceExhausted, quotaErr.Error())
	}
	if err != nil {
		svc.log.Error("agent register failed", "tenant", id.TenantID, "agent", id.AgentID, "error", err.Error())
		return nil, status.Error(codes.Internal, "register failed")
	}
	svc.log.Info("agent registered", "tenant", id.TenantID, "agent", id.AgentID, "hostname", req.GetHostname(),
		"platform", platform, "executable_digest", executable)
	if process == nil {
		outcome := "measured"
		if executable == "" {
			outcome = "absent"
		}
		svc.countExecutableMeasurement(outcome)
	}
	serverCaps := copyServerCapabilities()
	if svc.testBundles != nil {
		serverCaps = append(serverCaps, fetchTestBundleCapability)
		if svc.instantTestPull != nil {
			serverCaps = append(serverCaps, fetchInstantTestCapability)
		}
	}
	if svc.l7policy != nil {
		serverCaps = append(serverCaps, l7PolicyCapability)
	}
	if svc.endpointResultsEnabled() {
		serverCaps = append(serverCaps, EndpointResultsCapability)
	}
	if process != nil {
		serverCaps = append(serverCaps, wire.ManagedProcessCapability)
	}
	sort.Strings(serverCaps)
	return &agentv1.RegisterResponse{
		AgentId:                  agent.ID,
		TenantId:                 agent.TenantID,
		ConfigEpoch:              svc.currentTestSetVersion(ctx, id.TenantID),
		HeartbeatIntervalSeconds: heartbeatIntervalSeconds,
		ControlVersion:           svc.controlVersion,
		ProtocolVersion:          agentProtocolVersion,
		AcceptedCapabilities:     acceptedCapabilities(req.GetCapabilities()),
		ServerCapabilities:       serverCaps,
	}, nil
}

// heartbeatExecutable returns the digest a heartbeat carries, or "" for a
// value that is not a digest at all: such a beat still proves liveness and
// renews no measurement.
func heartbeatExecutable(req *agentv1.HeartbeatRequest) string {
	if digest := req.GetExecutableDigest(); store.ValidRunningExecutable("linux/amd64", digest) {
		return digest
	}
	return ""
}

func (svc *service) countExecutableMeasurement(outcome string) {
	if counter := svc.executableMeasurements[outcome]; counter != nil {
		counter.Inc()
	}
}

func managedProcessFromContext(ctx context.Context, registration bool) (*wire.ManagedProcess, error) {
	values := metadata.ValueFromIncomingContext(ctx, wire.ManagedProcessMetadata)
	if len(values) == 0 {
		return nil, nil
	}
	if len(values) != 1 {
		return nil, status.Error(codes.InvalidArgument, "duplicate endpoint process metadata")
	}
	process, err := wire.ParseManagedProcess(values[0])
	if err != nil || (process.Sequence == 0) != registration {
		return nil, status.Error(codes.InvalidArgument, "invalid endpoint process metadata for RPC")
	}
	return &process, nil
}

func acceptedCapabilities(requested []string) []string {
	if len(requested) == 0 {
		return nil
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(requested))
	for _, cap := range requested {
		if cap == "" {
			continue
		}
		if _, ok := supportedAgentCapabilities[cap]; !ok {
			continue
		}
		if _, dup := seen[cap]; dup {
			continue
		}
		seen[cap] = struct{}{}
		out = append(out, cap)
	}
	sort.Strings(out)
	return out
}

func copyServerCapabilities() []string {
	out := append([]string(nil), serverCapabilities...)
	sort.Strings(out)
	return out
}

// Attest acknowledges the agent's identity. The mTLS handshake already proved it;
// SVID-based node/workload attestation is S-EE1.
func (svc *service) Attest(ctx context.Context, _ *agentv1.AttestRequest) (*agentv1.AttestResponse, error) {
	id, err := svc.authenticate(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	return &agentv1.AttestResponse{Ok: true, Message: "attested " + id.String()}, nil
}

// Heartbeat marks the agent online and records the central test-set version
// it reports (config_epoch). The reply's config_stale is the G9 nudge: true
// when the tenant's test set is newer than what the agent runs, so the agent
// pulls at once instead of waiting for its poll interval.
func (svc *service) Heartbeat(ctx context.Context, req *agentv1.HeartbeatRequest) (*agentv1.HeartbeatResponse, error) {
	id, err := svc.authenticate(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	process, err := managedProcessFromContext(ctx, false)
	if err != nil {
		return nil, err
	}
	applied := req.GetConfigEpoch()
	switch {
	case process != nil:
		if req.GetAgentId() != id.AgentID || applied != 0 {
			return nil, status.Error(codes.InvalidArgument, "invalid managed endpoint heartbeat identity or epoch")
		}
		var observed bool
		err = tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(id.TenantID)), svc.pool,
			func(ctx context.Context, sc tenancy.Scope) error {
				var err error
				observed, err = svc.agents.ObserveEndpointProcess(ctx, sc, id.AgentID, id.String(), *process)
				return err
			})
		if err != nil {
			return nil, status.Error(codes.Internal, "endpoint process heartbeat could not be recorded")
		}
		if !observed {
			return nil, status.Error(codes.FailedPrecondition, "endpoint process registration or heartbeat sequence changed")
		}
	case svc.hb != nil:
		// SCALE-012: coalesced — one multi-row UPDATE per tenant per window
		// instead of one UPDATE per heartbeat RPC.
		svc.hb.record(id.TenantID, id.AgentID, applied, heartbeatExecutable(req))
	default:
		err = tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(id.TenantID)), svc.pool,
			func(ctx context.Context, s tenancy.Scope) error {
				if _, e := svc.agents.Heartbeat(ctx, s, id.AgentID); e != nil {
					return e
				}
				return svc.agents.HeartbeatBatchExecutables(ctx, s, []string{id.AgentID}, []uint64{applied},
					[]string{heartbeatExecutable(req)})
			})
		if err != nil {
			return nil, status.Error(codes.Internal, "heartbeat failed")
		}
	}
	if report := req.GetTestRefusals(); report != nil && process == nil {
		svc.recordTestRefusals(ctx, id.TenantID, id.AgentID, report)
	}
	return &agentv1.HeartbeatResponse{
		ConfigStale:              svc.testSetStale(ctx, id.TenantID, applied),
		HeartbeatIntervalSeconds: heartbeatIntervalSeconds,
	}, nil
}

// recordTestRefusals stores the agent's refusal report for the test set it
// applied. The tenant and agent come from the certificate, never the report.
// A malformed or unstorable report is logged and dropped: it must not cost
// the agent its heartbeat.
func (svc *service) recordTestRefusals(ctx context.Context, tenantID, agentID string, report *agentv1.TestRefusalReport) {
	if svc.pool == nil {
		return
	}
	if len(report.GetRefusals()) > store.MaxAgentTestRefusals {
		svc.log.Warn("agent test refusal report refused: too many entries", "tenant", tenantID, "agent", agentID,
			"entries", len(report.GetRefusals()))
		return
	}
	// Keep the entries the console can attribute to a stored test; an entry
	// for a non-UUID id (a hand-written canary, a malformed bundle) is dropped
	// alone rather than costing the agent its whole report.
	refusals := make([]store.TestRefusal, 0, len(report.GetRefusals()))
	for _, r := range report.GetRefusals() {
		entry := store.TestRefusal{TestID: r.GetTestId(), Reason: r.GetReason()}
		if store.ValidateTestRefusals([]store.TestRefusal{entry}) == nil {
			refusals = append(refusals, entry)
		}
	}
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), svc.pool,
		func(ctx context.Context, sc tenancy.Scope) error {
			return (store.Agents{}).SetTestRefusals(ctx, sc, agentID, report.GetConfigEpoch(), refusals)
		})
	if err != nil {
		svc.log.Warn("agent test refusal report not stored", "tenant", tenantID, "agent", agentID, "error", err.Error())
	}
}

// StreamConfig is an EXPLICIT DENY (Sprint 13, ARCH-003; ADR
// docs/adr/config-push.md, U-044): the RPC stays in the schema for wire
// compatibility, but the server refuses it immediately — no frame is sent, no
// stream is held open, and the agent has no code path that calls it. Config
// push is deliberately not a capability; implementing it requires the
// signed-push ADR, never a quiet handler change.
func (svc *service) StreamConfig(_ *agentv1.StreamConfigRequest, _ grpc.ServerStreamingServer[agentv1.StreamConfigResponse]) error {
	return status.Error(codes.Unimplemented,
		"config push is not a capability; see docs/adr/config-push.md")
}

// StreamResults accepts a stream of results, publishes each to the result bus,
// and acknowledges the count. The result's tenant + agent are taken from the
// verified certificate (never the payload), so a result is always attributed to
// the sending agent's tenant (docs/guardrails.md G7-1 and G7-5).
func (svc *service) StreamResults(stream grpc.ClientStreamingServer[agentv1.StreamResultsRequest, agentv1.StreamResultsResponse]) error {
	id, err := svc.authenticate(stream.Context())
	if err != nil {
		return status.Error(codes.Unauthenticated, err.Error())
	}
	ctx := stream.Context()
	md, _ := metadata.FromIncomingContext(ctx)
	// WIRE-006: the stream envelope must be FRESH and UNSEEN — a replayed or
	// stale open is refused before any result is read (fail closed).
	if svc.freshness != nil {
		if ferr := svc.freshness.check(md, id.TenantID+"/"+id.AgentID); ferr != nil {
			svc.log.Warn("REFUSED results stream: freshness/replay check failed",
				"tenant", id.TenantID, "agent", id.AgentID, "error", ferr.Error())
			return status.Error(codes.Unauthenticated, "stream envelope rejected: "+ferr.Error())
		}
	}
	requested := md.Get(EndpointResultsMetadataKey)
	endpointStream := len(requested) > 0
	if endpointStream {
		if len(requested) != 1 || requested[0] != EndpointResultsCapability {
			return status.Error(codes.InvalidArgument, "invalid endpoint stream capability")
		}
		if !svc.endpointResultsEnabled() {
			return status.Error(codes.Unavailable, "endpoint result routing is unavailable")
		}
		if err := stream.SendHeader(metadata.Pairs(EndpointResultsMetadataKey, EndpointResultsCapability)); err != nil {
			return err
		}
	}
	var accepted uint64
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			// CORRECT-004: ack only AFTER the batch is broker-durable. ingest()
			// publishes asynchronously (the bounded in-flight buffer), so a bare
			// SendAndClose here would ack records that are still in memory and
			// would vanish if the process died before the broker acked them. Flush
			// is the durability barrier; if it fails we do NOT ack, and the agent
			// retries the still-buffered batch (at-least-once, never ack-then-lose).
			if f, ok := svc.bus.(bus.Flusher); ok && accepted > 0 {
				fctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				err := f.Flush(fctx)
				cancel()
				if err != nil {
					svc.log.Error("REFUSING to ack result batch: broker flush failed (fail closed)",
						"tenant", id.TenantID, "agent", id.AgentID, "accepted", accepted, "error", err.Error())
					return status.Error(codes.Unavailable, "publish not durable")
				}
			}
			svc.accepted.Add(accepted)
			return stream.SendAndClose(&agentv1.StreamResultsResponse{Accepted: accepted})
		}
		if err != nil {
			svc.accepted.Add(accepted)
			return err
		}
		// A client stream can remain open after its certificate is revoked or
		// expires. Recheck the verified peer before every frame reaches the bus.
		current, authErr := svc.authenticate(ctx)
		if authErr != nil || current != id {
			svc.accepted.Add(accepted)
			return status.Error(codes.Unauthenticated, "agent identity revoked, expired or changed during results stream")
		}
		if endpointStream != (req.GetType() == EndpointResultsCapability) {
			return status.Error(codes.InvalidArgument, "result frame does not match the stream capability")
		}
		if err := svc.ingest(ctx, id, req); err != nil {
			if errors.Is(err, errInvalidEndpointResult) {
				return status.Error(codes.InvalidArgument, errInvalidEndpointResult.Error())
			}
			// A bus-publish failure surfaces as a stream error so the agent
			// retries the (still-buffered) batch: at-least-once delivery.
			svc.accepted.Add(accepted)
			svc.log.Error("result ingest failed", "tenant", id.TenantID, "agent", id.AgentID, "error", err.Error())
			return status.Error(codes.Unavailable, "ingest failed")
		}
		accepted++
	}
}

// ingest decodes one result, stamps the authoritative tenant + agent identity
// from the certificate, and publishes it to the result bus keyed by tenant.
func (svc *service) ingest(ctx context.Context, id crypto.SPIFFEID, req *agentv1.StreamResultsRequest) error {
	endpointFrame := req.GetType() == EndpointResultsCapability
	if req.GetA2AMeshProof() != nil {
		if endpointFrame {
			return errInvalidEndpointResult
		}
		return svc.ingestA2AMeshReport(ctx, id, req)
	}
	var r resultv1.Result
	if err := proto.Unmarshal(req.GetPayload(), &r); err != nil {
		if endpointFrame {
			return errInvalidEndpointResult
		}
		// A malformed payload is a poison message: drop it (counted as accepted
		// so the agent does not wedge retrying it) rather than fail the stream.
		svc.log.Error("dropping malformed result payload", "tenant", id.TenantID, "agent", id.AgentID, "error", err.Error())
		return nil
	}
	if endpointFrame {
		if !wire.IsResultType(r.GetCanaryType()) || r.GetStartTimeUnixNano() <= 0 || hasObjectArtifact(&r) {
			return errInvalidEndpointResult
		}
	}
	// Authoritative identity comes from the mTLS certificate, not the payload.
	r.TenantId = id.TenantID
	r.AgentId = id.AgentID
	// CORRECT-002: a current agent mints a stable result_id (constant across
	// retries). An OLDER agent leaves it empty; stamp a DETERMINISTIC id derived
	// from the result's stable content so a redelivered identical record keeps a
	// stable identity (for tracing/correlation). NOTE: probe results land in the
	// TSDB as time series, where idempotency is provided by (series,
	// event-timestamp) — result_id is the row-store dedup key only for the planes
	// that DO use row stores (flow/eBPF/OTLP), not for results (see the result_id
	// proto field doc). The derivation excludes nothing that distinguishes two
	// genuine results, so distinct results keep distinct ids.
	if r.GetResultId() == "" {
		r.ResultId = deterministicResultID(&r)
	}
	if endpointFrame {
		return svc.publishEndpointResult(ctx, id, &r)
	}
	publish := func(ctx context.Context) error {
		return svc.publishResult(ctx, id, &r)
	}
	if !hasObjectArtifact(&r) {
		return publish(ctx)
	}
	return tenancy.FencedTenantWrite(ctx, svc.fence, id.TenantID,
		errors.New("agent transport: artifact result carries no tenant"), publish)
}

func hasObjectArtifact(r *resultv1.Result) bool {
	return strings.TrimSpace(r.GetAttributes()["browser.screenshot.key"]) != ""
}

func (svc *service) publishResult(ctx context.Context, id crypto.SPIFFEID, r *resultv1.Result) error {
	if svc.bus == nil {
		return nil // no bus wired (minimal server): accept and count only
	}
	// Siloed bus lanes (S-T2): a siloed/hybrid tenant's results ride its own
	// namespaced topic. FAIL CLOSED (RED-006): if the lane cannot be resolved,
	// the result is DROPPED with a loud error — a siloed tenant's telemetry
	// must never silently ride the shared lane. The agent's store-and-forward
	// retries cover the blip.
	t, rerr := tenancy.CurrentRouter().TargetsFor(ctx, id.TenantID)
	if rerr != nil {
		svc.log.Error("DROPPING result: isolation routing unavailable (fail closed)",
			"tenant", id.TenantID, "agent", id.AgentID, "error", rerr.Error())
		return fmt.Errorf("isolation routing unavailable: %w", rerr)
	}
	topic, terr := bus.TopicFor(t.BusNamespace, bus.NetworkResultsTopic)
	if terr != nil {
		svc.log.Error("DROPPING result: invalid bus namespace (fail closed)",
			"tenant", id.TenantID, "namespace", t.BusNamespace, "error", terr.Error())
		return terr
	}
	return svc.publishTenantResult(ctx, topic, r)
}

func (svc *service) endpointResultsEnabled() bool {
	return svc.bus != nil && svc.pool != nil && svc.collectionFence != nil
}

func (svc *service) publishEndpointResult(ctx context.Context, id crypto.SPIFFEID, r *resultv1.Result) error {
	if !svc.endpointResultsEnabled() {
		return errors.New("endpoint result routing is unavailable")
	}
	// The durable endpoint consumer verifies its broker lane. Even pooled
	// tenants have a dedicated lane for endpoint results in strict mode.
	var slug string
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(id.TenantID)), svc.pool,
		func(ctx context.Context, scope tenancy.Scope) error {
			return scope.Q.QueryRow(ctx, `SELECT slug FROM public.probectl_current_tenant_identity() WHERE id=$1`,
				scope.Tenant.String()).Scan(&slug)
		})
	if err != nil {
		return fmt.Errorf("resolve endpoint result lane: %w", err)
	}
	topic, err := bus.TopicFor(tenancy.BusNamespaceFor(slug), bus.EndpointResultsTopic)
	if err != nil {
		return err
	}
	return tenancy.FencedTenantWrite(ctx, svc.collectionFence, id.TenantID, tenancy.ErrNoTenant,
		func(ctx context.Context) error { return svc.publishTenantResult(ctx, topic, r) })
}

func (svc *service) publishTenantResult(ctx context.Context, topic string, r *resultv1.Result) error {
	value, err := proto.Marshal(r)
	if err != nil {
		return err
	}
	// Partition by tenant and agent so each agent's results keep their order.
	return svc.bus.Publish(ctx, topic, bus.TenantKey(r.GetTenantId(), r.GetAgentId()), value)
}

// deterministicResultID derives a stable dedup id for a result that arrived
// without one (older agent), from the fields that identify it: tenant, agent,
// canary type, target, and the start/duration timestamps. Two redeliveries of
// the same probe hash identically (so they dedup); two genuinely distinct
// probes differ (different start time at minimum). Formatted as a UUID-shaped
// hex string so it is indistinguishable from an agent-minted id downstream.
func deterministicResultID(r *resultv1.Result) string {
	seed := fmt.Sprintf("%s|%s|%s|%s|%d|%d|%t|%s",
		r.GetTenantId(), r.GetAgentId(), r.GetCanaryType(), r.GetServerAddress(),
		r.GetStartTimeUnixNano(), r.GetDurationNano(), r.GetSuccess(), r.GetErrorMessage())
	h := crypto.Hash([]byte(seed)) // sha256
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

func (svc *service) requireCollectionDispatch(ctx context.Context, tenant string) error {
	return tenancy.FencedTenantWrite(ctx, svc.collectionFence, tenant, tenancy.ErrNoTenant, func(context.Context) error { return nil })
}

// PollCoordination returns the next brokered agent-to-agent task for the calling
// agent. The tenant and agent are taken from the verified certificate, so an
// agent can only ever receive its own tasks (docs/guardrails.md G7-1 and G7-5).
func (svc *service) PollCoordination(ctx context.Context, _ *agentv1.PollCoordinationRequest) (*agentv1.PollCoordinationResponse, error) {
	id, err := svc.authenticate(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	if svc.broker == nil {
		return &agentv1.PollCoordinationResponse{HasTask: false}, nil
	}
	err = svc.requireCollectionDispatch(ctx, id.TenantID)
	if tenancy.IsProspectCollectionEnded(err) {
		return &agentv1.PollCoordinationResponse{HasTask: false}, nil
	}
	if err != nil {
		return nil, status.Error(codes.Unavailable, "tenant collection admission unavailable")
	}
	task, ok, err := svc.broker.PollForWithMeshAdmission(id.TenantID, id.AgentID, func() (time.Time, error) {
		return svc.admitA2AMeshCredential(ctx, id)
	})
	if err != nil {
		return nil, err
	}
	if !ok {
		return &agentv1.PollCoordinationResponse{HasTask: false}, nil
	}
	return &agentv1.PollCoordinationResponse{HasTask: true, Task: toProtoTask(task)}, nil
}

// ReportEndpoint records where a responder is listening for a session. The
// broker verifies the caller is that session's responder in its tenant.
func (svc *service) ReportEndpoint(ctx context.Context, req *agentv1.ReportEndpointRequest) (*agentv1.ReportEndpointResponse, error) {
	id, err := svc.authenticate(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	if svc.broker == nil {
		return nil, status.Error(codes.Unavailable, "coordination not enabled")
	}
	err = svc.requireCollectionDispatch(ctx, id.TenantID)
	if tenancy.IsProspectCollectionEnded(err) {
		return nil, status.Error(codes.FailedPrecondition, "prospect collection ended")
	}
	if err != nil {
		return nil, status.Error(codes.Unavailable, "tenant collection admission unavailable")
	}
	var registeredAt time.Time
	if svc.broker.IsMeshResponder(id.TenantID, id.AgentID, req.GetSessionId()) {
		registeredAt, err = svc.admitA2AMeshCredential(ctx, id)
		if err != nil {
			return nil, err
		}
	}
	if err := svc.broker.ReportEndpointWithRegistration(id.TenantID, id.AgentID, req.GetSessionId(), req.GetHost(), req.GetPort(), registeredAt); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	return &agentv1.ReportEndpointResponse{Accepted: true}, nil
}

func toProtoTask(t a2a.Task) *agentv1.A2ATask {
	role := agentv1.A2ARole_A2A_ROLE_UNSPECIFIED
	switch t.Role {
	case a2a.RoleResponder:
		role = agentv1.A2ARole_A2A_ROLE_RESPONDER
	case a2a.RoleInitiator:
		role = agentv1.A2ARole_A2A_ROLE_INITIATOR
	}
	return &agentv1.A2ATask{
		SessionId:     t.SessionID,
		Role:          role,
		Mode:          t.Mode,
		Count:         t.Count,
		ResponderHost: t.ResponderHost,
		ResponderPort: t.ResponderPort,
		PeerAgentId:   t.PeerAgentID,
		MeshResultKey: t.MeshResultKey,
	}
}
