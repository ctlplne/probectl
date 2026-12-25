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
	"log/slog"
	"net"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"

	"github.com/ctlplne/probectl/internal/a2a"
	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/entity"
	"github.com/ctlplne/probectl/internal/fairness"
	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/lifecycle"
	"github.com/ctlplne/probectl/internal/metrics"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/version"
)

// maxRecvBytes is the finite default for each inbound gRPC message (FUZZ-005).
// Deployments can raise it through the agent transport admission option when
// a complete original source record needs more wire space.
const maxRecvBytes = entity.MaxICMPMeasurementWireBytes

// gRPC server keepalive / lifetime caps for the agent-transport listener.
// Without them the server inherits gRPC's permissive defaults: an idle or
// half-open agent connection is never reaped, a long-lived stream connection is
// never cycled, an agent may ping as fast as it likes, and the concurrent
// stream count is unbounded — so a stuck, idle, or abusive agent can pin
// connections and streams open (docs/guardrails.md G7-12).
const (
	grpcMaxConnectionIdle     = 5 * time.Minute
	grpcMaxConnectionAge      = 30 * time.Minute
	grpcMaxConnectionAgeGrace = 1 * time.Minute
	grpcKeepaliveMinTime      = 30 * time.Second
	grpcMaxConcurrentStreams  = 256
	grpcConnectionTimeout     = 20 * time.Second
)

// grpcKeepalive bundles the gRPC server keepalive / lifetime / stream caps so
// the agent-transport server shares one spec (mirrors the OTLP receiver's).
type grpcKeepalive struct {
	maxConnectionIdle     time.Duration
	maxConnectionAge      time.Duration
	maxConnectionAgeGrace time.Duration
	minClientPingInterval time.Duration
	maxConcurrentStreams  uint32
	connectionTimeout     time.Duration
}

// defaultGRPCKeepalive is the production keepalive spec (docs/guardrails.md
// G7-12).
func defaultGRPCKeepalive() grpcKeepalive {
	return grpcKeepalive{
		maxConnectionIdle:     grpcMaxConnectionIdle,
		maxConnectionAge:      grpcMaxConnectionAge,
		maxConnectionAgeGrace: grpcMaxConnectionAgeGrace,
		minClientPingInterval: grpcKeepaliveMinTime,
		maxConcurrentStreams:  grpcMaxConcurrentStreams,
		connectionTimeout:     grpcConnectionTimeout,
	}
}

// serverOptions renders the keepalive spec as gRPC server options: bounded
// connection idle/age, a ping-rate floor that permits keepalive pings without
// an active stream, a concurrent stream ceiling, and a handshake/setup timeout.
func (k grpcKeepalive) serverOptions() []grpc.ServerOption {
	return []grpc.ServerOption{
		grpc.KeepaliveParams(keepalive.ServerParameters{
			MaxConnectionIdle:     k.maxConnectionIdle,
			MaxConnectionAge:      k.maxConnectionAge,
			MaxConnectionAgeGrace: k.maxConnectionAgeGrace,
		}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             k.minClientPingInterval,
			PermitWithoutStream: true,
		}),
		grpc.MaxConcurrentStreams(k.maxConcurrentStreams),
		grpc.ConnectionTimeout(k.connectionTimeout),
	}
}

// Server is the control-plane's agent-transport gRPC server. All connections are
// mTLS; non-mTLS clients are rejected at the TLS layer.
type Server struct {
	grpc        *grpc.Server
	log         *slog.Logger
	cancel      context.CancelFunc
	svc         *service
	revocations *crypto.RevocationList
	door        *agentDoor
}

// New builds the agent-transport server with mTLS from the given cert/key/CA
// files (the TLS policy is owned by internal/crypto). Accepted results are
// published to b (the result bus); a nil bus accepts and counts results without
// publishing. broker coordinates agent-to-agent sessions; a nil broker disables
// coordination (PollCoordination returns no task).
func New(certFile, keyFile, caFile string, pool *pgxpool.Pool, b bus.Bus, broker *a2a.Broker, log *slog.Logger, options ...Option) (*Server, error) {
	limits := defaultRoutingTransportLimits()
	for _, option := range options {
		if option == nil {
			return nil, fmt.Errorf("agent transport: missing configuration option")
		}
		if err := option(&limits); err != nil {
			return nil, err
		}
	}
	// The registry-driven revocation deny-list is checked at the handshake
	// (U-038): a compromised agent cert is refused before its short-lived cert
	// expires. Starts empty (no effect); the control plane refreshes it from
	// the agent registry via RevocationList().
	revocations := crypto.NewRevocationList()
	// D-43 S9/D-179: the listener admits agent, eBPF and evidence-only
	// collectors; every RPC authorizes its plane. Evidence identities may
	// call only SubmitEntityEvidence once the FX-2 service is wired.
	tlsConfig, err := crypto.ServerMTLSConfigRevocable(certFile, keyFile, caFile, revocations)
	if err != nil {
		return nil, fmt.Errorf("agent transport tls: %w", err)
	}
	door := &agentDoor{}
	crypto.AddAgentDoor(tlsConfig, door.certificate)
	// srvCtx is canceled on shutdown so long-lived streaming handlers wind down
	// and GracefulStop can complete.
	srvCtx, cancel := context.WithCancel(context.Background())
	svc := &service{
		pool: pool, bus: b, broker: broker, log: log, shutdown: srvCtx.Done(),
		compat: lifecycle.DefaultPolicy(), controlVersion: version.Get().Version,
		freshness: newNonceCache(DefaultFreshnessWindow),
		// CRY-01: the handlers share the SAME deny-list the TLS handshake
		// consults, so a per-RPC revocation recheck refuses an agent revoked
		// after its long-lived stream was established (see service.authenticate).
		revocations:   revocations,
		fairness:      fairness.NewGate(fairness.DefaultPolicy(), nil),
		routingLimits: limits,
	}
	if pool != nil {
		// Default fence over the shared pool; the runtime replaces it with the
		// deployment-wide instance via WithWriterFence so every plane shares
		// one fence object and the inventory regression can see it.
		svc.fence = tenancy.NewPostgresWriterFence(pool)
		svc.collectionFence = tenancy.NewPostgresCollectionWriterFence(pool)
	}
	if pool != nil {
		// SCALE-012: heartbeats coalesce into one multi-row UPDATE per tenant
		// per window instead of one UPDATE per RPC (fleet-linear write load).
		svc.hb = newHeartbeatBatcher(pool, log, defaultHeartbeatWindow)
		go svc.hb.run(srvCtx)
	}
	// FUZZ-005: bound the per-message receive size EXPLICITLY (matching the OTLP
	// receiver's 4 MiB) rather than relying on the implicit gRPC default. Agent
	// result frames are small protobufs; an over-limit message returns
	// ResourceExhausted before it is decoded — defense against a hostile or
	// buggy client flooding the decoder.
	opts := []grpc.ServerOption{
		grpc.Creds(credentials.NewTLS(tlsConfig)),
		grpc.MaxRecvMsgSize(limits.receiveBytes),
	}
	// Bound keepalive, connection age/idle, and concurrent streams so a stuck or
	// idle agent cannot pin connections and streams open (G7-12).
	opts = append(opts, defaultGRPCKeepalive().serverOptions()...)
	gs := grpc.NewServer(opts...)
	agentv1.RegisterAgentServiceServer(gs, svc)
	return &Server{grpc: gs, log: log, cancel: cancel, svc: svc, revocations: revocations, door: door}, nil
}

// RevocationList is the registry-driven mTLS deny-list (U-038). The control
// plane refreshes it from the agent registry (Replace) when an operator
// revokes an agent; a revoked serial or SPIFFE id is then refused at the
// handshake on every subsequent connection — no wait for cert expiry.
func (s *Server) RevocationList() *crypto.RevocationList { return s.revocations }

// WithVersionPolicy sets the agent↔control version-skew policy (S34). The default
// is the N/N-1 window with no explicit floor. Returns the server for chaining.
// WithWriterFence injects the deployment-wide tenant writer fence used by
// object-artifact ingest; nil is ignored (the pool-derived default stands).
func (s *Server) WithWriterFence(f tenancy.WriterFence) *Server {
	if f != nil {
		s.svc.fence = f
	}
	return s
}

// WithFairness shares the deployment's tenant admission/accounting gate with
// the restricted evidence RPC. Nil keeps New's bounded local default.
func (s *Server) WithFairness(g *fairness.Gate) *Server {
	if g != nil {
		s.svc.fairness = g
	}
	return s
}

// WithFaultCorrelator keeps a bounded evidence fault on the authenticated
// mTLS path through tenant-scoped correlation. Nil leaves fault admission closed.
func (s *Server) WithFaultCorrelator(c *incident.Correlator) *Server {
	if c != nil {
		s.svc.entityFaultCorrelator = c
	}
	return s
}

// WithMetrics exports evidence admission using fixed outcome labels only.
// Tenant, agent, source address and canonical entity IDs never become metric
// labels; the control plane's existing /metrics endpoint owns this registry.
func (s *Server) WithMetrics(reg *metrics.Registry) *Server {
	if reg != nil {
		s.svc.entityEvidenceBatches = reg.LabeledCounter(
			"probectl_entity_evidence_batches_total",
			"Restricted mTLS entity evidence batches by outcome.",
			"outcome", []string{"accepted", "partial", "unresolved", "rejected"})
		s.svc.entityEvidenceObservations = reg.LabeledCounter(
			"probectl_entity_evidence_observations_total",
			"Entity observations accepted or left unresolved by the registry.",
			"outcome", []string{"accepted", "unresolved"})
		s.svc.a2aMeshReports = reg.LabeledCounter(
			"probectl_a2a_mesh_reports_total", "Signed A2A mesh report frames by outcome.",
			"outcome", []string{"accepted", "replay", "rejected", "retry"})
		s.svc.executableMeasurements = reg.LabeledCounter(
			"probectl_agent_executable_measurements_total",
			"gRPC agent registrations by whether they carried a measured running-executable digest.",
			"outcome", []string{"measured", "absent", "rejected"})
	}
	return s
}

// HasTenantWriteFence reports whether artifact ingest is protected by the
// erasure barrier — the write-fence inventory regression checks it.
func (s *Server) HasTenantWriteFence() bool { return s.svc.fence != nil }

func (s *Server) WithVersionPolicy(p lifecycle.Policy) *Server {
	s.svc.compat = p
	return s
}

// WithControlVersion overrides the control-plane version the skew check compares
// against (defaults to version.Get().Version). Mainly for tests + version-pinned
// deployments. Returns the server for chaining.
func (s *Server) WithControlVersion(v string) *Server {
	s.svc.controlVersion = v
	return s
}

// AcceptedResults returns the total number of results accepted via StreamResults
// (self-observability; also used by tests).
func (s *Server) AcceptedResults() uint64 { return s.svc.accepted.Load() }

// Serve listens on addr and serves until ctx is canceled.
func (s *Server) Serve(ctx context.Context, addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("agent grpc listen: %w", err)
	}
	return s.ServeListener(ctx, ln)
}

// ServeListener serves on a provided listener until ctx is canceled, then
// gracefully drains in-flight RPCs.
func (s *Server) ServeListener(ctx context.Context, ln net.Listener) error {
	errCh := make(chan error, 1)
	go func() {
		s.log.Info("agent gRPC listening", "addr", ln.Addr().String(), "mtls", true)
		errCh <- s.grpc.Serve(ln)
	}()
	select {
	case err := <-errCh:
		if errors.Is(err, grpc.ErrServerStopped) {
			return nil
		}
		return err
	case <-ctx.Done():
		s.cancel() // signal streaming handlers to wind down
		s.grpc.GracefulStop()
		return nil
	}
}
