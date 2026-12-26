// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Command probectl-bmp-listener accepts direct router BMP sessions over mTLS,
// derives the tenant from each peer's SPIFFE client certificate, and publishes
// normalized route observations to probectl.bgp.events.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/agent"
	agentmetrics "github.com/ctlplne/probectl/internal/agent/metrics"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/bgp"
	"github.com/ctlplne/probectl/internal/bus"
	probectlc "github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/entity"
	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
	"github.com/ctlplne/probectl/internal/logging"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/version"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "-version", "--version":
			fmt.Println("probectl-bmp-listener", version.Get())
			return
		}
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "probectl-bmp-listener:", err)
		os.Exit(1)
	}
}

func run() error {
	fs := flag.NewFlagSet("probectl-bmp-listener", flag.ContinueOnError)
	listenAddr := fs.String("listen", os.Getenv("PROBECTL_BMP_LISTEN_ADDR"), "BMP listen address; required")
	certFile := fs.String("tls-cert", os.Getenv("PROBECTL_BMP_TLS_CERT_FILE"), "server certificate PEM; required")
	keyFile := fs.String("tls-key", os.Getenv("PROBECTL_BMP_TLS_KEY_FILE"), "server key PEM; required")
	caFile := fs.String("tls-ca", os.Getenv("PROBECTL_BMP_TLS_CA_FILE"), "client CA bundle PEM; required")
	databaseURL := fs.String("database-url", os.Getenv("PROBECTL_BMP_DATABASE_URL"), "local probectl PostgreSQL URL used to verify registry-issued router identities; required")
	revocationDatabaseURL := fs.String("revocation-database-url", os.Getenv("PROBECTL_BMP_REVOCATION_DATABASE_URL"), "verify-full PostgreSQL URL for the execute-only BMP revocation snapshot role; required")
	collector := fs.String("collector", envOr("PROBECTL_BMP_COLLECTOR", "bmp"), "collector id written on BGP events")
	busMode := fs.String("bus-mode", envOr("PROBECTL_BMP_BUS_MODE", ""), "result bus mode, required: kafka|nats, or memory to try the listener without sending anything")
	busBrokers := fs.String("bus-brokers", os.Getenv("PROBECTL_BMP_BUS_BROKERS"), "comma-separated Kafka or NATS brokers")
	agentID := fs.String("agent-id", os.Getenv("PROBECTL_BMP_AGENT_ID"), "this listener's registered collector id: with -tenant-id, the listener heartbeats its own fleet entry so the fleet view can say online/offline about it; empty = no heartbeat")
	tenantID := fs.String("tenant-id", os.Getenv("PROBECTL_BMP_TENANT_ID"), "the tenant that registered this listener as a collector; required with -agent-id")
	busNamespace := fs.String("bus-namespace", os.Getenv("PROBECTL_BMP_BUS_NAMESPACE"), "publish on this tenant's own lane (probectl.<ns>.bgp.events, printed by collector registration) and serve only -tenant-id's routers; required where strict tenant lanes are on")
	evidenceAddr := fs.String("evidence-control-addr", os.Getenv("PROBECTL_BMP_EVIDENCE_CONTROL_ADDR"), "restricted entity evidence mTLS listener")
	evidenceCert := fs.String("evidence-cert", os.Getenv("PROBECTL_BMP_EVIDENCE_CERT_FILE"), "entity-plane client certificate")
	evidenceKey := fs.String("evidence-key", os.Getenv("PROBECTL_BMP_EVIDENCE_KEY_FILE"), "matching entity-plane private key")
	evidenceCA := fs.String("evidence-ca", os.Getenv("PROBECTL_BMP_EVIDENCE_CA_FILE"), "trusted control-plane CA bundle")
	evidenceServerName := fs.String("evidence-server-name", os.Getenv("PROBECTL_BMP_EVIDENCE_SERVER_NAME"), "expected control-plane DNS name")
	evidenceRotateURL := fs.String("evidence-rotate-url", os.Getenv("PROBECTL_BMP_EVIDENCE_ROTATE_URL"), "HTTPS control-plane URL for evidence SVID renewal")
	handshakeTimeoutRaw := fs.String("handshake-timeout", envOr("PROBECTL_BMP_HANDSHAKE_TIMEOUT", bgp.DefaultBMPHandshakeTimeout.String()), "maximum unauthenticated mTLS handshake time")
	readTimeoutRaw := fs.String("read-timeout", envOr("PROBECTL_BMP_READ_TIMEOUT", bgp.DefaultBMPReadTimeout.String()), "maximum time for a BMP frame in progress (header + payload once its first byte arrived)")
	idleTimeoutRaw := fs.String("idle-timeout", envOr("PROBECTL_BMP_IDLE_TIMEOUT", bgp.DefaultBMPIdleTimeout.String()), "maximum quiet time between frames on an authenticated session; 0 = unbounded (TCP keepalive detects dead peers)")
	eventSuppressionRaw := fs.String("event-suppression", envOr("PROBECTL_BMP_EVENT_SUPPRESSION", bgp.DefaultBMPEventSuppression.String()), "publish an unchanged route from the same peer at most once per window; 0 = every observation")
	maxSessionsRaw := fs.String("max-sessions", envOr("PROBECTL_BMP_MAX_SESSIONS", strconv.Itoa(bgp.DefaultBMPMaxSessions)), "maximum concurrent post-auth BMP sessions")
	routingStateBytesRaw := fs.String("routing-state-bytes", envOr("PROBECTL_BMP_ROUTING_STATE_BYTES", strconv.FormatInt(bgp.DefaultBMPRoutingStateBytes, 10)), "positive byte budget for complete per-selector routing stream metadata")
	maxPreAuthRaw := fs.String("max-preauth-handshakes", envOr("PROBECTL_BMP_MAX_PREAUTH_HANDSHAKES", strconv.Itoa(bgp.DefaultBMPMaxPreAuthHandshakes)), "maximum concurrent UNAUTHENTICATED mTLS handshakes (kept smaller than --max-sessions so idle sockets cannot exhaust the post-auth pool)")
	maxPerSourceRaw := fs.String("max-sessions-per-source", envOr("PROBECTL_BMP_MAX_SESSIONS_PER_SOURCE", strconv.Itoa(bgp.DefaultBMPMaxSessionsPerSource)), "maximum concurrent connections (pre-auth + admitted) from one remote IP")
	maxPerIdentityRaw := fs.String("max-sessions-per-identity", envOr("PROBECTL_BMP_MAX_SESSIONS_PER_IDENTITY", strconv.Itoa(bgp.DefaultBMPMaxSessionsPerIdentity)), "maximum concurrent admitted sessions for one registered router identity")
	revocationRefreshRaw := fs.String("revocation-refresh", envOr("PROBECTL_BMP_REVOCATION_REFRESH", defaultBMPRevocationRefresh.String()), "authoritative revocation snapshot refresh interval")
	revocationTimeoutRaw := fs.String("revocation-timeout", envOr("PROBECTL_BMP_REVOCATION_TIMEOUT", defaultBMPRevocationTimeout.String()), "maximum time for one revocation snapshot")
	if err := fs.Parse(os.Args[1:]); err != nil {
		return err
	}
	handshakeTimeout, err := parsePositiveBMPDuration("handshake timeout", *handshakeTimeoutRaw)
	if err != nil {
		return err
	}
	readTimeout, err := parsePositiveBMPDuration("read timeout", *readTimeoutRaw)
	if err != nil {
		return err
	}
	idleTimeout, err := parseNonNegativeBMPDuration("idle timeout", *idleTimeoutRaw)
	if err != nil {
		return err
	}
	eventSuppression, err := parseNonNegativeBMPDuration("event suppression", *eventSuppressionRaw)
	if err != nil {
		return err
	}
	maxSessions, routingStateBytes, err := parseBMPResourceBounds(*maxSessionsRaw, *routingStateBytesRaw)
	if err != nil {
		return err
	}
	maxPreAuth, err := parsePositiveBMPInt("max preauth handshakes", *maxPreAuthRaw)
	if err != nil {
		return err
	}
	maxPerSource, err := parsePositiveBMPInt("max sessions per source", *maxPerSourceRaw)
	if err != nil {
		return err
	}
	maxPerIdentity, err := parsePositiveBMPInt("max sessions per identity", *maxPerIdentityRaw)
	if err != nil {
		return err
	}
	revocationRefresh, err := parsePositiveBMPDuration("revocation refresh", *revocationRefreshRaw)
	if err != nil {
		return err
	}
	revocationTimeout, err := parsePositiveBMPDuration("revocation timeout", *revocationTimeoutRaw)
	if err != nil {
		return err
	}
	laneTenant, err := validateBMPRequired(*listenAddr, *certFile, *keyFile, *caFile,
		*databaseURL, *revocationDatabaseURL, *busNamespace, *tenantID)
	if err != nil {
		return err
	}

	log := logging.New(os.Stdout, envOr("PROBECTL_BMP_LOG_LEVEL", "info"), envOr("PROBECTL_BMP_LOG_FORMAT", "json"))
	if err := probectlc.RunPowerOnSelfTest(log); err != nil {
		return err
	}
	build := version.Get()
	metricsRuntime, err := agentmetrics.New("probectl-bmp-listener", build.Version, build.Commit,
		agentmetrics.ConfigFromEnv(os.Getenv, "PROBECTL_BMP", agentmetrics.DefaultBMPAddr))
	if err != nil {
		return err
	}

	registryDB, err := store.Open(context.Background(), *databaseURL, 4, 0, 5*time.Second)
	if err != nil {
		return fmt.Errorf("bgp bmp: open identity registry: %w", err)
	}
	defer registryDB.Close()
	pingCtx, pingCancel := context.WithTimeout(context.Background(), 5*time.Second)
	err = registryDB.Ping(pingCtx)
	pingCancel()
	if err != nil {
		return fmt.Errorf("bgp bmp: identity registry unavailable: %w", err)
	}
	identities := store.NewAgentIdentities(registryDB.Pool())
	revocations := probectlc.NewRevocationList()
	verifyIssued := probectlc.IssuedIdentityVerifier(identities.KnownIssuedIdentity)

	revocationDB, err := store.Open(
		context.Background(),
		*revocationDatabaseURL,
		2,
		0,
		revocationTimeout,
	)
	if err != nil {
		return fmt.Errorf("bgp bmp: open revocation snapshot source: %w", err)
	}
	defer revocationDB.Close()
	revocationPingCtx, revocationPingCancel := context.WithTimeout(
		context.Background(),
		revocationTimeout,
	)
	err = revocationDB.Ping(revocationPingCtx)
	revocationPingCancel()
	if err != nil {
		return fmt.Errorf("bgp bmp: revocation snapshot source unavailable: %w", err)
	}
	feed, err := newBMPRevocationFeed(
		store.NewBMPRevocations(revocationDB.Pool()),
		revocations,
		revocationRefresh,
		revocationTimeout,
		log,
	)
	if err != nil {
		return err
	}
	if err := feed.loadInitialRevocations(context.Background()); err != nil {
		return fmt.Errorf("bgp bmp: refusing to listen without revocation state: %w", err)
	}

	tlsCfg, err := probectlc.ServerBMPMTLSConfigRegisteredRevocable(
		*certFile,
		*keyFile,
		*caFile,
		verifyIssued,
		handshakeTimeout,
		revocations,
	)
	if err != nil {
		return err
	}
	ln, err := tls.Listen("tcp", *listenAddr, tlsCfg)
	if err != nil {
		return fmt.Errorf("bgp bmp: listen: %w", err)
	}
	defer func() { _ = ln.Close() }()

	if err := bus.CheckStandalone(log, "probectl-bmp-listener", *busMode); err != nil {
		return err
	}
	rawBus, err := bus.NewTenantProducer(*busMode, splitCSV(*busBrokers), bus.SecurityFromEnv(os.Getenv, "PROBECTL_BMP_BUS"), *tenantID, *busNamespace)
	if err != nil {
		return err
	}
	b := agentmetrics.ObserveBus(rawBus, metricsRuntime)
	defer func() { _ = b.Close() }()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Info("bmp listener starting",
		"addr", ln.Addr().String(),
		"collector", *collector,
		"bus_mode", *busMode,
		"handshake_timeout", handshakeTimeout,
		"read_timeout", readTimeout,
		"idle_timeout", idleTimeout,
		"event_suppression", eventSuppression,
		"max_sessions", maxSessions,
		"routing_state_bytes", routingStateBytes,
		"max_preauth_handshakes", maxPreAuth,
		"max_sessions_per_source", maxPerSource,
		"max_sessions_per_identity", maxPerIdentity,
		"revocation_refresh", revocationRefresh,
		"revocations_loaded", revocations.Size(),
	)
	if err := announceBMPHeartbeat(log, *agentID, *tenantID); err != nil {
		return err
	}
	evidenceConfig := bmpEvidenceConfig{addr: *evidenceAddr, rotateURL: *evidenceRotateURL,
		cert: *evidenceCert, key: *evidenceKey, ca: *evidenceCA,
		serverName: *evidenceServerName, agentID: *agentID, tenantID: *tenantID,
		busNamespace: *busNamespace, listenerCert: *certFile}
	evidenceClient, evidenceOption, err := configureBMPEvidence(evidenceConfig, metricsRuntime)
	if err != nil {
		return err
	}
	if evidenceClient != nil {
		defer evidenceClient.Close()
	}
	return metricsRuntime.RunTogether(ctx, func(ctx context.Context) error {
		go func() {
			_ = feed.Run(ctx)
		}()
		var serving atomic.Pointer[bgp.BMPListener]
		if *agentID != "" {
			go heartbeatLoop(ctx, bmpHeartbeatInterval, fleetHeartbeat(registryDB.Pool(), &serving, *agentID, *tenantID), log)
		}
		options := []bgp.BMPOption{
			bgp.WithBMPHandshakeTimeout(handshakeTimeout),
			bgp.WithBMPReadTimeout(readTimeout),
			bgp.WithBMPIdleTimeout(idleTimeout),
			bgp.WithBMPEventSuppression(eventSuppression),
			bgp.WithBMPMaxSessions(maxSessions),
			bgp.WithBMPRoutingStateBytes(int64(routingStateBytes)),
			bgp.WithBMPMaxPreAuthHandshakes(maxPreAuth),
			bgp.WithBMPMaxSessionsPerSource(maxPerSource),
			bgp.WithBMPMaxSessionsPerIdentity(maxPerIdentity),
			// ING-11: re-check admitted sessions against the revocation snapshot
			// (and leaf expiry) on the SAME cadence the snapshot refreshes, so a
			// revoked or expired router's live session is torn down within one
			// refresh even if it has gone quiet.
			bgp.WithBMPLivenessRefresh(revocationRefresh),
			bgp.WithBMPSessionMetrics(metricsRuntime),
			bgp.WithBMPRevocationList(revocations),
			bgp.WithBMPIssuedIdentityVerifier(verifyIssued),
			bgp.WithBMPTenantLane(laneTenant, *busNamespace),
		}
		if evidenceOption != nil {
			options = append(options, evidenceOption)
		}
		listener := bgp.NewBMPListener(ln, b, *collector, log, options...)
		serving.Store(listener)
		if evidenceClient != nil {
			go agent.RotationLoopOnSuccess(ctx, log, evidenceConfig.rotateURL,
				evidenceConfig.cert, evidenceConfig.key, evidenceConfig.ca, 0,
				func() {
					if err := evidenceClient.ReconnectAfterRotation(); err != nil {
						log.Warn("bmp evidence connection renewal failed", "error", err.Error())
					}
					listener.RefreshEvidenceAfterRotation()
				})
		}
		return listener.Serve(ctx)
	})
}

// fleetHeartbeat tells the fleet that this listener runs, in which version (DPR-093), and which routers are connected.
func fleetHeartbeat(pool *pgxpool.Pool, serving *atomic.Pointer[bgp.BMPListener], agentID, tenantID string) func(context.Context) error {
	return func(ctx context.Context) error {
		return tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), pool, func(ctx context.Context, sc tenancy.Scope) error {
			if _, err := (store.Agents{}).HeartbeatVersion(ctx, sc, agentID, version.Get().Version); err != nil {
				return err
			}
			return noteConnectedRouters(ctx, sc, serving.Load(), tenantID)
		})
	}
}

func announceBMPHeartbeat(log *slog.Logger, agentID, tenantID string) error {
	if (agentID == "") != (tenantID == "") {
		return fmt.Errorf("bgp bmp: -agent-id and -tenant-id must be set together")
	}
	if agentID != "" {
		log.Info("bmp listener heartbeat enabled", "agent_id", agentID, "tenant_id", tenantID, "interval", bmpHeartbeatInterval.String())
	}
	return nil
}

// A tenant lane limits the router certificates this listener may serve.
func validateBMPRequired(listenAddr, certFile, keyFile, caFile, databaseURL,
	revocationDatabaseURL, busNamespace, tenantID string) (string, error) {
	if listenAddr == "" {
		return "", fmt.Errorf("PROBECTL_BMP_LISTEN_ADDR or --listen is required")
	}
	if certFile == "" || keyFile == "" || caFile == "" {
		return "", fmt.Errorf("BMP listener requires --tls-cert, --tls-key, and --tls-ca")
	}
	if databaseURL == "" {
		return "", fmt.Errorf("PROBECTL_BMP_DATABASE_URL or --database-url is required for issued-identity verification")
	}
	if revocationDatabaseURL == "" {
		return "", fmt.Errorf("PROBECTL_BMP_REVOCATION_DATABASE_URL or --revocation-database-url is required")
	}
	if err := validateBMPDatabaseURLs(databaseURL, revocationDatabaseURL); err != nil {
		return "", err
	}
	if busNamespace != "" && tenantID == "" {
		return "", fmt.Errorf("PROBECTL_BMP_BUS_NAMESPACE binds the listener to one tenant's lane; PROBECTL_BMP_TENANT_ID (--tenant-id) is required with it")
	}
	if busNamespace != "" {
		return tenantID, nil
	}
	return "", nil
}

type bmpEvidenceConfig struct {
	addr, rotateURL, cert, key, ca, serverName    string
	agentID, tenantID, busNamespace, listenerCert string
}

func configureBMPEvidence(cfg bmpEvidenceConfig, metrics *agentmetrics.Runtime) (*agent.EvidenceClient, bgp.BMPOption, error) {
	enabled := cfg.addr != "" || cfg.rotateURL != "" || cfg.cert != "" || cfg.key != "" ||
		cfg.ca != "" || cfg.serverName != ""
	if !enabled {
		return nil, nil, nil
	}
	if cfg.addr == "" || cfg.rotateURL == "" || cfg.cert == "" || cfg.key == "" ||
		cfg.ca == "" || cfg.agentID == "" || cfg.tenantID == "" || cfg.busNamespace == "" {
		return nil, nil, fmt.Errorf("bgp bmp: entity evidence requires all mTLS paths, an HTTPS rotation URL, a registered listener and an exact tenant bus lane")
	}
	if err := agent.ValidateEvidenceRotation(cfg.rotateURL, cfg.cert, cfg.key, cfg.ca); err != nil {
		return nil, nil, fmt.Errorf("bgp bmp: entity evidence renewal: %w", err)
	}
	if err := agent.ValidateDistinctIdentityDirs(cfg.cert, cfg.listenerCert); err != nil {
		return nil, nil, fmt.Errorf("bgp bmp: %w", err)
	}
	client, err := agent.DialEntityEvidence(cfg.addr, cfg.cert, cfg.key, cfg.ca, cfg.serverName)
	if err != nil {
		return nil, nil, fmt.Errorf("bgp bmp: entity evidence identity: %w", err)
	}
	certTenant, certAgent := client.Identity()
	if certTenant != cfg.tenantID || certAgent != cfg.agentID {
		_ = client.Close()
		return nil, nil, fmt.Errorf("bgp bmp: entity evidence SVID does not match lane tenant and listener agent")
	}
	return client, bgp.WithBMPEntityEvidence(cfg.agentID,
		observedBMPEvidence{client: client, metrics: metrics}), nil
}

type bmpEvidenceClient interface {
	Submit(context.Context, []entity.Observation) (int, int, error)
	StageRoutingPeer(context.Context, *agentv1.BmpRoutingPeerUp) (*agentv1.BmpRoutingStagingReceipt, error)
	SubmitRoutingMessage(context.Context, *agentv1.BmpRoutingMessage) (*agentv1.BmpRoutingMessageReceipt, error)
	SubmitBMPSessionEvidence(context.Context, *agentv1.BmpSessionEvidence) error
}

type observedBMPEvidence struct {
	client  bmpEvidenceClient
	metrics *agentmetrics.Runtime
}

func (o observedBMPEvidence) Submit(ctx context.Context, observations []entity.Observation) (int, int, error) {
	accepted, unresolved, err := o.client.Submit(ctx, observations)
	o.metrics.EntityEvidence(accepted, unresolved, err)
	return accepted, unresolved, err
}

func (o observedBMPEvidence) StageRoutingPeer(ctx context.Context, request *agentv1.BmpRoutingPeerUp) (*agentv1.BmpRoutingStagingReceipt, error) {
	receipt, err := o.client.StageRoutingPeer(ctx, request)
	o.metrics.EntityEvidence(0, 0, err)
	return receipt, err
}

func (o observedBMPEvidence) SubmitRoutingMessage(ctx context.Context, request *agentv1.BmpRoutingMessage) (*agentv1.BmpRoutingMessageReceipt, error) {
	receipt, err := o.client.SubmitRoutingMessage(ctx, request)
	o.metrics.EntityEvidence(0, 0, err)
	return receipt, err
}

func (o observedBMPEvidence) SubmitBMPSessionEvidence(ctx context.Context, request *agentv1.BmpSessionEvidence) error {
	err := o.client.SubmitBMPSessionEvidence(ctx, request)
	o.metrics.EntityEvidence(0, 0, err)
	return err
}

func (o observedBMPEvidence) QueueDrop() { o.metrics.EntityEvidenceQueueDrop() }

func parseBMPResourceBounds(sessions, stateBytes string) (int, int, error) {
	maxSessions, err := parsePositiveBMPInt("max sessions", sessions)
	if err != nil {
		return 0, 0, err
	}
	bytes, err := parsePositiveBMPInt("routing state bytes", stateBytes)
	return maxSessions, bytes, err
}

func parsePositiveBMPDuration(label, raw string) (time.Duration, error) {
	value, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("BMP %s %q is invalid: %w", label, raw, err)
	}
	if value <= 0 {
		return 0, fmt.Errorf("BMP %s must be positive", label)
	}
	return value, nil
}

func parseNonNegativeBMPDuration(label, raw string) (time.Duration, error) {
	value, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("BMP %s %q is invalid: %w", label, raw, err)
	}
	if value < 0 {
		return 0, fmt.Errorf("BMP %s must not be negative", label)
	}
	return value, nil
}

func parsePositiveBMPInt(label, raw string) (int, error) {
	value, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("BMP %s %q is invalid: %w", label, raw, err)
	}
	if value <= 0 {
		return 0, fmt.Errorf("BMP %s must be positive", label)
	}
	return value, nil
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// bmpHeartbeatInterval is how often the listener touches its own fleet entry
// (DPR-084). The fleet view calls an agent online while its last heartbeat is
// inside a five-minute window, so once a minute leaves room for a missed beat.
const bmpHeartbeatInterval = time.Minute

// noteConnectedRouters marks the routers whose sessions are up as seen. A router has no heartbeat of its own, and was
// shown as "Never connected" while it reported.
func noteConnectedRouters(ctx context.Context, sc tenancy.Scope, listener *bgp.BMPListener, tenant string) error {
	if listener == nil { // it does not serve yet
		return nil
	}
	for _, router := range listener.ConnectedRouters(tenant) {
		if _, err := (store.Agents{}).Heartbeat(ctx, sc, router); err != nil {
			if known, ok := apierror.As(err); ok && known.Kind == apierror.KindNotFound {
				continue // it was removed from the fleet, and its session ends by itself
			}
			return err
		}
	}
	return nil
}

// heartbeatLoop runs beat immediately and then every interval until ctx ends.
// A failed beat is logged and retried on the next tick — liveness reporting
// never stops the listener from serving routers.
func heartbeatLoop(ctx context.Context, interval time.Duration, beat func(context.Context) error, log *slog.Logger) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := beat(ctx); err != nil && ctx.Err() == nil {
			log.Warn("bmp listener heartbeat failed", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
