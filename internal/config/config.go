// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Package config loads and validates the probectl control-plane configuration
// from PROBECTL_-prefixed environment variables. Every key is documented in
// docs/configuration.md (CONTRIBUTING.md). Load reports all validation problems at
// once so a misconfiguration is fixed in a single pass.
package config

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/branding"
	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/cluster"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/publicdata"
	"github.com/ctlplne/probectl/internal/secrets"
	"github.com/ctlplne/probectl/internal/siem"
)

const productionAuditRetentionDefault = 365 * 24 * time.Hour

// auditRetentionMinDefault is the compliance floor below which a tenant override
// cannot shrink audit retention (AUD-07, D-23: default 30 days).
const auditRetentionMinDefault = 30 * 24 * time.Hour

// Config is the fully resolved, validated control-plane configuration.
type Config struct {
	// HTTP server.
	HTTPAddr        string
	ReadTimeout     time.Duration
	WriteTimeout    time.Duration
	IdleTimeout     time.Duration
	ShutdownTimeout time.Duration
	// DrainGrace (DPR-103) keeps the listener open after readiness flips to
	// draining so probes and load balancers observe the 503 and stop routing
	// before connections are refused; 0 disables the window.
	DrainGrace time.Duration
	// ViewGroupSweep (DPR-109) is how often this instance deletes the
	// per-replica view consumer groups left behind by control-plane processes
	// that are gone; 0 disables the sweep.
	ViewGroupSweep time.Duration
	// ClusterProbeTimeout (DPR-095) bounds each multi-region role probe so one
	// unreachable endpoint cannot stall the refresh loop that drives the write
	// fence; 0 uses the package default.
	ClusterProbeTimeout time.Duration
	// ComplianceRealert (DPR-110) is how long a claimed segmentation violation
	// stays claimed before the pair re-arms; 0 uses the package default.
	ComplianceRealert time.Duration

	// Database.
	DatabaseURL string
	// MigrateDatabaseURL is the PRIVILEGED DSN used only for schema migrations
	// (CREATE ROLE/SCHEMA/EXTENSION) — TEN-01. The serve path uses the
	// least-privilege DatabaseURL (NOSUPERUSER NOBYPASSRLS); migrations need more,
	// so they run as a separate owner/superuser login. Empty = migrations reuse
	// DatabaseURL (the legacy single-DSN behavior).
	MigrateDatabaseURL string
	// KeyDatabaseURL and KeyDatabasePassword are the independently credentialed
	// writer connection for licensed per-tenant KEKs. The password never goes in
	// the URL, and the ordinary request login cannot assume the online key role.
	KeyDatabaseURL      string
	KeyDatabasePassword string
	// AllowSuperuserDB is the explicit, dangerous override that lets the serve
	// path run as a SUPERUSER/BYPASSRLS Postgres login (TEN-01). Default false:
	// such a login bypasses RLS on bare-pool paths, so boot fails closed. For
	// non-production sandboxes only.
	AllowSuperuserDB bool
	DatabaseReadURL  string // optional read-replica endpoint (S-EE2); empty = reads use the writer
	HopGeoFile       string // optional operator-supplied CIDR→location table for path hop geo; empty = no enrichment
	PathRDNS         bool   // look up reverse-DNS names for public path responders (outbound DNS); off by default
	OwnRDNS          bool   // look up the names of private addresses in the company's own name server; off by default

	// Optional read-only local reference files for authenticated device inventory.
	DeviceInventoryLifecycleFile   string
	DeviceInventoryKEVFile         string
	DeviceInventoryNVDFile         string
	DeviceInventoryNVDMetadataFile string
	DeviceInventoryCPEBindingsFile string
	// Live NMS import is off unless the deployment supplies both explicit
	// destination CIDRs and a tenant-namespaced secret-reference prefix. A
	// tenant's source configuration can narrow this policy, never widen it.
	NMSImportApprovedCIDRs []netip.Prefix
	NMSImportRefPrefix     string
	NMSImportCAFile        string
	NMSImportTimeout       time.Duration
	DatabaseMaxConns       int32
	DatabaseMinConns       int32
	DatabaseConnTimeout    time.Duration

	// Multi-region / HA (S-EE2). All optional; a single-region deployment
	// leaves Region empty and the cluster layer is inert (writes always
	// allowed). Region is THIS replica's region; Regions is the full set.
	Region          string
	Regions         []string
	Residency       string  // default data-residency region, shown by /readyz
	ReplicationMode string  // sync | async (descriptive; sets achievable RPO)
	RPOSeconds      float64 // provisional target (human sign-off); negative = none stated
	RTOSeconds      float64 // provisional target (human sign-off)
	// SingletonLeaseInterval is both the Postgres advisory-lock renewal cadence
	// and the maximum normal standby acquisition delay for background singletons.
	SingletonLeaseInterval time.Duration

	// Migrations.
	MigrateOnBoot bool

	// Logging.
	LogLevel  string
	LogFormat string

	// ThemeOverrides is one deployment-wide, allowlisted design-token map.
	// Product identity remains probectl and the same values apply to every
	// tenant; there is no tenant- or host-selected branding state.
	ThemeOverrides map[string]string

	// Security posture / TLS. When TLSCertFile and TLSKeyFile are both set, the
	// API serves HTTPS directly; otherwise TLS terminates at the ingress. HSTS is
	// always set so it is correct the moment the API is served over HTTPS
	// (docs/guardrails.md G7-12).
	HSTSEnabled bool
	HSTSMaxAge  time.Duration
	TLSCertFile string
	TLSKeyFile  string
	// The parts of a deployment reach the API under a name of their own, which a
	// company's certificate does not carry. Whoever asks for a name of this one gets it.
	TLSInternalCertFile string
	TLSInternalKeyFile  string

	// Envelope encryption (at rest). Optional; consumed by sensitive-column
	// owners from S18. EnvelopeKey is a base64-encoded 32-byte KEK.
	EnvelopeKey   string
	EnvelopeKeyID string
	// EnvelopeOpenerKeys is a comma-separated keyID=base64-KEK keyring for old
	// deployment envelope keys during rotation overlap. The active key above is
	// still the only key used for new writes.
	EnvelopeOpenerKeys string
	// EnvelopeKeyFile (SEC-002) makes encryption the shipped default: when
	// EnvelopeKey is empty and this path is set, the control plane loads the
	// KEK from the file — GENERATING and persisting one (0600) on first boot.
	// The compose recipe points it at a named volume; back the file up like
	// any key material. An explicit EnvelopeKey (KMS/secret-manager injected)
	// always wins. See docs/hardening.md.
	EnvelopeKeyFile string
	// BYOKRefPrefix (AUTHZ-10) fences the S41 secret references a TENANT may
	// bind as its BYOK key source through /v1/security/keys/rotate. A BYOK ref
	// is UNTRUSTED tenant input the control plane resolves with its OWN
	// secret-store credentials, so without this fence a tenant admin could aim
	// the resolver at any secret it can read (confused deputy) or store literal
	// key material in the DB. It is the allowed reference prefix, e.g.
	// "vault:secret/probectl/byok/{tenant}/" (the KV path; the resolver adds
	// KV v2's data/ segment itself); a required {tenant} path segment is
	// replaced with the tenant id so each tenant is pinned to its own namespace.
	// EMPTY (the default) refuses every tenant BYOK reference (fail closed) —
	// managed-mode rotation is unaffected. See docs/configuration.md, docs/byok.md.
	BYOKRefPrefix string
	// HYOK (FX-48, F34): a hold-your-own-key tenant names a transit key in its
	// own KMS; that KMS must resolve inside these operator-approved CIDRs
	// (empty = hyok refused). HYOKCAFile trusts a private KMS CA; HYOKTimeout
	// bounds each KMS call.
	HYOKApprovedCIDRs []netip.Prefix
	HYOKCAFile        string
	HYOKTimeout       time.Duration
	// PublicTLS (SEC-009) asserts the DEPLOYMENT EDGE serves TLS even when
	// this process's own listener is plaintext (TLS-terminating ingress) —
	// it drives the Secure attribute on cookies. The Helm chart sets it from
	// publicTLS.
	PublicTLS bool
	// AllowPlaintextHTTP (WIRE-004) is the explicit, loud, non-default opt-in
	// for a plaintext control-API listener — REQUIRED to start without TLS
	// unless the listener binds loopback. The Helm chart sets it only when
	// control.tls.enabled is false and allowPlaintextHTTP is true; its default,
	// like the compose recipe's, serves TLS.
	AllowPlaintextHTTP bool
	// BusWorkers parallelizes each bus subscription's consume path
	// (SCALE-001): poll batches dispatch across this many key-sharded
	// workers (per-key order preserved). 0/1 = serial.
	BusWorkers int
	// AllowKeylessDev is the explicit, loud escape hatch for local-only runs
	// with no envelope key. Without it, serve refuses to boot keyless by
	// default so tenant secrets cannot silently land in plaintext.
	AllowKeylessDev bool
	// RequireAtRestEncryption (TENANT-106) records the deployment's desired
	// at-rest posture. It defaults on for serve paths: keyless plaintext is
	// only allowed when AllowKeylessDev is also true.
	RequireAtRestEncryption bool

	// RequireMFA (SEC-005): when true, every authenticated /v1 request must
	// carry a session the IdP asserted a SECOND factor for (amr/acr) — a
	// single-factor session gets 403. Off by default (no change for
	// single-factor deployments); set in hardened/regulated profiles.
	RequireMFA bool

	// MetricsScrapeToken (AUTHZ-25) gates the control-plane `GET /metrics`
	// exposition on the public API listener. The Prometheus text carries build
	// provenance (probectl_build_info{version,commit}) and pipeline counters — a
	// fingerprinting surface that must not answer an anonymous caller. When set,
	// a legitimate ServiceMonitor scrapes with this value as a bearer token
	// (`Authorization: Bearer <token>`); an anonymous or mismatched scrape gets
	// 401. Empty on a non-dev deployment means no scrape credential is
	// configured and `/metrics` fails closed. It is a secret: never logged and
	// never reflected into the support bundle (like CMDBSecret).
	MetricsScrapeToken string

	// Agent transport (gRPC). Enabled when the address and all three TLS files
	// are set; the transport is mTLS-only (never plaintext).
	AgentGRPCAddr                  string
	AgentPublicPort                int
	AgentTLSCertFile               string
	AgentTLSKeyFile                string
	AgentTLSCAFile                 string
	AgentMaxReceiveBytes           int
	PublicRoutingMemoryBytes       int
	PublicRoutingWorkUnits         int
	BGPRoutingStateBytes           int
	BGPRoutingCaptureStateBytes    int
	DeviceCounterCaptureStateBytes int
	DeviceCounterMemoryBytes       int
	DeviceCounterWorkUnits         int
	DeviceCounterTimeout           time.Duration
	DeviceCounterTenantMemoryBytes int
	DeviceCounterTotalMemoryBytes  int
	PublicRoutingMaxAge            time.Duration

	// Version-skew policy (S34): the control plane rejects agents outside the
	// supported window at registration, so a rolling upgrade never admits an
	// incompatible agent. AgentSkewWindow is the allowed minor-version skew on
	// either side (default 1 = N/N-1). AgentMinVersion, when set, is an explicit
	// floor that retires older agents regardless of the window.
	AgentSkewWindow int
	AgentMinVersion string

	// Result pipeline (S6): message bus + time-series writer.
	//
	// BusMode names one of three transports, and the difference between the
	// first two is the whole point (DPR-119):
	//
	//	memory  VOLATILE lightweight — in-process, nothing survives a restart.
	//	        The default because it needs no infrastructure, and development
	//	        and test ONLY.
	//	nats    DURABLE lightweight — one small NATS server with JetStream.
	//	        Records on disk, consumer positions that survive a restart and a
	//	        rolling upgrade. Production-supportable for small deployments.
	//	kafka   the default at scale.
	//
	// TSDBMode is memory (default) or prometheus (remote-write to TSDBURL). The
	// control plane consumes the result bus and writes to the TSDB.
	BusMode    string
	BusBrokers []string
	// Durable lightweight mode (nats) tuning (DPR-119); zero = package default.
	BusStreamMaxAge   time.Duration
	BusStreamReplicas int
	BusConsumerIdle   time.Duration
	// In-memory bus tuning (lightweight mode, U-079): per-subscriber channel
	// depth and the overflow policy (block | drop) when a subscriber lags.
	// RESIL-002: the default is "block" so the agent is never ACKed after a
	// known in-process drop. "drop" remains available as an explicit isolation
	// policy, but dropped publishes return an error and keep upstream buffers.
	BusMemoryBuffer   int
	BusMemoryOverflow string
	// Kafka transport policy (U-010): TLS by default in kafka mode; plaintext
	// requires the explicit dev-only BusAllowPlaintext flag. Network modes
	// require a broker identity (mTLS or protocol-appropriate user/password).
	BusTLSEnabled     bool
	BusTLSCAFile      string
	BusTLSCertFile    string
	BusTLSKeyFile     string
	BusSASLMechanism  string
	BusSASLUser       string
	BusSASLPassword   string
	BusAllowPlaintext bool
	// BusCreateTopics (DPR-047): the control plane creates the bus topics it
	// publishes and consumes (shared lanes at startup, tenant lanes as
	// siloed tenants appear) instead of relying on broker auto-creation,
	// which production brokers disable and which the client never asked for.
	// false = the operator pre-creates them; startup then only verifies and
	// fails closed on a missing topic. Partitions and replication carry the
	// Kafka admin API's int32/int16 widths, parsed at those widths.
	BusCreateTopics     bool
	BusTopicPartitions  int32
	BusTopicReplication int16
	// BusMaxBuffered bounds the async producer's in-flight buffer (U-004);
	// 0 = the bus default (65536). Full buffer = shed + counted, never block.
	BusMaxBuffered int
	// BusMaxMessageBytes is the broker's configured max message size — the
	// largest single record the bus will accept. The OTLP receiver rejects a
	// marshaled batch over this BEFORE publish with a retryable 503/UNAVAILABLE,
	// so the async Kafka producer can never ack a push 200 and have the broker
	// drop the oversized record afterwards (ING-13; no silent telemetry loss).
	// Default 1 MiB matches Kafka's out-of-the-box message.max.bytes; raise it to
	// match a broker tuned higher. 0 = unbounded (no pre-publish cap).
	BusMaxMessageBytes int
	// Ingest cardinality caps (U-017): active series identities per agent /
	// per tenant; new identities past the cap are rejected + counted.
	// 0 = defaults (1000 / 50000).
	IngestMaxSeriesPerAgent  int
	IngestMaxSeriesPerTenant int
	// Result write-stage tuning (SCALE-005): decoded results enqueue onto a
	// bounded TSDB-write queue drained by this worker count. Queue 0 preserves
	// the legacy workers*16 depth; the queue stays bounded and applies
	// backpressure to the bus consumer when full.
	IngestWriteWorkers int
	IngestWriteQueue   int
	// In-memory TSDB bounds (U-018): retention window + byte wall for the
	// lightweight mode (0 = defaults 1h / 256MiB). Oldest-first eviction.
	TSDBMemoryRetention time.Duration
	TSDBMemoryMaxBytes  int
	// Audit WORM export (U-041): when AuditWORMDir is set, the provider
	// audit chain is periodically exported as Ed25519-signed segments to
	// that filesystem object store (mount an object-locked bucket for true
	// WORM) and chain-verified; gaps alert loudly.
	AuditWORMDir      string
	AuditWORMInterval time.Duration
	// AuditSpoolDir (FX-48, F33) makes the per-replica queue of sensitive-read
	// audit events deferred during a failover durable: each is sealed and
	// synced to a file there before the read is served, and a restarted
	// replica replays what it finds. Empty keeps the queue in memory only.
	AuditSpoolDir string
	// AuditRetention (EXC-ORG-01) is how long audit events are kept before the
	// retention pruner is eligible to remove them. single defaults to 0 (keep
	// local history forever); multi-tenant/regulated default to a finite 365d
	// window and require WORM + SIEM watermark configuration. A positive window
	// prunes only events that are BOTH older than it AND already durably
	// WORM/SIEM-exported (fail closed; the in-DB hash chain a verifier walks is
	// never gapped). Set per the org's SOC2 CC7 / ISO A.12.4 evidence-retention
	// requirement.
	AuditRetention time.Duration
	// AuditRetentionMin (AUD-07) is the deployment-level floor a tenant override
	// of audit_retention_days cannot go below, so a tenant admin cannot erase the
	// audit trail within a day or two of SIEM delivery.
	AuditRetentionMin time.Duration
	// WORM signing key (KEYS-002 / D2): the Ed25519 key that signs WORM
	// segments. WormSigningKey is a base64-encoded PKCS#8 PEM private key
	// (KMS/secret-manager injected, like EnvelopeKey); WormSigningKeyFile is a
	// PEM path the control plane loads — generating + persisting one on first
	// boot like the envelope KEK, so the key is STABLE across restarts. When
	// WORM export is enabled (AuditWORMDir) but neither resolves, the control
	// plane FAILS CLOSED rather than minting an ephemeral per-boot key (which
	// breaks cross-restart chain verification). Back it up like the envelope key.
	WormSigningKey     string
	WormSigningKeyFile string
	// IRPublicKeyDir is the operator-owned local keyring containing one
	// <tenant-uuid>.pem public RSA wrapping key per tenant. Steady-state
	// provider/break-glass writes load only these public keys; no investigation
	// opener is present in the routine runtime.
	IRPublicKeyDir string
	// Investigation-time IR opener. IRPrivateKeyDir contains only
	// envelope-encrypted <tenant-uuid>.pem.enc artifacts; IRUnlockKey is a
	// distinct operator-supplied 32-byte KEK (base64) used through the
	// internal/crypto KeyProvider seam. All three are optional in routine
	// operation and are loaded only when an investigation mount is enabled.
	IRPrivateKeyDir string
	IRUnlockKeyID   string
	IRUnlockKey     string
	// Object-store settings back tenant artifacts such as browser screenshots.
	// Filesystem is the local/dev fallback; s3 is the durable S3/MinIO backend.
	ObjectStoreMode, ObjectStoreDir                   string
	ObjectStoreS3Endpoint, ObjectStoreS3Bucket        string
	ObjectStoreS3Region, ObjectStoreS3AccessKey       string
	ObjectStoreS3SecretKey, ObjectStoreS3SessionToken string
	ObjectStoreS3Prefix                               string
	// TestSyncSigningKeyFile (G9, D-41) is the Ed25519 PKCS#8 PEM the control
	// plane signs each tenant's central test set with (generated + persisted on
	// first boot, like the WORM key). Agents pull the signed bundle over their
	// mTLS channel (FetchTestBundle) and verify it with the public half, which
	// they receive at enrollment (testsync.pub). Empty = central test
	// distribution is off: the pull answers FailedPrecondition, agents run only
	// their local tests, and GET /v1/tests/bundle reports 503. Every replica of
	// one deployment must load the SAME key.
	TestSyncSigningKeyFile string
	// TestSyncSigningKey is the same key as a base64-encoded PKCS#8 PEM, injected
	// from a secret manager or a Kubernetes Secret so every HA replica signs with
	// ONE identity (a per-pod generated file would give each replica its own
	// key, and agents would refuse the bundles of all but one). It wins over
	// TestSyncSigningKeyFile. Secret material: never logged or bundled.
	TestSyncSigningKey string
	// EvidenceSigningKey is a base64-encoded PKCS#8 Ed25519 private key shared
	// by every control-plane replica. EvidenceSigningKeyFile is the single-node
	// generated+persistent alternative. They sign immutable
	// probectl-evidence/v1 incident packages; no key means export fails closed.
	EvidenceSigningKey     string
	EvidenceSigningKeyFile string
	TSDBMode               string
	TSDBURL                string
	// TSDBBasicAuthFile is a mode-0600 JSON file containing username/password
	// for the configured Prometheus origin. Credentials never appear in URL
	// userinfo, environment values, command arguments, or logs.
	TSDBBasicAuthFile string
	// RemoteWriteBatch* (SCALE-001): coalesce concurrent remote-writes into one
	// POST per <=Series (default 500) / <=Wait (default 50ms) window, preserving
	// per-message DLQ attribution. Enabled gates it; off = one POST per result.
	RemoteWriteBatchEnabled bool
	RemoteWriteBatchSeries  int
	RemoteWriteBatchWait    time.Duration

	// Alerting (S16): how often the engine evaluates enabled rules over the TSDB.
	AlertEvalInterval time.Duration
	// Complete dependency publication includes current source/graph validation
	// and atomic incident/notification storage, under its own finite deadline.
	AlertDependencyPublicationTimeout time.Duration
	// Alert email delivery (the "email" channel type). AlertSMTPAddr
	// (host:port) turns the channel on; empty keeps it off and the notifier
	// reports "no mail sender is configured". TLS is mandatory in both modes
	// — starttls (default; the server MUST advertise STARTTLS) or implicit
	// (SMTPS from the first byte) — never plaintext (§7 guardrail 12).
	// AlertSMTPPassword accepts a secret reference resolved through the
	// secrets backend at boot; it is never logged (like CMDBSecret).
	// ProvisionReap* bound the stranded-provisioning sweep (S-fadcec95): how
	// often it runs, how old an attempt must be before it is abandoned, and
	// how many one run may abandon. The sweep tears down external silo state
	// before removing a staging row, so it can never create the orphan it
	// exists to remove.
	ProvisionReapInterval time.Duration
	ProvisionReapAfter    time.Duration
	ProvisionReapMax      int

	// TopologyWhatIfBudget bounds ONE what-if simulation (S-29804e53): the
	// per-agent BFS plus two whole-graph reachability passes run on a
	// synchronous handler, so an unbounded graph would hold it. Exceeding a
	// bound returns an honest PARTIAL result, never an unbounded run. Zero
	// values keep the built-in defaults.
	TopologyWhatIfMaxAgents int
	TopologyWhatIfMaxVisits int
	TopologyWhatIfTimeout   time.Duration

	AlertSMTPAddr     string
	AlertSMTPFrom     string
	AlertSMTPTLSMode  string
	AlertSMTPUsername string
	AlertSMTPPassword string
	// AlertSMTPCAFile and AlertWebhookCAFile are optional PEM trust bundles
	// that anchor certificate validation for the SMTP relay and for webhook
	// deliveries instead of the system roots (DPR-290): an internal relay or
	// receiver behind an enterprise CA, or a TLS-inspecting egress proxy.
	// Validation is never disabled; an unreadable or certificate-less bundle
	// refuses startup.
	AlertSMTPCAFile    string
	AlertWebhookCAFile string

	// Incidents (S17): the time window within which related signals correlate
	// into one incident.
	IncidentWindow time.Duration
	// IncidentQuietAfter ends an incident by itself: with nothing new for this long, or
	// one IncidentWindow after its last alert stopped. Zero leaves that to people.
	IncidentQuietAfter time.Duration

	// SecurityContact (S19) is advertised at /.well-known/security.txt (RFC 9116)
	// as this deployment's vulnerability-disclosure contact (e.g.
	// "mailto:security@your-org.example"). Operator-configured.
	SecurityContact string

	// Identity & access (S18). AuthMode: "session" (real OIDC SSO + RBAC — the
	// default; without a session every /v1 request is refused, U-001
	// fail-closed) or "dev" (LOCAL EVALUATION ONLY, RED-001: the dev-principal
	// code path exists only in -tags devauth builds — release binaries refuse
	// this mode at boot — and even tagged builds additionally require
	// PROBECTL_DEV_AUTH_ACK=i-understand plus a loopback-only bind).
	AuthMode           string
	SessionTTL         time.Duration
	SessionIdleTimeout time.Duration
	// SessionHMACKey is the 32-byte key used to HMAC session tokens before
	// storing their digest in the DB (PROBECTL_SESSION_HMAC_KEY, hex-encoded
	// 64-char string). Every session-cookie deployment refuses to start without
	// it (AUTHZ-31): whenever PROBECTL_AUTH_MODE=session, regardless of
	// deployment profile or whether an OIDC IdP is configured. Session auth
	// always mints and stores token digests, so an unkeyed single-profile
	// install would leave those digests vulnerable to an offline second-preimage
	// oracle on a DB read — the keyless internal/auth fallback is for unit tests
	// only. Omit it only by running the -tags devauth PROBECTL_AUTH_MODE=dev path.
	SessionHMACKey []byte
	// Auth brute-force guard (U-024): failures per window before a lockout,
	// the window, and the base lockout (doubles per consecutive lockout,
	// capped at 1h). Zero values use the limiter's safe defaults (5 / 1m / 1m).
	AuthRateMaxFailures int
	AuthRateWindow      time.Duration
	AuthRateLockout     time.Duration
	// TrustedProxies (DPR-039) are the peers whose X-Forwarded-For /
	// X-Real-IP the authentication limiters may believe: the ingress
	// controller or load balancer in front of the control plane. Empty means
	// the transport peer is the client, which behind an ingress makes every
	// user share one limiter key.
	TrustedProxies   []netip.Prefix
	OIDCIssuer       string
	OIDCClientID     string
	OIDCClientSecret string
	OIDCRedirectURL  string
	// SAMLBaseURL is the HTTPS origin a tenant's SAML service provider is
	// served at (entity ID, ACS); a tenant on its own brand host uses that
	// host instead. Empty disables SAML sign-in outside brand hosts (G2).
	SAMLBaseURL string
	// OIDCCAFile is an optional PEM trust bundle for the deployment IdP
	// (PROBECTL_OIDC_ISSUER) — a self-hosted IdP behind the operator's private
	// CA. Certificate validation is never disabled; empty means the system
	// trust store. Tenant-configured IdPs do not use it.
	OIDCCAFile string
	// OIDCConnectAddr is where this server itself reaches that IdP, as host:port, when browsers
	// find it at another address. Its certificate has to name the issuer all the same.
	OIDCConnectAddr string

	// Path store (S10/S11): where discovered network paths are persisted and
	// served. memory (default) or clickhouse (a ClickHouse HTTP URL).
	PathStoreMode string
	PathStoreURL  string
	// ClickHouseBasicAuthFile is a shared mode-0600 JSON credential file used
	// to build a separate origin-bound client for each configured ClickHouse
	// store URL. Empty preserves deployments whose data plane authenticates by
	// another mechanism.
	ClickHouseBasicAuthFile string
	// ClickHouseReaderBasicAuthFile (DPR-285) is the reader login's mode-0600
	// JSON credential, same shape as ClickHouseBasicAuthFile. Every
	// tenant-scoped pooled ClickHouse read authenticates with it, so the
	// setting-scoped row policy bound to *_READER_USER filters the reads that
	// serve tenants. Required by every ClickHouse lane with tenant scoping on;
	// its username must equal that lane's reader user.
	ClickHouseReaderBasicAuthFile string

	// Flow store (S38): where device/cloud flow records land and the flow
	// analytics are served from. memory (default) or clickhouse.
	// FlowRetentionDays > 0 applies a ClickHouse delete-TTL (high-volume
	// retention). FlowEnrichASN opts in to ASN/geo enrichment via the S15
	// opendata sources (Team Cymru DNS lookups — an OUTBOUND dependency, so it
	// is off by default per the no-phone-home guardrail; device-asserted AS
	// numbers always pass through). FlowEnrichCacheMax is the hard process-wide
	// entry cap for the shared open-data cache.
	FlowStoreMode string
	FlowStoreURL  string
	// Operator cost admission for native flow queries; no field is public SQL
	// or a selected-row/time-range limit. Zero environment values are refused.
	FlowQueryExecutionLimit         time.Duration
	FlowQueryReadBytes              int
	FlowQueryReadRows               int
	FlowQueryResponseBytes          int
	FlowQueryMemoryBytes            int
	FlowQueryIntermediateGroups     int
	FlowQueryInterfaceItems         int
	FlowQueryThreads                int
	FlowQueryLibraryBytes           int
	ReportEmailDestinations         []ReportEmailDestination
	ReportCSVRows                   int
	ReportPDFRows                   int
	ReportMaxBytes                  int
	ReportRenderMemoryBytes         int
	ReportOperationTimeout          time.Duration
	FlowSnapshotLifetime            time.Duration
	FlowSnapshotTenantBytes         int
	FlowSnapshotBytes               int
	FlowSnapshotObjectBytes         int
	FlowSnapshotExportBytes         int
	FlowMCPSourceBytes              int
	FlowMCPWireBytes                int
	FlowMCPResultNodes              int
	FlowMCPCSVPageBytes             int
	FlowQuestionMaxBytes            int
	FlowQuestionMaxTokens           int
	FlowQuestionMaxNesting          int
	FlowQuestionModelResponseBytes  int
	FlowQuestionModelOutputTokens   int
	FlowQuestionModelTokenParameter string
	// OTelStoreMode/URL/RetentionDays (ARCH-001): where externally-ingested
	// OTLP traces + logs live (memory | clickhouse; retention in days).
	OTelStoreMode     string
	OTelStoreURL      string
	OTelRetentionDays int
	FlowRetentionDays int
	// EBPFStore{Mode,URL,RetentionDays} (ARCH-008): durable eBPF flow/L7
	// service-edge aggregates. memory (default) keeps the prior in-RAM-only
	// behavior; clickhouse persists them so the differentiator plane has history
	// and survives restarts.
	EBPFStoreMode     string
	EBPFStoreURL      string
	EBPFRetentionDays int
	// EndpointStore persists event-shaped DEM observations so the endpoint
	// inventory can rebuild after restart; numeric metrics remain in the TSDB.
	EndpointStoreMode     string
	EndpointStoreURL      string
	EndpointRetentionDays int
	// AllowVolatile (PLAT-01/RTO-04) is the operator's explicit acknowledgment
	// that this deployment keeps telemetry in volatile process memory and loses
	// it on restart. Memory-mode stores stay LOUD regardless (boot WARN,
	// /readyz, /v1/diagnostics, preflight) — this only distinguishes a
	// deliberate dev/test choice (set to VolatileAckPhrase) from an operator who
	// has not been told. It never makes a production-like profile durable; those
	// profiles refuse memory modes outright (volatileProductionModes).
	AllowVolatile string
	// PathRetentionDays bounds the path/traceroute tables (SCALE-006).
	PathRetentionDays int
	// DerivedIdentityRetentionDays bounds topology/endpoint identity labels
	// rebuilt from source stores (hop IP labels, device labels, endpoint SSIDs,
	// gateway/session targets). 0 disables age pruning.
	DerivedIdentityRetentionDays int

	// ReportRetentionDays removes generated dashboard reports older than this
	// (PROBECTL_REPORT_RETENTION_DAYS). Zero, the default, keeps them.
	ReportRetentionDays int
	FlowEnrichASN       bool
	FlowEnrichCacheMax  int
	// FlowEnrichGeoDB points at an operator-supplied MaxMind GeoLite2 .mmdb
	// (country/city/lat-lon; probectl never ships or fetches the database —
	// docs/opendata-aup.md). FlowEnrichRIRDir points at a directory of RIR
	// delegated-extended stats files (RIR + allocation status/date). Both are
	// local files: no outbound dependency, air-gap friendly. An unreadable
	// path degrades honestly — the source appears as "unavailable" in
	// GET /v1/threat/intel/status instead of silently missing. FlowEnrichIXP
	// opts in to PeeringDB IXP lookups (an OUTBOUND HTTPS dependency, off by
	// default per the no-phone-home guardrail); it keys on the ASN resolved
	// by either the Team Cymru source or the local ASN file.
	FlowEnrichGeoDB  string
	FlowEnrichRIRDir string
	FlowEnrichIXP    bool
	// FlowEnrichASNFile points at an operator-supplied local IP→ASN file
	// (the MaxMind GeoLite2-ASN CSV edition, or any compatible
	// "network,asn,organization" CSV). When set, ASN enrichment reads origin
	// AS number / name / prefix from this local file INSTEAD of the Team Cymru
	// IP-to-ASN DNS service, so ASN enrichment works air-gapped with no
	// outbound lookup (the no-phone-home guardrail — docs/guardrails.md G7-2).
	// It supersedes PROBECTL_FLOW_ENRICH_ASN: when this is set the Cymru DNS
	// source is not registered at all. Local file, no egress — like the geo
	// .mmdb and RIR stats. An unreadable path degrades honestly (the source
	// shows "unavailable" in GET /v1/threat/intel/status; the control plane
	// keeps serving).
	FlowEnrichASNFile string
	// Optional complete local PeeringDB ixpfx cache. No outbound requests.
	FlowEnrichIXPrefixFile   string
	FlowEnrichIXPrefixMaxAge time.Duration
	// Complete local netixlan membership; independent from LAN prefix data.
	FlowEnrichIXMembershipFile   string
	FlowEnrichIXMembershipMaxAge time.Duration
	// Complete local validator VRPs; never downloaded and never an IP lookup.
	FlowEnrichRPKIFile        string
	FlowEnrichRPKIMaxAge      time.Duration
	FlowEnrichRPKIMemoryBytes int
	FlowEnrichRPKIWorkUnits   int
	FlowEnrichIRRManifest     string
	FlowEnrichIRRMaxAge       time.Duration
	FlowEnrichIRRReviewAge    time.Duration
	FlowEnrichIRRMemoryBytes  int
	FlowEnrichIRRWorkUnits    int
	// Complete offline publisher exports; never enables an outbound lookup.
	FlowEnrichServiceFile        string
	FlowEnrichServiceMaxAge      time.Duration
	FlowEnrichServiceMemoryBytes int
	// FlowCHTenantScoping (TENANT-102) attaches a per-request tenant custom
	// setting to ClickHouse reads so a reader row policy can constrain the
	// query path at the DB. Requires server-side custom_settings_prefixes=SQL_
	// and a reader user; off by default. FlowCHReaderUser names that user (the
	// setting-scoped row policy is installed on it at boot).
	FlowCHTenantScoping bool
	FlowCHReaderUser    string

	// DeploymentProfile (TENANT-004) selects the isolation posture:
	//   single       — single-tenant / sovereign: app-layer WHERE scoping is
	//                   the boundary (the deployment IS the tenant boundary).
	//   multi-tenant  — pooled multi-tenant: DB-enforced row policies default ON
	//                   across ALL ClickHouse planes (defense-in-depth above app
	//                   code — guardrail 7.1).
	//   regulated     — multi-tenant + the strictest profile: same as
	//                   multi-tenant for the CH planes (siloing/BYOK are
	//                   selected separately).
	// The per-plane CHTenantScoping flags below default to true under
	// multi-tenant/regulated. In those profiles, ClickHouse-backed lanes may
	// not downgrade the DB boundary: scoping must stay on and each lane must
	// name the scoped reader user whose row policy is installed at boot.
	DeploymentProfile string

	// {OTel,EBPF,Path}CHTenantScoping + readers (TENANT-003/004 parity): each
	// ClickHouse plane attaches the per-request tenant custom setting and
	// installs a setting-scoped reader row policy on its reader user, so the
	// query path cannot cross tenants even if app-layer WHERE scoping is
	// bypassed. Defaulted ON by the multi-tenant/regulated profile.
	OTelCHTenantScoping     bool
	OTelCHReaderUser        string
	EBPFCHTenantScoping     bool
	EBPFCHReaderUser        string
	PathCHTenantScoping     bool
	PathCHReaderUser        string
	EndpointCHTenantScoping bool
	EndpointCHReaderUser    string

	// IngestStrictTenantLanes (WIRE-001): refuse agent-published collector
	// planes (flow/eBPF/device/endpoint) on the SHARED pooled bus lane, forcing
	// them onto tenant-namespaced lanes (broker-ACL isolated, single-tenant by
	// construction) where a forged payload tenant_id cannot be honored. Closes
	// the residual shared-lane forgery surface. Defaulted ON under
	// multi-tenant/regulated; OFF under single (one tenant, no forgery risk).
	IngestStrictTenantLanes bool

	// CMDB integration (S40): read-only CI correlation. CMDBProvider "" keeps
	// the feature off; "servicenow" and "netbox" require CMDBURL (https, or
	// http loopback for tests) and CMDBSecret (env only, never logged).
	CMDBProvider           string
	CMDBURL                string
	CMDBSecret             string
	CMDBTable              string
	CMDBCacheTTL           time.Duration
	CMDBLookupTimeout      time.Duration
	CMDBResponseBytes      int
	CMDBMemoryBytes        int
	CMDBNetBoxTenantMap    map[string]string
	CMDBServiceNowTenantID string
	// CMDBCAFile is an optional PEM trust bundle that anchors certificate
	// validation of the CMDB instead of the system roots: a self-hosted NetBox
	// or ServiceNow MID endpoint behind an enterprise CA. Validation is never
	// disabled; an unreadable or certificate-less bundle refuses startup.
	CMDBCAFile string

	// OTLP receiver (S22): TLS-only, authenticated, tenant-scoped ingest of
	// external OTLP. Enabled when an address + TLS cert/key are set. Static
	// tokens are legacy/bootstrap; DB-issued tokens can be the only auth source.
	OTLPGRPCAddr         string
	OTLPHTTPAddr         string
	OTLPTLSCertFile      string
	OTLPTLSKeyFile       string
	OTLPTokens           map[string]string // bearer token -> tenant id
	OTLPFreshnessHMACKey []byte
	OTLPFreshnessWindow  time.Duration

	// Syslog receiver (RTP-09): TLS-only, authenticated, tenant-scoped ingest of
	// device/appliance syslog over TLS. Enabled when an address + server cert/key
	// are set. Senders authenticate per source by TLS client-certificate subject
	// (SyslogTLSCAFile verifies the client cert) or HMAC-SHA256. Accepted lines
	// land on the GET /v1/device/syslog read path. Unauthenticated senders are
	// rejected (fail closed, docs/guardrails.md G7-12).
	SyslogListenAddr      string
	SyslogTLSCertFile     string
	SyslogTLSKeyFile      string
	SyslogTLSCAFile       string
	SyslogDefaultTenantID string
	SyslogMaxLineBytes    int
	SyslogSources         []SyslogSourceConfig

	// OTLP EXPORT (ARCH-007): forward ingested OTLP metrics on to an external
	// collector/backend. Dormant until an endpoint is set. Protocol grpc|http;
	// a remote endpoint must be https (Insecure is dev/loopback only — refused
	// for a non-loopback host, guardrail 12).
	//
	// OTLPExportEndpoint is the SHARED endpoint: every tenant's telemetry is
	// re-exported to it. That is safe only in the single/sovereign profile (one
	// tenant); under multi-tenant/regulated a shared endpoint crosses tenants and
	// is refused (RTP-06) — use OTLPExportTenantEndpoints for per-tenant,
	// tenant-scoped export instead.
	OTLPExportEndpoint string
	OTLPExportToken    string
	OTLPExportProtocol string // "grpc" (default) | "http"
	OTLPExportInsecure bool
	OTLPExportCAFile   string // optional private collector trust bundle; single profile only

	// OTLPExportTenantEndpoints is the PER-TENANT export map (RTP-06): each
	// tenant's telemetry is re-exported only to that tenant's own collector, so
	// one tenant's spans/logs/metrics can never reach another tenant's (or the
	// provider's) collector. It is the only export shape allowed under the
	// multi-tenant/regulated profiles; mutually exclusive with OTLPExportEndpoint.
	OTLPExportTenantEndpoints map[string]OTLPExportTarget

	// AI assistant (S24): the RCA model backend. Provider "builtin" (default) is
	// the in-process, fully air-gapped synthesizer — no network, no phone-home.
	// "ollama"/"openai"/"anthropic" call a model endpoint; a remote endpoint must
	// be https (enforced when the adapter is built — guardrail 12), while loopback
	// may be http for a co-located local model. AIMaxEvidence caps how many
	// signals an answer may gather (cost guard).
	AIModelProvider string
	AIModelEndpoint string
	AIModelName     string
	AIModelToken    string
	// AIModelCAFile is an optional PEM trust bundle for the AI model endpoint's
	// certificate (an enterprise LLM gateway behind a private CA). Empty = the
	// system roots. Validated at load: an unreadable or certificate-less bundle
	// refuses startup rather than silently degrading to the builtin model.
	AIModelCAFile  string
	AIModelTimeout time.Duration
	AIMaxEvidence  int
	// AIMaxConcurrent (U-048) caps concurrent RCA analyzes process-wide — a
	// fail-fast (429) backstop that holds even when no per-tenant fairness
	// gate is configured.
	AIMaxConcurrent int
	// AIPersistAnswers + AIAnswerRetention (U-093): optionally persist every
	// RCA answer (full cited JSON + model + config hash) for reproducibility
	// and dispute resolution, pruned past the retention window.
	AIPersistAnswers  bool
	AIAnswerRetention time.Duration
	// AIRedactIPs / AIRedactHostnames (U-013/C8): the pre-egress redaction
	// pass for REMOTE models — IPs, hostnames and PII masked by default;
	// obvious secrets are always masked. Local paths are never redacted.
	// The hostname default is deliberate (S-e5e1b903): internal FQDNs are a
	// service inventory, and the remote path is exactly the boundary the
	// "telemetry never leaves the operator's network" promise is about.
	AIRedactIPs       bool
	AIRedactHostnames bool
	// AIRedactPII (AIRCA-002): mask emails, phone numbers, and MAC
	// addresses in anything leaving to an external AI (default true).
	AIRedactPII bool
	// AIRedactCustom (AIRCA-002): operator regexes (";;"-separated) masked
	// as [custom:xxxx]; compile-checked at load (fail closed).
	AIRedactCustom string
	// AIEgressAck (U-013): a REMOTE (non-loopback) model endpoint sends
	// tenant telemetry off-network. The operator must acknowledge that
	// explicitly — the server refuses to start otherwise. Loopback local
	// models and the air-gapped builtin need no acknowledgment.
	AIEgressAck string

	// MCP server (S25): the Model Context Protocol HTTP transport (network-
	// exposed). Enabled when an address + TLS cert/key are all set; it is TLS-only
	// and bearer-authenticated (guardrail 12). The stdio transport is local
	// (probectl-control mcp-stdio) and reads its token from PROBECTL_MCP_TOKEN.
	// MCPRatePerMin caps per-tenant tool-call volume.
	MCPHTTPAddr           string
	MCPTLSCertFile        string
	MCPTLSKeyFile         string
	MCPRatePerMin         int
	MCPAllowedOrigins     []string
	MCPStdioWorkers       int
	MCPStdioQueued        int
	MCPHTTPWorkTimeout    time.Duration
	MCPHTTPActiveRequests int

	// Security / threat (S27): TLS/cert posture over already-captured TLS (S13/S21).
	// TrustctlURL deep-links cert findings to trustctl for renewal; TLSExpiryWarning
	// is the expiring-soon window. CT correlation is OPT-IN (CTEnabled) — an
	// external fetch (AUP / sovereignty / no-phone-home), off by default.
	TrustctlURL      string
	TLSExpiryWarning time.Duration
	CTEnabled        bool
	CTEndpoint       string

	// Threat-intel enrichment (S28): match flows/connections/certs/JA3 against
	// public IOC feeds. OFF by default — enabling it makes outbound fetches to the
	// configured feeds (AUP / sovereignty / no-phone-home). ThreatIntelFeeds names
	// the feeds to load (empty → all built-in feeds); ThreatIntelRefresh is the
	// refresh cadence. Several feeds restrict commercial redistribution (MSP
	// resale) — provenance/AUP is tracked per feed.
	ThreatIntelEnabled bool
	ThreatIntelRefresh time.Duration
	ThreatIntelFeeds   []string
	// ThreatIntelMirror, when set, makes every threat-intel feed load from an
	// operator-hosted mirror instead of its public internet URL — so feeds
	// load on an air-gapped deployment with NO outbound internet call (the
	// no-phone-home guardrail — docs/guardrails.md G7-2). It is a base
	// location: a local directory / file:// URL (fully offline) or an
	// operator-hosted https base URL. Each feed is mirrored at
	// <base>/<feed-name> (e.g. <base>/spamhaus_drop). Mirror content stays
	// UNTRUSTED (parsed defensively), cached, and graceful-degrading (G7-10);
	// an https mirror validates TLS via the hardened client (G7-12).
	ThreatIntelMirror string

	// NDR-lite behavioral detection (S42, F37): DGA/exfil/beaconing/egress/
	// lateral detectors over the locally-collected flow/eBPF/DNS substrate.
	// ON by default — it makes no outbound calls (sovereignty-safe) and its
	// detections are SIGNALS, never blocks (guardrail 9). NDRRulesDir overlays
	// the embedded detection-as-code ruleset (tune/disable/add without code).
	NDREnabled             bool
	NDRRulesDir            string
	DNSTapPressureEnabled  bool
	DNSTapMinimumResponses uint32
	DNSTapMinimumErrors    uint32
	DNSTapErrorShareBP     uint32
	// DNSTapNameDays is how many days the control plane keeps the per-domain
	// lookup counts of bound resolvers for test discovery (FX-48, F45); 0
	// keeps none.
	DNSTapNameDays int

	// Topology graph engine (S43, F40): "indexed" (default — adjacency-indexed,
	// the L/XL dedicated engine) or "memory" (the S30 reference store). Both
	// sit behind the same query API; the switch is transparent to callers.
	TopologyEngine string

	// FinOps / egress cost (S44, F41): volume × public pricing over the local
	// flow stream — no cloud-billing API calls (sovereignty-safe; ON by
	// default). CostZones maps CIDRs to cloud zones ("cidr=zone[/region],...");
	// CostServices attributes CIDRs to service:team (showback); CostBudgets
	// caps monthly spend ("team:payments=500,..."); CostPricesFile overrides
	// the embedded public list rates (JSON); CostPriced=false runs volume-only.
	CostEnabled    bool
	CostZones      string
	CostServices   string
	CostBudgets    string
	CostPricesFile string
	CostPriced     bool

	// SLO engine (S45, F42): OpenSLO v1 definitions loaded from SLODir
	// (*.yaml; multi-document files allowed), evaluated per tenant over the
	// synthetic-result stream with error budgets + multi-window burn-rate
	// alerts. ON by default (local-only); a malformed dir fails startup.
	SLOEnabled bool
	SLODir     string
	// SLOBurnWindows is the burn-rate ladder (slo.ParseBurnWindows); empty is
	// the built-in fast/medium/slow ladder. A malformed value fails startup.
	SLOBurnWindows string

	// Compliance / segmentation validation (S46, F43): declared policies
	// validated against OBSERVED flow/eBPF traffic — verdicts + audit-grade
	// evidence; never enforcement. ON by default (local-only); a malformed
	// policy dir fails startup.
	ComplianceEnabled   bool
	CompliancePolicyDir string
	// ComplianceFrameworksFile is the operator's framework mappings for the
	// auditor bundle (a JSON array); empty keeps the built-in mappings. A
	// malformed file fails startup.
	ComplianceFrameworksFile string

	// Collective internet-outage view (S47a, F19). OutageEnabled gates the
	// LOCAL engine (vantage detection + correlation over the result stream —
	// no outbound calls; ON by default). OutageFeedsEnabled separately gates
	// the public feeds (IODA / Cloudflare Radar) — OFF by default because
	// enabling it makes outbound fetches (sovereignty / no-phone-home).
	// OutageFeeds names the feeds to load (empty → all built-in);
	// OutageRadarToken is the Cloudflare API token the radar feed requires
	// (secret-ref resolvable); OutageRetention bounds the event window.
	OutageEnabled      bool
	OutageFeedsEnabled bool
	OutageFeeds        []string
	OutageRefresh      time.Duration
	OutageRetention    time.Duration
	OutageRadarToken   string
	// OutageMirror, when set, makes the public outage feeds (IODA /
	// Cloudflare Radar) load from an operator-hosted or file:// mirror instead
	// of their public APIs — air-gap support with no outbound call (G7-2). Same
	// shape as PROBECTL_THREATINTEL_MIRROR: a base directory / file:// URL or
	// https base URL, with each feed mirrored at <base>/<feed-name>
	// (<base>/ioda, <base>/cloudflare_radar). Mirrored bodies stay untrusted,
	// cached, and graceful-degrading; an https mirror validates TLS.
	OutageMirror string

	// Public BGP visibility reads only this local collector archive cache.
	// Both fields are empty by default, which leaves the supervisor disabled.
	BGPVisibilityCacheDir   string
	BGPVisibilityCollectors []string
	// BGPVisibilityFetch makes the supervisor download the archives it reads.
	BGPVisibilityFetch bool
	// The public list of signed route origins, downloaded whole (off by default).
	RPKIListEnabled bool
	RPKIListURL     string
	RPKIListRefresh time.Duration
	// PublicDataConsole lets the administrator of a single-tenant install turn shared
	// public data sources on in the console. PublicDataFixed holds the sources that a
	// setting decides. PublicDataDir keeps what is downloaded.
	PublicDataConsole           bool
	PublicDataFixed             map[publicdata.Source]bool
	PublicDataDir               string
	BMPSessionSignalsEnabled    bool
	BMPSessionFlapThreshold     int
	BMPSessionFlapWindowMinutes int

	// RUM convergence (S47b, F20). OFF by default: enabling opens the beacon
	// ingest (an unauthenticated-session inbound surface). RUMApps maps public
	// app keys to "tenant/app" routing bindings, with optional
	// ";origins=https://site.example|https://www.site.example" allow-lists and
	// an optional ";hosts=site.example|www.site.example" beacon-host allow-list
	// (a beacon reporting any other host is refused 403 — WEB-11).
	// Origins are required under multi-tenant/regulated deployment profiles.
	// The key in a page is an identifier, not a secret; RUMRatePerMin bounds
	// each key's beacon rate. Privacy (consent, URL redaction, no IP storage)
	// is enforced server-side in internal/rum regardless of configuration.
	RUMEnabled    bool
	RUMApps       map[string]string
	RUMRatePerMin int

	// Carbon/power observability (S48, F48): coefficient-based estimation of
	// network transmission energy/carbon over the local flow stream — served
	// as ESTIMATES with the methodology block. ON by default (local-only; no
	// outbound calls). CarbonGridGCO2E is the operator's grid carbon
	// intensity in gCO2e/kWh (defaults to the world average — set yours).
	// Attribution reuses PROBECTL_COST_ZONES / PROBECTL_COST_SERVICES.
	CarbonEnabled   bool
	CarbonGridGCO2E int

	// Editions (S-T0): the path to the offline-signed license file. Empty =
	// Core (default-open). A configured-but-invalid file
	// FAILS STARTUP; an expired one degrades per the grace ladder — it never
	// breaks running telemetry. Verification is local math against
	// build-time-baked public keys (never phone-home).
	LicenseFile string

	// Provider plane (S-T1, ee/; active only with an MSP-tier license).
	// ProviderBootstrapToken creates the FIRST operator (single-use: inert once
	// any operator exists). ProviderBreakGlassMaxTTLMinutes caps break-glass
	// grant lifetimes (default 240 = 4h).
	ProviderBootstrapToken          string
	ProviderBreakGlassMaxTTLMinutes int

	// Guarded remediation (S-EE5). ApprovalsEnabled is the advisory-only
	// master switch — OFF by default (proposals + dry-run work; the Approve
	// action is inert until an operator turns it on). MaxBlastRadius caps the
	// simulated impact an approvable proposal may have (provisional; human-owned).
	RemediationApprovalsEnabled bool
	RemediationMaxBlastRadius   int

	// Fairness deployment defaults (S-T7): per-tenant bounds applied to
	// every tenant absent a stored override. Zero = unlimited (fairness is
	// opt-in per bound; small/single-tenant deployments enforce nothing
	// unless configured).
	FairnessResultsPerSec     float64
	FairnessFlowEventsPerSec  float64
	FairnessIngestBytesPerSec float64
	// FairnessDeviceMetricsPerSec bounds the SNMP/gNMI plane (SCALE-005).
	FairnessDeviceMetricsPerSec float64
	// FairnessOTLPSeriesPerSec bounds the OTLP metric/trace/log planes (SCALE-003).
	FairnessOTLPSeriesPerSec float64
	// FairnessInstantTestAgentsPerSec charges each one-shot execution to the tenant.
	FairnessInstantTestAgentsPerSec float64
	FairnessBurstSeconds            float64
	FairnessQueryConcurrency        int
	FairnessQueriesPerMin           float64
	// FairnessTenantIdleTTL bounds the fairness gate's per-tenant state map
	// (SCALE-002): a tenant idle this long is evicted by the amortized sweep so
	// tenant churn can't grow the map without bound. Default 24h.
	FairnessTenantIdleTTL time.Duration

	// BackupRetentionNote (S-T5): the operator's backup-TTL statement,
	// included verbatim in every deletion attestation (the explicit
	// backup-retention story — live-store deletion is attested; snapshots
	// expire per this stated policy).
	BackupRetentionNote string
	// BackupRetentionDays (COMPLY-002): the concrete backup TTL in days.
	// When > 0, tenant-erasure attestations quantify a bounded backup-
	// coverage window (erased_at + this). 0 = note-only (unquantified).
	BackupRetentionDays int

	// DataPlanes (S-T2, ee/; siloed_isolation): named residency targets for
	// siloed/hybrid tenants — "name=clickhouseURL[;name=clickhouseURL...]".
	// Residency pins a tenant's ClickHouse data plane; see docs/isolation.md
	// for exactly what is and is not pinned in this release.
	DataPlanes string
	// DataPlaneObjectStoreDirs pins each residency plane's tenant objects to
	// its own directory ("plane=/abs/dir[;...]"); DataPlaneInRegion declares
	// which shared services run in each plane's region
	// ("plane=postgres,objects,bus,metrics[;...]"). A pinned tenant's plane
	// must account for every store or the tenant is quarantined (FX-48, F34).
	DataPlaneObjectStoreDirs string
	DataPlaneInRegion        string
	// DataPlaneBusBrokers gives each residency plane its own brokers
	// ("plane=host:port,host:port[;...]"): a pinned tenant's lanes are then
	// published and consumed there, with the default bus's mode and TLS/SASL
	// settings (FX-48, F34).
	DataPlaneBusBrokers string
	// DataPlaneTSDBURLs gives each residency plane its own Prometheus-
	// compatible TSDB ("plane=https://tsdb:8428[;...]"): a pinned tenant's
	// series are written to, queried from and erased from it (FX-48, F34).
	DataPlaneTSDBURLs string
	// DataPlaneTSDBBasicAuthFiles maps a plane to the credential file for
	// its TSDB; the default TSDB's credential never reaches another origin.
	DataPlaneTSDBBasicAuthFiles map[string]string
	// DataPlaneBasicAuthFiles (DPR-044) pins one owner-only credential file
	// to each named data plane ("name=/abs/file[;name=/abs/file...]") so a
	// siloed or residency-pinned tenant's ClickHouse is reached with THAT
	// plane's credential, never with the pooled one. Every non-loopback plane
	// must have one; a plane that shares the pooled ClickHouse origin must
	// name the same file as PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE.
	DataPlaneBasicAuthFiles map[string]string
	// DataPlaneReaderBasicAuthFiles (DPR-323) pins the READER login's
	// credential file to each named data plane, in the same grammar. With
	// tenant scoping on, a siloed or hybrid tenant's reads run as the reader
	// login on its residency plane too, so every plane that does not share the
	// pooled ClickHouse origin needs one (fail closed at startup); a plane on
	// the pooled origin uses PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE.
	DataPlaneReaderBasicAuthFiles map[string]string
	// SiloFailureMode (D-62) picks what startup does when one siloed or
	// hybrid tenant's isolation targets cannot be proven (its residency
	// plane missing from PROBECTL_DATAPLANES or unreachable, the reader
	// credential missing, the reader-scope proof or the schema catch-up
	// failing): SiloFailureStop refuses to start for every tenant;
	// SiloFailureQuarantine quarantines only the affected tenants (every
	// read and write of them refused) and starts for every other tenant.
	SiloFailureMode string
	// SiloQuarantineRecheck is how often the quarantine supervisor re-checks
	// each quarantined tenant and releases the ones whose fault is fixed.
	SiloQuarantineRecheck time.Duration
	// SiloQuarantineCheckTimeout bounds each per-tenant check (the silo
	// schema catch-up, the reader-scope proof) separately (DPR-380).
	SiloQuarantineCheckTimeout time.Duration

	// SIEM export (S32, F26): forward the audit stream + threat-plane signals to the
	// SOC's SIEM. OFF by default — enabling it makes an outbound connection to the
	// operator-supplied endpoint (sovereignty / no-phone-home). SIEMPreset adapts the
	// auth scheme (splunk/sentinel/elastic/chronicle/generic); SIEMFormat pins the
	// wire format (syslog/cef/ecs/otlp; empty → the preset's native default).
	// SIEMPollInterval is the audit-drain cadence; SIEMRedactKeys are audit data keys
	// scrubbed before export (PII/secret governance) on top of the built-in denylist.
	SIEMEnabled  bool
	SIEMPreset   string
	SIEMFormat   string
	SIEMEndpoint string
	SIEMToken    string
	SIEMCAFile   string // operator PEM trust bundle for a private-CA SIEM; never disables verification
	// SIEMAuthScheme (DPR-115) pins the Authorization scheme when the target
	// does not use the preset's default — OpenSearch takes Basic where
	// Elasticsearch takes ApiKey. Empty keeps the preset's own.
	SIEMAuthScheme   string
	SIEMPollInterval time.Duration
	SIEMBufferSize   int // security events one tenant may have waiting for the SIEM
	SIEMRedactKeys   []string
	// The provider's own audit stream, break-glass included, goes only to a
	// destination of its own (docs/guardrails.md G7-7). Empty exports none.
	SIEMProviderEndpoint string
	SIEMProviderToken    string
	SIEMProviderPreset   string
	SIEMProviderCAFile   string
	// SIEMAuditIdentity controls how actor/target identity is rendered in the
	// SIEM copy of the audit stream (AUD-06). "clear" (default) forwards the real
	// actor identity so the operator's own SOC can attribute actions; secret
	// keys are still scrubbed. "pseudonymize" keeps the PII-masking policy
	// (partial masking) for operators who want minimized identities in the SIEM
	// copy — but then the exported copy is lossy, so it does not authorize
	// pruning the local full-fidelity rows unless SIEMAuditPruneMasked is set.
	SIEMAuditIdentity    string
	SIEMAuditPruneMasked bool

	// Change intelligence (S29): inbound, per-provider-signed change webhooks. Each
	// entry maps a public webhook id (the URL selector) to a tenant + provider +
	// HMAC/token secret. The tenant is bound to the credential, never the payload,
	// so a verified delivery can only write its own tenant's changes.
	// ChangeCorrelationWindow is how far before an incident a change is considered a
	// candidate cause.
	ChangeWebhooks          map[string]ChangeWebhook
	ChangeCorrelationWindow time.Duration

	// On-call + ITSM integration (S33): outbound connectors that mirror incidents
	// into PagerDuty/Opsgenie/Slack/Teams/ServiceNow/Jira (per-tenant routing), and
	// inbound webhook credentials that let ITSM/on-call sync status back. OFF unless
	// configured (an outbound connection to the operator's tooling). The connector
	// endpoint contains ':' (a URL), so connectors are pipe-delimited; inbound
	// credentials carry no endpoint, so they mirror the change-webhook colon form.
	NotifyConnectors []NotifyConnector
	NotifyInbound    map[string]NotifyInbound
	// NotifyCAFile is an optional PEM trust bundle that anchors certificate
	// validation for every on-call/ITSM connector instead of the system roots:
	// a self-hosted Jira, ServiceNow or PSA behind an enterprise CA, or a
	// TLS-inspecting egress proxy. Validation is never disabled; an unreadable
	// or certificate-less bundle refuses startup.
	NotifyCAFile string
	// PSA billing references are resolved at the MSP-only metering attach seam.
	HaloBillingConfig     string
	AutotaskBillingConfig string

	// RMMInventoryConfig names the deployment secret for MSP site mappings.
	RMMInventoryConfig string
}

// minWebhookSecretBytes is the fail-closed floor for an inbound webhook
// HMAC/token secret (AUTHZ-19). The change- and ITSM-webhook ingress surfaces
// are unauthenticated and authenticate each delivery by this secret alone, so a
// short secret is online brute-forceable; 32 bytes matches the HMAC-SHA256 key
// width probectl signs with.
const minWebhookSecretBytes = 32

// ChangeWebhook is one configured inbound change-webhook credential (S29).
type ChangeWebhook struct {
	TenantID string
	Provider string // "generic" | "github" | "gitlab"
	Secret   string
}

// NotifyConnector is one configured outbound on-call/ITSM connector (S33). Secret
// is the provider credential (PagerDuty routing key, Opsgenie API key, ServiceNow
// "user:password", Jira "email:token"; unused for chat). Endpoint is the provider
// API/webhook URL.
type NotifyConnector struct {
	TenantID string
	Provider string // pagerduty|opsgenie|slack|teams|servicenow|jira|psa|autotask|halopsa
	Endpoint string
	Secret   string
}

// NotifyInbound is one configured inbound status-sync webhook credential (S33):
// an ITSM/on-call system posts a resolve/ack to /ingest/itsm/{provider}/{id},
// authenticated by Secret (HMAC or token) and bound to the tenant here.
type NotifyInbound struct {
	TenantID string
	Provider string
	Secret   string
}

// OTLPExportTarget is one tenant's OTLP re-export destination (RTP-06): the
// tenant's OWN collector endpoint, with its own bearer token and transport.
// Keeping the token per-target is itself tenant isolation — a shared token would
// otherwise be sent to every tenant's collector. Token never surfaces in logs or
// support bundles (it lives in a map the Config LogValue allowlist does not
// reach).
type OTLPExportTarget struct {
	Endpoint string `json:"endpoint"`
	Token    string `json:"token,omitempty"`
	Protocol string `json:"protocol,omitempty"` // "grpc" (default) | "http"
	Insecure bool   `json:"insecure,omitempty"`
	CAFile   string `json:"ca_file,omitempty"`
}

// SyslogSourceConfig is one authenticated syslog sender on the TLS syslog
// ingest listener (RTP-09). The tenant is bound to the source here, never read
// from the payload: a non-empty TenantID stamps that tenant (so one listener
// serves many tenants), otherwise the record falls back to the deployment's
// default syslog tenant. Each source authenticates by a TLS client-certificate
// subject (client-cert mode) or an HMAC-SHA256 shared secret; HMACSecret never
// surfaces in logs or support bundles (it is not on the Config LogValue
// allowlist). An optional Address pins the sender's source host.
type SyslogSourceConfig struct {
	Name             string `json:"name"`
	TenantID         string `json:"tenant_id,omitempty"`
	Address          string `json:"address,omitempty"`
	TLSClientSubject string `json:"tls_client_subject,omitempty"`
	HMACSecret       string `json:"hmac_secret,omitempty"`
	RateLimit        int    `json:"rate_limit,omitempty"`
	PatternFamily    string `json:"pattern_family,omitempty"`
	FaultDevice      string `json:"fault_device,omitempty"`
	FaultInstance    string `json:"fault_routing_instance,omitempty"`
}

// Load resolves configuration using the supplied getenv function (use
// LoadFromEnv for the process environment). All validation errors are joined
// and returned together.
func Load(getenv func(string) string) (*Config, error) {
	return loadWith(&loader{getenv: getenv})
}

// LoadOneShot loads the configuration of a command that does its work and
// exits, such as migrate or agent-ca. It signs no browser in, so it does not
// ask for the session key.
func LoadOneShot(getenv func(string) string) (*Config, error) {
	return loadWith(&loader{getenv: getenv, oneShot: true})
}

func loadWith(l *loader) (*Config, error) {
	// TENANT-004: the deployment profile decides whether DB-enforced ClickHouse
	// tenant isolation is ON by default. multi-tenant/regulated turn it on for
	// every CH plane (defense-in-depth above app code, guardrail 7.1); single
	// keeps app-layer WHERE scoping as the boundary. Resolved BEFORE the
	// per-plane scoping flags so they can default off it.
	deploymentProfile := l.enum("PROBECTL_DEPLOYMENT_PROFILE", "single", "single", "multi-tenant", "regulated")
	chScopeDefault := deploymentProfile == "multi-tenant" || deploymentProfile == "regulated"
	cfg := defaultConfig(l, deploymentProfile, chScopeDefault)
	applyDerivedConfigDefaults(l, cfg)
	validateConfig(l, cfg)

	if err := l.err(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func defaultConfig(l *loader, deploymentProfile string, chScopeDefault bool) *Config {
	cfg := &Config{DeploymentProfile: deploymentProfile}
	loadCoreRuntimeConfig(l, cfg)
	loadTelemetryStoreConfig(l, cfg, chScopeDefault)
	loadAuthIngressConfig(l, cfg)
	loadFeaturePlaneConfig(l, cfg)
	loadOpsEditionConfig(l, cfg)
	return cfg
}

func loadCoreRuntimeConfig(l *loader, cfg *Config) {
	cfg.HTTPAddr = l.str("PROBECTL_HTTP_ADDR", ":8080")
	cfg.ReadTimeout = l.dur("PROBECTL_HTTP_READ_TIMEOUT", 15*time.Second)
	cfg.WriteTimeout = l.dur("PROBECTL_HTTP_WRITE_TIMEOUT", 15*time.Second)
	cfg.IdleTimeout = l.dur("PROBECTL_HTTP_IDLE_TIMEOUT", 60*time.Second)
	cfg.ShutdownTimeout = l.dur("PROBECTL_SHUTDOWN_TIMEOUT", 15*time.Second)
	cfg.DrainGrace = l.dur("PROBECTL_DRAIN_GRACE", 5*time.Second)
	cfg.ViewGroupSweep = l.dur("PROBECTL_VIEW_GROUP_SWEEP", 15*time.Minute)
	cfg.ClusterProbeTimeout = l.dur("PROBECTL_CLUSTER_PROBE_TIMEOUT", cluster.DefaultProbeTimeout)
	cfg.ComplianceRealert = l.dur("PROBECTL_COMPLIANCE_REALERT", 24*time.Hour)
	cfg.DatabaseURL = strings.TrimSpace(l.getenv("PROBECTL_DATABASE_URL"))
	cfg.MigrateDatabaseURL = strings.TrimSpace(l.getenv("PROBECTL_MIGRATE_DATABASE_URL"))
	cfg.KeyDatabaseURL = strings.TrimSpace(l.getenv("PROBECTL_KEY_DATABASE_URL"))
	cfg.KeyDatabasePassword = l.getenv("PROBECTL_KEY_DATABASE_PASSWORD")
	cfg.AllowSuperuserDB = l.boolean("PROBECTL_DANGEROUS_ALLOW_SUPERUSER_DB", false)
	cfg.DatabaseReadURL = l.str("PROBECTL_DATABASE_READ_URL", "")
	cfg.HopGeoFile = l.str("PROBECTL_HOP_GEO_FILE", "")
	cfg.PathRDNS = l.boolean("PROBECTL_PATH_RDNS", false)
	if cfg.OwnRDNS = l.boolean("PROBECTL_OWN_RDNS", false); cfg.OwnRDNS && cfg.DeploymentProfile != "single" {
		// The server has one name server, and the same private address means another computer to each tenant (G7-1).
		l.errf("PROBECTL_OWN_RDNS is for a server that one organization uses alone; the profile %s hosts several", cfg.DeploymentProfile)
	}
	for _, raw := range l.list("PROBECTL_NMS_IMPORT_APPROVED_CIDRS") {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || !prefix.IsValid() || prefix.Addr().Zone() != "" {
			l.errf("PROBECTL_NMS_IMPORT_APPROVED_CIDRS must contain valid CIDRs")
			continue
		}
		cfg.NMSImportApprovedCIDRs = append(cfg.NMSImportApprovedCIDRs, prefix.Masked())
	}
	cfg.NMSImportRefPrefix = l.str("PROBECTL_NMS_IMPORT_REF_PREFIX", "")
	cfg.NMSImportCAFile = l.str("PROBECTL_NMS_IMPORT_CA_FILE", "")
	cfg.NMSImportTimeout = l.dur("PROBECTL_NMS_IMPORT_TIMEOUT", 10*time.Second)
	// SCALE-009: warmer pool defaults for high fan-in API + consumers.
	// One session is reserved for the cluster singleton advisory lock; at least
	// one more must remain for the singleton tasks and request path.
	cfg.DatabaseMaxConns = l.int32Range("PROBECTL_DATABASE_MAX_CONNS", 25, 2, 1000)
	cfg.DatabaseMinConns = l.int32Range("PROBECTL_DATABASE_MIN_CONNS", 2, 0, 1000)
	cfg.Region = l.str("PROBECTL_REGION", "")
	cfg.Regions = l.list("PROBECTL_REGIONS")
	cfg.Residency = l.str("PROBECTL_RESIDENCY", "")
	cfg.ReplicationMode = l.enum("PROBECTL_REPLICATION_MODE", "async", "async", "sync")
	// Sync replication promises no loss. With async nobody has promised anything
	// until the operator states a target.
	cfg.RPOSeconds = l.float("PROBECTL_RPO_SECONDS", map[string]float64{"sync": 0, "async": -1}[cfg.ReplicationMode])
	cfg.RTOSeconds = l.float("PROBECTL_RTO_SECONDS", 60)
	cfg.SingletonLeaseInterval = l.dur("PROBECTL_SINGLETON_LEASE_INTERVAL", 5*time.Second)
	cfg.DatabaseConnTimeout = l.dur("PROBECTL_DATABASE_CONNECT_TIMEOUT", 5*time.Second)
	cfg.MigrateOnBoot = l.boolean("PROBECTL_MIGRATE_ON_BOOT", false)
	cfg.LogLevel = l.enum("PROBECTL_LOG_LEVEL", "info", "debug", "info", "warn", "error")
	cfg.LogFormat = l.enum("PROBECTL_LOG_FORMAT", "json", "json", "text")
	cfg.ThemeOverrides = l.stringMapJSON("PROBECTL_THEME_OVERRIDES")
	cfg.RequireMFA = l.boolean("PROBECTL_REQUIRE_MFA", false)
	// AUTHZ-25: the /metrics scrape credential (env only, never logged).
	cfg.MetricsScrapeToken = strings.TrimSpace(l.getenv("PROBECTL_METRICS_SCRAPE_TOKEN"))
	cfg.HSTSEnabled = l.boolean("PROBECTL_HSTS_ENABLED", true)
	cfg.HSTSMaxAge = l.dur("PROBECTL_HSTS_MAX_AGE", 365*24*time.Hour)
	cfg.TLSCertFile = l.str("PROBECTL_TLS_CERT_FILE", "")
	cfg.TLSKeyFile = l.str("PROBECTL_TLS_KEY_FILE", "")
	cfg.TLSInternalCertFile = l.str("PROBECTL_TLS_INTERNAL_CERT_FILE", "")
	cfg.TLSInternalKeyFile = l.str("PROBECTL_TLS_INTERNAL_KEY_FILE", "")
	cfg.EnvelopeKey = l.str("PROBECTL_ENVELOPE_KEY", "")
	cfg.EnvelopeKeyID = l.str("PROBECTL_ENVELOPE_KEY_ID", "dev")
	cfg.EnvelopeOpenerKeys = l.str("PROBECTL_ENVELOPE_OPENER_KEYS", "")
	cfg.EnvelopeKeyFile = l.str("PROBECTL_ENVELOPE_KEY_FILE", "")
	cfg.BYOKRefPrefix = l.str("PROBECTL_BYOK_REF_PREFIX", "")
	for _, raw := range l.list("PROBECTL_HYOK_APPROVED_CIDRS") {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || !prefix.IsValid() || prefix.Addr().Zone() != "" {
			l.errf("PROBECTL_HYOK_APPROVED_CIDRS must contain valid CIDRs")
			continue
		}
		cfg.HYOKApprovedCIDRs = append(cfg.HYOKApprovedCIDRs, prefix.Masked())
	}
	cfg.HYOKCAFile = l.str("PROBECTL_HYOK_CA_FILE", "")
	cfg.HYOKTimeout = l.dur("PROBECTL_HYOK_TIMEOUT", 5*time.Second)
	if cfg.HYOKTimeout <= 0 || cfg.HYOKTimeout > 30*time.Second {
		l.errf("PROBECTL_HYOK_TIMEOUT must be positive and at most 30s")
	}
	if cfg.HYOKCAFile != "" {
		if _, err := crypto.HardenedClientTLSConfigWithCAFile(cfg.HYOKCAFile); err != nil {
			l.errf("PROBECTL_HYOK_CA_FILE must be a readable PEM certificate bundle")
		}
	}
	cfg.PublicTLS = l.boolean("PROBECTL_PUBLIC_TLS", false)
	cfg.AllowPlaintextHTTP = l.boolean("PROBECTL_ALLOW_PLAINTEXT_HTTP", false)
	cfg.BusWorkers = l.intRange("PROBECTL_BUS_WORKERS", 4, 0, 256)
	cfg.AllowKeylessDev = l.boolean("PROBECTL_ALLOW_KEYLESS_DEV", false)
	cfg.RequireAtRestEncryption = l.boolean("PROBECTL_REQUIRE_AT_REST_ENCRYPTION", true)
	cfg.AgentGRPCAddr = l.str("PROBECTL_AGENT_GRPC_ADDR", "")
	cfg.AgentPublicPort = l.intRange("PROBECTL_AGENT_PUBLIC_PORT", 0, 0, 65535)
	cfg.AgentSkewWindow = l.intRange("PROBECTL_AGENT_SKEW_WINDOW", 1, 0, 100)
	cfg.AgentMinVersion = l.str("PROBECTL_AGENT_MIN_VERSION", "")
	cfg.AgentTLSCertFile = l.str("PROBECTL_AGENT_TLS_CERT_FILE", "")
	cfg.AgentTLSKeyFile = l.str("PROBECTL_AGENT_TLS_KEY_FILE", "")
	cfg.AgentTLSCAFile = l.str("PROBECTL_AGENT_TLS_CA_FILE", "")
	loadPublicRoutingConfig(l, cfg)
	cfg.BusMode = l.enum("PROBECTL_BUS_MODE", "memory", "memory", "nats", "kafka")
	cfg.BusStreamMaxAge = l.dur("PROBECTL_BUS_STREAM_MAX_AGE", 168*time.Hour)
	cfg.BusStreamReplicas = l.intRange("PROBECTL_BUS_STREAM_REPLICAS", 1, 1, 5)
	cfg.BusConsumerIdle = l.dur("PROBECTL_BUS_CONSUMER_IDLE", 168*time.Hour)
	cfg.BusBrokers = l.list("PROBECTL_BUS_BROKERS")
	cfg.BusMemoryBuffer = l.intRange("PROBECTL_BUS_MEMORY_BUFFER", 1024, 1, 1<<20)
	cfg.BusMemoryOverflow = l.enum("PROBECTL_BUS_MEMORY_OVERFLOW", "block", "block", "drop")
	cfg.BusTLSEnabled = l.boolean("PROBECTL_BUS_TLS_ENABLED", false)
	cfg.BusTLSCAFile = l.str("PROBECTL_BUS_TLS_CA_FILE", "")
	cfg.BusTLSCertFile = l.str("PROBECTL_BUS_TLS_CERT_FILE", "")
	cfg.BusTLSKeyFile = l.str("PROBECTL_BUS_TLS_KEY_FILE", "")
	cfg.BusSASLMechanism = l.str("PROBECTL_BUS_SASL_MECHANISM", "")
	cfg.BusSASLUser = l.str("PROBECTL_BUS_SASL_USER", "")
	cfg.BusSASLPassword = l.str("PROBECTL_BUS_SASL_PASSWORD", "")
	cfg.BusCreateTopics = l.boolean("PROBECTL_BUS_CREATE_TOPICS", true)
	cfg.BusTopicPartitions = l.int32Range("PROBECTL_BUS_TOPIC_PARTITIONS", 3, 1, 1024)
	cfg.BusTopicReplication = l.int16Range("PROBECTL_BUS_TOPIC_REPLICATION", -1, -1, 32)
	cfg.BusAllowPlaintext = l.boolean("PROBECTL_BUS_ALLOW_PLAINTEXT", false)
	cfg.BusMaxBuffered = l.intRange("PROBECTL_BUS_MAX_BUFFERED", 0, 0, 10_000_000)
	cfg.BusMaxMessageBytes = l.intRange("PROBECTL_BUS_MAX_MESSAGE_BYTES", 1<<20, 0, 1<<30)
	cfg.IngestMaxSeriesPerAgent = l.intRange("PROBECTL_INGEST_MAX_SERIES_PER_AGENT", 0, 0, 10_000_000)
	cfg.IngestMaxSeriesPerTenant = l.intRange("PROBECTL_INGEST_MAX_SERIES_PER_TENANT", 0, 0, 100_000_000)
	cfg.IngestWriteWorkers = l.intRange("PROBECTL_INGEST_WRITE_WORKERS", 4, 0, 4096)
	cfg.IngestWriteQueue = l.intRange("PROBECTL_INGEST_WRITE_QUEUE", 0, 0, 10_000_000)
	cfg.TSDBMemoryRetention = l.dur("PROBECTL_TSDB_MEMORY_RETENTION", 0)
	cfg.TSDBMemoryMaxBytes = l.intRange("PROBECTL_TSDB_MEMORY_MAX_BYTES", 0, 0, 1<<31-1)
	cfg.AuditWORMDir = l.str("PROBECTL_AUDIT_WORM_DIR", "")
	cfg.AuditWORMInterval = l.dur("PROBECTL_AUDIT_WORM_INTERVAL", time.Hour)
	cfg.AuditSpoolDir = l.str("PROBECTL_AUDIT_SPOOL_DIR", "")
	if cfg.AuditSpoolDir != "" && !filepath.IsAbs(cfg.AuditSpoolDir) {
		l.errf("PROBECTL_AUDIT_SPOOL_DIR must be an absolute path")
	}
	cfg.AuditRetention = l.dur("PROBECTL_AUDIT_RETENTION", auditRetentionDefault(cfg.DeploymentProfile))
	cfg.AuditRetentionMin = l.dur("PROBECTL_AUDIT_RETENTION_MIN", auditRetentionMinDefault)
	cfg.WormSigningKey = l.str("PROBECTL_WORM_SIGNING_KEY", "")
	cfg.WormSigningKeyFile = l.str("PROBECTL_WORM_SIGNING_KEY_FILE", "")
	cfg.IRPublicKeyDir = l.str("PROBECTL_IR_PUBLIC_KEY_DIR", "")
	cfg.IRPrivateKeyDir = l.str("PROBECTL_IR_PRIVATE_KEY_DIR", "")
	cfg.IRUnlockKeyID = l.str("PROBECTL_IR_UNLOCK_KEY_ID", "")
	cfg.IRUnlockKey = l.str("PROBECTL_IR_UNLOCK_KEY", "")
	cfg.ObjectStoreMode = l.enum("PROBECTL_OBJECTSTORE_MODE", "filesystem", "filesystem", "s3")
	cfg.ObjectStoreDir = l.str("PROBECTL_OBJECTSTORE_DIR", "")
	cfg.ObjectStoreS3Endpoint = l.str("PROBECTL_OBJECTSTORE_S3_ENDPOINT", "")
	cfg.ObjectStoreS3Bucket = l.str("PROBECTL_OBJECTSTORE_S3_BUCKET", "")
	cfg.ObjectStoreS3Region = l.str("PROBECTL_OBJECTSTORE_S3_REGION", "us-east-1")
	cfg.ObjectStoreS3AccessKey = l.str("PROBECTL_OBJECTSTORE_S3_ACCESS_KEY", "")
	cfg.ObjectStoreS3SecretKey = l.str("PROBECTL_OBJECTSTORE_S3_SECRET_KEY", "")
	cfg.ObjectStoreS3SessionToken = l.str("PROBECTL_OBJECTSTORE_S3_SESSION_TOKEN", "")
	cfg.ObjectStoreS3Prefix = l.str("PROBECTL_OBJECTSTORE_S3_PREFIX", "probectl")
	cfg.TestSyncSigningKeyFile = l.str("PROBECTL_TESTSYNC_SIGNING_KEY_FILE", "")
	cfg.TestSyncSigningKey = l.str("PROBECTL_TESTSYNC_SIGNING_KEY", "")
	cfg.EvidenceSigningKey = l.str("PROBECTL_EVIDENCE_SIGNING_KEY", "")
	cfg.EvidenceSigningKeyFile = l.str("PROBECTL_EVIDENCE_SIGNING_KEY_FILE", "")
	cfg.TSDBMode = l.enum("PROBECTL_TSDB_MODE", "memory", "memory", "prometheus")
	cfg.TSDBURL = l.str("PROBECTL_TSDB_URL", "")
	cfg.TSDBBasicAuthFile = l.str("PROBECTL_TSDB_BASIC_AUTH_FILE", "")
	cfg.RemoteWriteBatchEnabled = l.boolean("PROBECTL_REMOTE_WRITE_BATCH_ENABLED", false)
	cfg.RemoteWriteBatchSeries = l.intRange("PROBECTL_REMOTE_WRITE_BATCH_SERIES", 500, 1, 100000)
	cfg.RemoteWriteBatchWait = l.dur("PROBECTL_REMOTE_WRITE_BATCH_WAIT", 50*time.Millisecond)
}

func loadTelemetryStoreConfig(l *loader, cfg *Config, chScopeDefault bool) {
	cfg.PathStoreMode = l.enum("PROBECTL_PATHSTORE_MODE", "memory", "memory", "clickhouse")
	cfg.PathStoreURL = l.str("PROBECTL_PATHSTORE_URL", "")
	cfg.ClickHouseBasicAuthFile = l.str("PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE", "")
	cfg.ClickHouseReaderBasicAuthFile = l.str("PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE", "")
	cfg.FlowStoreMode = l.enum("PROBECTL_FLOWSTORE_MODE", "memory", "memory", "clickhouse")
	cfg.FlowStoreURL = l.str("PROBECTL_FLOWSTORE_URL", "")
	loadFlowQueryConfig(l, cfg)
	loadReportOutputConfig(l, cfg)
	cfg.OTelStoreMode = l.enum("PROBECTL_OTELSTORE_MODE", "memory", "memory", "clickhouse")
	cfg.OTelStoreURL = l.str("PROBECTL_OTELSTORE_URL", "")
	cfg.OTelRetentionDays = l.intRange("PROBECTL_OTEL_RETENTION_DAYS", 30, 0, 3650)
	cfg.EBPFStoreMode = l.enum("PROBECTL_EBPFSTORE_MODE", "memory", "memory", "clickhouse")
	cfg.EBPFStoreURL = l.str("PROBECTL_EBPFSTORE_URL", "")
	cfg.EBPFRetentionDays = l.intRange("PROBECTL_EBPF_RETENTION_DAYS", 30, 0, 3650)
	cfg.EndpointStoreMode = l.enum("PROBECTL_ENDPOINTSTORE_MODE", "memory", "memory", "clickhouse")
	cfg.EndpointStoreURL = l.str("PROBECTL_ENDPOINTSTORE_URL", "")
	cfg.EndpointRetentionDays = l.intRange("PROBECTL_ENDPOINT_RETENTION_DAYS", 90, 0, 3650)
	cfg.AllowVolatile = l.str("PROBECTL_ALLOW_VOLATILE", "")
	// SCALE-016: finite flow retention by default; 0 remains explicit keep-forever.
	cfg.FlowRetentionDays = l.intRange("PROBECTL_FLOW_RETENTION_DAYS", 90, 0, 3650)
	cfg.PathRetentionDays = l.intRange("PROBECTL_PATH_RETENTION_DAYS", 90, 0, 3650)
	cfg.DerivedIdentityRetentionDays = l.intRange("PROBECTL_DERIVED_IDENTITY_RETENTION_DAYS", 90, 0, 3650)
	cfg.ReportRetentionDays = l.intRange("PROBECTL_REPORT_RETENTION_DAYS", 0, 0, 3650)
	cfg.FlowEnrichASN = l.boolean("PROBECTL_FLOW_ENRICH_ASN", false)
	cfg.FlowEnrichCacheMax = l.intRange("PROBECTL_FLOW_ENRICH_CACHE_MAX", 65536, 1, 10_000_000)
	cfg.FlowEnrichGeoDB = l.str("PROBECTL_FLOW_ENRICH_GEOIP_DB", "")
	cfg.FlowEnrichRIRDir = l.str("PROBECTL_FLOW_ENRICH_RIR_DIR", "")
	cfg.FlowEnrichASNFile = l.str("PROBECTL_FLOW_ENRICH_ASN_FILE", "")
	loadRPKIConfig(l, cfg)
	loadIRRConfig(l, cfg)
	loadServiceRangeConfig(l, cfg)
	cfg.FlowEnrichIXPrefixFile = l.str("PROBECTL_FLOW_ENRICH_IX_PREFIX_FILE", "")
	cfg.FlowEnrichIXPrefixMaxAge = l.dur("PROBECTL_FLOW_ENRICH_IX_PREFIX_MAX_AGE", 24*time.Hour)
	if cfg.FlowEnrichIXPrefixMaxAge <= 0 {
		l.errf("PROBECTL_FLOW_ENRICH_IX_PREFIX_MAX_AGE must be positive")
	}
	cfg.FlowEnrichIXMembershipFile = l.str("PROBECTL_FLOW_ENRICH_IX_MEMBERSHIP_FILE", "")
	cfg.FlowEnrichIXMembershipMaxAge = l.dur("PROBECTL_FLOW_ENRICH_IX_MEMBERSHIP_MAX_AGE", 24*time.Hour)
	if cfg.FlowEnrichIXMembershipMaxAge <= 0 {
		l.errf("PROBECTL_FLOW_ENRICH_IX_MEMBERSHIP_MAX_AGE must be positive")
	}
	cfg.FlowEnrichIXP = l.boolean("PROBECTL_FLOW_ENRICH_IXP", false)
	if cfg.FlowEnrichIXP && !cfg.FlowEnrichASN && cfg.FlowEnrichASNFile == "" {
		l.errf("PROBECTL_FLOW_ENRICH_IXP requires PROBECTL_FLOW_ENRICH_ASN=true or PROBECTL_FLOW_ENRICH_ASN_FILE (PeeringDB needs an ASN source)")
	}
	// TENANT-004: profile-defaulted DB-level ClickHouse scoping.
	cfg.FlowCHTenantScoping = l.boolean("PROBECTL_FLOWSTORE_TENANT_SCOPING", chScopeDefault)
	cfg.FlowCHReaderUser = l.str("PROBECTL_FLOWSTORE_READER_USER", "")
	cfg.OTelCHTenantScoping = l.boolean("PROBECTL_OTELSTORE_TENANT_SCOPING", chScopeDefault)
	cfg.OTelCHReaderUser = l.str("PROBECTL_OTELSTORE_READER_USER", "")
	cfg.EBPFCHTenantScoping = l.boolean("PROBECTL_EBPFSTORE_TENANT_SCOPING", chScopeDefault)
	cfg.EBPFCHReaderUser = l.str("PROBECTL_EBPFSTORE_READER_USER", "")
	cfg.PathCHTenantScoping = l.boolean("PROBECTL_PATHSTORE_TENANT_SCOPING", chScopeDefault)
	cfg.PathCHReaderUser = l.str("PROBECTL_PATHSTORE_READER_USER", "")
	cfg.EndpointCHTenantScoping = l.boolean("PROBECTL_ENDPOINTSTORE_TENANT_SCOPING", chScopeDefault)
	cfg.EndpointCHReaderUser = l.str("PROBECTL_ENDPOINTSTORE_READER_USER", "")
	cfg.IngestStrictTenantLanes = l.boolean("PROBECTL_INGEST_STRICT_TENANT_LANES", chScopeDefault)
	cfg.CMDBProvider = l.enum("PROBECTL_CMDB_PROVIDER", "", "", "servicenow", "netbox")
	cfg.CMDBURL = l.str("PROBECTL_CMDB_URL", "")
	cfg.CMDBSecret = l.str("PROBECTL_CMDB_SECRET", "")
	cfg.CMDBTable = l.str("PROBECTL_CMDB_TABLE", "cmdb_ci")
	cfg.CMDBServiceNowTenantID = l.str("PROBECTL_CMDB_SERVICENOW_TENANT_ID", "")
	cfg.CMDBCacheTTL = l.dur("PROBECTL_CMDB_CACHE_TTL", 10*time.Minute)
	cfg.CMDBLookupTimeout = l.dur("PROBECTL_CMDB_LOOKUP_TIMEOUT", 15*time.Second)
	if cfg.CMDBLookupTimeout <= 0 {
		l.errf("PROBECTL_CMDB_LOOKUP_TIMEOUT must be positive")
	}
	cfg.CMDBResponseBytes = l.intRange("PROBECTL_CMDB_MAX_RESPONSE_BYTES", 4<<20, 1, int(^uint(0)>>1))
	cfg.CMDBMemoryBytes = l.intRange("PROBECTL_CMDB_MEMORY_BYTES", 512<<20, 1, int(^uint(0)>>1))
	cfg.CMDBNetBoxTenantMap = l.netBoxTenantMap()
	cfg.CMDBCAFile = l.str("PROBECTL_CMDB_CA_FILE", "")
	cfg.AlertEvalInterval = l.dur("PROBECTL_ALERT_EVAL_INTERVAL", 30*time.Second)
	cfg.AlertDependencyPublicationTimeout = l.dur("PROBECTL_ALERT_DEPENDENCY_PUBLICATION_TIMEOUT", 5*time.Minute)
	if cfg.AlertDependencyPublicationTimeout <= 0 {
		l.errf("PROBECTL_ALERT_DEPENDENCY_PUBLICATION_TIMEOUT: must be positive")
	}
	cfg.ProvisionReapInterval = l.dur("PROBECTL_PROVISION_REAP_INTERVAL", 15*time.Minute)
	cfg.ProvisionReapAfter = l.dur("PROBECTL_PROVISION_REAP_AFTER", 24*time.Hour)
	cfg.ProvisionReapMax = l.intRange("PROBECTL_PROVISION_REAP_MAX", 25, 1, 1000)
	cfg.TopologyWhatIfMaxAgents = l.intRange("PROBECTL_TOPOLOGY_WHATIF_MAX_AGENTS", 2000, 1, 1_000_000)
	cfg.TopologyWhatIfMaxVisits = l.intRange("PROBECTL_TOPOLOGY_WHATIF_MAX_VISITS", 2_000_000, 1000, 1_000_000_000)
	cfg.TopologyWhatIfTimeout = l.dur("PROBECTL_TOPOLOGY_WHATIF_TIMEOUT", 5*time.Second)
	cfg.AlertSMTPAddr = l.str("PROBECTL_ALERT_SMTP_ADDR", "")
	cfg.AlertSMTPFrom = l.str("PROBECTL_ALERT_SMTP_FROM", "")
	cfg.AlertSMTPTLSMode = l.enum("PROBECTL_ALERT_SMTP_TLS_MODE", "starttls", "starttls", "implicit")
	cfg.AlertSMTPUsername = l.str("PROBECTL_ALERT_SMTP_USERNAME", "")
	cfg.AlertSMTPPassword = l.str("PROBECTL_ALERT_SMTP_PASSWORD", "")
	cfg.AlertSMTPCAFile = l.str("PROBECTL_ALERT_SMTP_CA_FILE", "")
	cfg.AlertWebhookCAFile = l.str("PROBECTL_ALERT_WEBHOOK_CA_FILE", "")
	if cfg.AlertSMTPAddr != "" && cfg.AlertSMTPFrom == "" {
		l.errf("PROBECTL_ALERT_SMTP_ADDR requires PROBECTL_ALERT_SMTP_FROM (the envelope sender)")
	}
	if cfg.AlertSMTPAddr == "" && (cfg.AlertSMTPFrom != "" || cfg.AlertSMTPUsername != "" || cfg.AlertSMTPPassword != "" || cfg.AlertSMTPCAFile != "") {
		l.errf("PROBECTL_ALERT_SMTP_FROM/_USERNAME/_PASSWORD/_CA_FILE are set but PROBECTL_ALERT_SMTP_ADDR is not — the email channel stays off without an address, which is probably not what you meant")
	}
	for _, bundle := range [][2]string{
		{"PROBECTL_ALERT_SMTP_CA_FILE", cfg.AlertSMTPCAFile},
		{"PROBECTL_ALERT_WEBHOOK_CA_FILE", cfg.AlertWebhookCAFile},
	} {
		if strings.TrimSpace(bundle[1]) == "" {
			continue
		}
		if _, err := crypto.HardenedClientTLSConfigWithCAFile(bundle[1]); err != nil {
			l.errf("%s must be a readable PEM bundle with at least one certificate: %v", bundle[0], err)
		}
	}
	if (cfg.AlertSMTPUsername == "") != (cfg.AlertSMTPPassword == "") {
		l.errf("PROBECTL_ALERT_SMTP_USERNAME and PROBECTL_ALERT_SMTP_PASSWORD must be set together")
	}
	cfg.IncidentWindow = l.dur("PROBECTL_INCIDENT_WINDOW", 10*time.Minute)
	cfg.IncidentQuietAfter = l.dur("PROBECTL_INCIDENT_QUIET_AFTER", 24*time.Hour)
	if cfg.IncidentQuietAfter != 0 && cfg.IncidentQuietAfter < time.Hour {
		l.errf("PROBECTL_INCIDENT_QUIET_AFTER must be at least 1h, or 0 to leave every incident open until a person resolves it")
	}
}

func loadAuthIngressConfig(l *loader, cfg *Config) {
	cfg.AuthMode = l.enum("PROBECTL_AUTH_MODE", "session", "dev", "session")
	cfg.SessionTTL = l.dur("PROBECTL_SESSION_TTL", 12*time.Hour)
	cfg.SessionIdleTimeout = l.dur("PROBECTL_SESSION_IDLE_TIMEOUT", 30*time.Minute)
	cfg.SessionHMACKey = l.hexBytes("PROBECTL_SESSION_HMAC_KEY", 32)
	cfg.AuthRateMaxFailures = l.intRange("PROBECTL_AUTH_RATE_MAX_FAILURES", 5, 1, 1000)
	cfg.AuthRateWindow = l.dur("PROBECTL_AUTH_RATE_WINDOW", time.Minute)
	cfg.AuthRateLockout = l.dur("PROBECTL_AUTH_RATE_LOCKOUT", time.Minute)
	if entries := l.list("PROBECTL_TRUSTED_PROXIES"); len(entries) > 0 {
		prefixes, err := auth.ParseTrustedProxies(entries)
		if err != nil {
			l.errf("PROBECTL_TRUSTED_PROXIES must be a comma-separated list of CIDRs or IP addresses: %v", err)
		}
		cfg.TrustedProxies = prefixes
	}
	cfg.OIDCIssuer = l.str("PROBECTL_OIDC_ISSUER", "")
	cfg.OIDCClientID = l.str("PROBECTL_OIDC_CLIENT_ID", "")
	cfg.OIDCClientSecret = l.str("PROBECTL_OIDC_CLIENT_SECRET", "")
	cfg.OIDCRedirectURL = l.str("PROBECTL_OIDC_REDIRECT_URL", "")
	cfg.OIDCCAFile = l.str("PROBECTL_OIDC_CA_FILE", "")
	cfg.OIDCConnectAddr = l.str("PROBECTL_OIDC_CONNECT_ADDR", "")
	// An incomplete deployment IdP cannot complete login. Keep the tenant
	// identity provider path available when all deployment OIDC inputs are unset.
	if cfg.OIDCIssuer != "" || cfg.OIDCClientID != "" || cfg.OIDCClientSecret != "" ||
		cfg.OIDCRedirectURL != "" || cfg.OIDCCAFile != "" {
		for _, entry := range []struct{ name, value string }{
			{"PROBECTL_OIDC_ISSUER", cfg.OIDCIssuer},
			{"PROBECTL_OIDC_CLIENT_ID", cfg.OIDCClientID},
			{"PROBECTL_OIDC_CLIENT_SECRET", cfg.OIDCClientSecret},
			{"PROBECTL_OIDC_REDIRECT_URL", cfg.OIDCRedirectURL},
		} {
			if strings.TrimSpace(entry.value) == "" {
				l.errf("%s is required when deployment OIDC is configured", entry.name)
			}
		}
	}
	// A deployment IdP is operator-owned and may use a private address, but
	// its issuer and callback still require verified HTTPS. Refuse a broken
	// login configuration at startup rather than at the first login attempt.
	for _, entry := range []struct{ name, value string }{
		{"PROBECTL_OIDC_ISSUER", cfg.OIDCIssuer},
		{"PROBECTL_OIDC_REDIRECT_URL", cfg.OIDCRedirectURL},
	} {
		if entry.value == "" {
			continue
		}
		u, err := url.Parse(strings.TrimSpace(entry.value))
		if err != nil || entry.value != strings.TrimSpace(entry.value) || u.Scheme != "https" ||
			u.Hostname() == "" || u.User != nil || u.Fragment != "" {
			l.errf("%s must be an absolute HTTPS URL without credentials or fragment", entry.name)
		}
	}
	cfg.SAMLBaseURL = strings.TrimRight(l.str("PROBECTL_SAML_BASE_URL", ""), "/")
	if cfg.SAMLBaseURL != "" && !HTTPSOrigin(cfg.SAMLBaseURL) {
		l.errf("PROBECTL_SAML_BASE_URL must be an HTTPS origin such as https://probectl.example.com (no path, query or credentials)")
	}
	cfg.SecurityContact = l.str("PROBECTL_SECURITY_CONTACT", "")
	cfg.OTLPExportEndpoint = l.str("PROBECTL_OTLP_EXPORT_ENDPOINT", "")
	cfg.OTLPExportToken = l.str("PROBECTL_OTLP_EXPORT_TOKEN", "")
	cfg.OTLPExportProtocol = l.enum("PROBECTL_OTLP_EXPORT_PROTOCOL", "grpc", "grpc", "http")
	cfg.OTLPExportInsecure = l.boolean("PROBECTL_OTLP_EXPORT_INSECURE", false)
	cfg.OTLPExportCAFile = strings.TrimSpace(l.str("PROBECTL_OTLP_EXPORT_CA_FILE", ""))
	cfg.OTLPExportTenantEndpoints = l.otlpExportTargets("PROBECTL_OTLP_EXPORT_TENANT_ENDPOINTS")
	cfg.OTLPGRPCAddr = l.str("PROBECTL_OTLP_GRPC_ADDR", "")
	cfg.OTLPHTTPAddr = l.str("PROBECTL_OTLP_HTTP_ADDR", "")
	cfg.OTLPTLSCertFile = l.str("PROBECTL_OTLP_TLS_CERT_FILE", "")
	cfg.OTLPTLSKeyFile = l.str("PROBECTL_OTLP_TLS_KEY_FILE", "")
	cfg.OTLPTokens = l.tokenMap("PROBECTL_OTLP_TOKENS")
	cfg.OTLPFreshnessHMACKey = l.hexBytes("PROBECTL_OTLP_FRESHNESS_HMAC_KEY", 32)
	cfg.OTLPFreshnessWindow = l.dur("PROBECTL_OTLP_FRESHNESS_WINDOW", 5*time.Minute)
	cfg.SyslogListenAddr = l.str("PROBECTL_SYSLOG_LISTEN_ADDR", "")
	cfg.SyslogTLSCertFile = l.str("PROBECTL_SYSLOG_TLS_CERT_FILE", "")
	cfg.SyslogTLSKeyFile = l.str("PROBECTL_SYSLOG_TLS_KEY_FILE", "")
	cfg.SyslogTLSCAFile = l.str("PROBECTL_SYSLOG_TLS_CA_FILE", "")
	cfg.SyslogDefaultTenantID = l.str("PROBECTL_SYSLOG_DEFAULT_TENANT_ID", "")
	cfg.SyslogMaxLineBytes = l.intRange("PROBECTL_SYSLOG_MAX_LINE_BYTES", 0, 0, 1<<20)
	cfg.SyslogSources = l.syslogSources("PROBECTL_SYSLOG_SOURCES")
	cfg.AIModelProvider = l.enum("PROBECTL_AI_MODEL_PROVIDER", "builtin", "builtin", "ollama", "openai", "anthropic")
	cfg.AIModelEndpoint = l.str("PROBECTL_AI_MODEL_ENDPOINT", "")
	cfg.AIModelName = l.str("PROBECTL_AI_MODEL_NAME", "")
	cfg.AIModelToken = l.str("PROBECTL_AI_MODEL_TOKEN", "")
	cfg.AIModelCAFile = l.str("PROBECTL_AI_MODEL_CA_FILE", "")
	cfg.AIModelTimeout = l.dur("PROBECTL_AI_MODEL_TIMEOUT", 60*time.Second)
	cfg.AIMaxEvidence = l.intRange("PROBECTL_AI_MAX_EVIDENCE", 50, 1, 1000)
	cfg.AIMaxConcurrent = l.intRange("PROBECTL_AI_MAX_CONCURRENT", 8, 1, 1024)
	cfg.AIPersistAnswers = l.boolean("PROBECTL_AI_PERSIST_ANSWERS", false)
	cfg.AIAnswerRetention = l.dur("PROBECTL_AI_ANSWER_RETENTION", 90*24*time.Hour)
	cfg.AIEgressAck = l.str("PROBECTL_AI_EGRESS_ACK", "")
	cfg.AIRedactIPs = l.boolean("PROBECTL_AI_REDACT_IPS", true)
	cfg.AIRedactHostnames = l.boolean("PROBECTL_AI_REDACT_HOSTNAMES", true)
	cfg.AIRedactPII = l.boolean("PROBECTL_AI_REDACT_PII", true)
	cfg.AIRedactCustom = l.str("PROBECTL_AI_REDACT_PATTERNS", "")
	cfg.MCPHTTPAddr = l.str("PROBECTL_MCP_HTTP_ADDR", "")
	cfg.MCPTLSCertFile = l.str("PROBECTL_MCP_TLS_CERT_FILE", "")
	cfg.MCPTLSKeyFile = l.str("PROBECTL_MCP_TLS_KEY_FILE", "")
	cfg.MCPRatePerMin = l.intRange("PROBECTL_MCP_RATE_PER_MIN", 120, 0, 100000)
	cfg.MCPStdioWorkers = l.intRange("PROBECTL_MCP_STDIO_WORKERS", 2, 1, min(int(^uint(0)>>1)/80, 1<<31-2))
	cfg.MCPStdioQueued = l.intRange("PROBECTL_MCP_STDIO_QUEUED", 8, 1, int(^uint(0)>>1)/24)
	cfg.MCPHTTPWorkTimeout = l.dur("PROBECTL_MCP_HTTP_WORK_TIMEOUT", 3*time.Minute)
	if cfg.MCPHTTPWorkTimeout <= 0 {
		l.errf("PROBECTL_MCP_HTTP_WORK_TIMEOUT must be positive")
	}
	cfg.MCPHTTPActiveRequests = l.intRange("PROBECTL_MCP_HTTP_ACTIVE_REQUESTS", 1024, 1, int(^uint(0)>>1))
	for _, value := range l.list("PROBECTL_MCP_ALLOWED_ORIGINS") {
		origin, err := auth.CanonicalHTTPOrigin(value)
		if err != nil {
			l.errf("PROBECTL_MCP_ALLOWED_ORIGINS: each entry must be a serialized HTTP(S) origin without credentials, paths or wildcard")
			continue
		}
		cfg.MCPAllowedOrigins = append(cfg.MCPAllowedOrigins, origin)
	}
}

func loadFeaturePlaneConfig(l *loader, cfg *Config) {
	cfg.TrustctlURL = l.str("PROBECTL_TRUSTCTL_URL", "")
	cfg.TLSExpiryWarning = l.dur("PROBECTL_TLS_EXPIRY_WARNING", 21*24*time.Hour)
	cfg.CTEnabled = l.boolean("PROBECTL_CT_ENABLED", false)
	cfg.CTEndpoint = l.str("PROBECTL_CT_ENDPOINT", "https://crt.sh")
	cfg.ThreatIntelEnabled = l.boolean("PROBECTL_THREATINTEL_ENABLED", false)
	cfg.ThreatIntelRefresh = l.dur("PROBECTL_THREATINTEL_REFRESH", 6*time.Hour)
	cfg.ThreatIntelFeeds = l.list("PROBECTL_THREATINTEL_FEEDS")
	cfg.ThreatIntelMirror = l.feedMirror("PROBECTL_THREATINTEL_MIRROR")
	cfg.NDREnabled = l.boolean("PROBECTL_NDR_ENABLED", true)
	cfg.NDRRulesDir = l.str("PROBECTL_NDR_RULES_DIR", "")
	cfg.DeviceInventoryLifecycleFile = l.str("PROBECTL_DEVICE_INVENTORY_LIFECYCLE_FILE", "")
	cfg.DeviceInventoryKEVFile = l.str("PROBECTL_DEVICE_INVENTORY_KEV_FILE", "")
	cfg.DeviceInventoryNVDFile = l.str("PROBECTL_DEVICE_INVENTORY_NVD_FILE", "")
	cfg.DeviceInventoryNVDMetadataFile = l.str("PROBECTL_DEVICE_INVENTORY_NVD_METADATA_FILE", "")
	cfg.DeviceInventoryCPEBindingsFile = l.str("PROBECTL_DEVICE_INVENTORY_CPE_BINDINGS_FILE", "")
	cfg.DNSTapPressureEnabled = l.boolean("PROBECTL_DNSTAP_PRESSURE_ENABLED", true)
	cfg.DNSTapMinimumResponses = l.uint32Range("PROBECTL_DNSTAP_MIN_RESPONSES", 100, 1, 1<<20)
	cfg.DNSTapMinimumErrors = l.uint32Range("PROBECTL_DNSTAP_MIN_ERRORS", 50, 1, 1<<20)
	cfg.DNSTapErrorShareBP = l.uint32Range("PROBECTL_DNSTAP_ERROR_SHARE_BP", 5000, 1, 10000)
	cfg.DNSTapNameDays = l.intRange("PROBECTL_DNSTAP_NAME_DAYS", 7, 0, 30)
	cfg.TopologyEngine = l.str("PROBECTL_TOPOLOGY_ENGINE", "indexed")
	cfg.CostEnabled = l.boolean("PROBECTL_COST_ENABLED", true)
	cfg.CostZones = l.str("PROBECTL_COST_ZONES", "")
	cfg.CostServices = l.str("PROBECTL_COST_SERVICES", "")
	cfg.CostBudgets = l.str("PROBECTL_COST_BUDGETS", "")
	cfg.CostPricesFile = l.str("PROBECTL_COST_PRICES_FILE", "")
	cfg.CostPriced = l.boolean("PROBECTL_COST_PRICED", true)
	cfg.SLOEnabled = l.boolean("PROBECTL_SLO_ENABLED", true)
	cfg.SLODir = l.str("PROBECTL_SLO_DIR", "")
	cfg.SLOBurnWindows = l.str("PROBECTL_SLO_BURN_WINDOWS", "")
	cfg.ComplianceEnabled = l.boolean("PROBECTL_COMPLIANCE_ENABLED", true)
	cfg.CompliancePolicyDir = l.str("PROBECTL_COMPLIANCE_POLICY_DIR", "")
	cfg.ComplianceFrameworksFile = l.str("PROBECTL_COMPLIANCE_FRAMEWORKS_FILE", "")
	cfg.OutageEnabled = l.boolean("PROBECTL_OUTAGE_ENABLED", true)
	cfg.OutageFeedsEnabled = l.boolean("PROBECTL_OUTAGE_FEEDS_ENABLED", false)
	cfg.OutageFeeds = l.list("PROBECTL_OUTAGE_FEEDS")
	cfg.OutageRefresh = l.dur("PROBECTL_OUTAGE_REFRESH", 10*time.Minute)
	cfg.OutageRetention = l.dur("PROBECTL_OUTAGE_RETENTION", 48*time.Hour)
	cfg.OutageRadarToken = l.str("PROBECTL_OUTAGE_RADAR_TOKEN", "")
	cfg.OutageMirror = l.feedMirror("PROBECTL_OUTAGE_MIRROR")
	cfg.BGPVisibilityCacheDir = l.str("PROBECTL_BGP_VISIBILITY_CACHE_DIR", "")
	cfg.BGPVisibilityCollectors = l.list("PROBECTL_BGP_VISIBILITY_COLLECTORS")
	loadPublicDataConfig(l, cfg)
	cfg.BMPSessionSignalsEnabled = l.boolean("PROBECTL_BMP_SESSION_SIGNALS_ENABLED", true)
	cfg.BMPSessionFlapThreshold = l.intRange("PROBECTL_BMP_SESSION_FLAP_THRESHOLD", 2, 2, 100)
	cfg.BMPSessionFlapWindowMinutes = l.intRange("PROBECTL_BMP_SESSION_FLAP_WINDOW_MINUTES", 5, 1, 1440)
	cfg.RUMEnabled = l.boolean("PROBECTL_RUM_ENABLED", false)
	cfg.RUMApps = l.tokenMap("PROBECTL_RUM_APPS")
	cfg.RUMRatePerMin = l.intRange("PROBECTL_RUM_RATE_PER_MIN", 300, 0, 1_000_000)
	cfg.CarbonEnabled = l.boolean("PROBECTL_CARBON_ENABLED", true)
	cfg.CarbonGridGCO2E = l.intRange("PROBECTL_CARBON_GRID_GCO2E", 436, 1, 5000)
}

func loadOpsEditionConfig(l *loader, cfg *Config) {
	cfg.LicenseFile = l.str("PROBECTL_LICENSE_FILE", "")
	cfg.ProviderBootstrapToken = l.str("PROBECTL_PROVIDER_BOOTSTRAP_TOKEN", "")
	cfg.ProviderBreakGlassMaxTTLMinutes = l.intRange("PROBECTL_PROVIDER_BREAKGLASS_MAX_TTL_MINUTES", 240, 5, 1440)
	cfg.DataPlanes = l.str("PROBECTL_DATAPLANES", "")
	cfg.DataPlaneObjectStoreDirs = l.str("PROBECTL_DATAPLANE_OBJECTSTORE_DIRS", "")
	cfg.DataPlaneInRegion = l.str("PROBECTL_DATAPLANE_IN_REGION", "")
	cfg.DataPlaneBusBrokers = l.str("PROBECTL_DATAPLANE_BUS_BROKERS", "")
	cfg.DataPlaneTSDBURLs = l.str("PROBECTL_DATAPLANE_TSDB_URLS", "")
	cfg.DataPlaneTSDBBasicAuthFiles = parseNamedValues(l.str("PROBECTL_DATAPLANE_TSDB_BASIC_AUTH_FILES", ""))
	if cfg.DataPlanes == "" && (cfg.DataPlaneObjectStoreDirs != "" || cfg.DataPlaneInRegion != "" || cfg.DataPlaneBusBrokers != "" || cfg.DataPlaneTSDBURLs != "") {
		l.errf("PROBECTL_DATAPLANE_OBJECTSTORE_DIRS, PROBECTL_DATAPLANE_IN_REGION, PROBECTL_DATAPLANE_BUS_BROKERS and PROBECTL_DATAPLANE_TSDB_URLS need PROBECTL_DATAPLANES")
	}
	if cfg.DataPlaneBusBrokers != "" && cfg.BusMode != "kafka" && cfg.BusMode != "nats" {
		l.errf("PROBECTL_DATAPLANE_BUS_BROKERS needs PROBECTL_BUS_MODE=kafka or nats")
	}
	cfg.DataPlaneBasicAuthFiles = parseNamedValues(l.str("PROBECTL_DATAPLANE_BASIC_AUTH_FILES", ""))
	cfg.DataPlaneReaderBasicAuthFiles = parseNamedValues(l.str("PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES", ""))
	cfg.SiloFailureMode = l.enum("PROBECTL_SILO_FAILURE_MODE", DefaultSiloFailureMode, SiloFailureStop, SiloFailureQuarantine)
	cfg.SiloQuarantineRecheck = l.dur("PROBECTL_SILO_QUARANTINE_RECHECK_INTERVAL", 30*time.Second)
	if cfg.SiloQuarantineRecheck < 5*time.Second || cfg.SiloQuarantineRecheck > time.Hour {
		l.errf("PROBECTL_SILO_QUARANTINE_RECHECK_INTERVAL must be between 5s and 1h")
	}
	cfg.SiloQuarantineCheckTimeout = l.dur("PROBECTL_SILO_QUARANTINE_CHECK_TIMEOUT", 5*time.Minute)
	if cfg.SiloQuarantineCheckTimeout < 10*time.Second || cfg.SiloQuarantineCheckTimeout > 6*time.Hour {
		l.errf("PROBECTL_SILO_QUARANTINE_CHECK_TIMEOUT must be between 10s and 6h")
	}
	cfg.BackupRetentionNote = l.str("PROBECTL_BACKUP_RETENTION_NOTE", "")
	cfg.BackupRetentionDays = l.intRange("PROBECTL_BACKUP_RETENTION_DAYS", 0, 0, 3650)
	cfg.RemediationApprovalsEnabled = l.boolean("PROBECTL_REMEDIATION_APPROVALS_ENABLED", false)
	cfg.RemediationMaxBlastRadius = l.intRange("PROBECTL_REMEDIATION_MAX_BLAST_RADIUS", 50, 1, 100000)
	cfg.FairnessResultsPerSec = l.float("PROBECTL_FAIRNESS_RESULTS_PER_SEC", 1000)
	cfg.FairnessFlowEventsPerSec = l.float("PROBECTL_FAIRNESS_FLOW_EVENTS_PER_SEC", 10000)
	cfg.FairnessIngestBytesPerSec = l.float("PROBECTL_FAIRNESS_INGEST_BYTES_PER_SEC", 2<<20)
	cfg.FairnessDeviceMetricsPerSec = l.float("PROBECTL_FAIRNESS_DEVICE_METRICS_PER_SEC", 2000)
	cfg.FairnessOTLPSeriesPerSec = l.float("PROBECTL_FAIRNESS_OTLP_SERIES_PER_SEC", 5000)
	cfg.FairnessInstantTestAgentsPerSec = l.float("PROBECTL_FAIRNESS_INSTANT_TEST_AGENTS_PER_SEC", 30)
	cfg.FairnessBurstSeconds = l.float("PROBECTL_FAIRNESS_BURST_SECONDS", 10)
	cfg.FairnessQueryConcurrency = l.intRange("PROBECTL_FAIRNESS_QUERY_CONCURRENCY", 4, 0, 100000)
	cfg.FairnessQueriesPerMin = l.float("PROBECTL_FAIRNESS_QUERIES_PER_MIN", 1200)
	cfg.FairnessTenantIdleTTL = l.dur("PROBECTL_FAIRNESS_TENANT_IDLE_TTL", 24*time.Hour)
	cfg.SIEMEnabled = l.boolean("PROBECTL_SIEM_ENABLED", false)
	cfg.SIEMPreset = l.enum("PROBECTL_SIEM_PRESET", "generic", "generic", "splunk", "sentinel", "elastic", "chronicle")
	cfg.SIEMFormat = l.enum("PROBECTL_SIEM_FORMAT", "", "", "syslog", "cef", "ecs", "otlp")
	cfg.SIEMEndpoint = l.str("PROBECTL_SIEM_ENDPOINT", "")
	cfg.SIEMToken = l.str("PROBECTL_SIEM_TOKEN", "")
	cfg.SIEMCAFile = l.str("PROBECTL_SIEM_CA_FILE", "")
	if strings.TrimSpace(cfg.SIEMCAFile) != "" {
		if !cfg.SIEMEnabled || cfg.SIEMEndpoint == "" {
			l.errf("PROBECTL_SIEM_CA_FILE requires PROBECTL_SIEM_ENABLED=true and PROBECTL_SIEM_ENDPOINT")
		}
		if endpoint, err := url.Parse(cfg.SIEMEndpoint); err != nil || endpoint.Scheme != "https" {
			l.errf("PROBECTL_SIEM_CA_FILE requires an https:// PROBECTL_SIEM_ENDPOINT so the trust bundle is used")
		}
		if _, err := crypto.HardenedClientTLSConfigWithCAFile(cfg.SIEMCAFile); err != nil {
			l.errf("PROBECTL_SIEM_CA_FILE must be a readable PEM bundle with at least one certificate: %v", err)
		}
	}
	cfg.SIEMAuthScheme = l.enum("PROBECTL_SIEM_AUTH_SCHEME", siem.AuthSchemeDefault,
		siem.AuthSchemeDefault, siem.AuthSchemeAPIKey, siem.AuthSchemeBearer,
		siem.AuthSchemeBasic, siem.AuthSchemeSplunk, siem.AuthSchemeNone)
	cfg.SIEMPollInterval = l.dur("PROBECTL_SIEM_POLL_INTERVAL", 30*time.Second)
	cfg.SIEMBufferSize = l.intRange("PROBECTL_SIEM_BUFFER", 100_000, 1, 1_000_000)
	cfg.SIEMProviderEndpoint = strings.TrimSpace(l.str("PROBECTL_SIEM_PROVIDER_ENDPOINT", ""))
	cfg.SIEMProviderToken = l.str("PROBECTL_SIEM_PROVIDER_TOKEN", "")
	cfg.SIEMProviderPreset = l.enum("PROBECTL_SIEM_PROVIDER_PRESET", "generic", "generic", "splunk", "sentinel", "elastic", "chronicle")
	cfg.SIEMProviderCAFile = strings.TrimSpace(l.str("PROBECTL_SIEM_PROVIDER_CA_FILE", ""))
	validateProviderSIEM(l, cfg)
	cfg.SIEMRedactKeys = l.list("PROBECTL_SIEM_REDACT_KEYS")
	// AUD-06: default "clear" — the SIEM is the OPERATOR'S own SOC, which needs
	// real actor identities to attribute actions; a lossy pseudonymized copy left
	// the SOC unable to say who did what.
	cfg.SIEMAuditIdentity = l.enum("PROBECTL_SIEM_AUDIT_IDENTITY", "clear", "clear", "pseudonymize")
	cfg.SIEMAuditPruneMasked = l.boolean("PROBECTL_SIEM_AUDIT_PRUNE_MASKED", false)
	cfg.ChangeWebhooks = l.changeWebhooks("PROBECTL_CHANGE_WEBHOOKS")
	cfg.ChangeCorrelationWindow = l.dur("PROBECTL_CHANGE_CORRELATION_WINDOW", 24*time.Hour)
	cfg.NotifyConnectors = l.notifyConnectors("PROBECTL_NOTIFY_CONNECTORS")
	cfg.NotifyInbound = l.notifyInbound("PROBECTL_NOTIFY_INBOUND")
	cfg.NotifyCAFile = l.str("PROBECTL_NOTIFY_CA_FILE", "")
	if strings.TrimSpace(cfg.NotifyCAFile) != "" {
		if len(cfg.NotifyConnectors) == 0 {
			l.errf("PROBECTL_NOTIFY_CA_FILE is set but PROBECTL_NOTIFY_CONNECTORS is not — no connector would use the bundle, which is probably not what you meant")
		}
		if _, err := crypto.HardenedClientTLSConfigWithCAFile(cfg.NotifyCAFile); err != nil {
			l.errf("PROBECTL_NOTIFY_CA_FILE must be a readable PEM bundle with at least one certificate: %v", err)
		}
	}
	cfg.HaloBillingConfig = l.str("PROBECTL_HALO_PSA_BILLING_CONFIG", "")
	cfg.AutotaskBillingConfig = l.str("PROBECTL_AUTOTASK_PSA_BILLING_CONFIG", "")
	cfg.RMMInventoryConfig = l.str("PROBECTL_RMM_INVENTORY_CONFIG", "")
}

func applyDerivedConfigDefaults(l *loader, cfg *Config) {
	if cfg.TSDBMode == "prometheus" && l.getenv("PROBECTL_REMOTE_WRITE_BATCH_ENABLED") == "" {
		cfg.RemoteWriteBatchEnabled = true
	}
}

func auditRetentionDefault(profile string) time.Duration {
	if profile == "multi-tenant" || profile == "regulated" {
		return productionAuditRetentionDefault
	}
	return 0
}

// validateBusTransport holds every networked transport to the same fail-closed
// policy (DPR-119): a server list, TLS, and credentials. "Lightweight" changes
// how much infrastructure a deployment runs, never whether its telemetry
// crosses the network in the clear.
func validateBusTransport(l *loader, cfg *Config) {
	switch cfg.BusMode {
	case "kafka":
		if len(cfg.BusBrokers) == 0 {
			l.errf("PROBECTL_BUS_MODE=kafka requires PROBECTL_BUS_BROKERS (a comma-separated host:port list)")
		}
	case "nats":
		if len(cfg.BusBrokers) == 0 {
			l.errf("PROBECTL_BUS_MODE=nats requires PROBECTL_BUS_BROKERS (one or more nats:// or tls:// server URLs)")
		}
	default:
		return
	}
	if cfg.DeploymentProfile != "single" && cfg.BusAllowPlaintext {
		l.errf("PROBECTL_BUS_ALLOW_PLAINTEXT is only supported by the local single-profile development stack; %s requires authenticated TLS", cfg.DeploymentProfile)
	}
	if err := cfg.BusSecurity().ValidateForMode(cfg.BusMode); err != nil {
		l.errf("%s", err.Error())
	}
}

func validateConfig(l *loader, cfg *Config) {
	validateNMSImportConfig(l, cfg)
	if err := secrets.ValidateTenantReferencePrefix(cfg.BYOKRefPrefix); err != nil {
		l.errf("PROBECTL_BYOK_REF_PREFIX must be a tenant-namespaced secret reference ending in / with one {tenant} path segment")
	}
	if err := branding.ValidateOverrides(cfg.ThemeOverrides); err != nil {
		l.errf("PROBECTL_THEME_OVERRIDES: %v", err)
	}
	if cfg.SingletonLeaseInterval < 250*time.Millisecond {
		l.errf("PROBECTL_SINGLETON_LEASE_INTERVAL must be at least 250ms")
	}
	validateProviderBootstrapToken(l, cfg)
	validateOTLPTokenStrength(l, cfg)
	if (cfg.TLSCertFile == "") != (cfg.TLSKeyFile == "") {
		l.errf("PROBECTL_TLS_CERT_FILE and PROBECTL_TLS_KEY_FILE must be set together")
	}
	if (cfg.TLSInternalCertFile == "") != (cfg.TLSInternalKeyFile == "") || (cfg.TLSInternalCertFile != "" && cfg.TLSCertFile == "") {
		l.errf("PROBECTL_TLS_INTERNAL_CERT_FILE and PROBECTL_TLS_INTERNAL_KEY_FILE must be set together, beside PROBECTL_TLS_CERT_FILE")
	}
	if !l.oneShot && productionSessionCookiesEnabled(cfg) && len(cfg.SessionHMACKey) != crypto.KeySize {
		l.errf("PROBECTL_SESSION_HMAC_KEY is required and must be exactly %d bytes (%d hex chars) for production session-cookie deployments (%s)", crypto.KeySize, crypto.KeySize*2, sessionHMACRequirementReason(cfg))
	}
	for _, part := range strings.Split(cfg.AIRedactCustom, ";;") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		if _, err := regexp.Compile(part); err != nil {
			l.errf("PROBECTL_AI_REDACT_PATTERNS: bad pattern %q: %v", part, err)
		}
	}
	if cfg.AgentGRPCAddr != "" && !cfg.AgentTransportEnabled() {
		l.errf("PROBECTL_AGENT_GRPC_ADDR requires mTLS: also set PROBECTL_AGENT_TLS_CERT_FILE, PROBECTL_AGENT_TLS_KEY_FILE, and PROBECTL_AGENT_TLS_CA_FILE")
	}
	validateBusTransport(l, cfg)
	if cfg.TSDBMode == "prometheus" && cfg.TSDBURL == "" {
		l.errf("PROBECTL_TSDB_MODE=prometheus requires PROBECTL_TSDB_URL")
	}
	if cfg.TSDBBasicAuthFile != "" && cfg.TSDBMode != "prometheus" {
		l.errf("PROBECTL_TSDB_BASIC_AUTH_FILE requires PROBECTL_TSDB_MODE=prometheus")
	}
	if cfg.PathStoreMode == "clickhouse" && cfg.PathStoreURL == "" {
		l.errf("PROBECTL_PATHSTORE_MODE=clickhouse requires PROBECTL_PATHSTORE_URL")
	}
	if cfg.FlowStoreMode == "clickhouse" && cfg.FlowStoreURL == "" {
		l.errf("PROBECTL_FLOWSTORE_MODE=clickhouse requires PROBECTL_FLOWSTORE_URL")
	}
	if cfg.OTelStoreMode == "clickhouse" && cfg.OTelStoreURL == "" {
		l.errf("PROBECTL_OTELSTORE_MODE=clickhouse requires PROBECTL_OTELSTORE_URL")
	}
	if cfg.EBPFStoreMode == "clickhouse" && cfg.EBPFStoreURL == "" {
		l.errf("PROBECTL_EBPFSTORE_MODE=clickhouse requires PROBECTL_EBPFSTORE_URL")
	}
	if cfg.EndpointStoreMode == "clickhouse" && cfg.EndpointStoreURL == "" {
		l.errf("PROBECTL_ENDPOINTSTORE_MODE=clickhouse requires PROBECTL_ENDPOINTSTORE_URL")
	}
	if cfg.ClickHouseBasicAuthFile != "" && cfg.PathStoreMode != "clickhouse" && cfg.FlowStoreMode != "clickhouse" &&
		cfg.OTelStoreMode != "clickhouse" && cfg.EBPFStoreMode != "clickhouse" && cfg.EndpointStoreMode != "clickhouse" {
		l.errf("PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE requires at least one ClickHouse-backed store mode")
	}
	validateDataPlaneCredentials(l, cfg)
	validateDataPlaneTSDBs(l, cfg)
	validateDataPlaneReaderCredentials(l, cfg)
	if cfg.ObjectStoreMode == "s3" {
		if cfg.ObjectStoreDir != "" {
			l.errf("PROBECTL_OBJECTSTORE_MODE=s3 cannot be combined with PROBECTL_OBJECTSTORE_DIR")
		}
		if cfg.ObjectStoreS3Endpoint == "" || cfg.ObjectStoreS3Bucket == "" || cfg.ObjectStoreS3AccessKey == "" || cfg.ObjectStoreS3SecretKey == "" {
			l.errf("PROBECTL_OBJECTSTORE_MODE=s3 requires endpoint, bucket, access key, and secret key")
		}
	}
	validateDatastoreTLS(l, cfg)
	validateClickHouseTenantReaders(l, cfg)
	validateClickHouseReaderCredential(l, cfg)
	if cfg.DeploymentProfile != "single" && !cfg.IngestStrictTenantLanes {
		l.errf("PROBECTL_DEPLOYMENT_PROFILE=%s requires PROBECTL_INGEST_STRICT_TENANT_LANES=true; production-like profiles must refuse shared pooled collector lanes (guardrail 7.1)", cfg.DeploymentProfile)
	}
	if volatile := volatileProductionModes(cfg); len(volatile) > 0 {
		l.errf("PROBECTL_DEPLOYMENT_PROFILE=%s requires durable bus/store modes; volatile lightweight modes are not allowed: %s", cfg.DeploymentProfile, strings.Join(volatile, ", "))
	}
	validateAuditRetentionProfile(l, cfg)
	validateIRInvestigationConfig(l, cfg)
	validateExternalEndpoints(l, cfg)
	if cfg.DatabaseMinConns > cfg.DatabaseMaxConns {
		l.errf("PROBECTL_DATABASE_MIN_CONNS (%d) must be <= PROBECTL_DATABASE_MAX_CONNS (%d)",
			cfg.DatabaseMinConns, cfg.DatabaseMaxConns)
	}
	if strings.TrimSpace(cfg.DatabaseURL) == "" {
		l.errf("PROBECTL_DATABASE_URL is required (postgres:// or postgresql:// URL); no default credential ships")
	} else if _, err := parseDatabaseURL(cfg.DatabaseURL); err != nil {
		// DPR-007: the parse error itself is withheld because url.Error echoes
		// the whole connection string, credentials included. Name the cause an
		// operator actually hits instead: a password with URL-reserved bytes
		// spliced in raw (the compose stack interpolates POSTGRES_PASSWORD).
		l.errf("PROBECTL_DATABASE_URL is not a usable postgres:// or postgresql:// URL (parse error withheld: it would echo credentials); the usual cause is a user or password containing '/', '+', '=', '@', ':', '?', '#', '%%' or a space that is not percent-encoded — generate URL-safe values (openssl rand -hex 24) or percent-encode them")
	}
	if strings.TrimSpace(cfg.DatabaseReadURL) != "" {
		if _, err := parseDatabaseURL(cfg.DatabaseReadURL); err != nil {
			l.errf("PROBECTL_DATABASE_READ_URL must be a postgres:// or postgresql:// URL")
		}
	}
}

// validateProviderSIEM holds the provider's audit export to a destination of its
// own over a trusted channel.
func validateProviderSIEM(l *loader, cfg *Config) {
	if cfg.SIEMProviderEndpoint == "" {
		if cfg.SIEMProviderToken != "" || cfg.SIEMProviderCAFile != "" {
			l.errf("PROBECTL_SIEM_PROVIDER_TOKEN and PROBECTL_SIEM_PROVIDER_CA_FILE need PROBECTL_SIEM_PROVIDER_ENDPOINT")
		}
		return
	}
	if err := validateHTTPSOrLoopbackHTTP(cfg.SIEMProviderEndpoint, "PROBECTL_SIEM_PROVIDER_ENDPOINT"); err != nil {
		l.errf("%v", err)
	}
	if strings.EqualFold(strings.TrimRight(cfg.SIEMProviderEndpoint, "/"), strings.TrimRight(strings.TrimSpace(cfg.SIEMEndpoint), "/")) {
		l.errf("PROBECTL_SIEM_PROVIDER_ENDPOINT must not be PROBECTL_SIEM_ENDPOINT: the provider's audit stream never goes where tenant events go")
	}
	if cfg.SIEMProviderCAFile != "" {
		if _, err := crypto.HardenedClientTLSConfigWithCAFile(cfg.SIEMProviderCAFile); err != nil {
			l.errf("PROBECTL_SIEM_PROVIDER_CA_FILE must be a readable PEM bundle with at least one certificate: %v", err)
		}
	}
}

func validateNMSImportConfig(l *loader, cfg *Config) {
	if cfg.NMSImportTimeout <= 0 || cfg.NMSImportTimeout > 30*time.Second {
		l.errf("PROBECTL_NMS_IMPORT_TIMEOUT must be positive and at most 30s")
	}
	active := len(cfg.NMSImportApprovedCIDRs) > 0 || cfg.NMSImportRefPrefix != "" || cfg.NMSImportCAFile != ""
	if !active {
		return
	}
	if len(cfg.NMSImportApprovedCIDRs) == 0 || cfg.NMSImportRefPrefix == "" {
		l.errf("live NMS import requires both PROBECTL_NMS_IMPORT_APPROVED_CIDRS and PROBECTL_NMS_IMPORT_REF_PREFIX")
	}
	prefix := cfg.NMSImportRefPrefix
	validScheme := false
	for _, scheme := range []string{"vault:", "cyberark:", "aws:", "azure:", "gcp:"} {
		validScheme = validScheme || strings.HasPrefix(prefix, scheme)
	}
	if prefix != "" && (!validScheme || strings.Count(prefix, "{tenant}") != 1 ||
		!strings.HasSuffix(prefix, "/") || strings.ContainsAny(prefix, " \\?%\t\r\n")) {
		l.errf("PROBECTL_NMS_IMPORT_REF_PREFIX must be a tenant-namespaced secret reference ending in / with one {tenant} token")
	}
	if cfg.NMSImportCAFile != "" {
		if _, err := crypto.HardenedClientTLSConfigWithCAFile(cfg.NMSImportCAFile); err != nil {
			l.errf("PROBECTL_NMS_IMPORT_CA_FILE must be a readable PEM certificate bundle")
		}
	}
}

// providerBootstrapTokenMinBytes is the length floor on the provider bootstrap
// token (AUTHZ-24). The bootstrap endpoint is PUBLIC and gated only by this
// static token, so it must carry real entropy — a 32-byte random secret, e.g.
// `openssl rand -hex 32`. providerBootstrapTokenMinEntropyBits is a secondary
// guard that rejects a long-but-degenerate value (e.g. a repeated character)
// that clears the length floor but carries almost no entropy.
const (
	providerBootstrapTokenMinBytes       = 32
	providerBootstrapTokenMinEntropyBits = 128
)

// validateProviderBootstrapToken refuses to start when the provider bootstrap
// token is set but too weak (AUTHZ-24, guardrail 7.12, fail closed). An empty
// token means bootstrap is simply not configured and is left alone.
func validateProviderBootstrapToken(l *loader, cfg *Config) {
	t := cfg.ProviderBootstrapToken
	if t == "" {
		return
	}
	if n := len(t); n < providerBootstrapTokenMinBytes {
		l.errf("PROBECTL_PROVIDER_BOOTSTRAP_TOKEN is too weak: it needs at least %d bytes and %d bits of measured entropy; generate 64 hex characters with `openssl rand -hex 32`; got %d bytes",
			providerBootstrapTokenMinBytes, providerBootstrapTokenMinEntropyBits, n)
		return
	}
	if bits := shannonEntropyBits(t); bits < providerBootstrapTokenMinEntropyBits {
		l.errf("PROBECTL_PROVIDER_BOOTSTRAP_TOKEN is too weak: it has %d bytes but only ~%.0f bits of measured entropy (requires %d); generate 64 hex characters with `openssl rand -hex 32`",
			len(t), bits, providerBootstrapTokenMinEntropyBits)
	}
}

// otlpStaticTokenMinChars is the length floor on each static OTLP ingest bearer
// token (PROBECTL_OTLP_TOKENS, AUTHZ-27). Unlike the DB-backed tokens minted at
// /v1/otlp-tokens — which are hashed at rest and hot-revocable — these static
// bootstrap tokens never expire, so a short one is brute-forceable against the
// authenticated ingest surface. otlpStaticTokenMinEntropyBits is a secondary
// guard that rejects a long-but-degenerate value (e.g. a repeated character)
// that clears the length floor but carries almost no entropy. The floor is
// lower than the public provider-bootstrap endpoint's because OTLP ingest is
// TLS-only and per-request authenticated; the bar is "a real random secret".
const (
	otlpStaticTokenMinChars       = 32
	otlpStaticTokenMinEntropyBits = 64
)

// validateOTLPTokenStrength refuses to start when any static OTLP ingest token
// is set but too weak (AUTHZ-27, guardrails 7.6/7.12, fail closed). An empty
// map means no static tokens are configured (DB-backed tokens may be the only
// source) and is left alone. The error names the length/entropy only — never
// the token value — so no secret is logged.
func validateOTLPTokenStrength(l *loader, cfg *Config) {
	for tok := range cfg.OTLPTokens {
		if n := len(tok); n < otlpStaticTokenMinChars {
			l.errf("PROBECTL_OTLP_TOKENS contains a token that is too weak: each static OTLP ingest token must be at least %d characters (a random secret, e.g. `openssl rand -hex 32`); got one of %d characters — static ingest tokens never expire, so a short one is brute-forceable (guardrail 7.12, fail closed); prefer DB-backed tokens from /v1/otlp-tokens",
				otlpStaticTokenMinChars, n)
			continue
		}
		if bits := shannonEntropyBits(tok); bits < otlpStaticTokenMinEntropyBits {
			l.errf("PROBECTL_OTLP_TOKENS contains a token that is too weak: one token is %d characters but only ~%.0f bits of entropy (a repetitive or low-variety value); use a random secret such as `openssl rand -hex 32` (guardrail 7.12, fail closed)",
				len(tok), bits)
		}
	}
}

// shannonEntropyBits estimates the total Shannon entropy of s in bits: the
// per-byte entropy of its byte-frequency distribution, times its length. A
// uniformly random secret approaches 8 bits/byte; a repeated character is 0.
func shannonEntropyBits(s string) float64 {
	if s == "" {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	var perByte float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		perByte -= p * math.Log2(p)
	}
	return perByte * n
}

func validateAuditRetentionProfile(l *loader, cfg *Config) {
	if cfg.DeploymentProfile != "multi-tenant" && cfg.DeploymentProfile != "regulated" {
		return
	}
	if cfg.AuditRetention <= 0 {
		l.errf("PROBECTL_DEPLOYMENT_PROFILE=%s requires a finite PROBECTL_AUDIT_RETENTION; use the default 8760h or set an explicit positive window", cfg.DeploymentProfile)
	}
	if cfg.AuditWORMDir == "" {
		l.errf("PROBECTL_DEPLOYMENT_PROFILE=%s requires PROBECTL_AUDIT_WORM_DIR so provider/break-glass audit rows have a signed WORM export watermark before pruning", cfg.DeploymentProfile)
	}
	if cfg.WormSigningKey == "" && cfg.WormSigningKeyFile == "" {
		l.errf("PROBECTL_DEPLOYMENT_PROFILE=%s requires PROBECTL_WORM_SIGNING_KEY_FILE or PROBECTL_WORM_SIGNING_KEY for stable audit WORM watermarks", cfg.DeploymentProfile)
	}
	if !cfg.SIEMEnabled || cfg.SIEMEndpoint == "" {
		l.errf("PROBECTL_DEPLOYMENT_PROFILE=%s requires PROBECTL_SIEM_ENABLED=true and PROBECTL_SIEM_ENDPOINT so tenant audit rows have durable export watermarks before pruning", cfg.DeploymentProfile)
	}
}

func validateIRInvestigationConfig(l *loader, cfg *Config) {
	privateConfigured := strings.TrimSpace(cfg.IRPrivateKeyDir) != ""
	unlockConfigured := strings.TrimSpace(cfg.IRUnlockKey) != "" ||
		strings.TrimSpace(cfg.IRUnlockKeyID) != ""
	if !privateConfigured {
		if unlockConfigured {
			l.errf("PROBECTL_IR_UNLOCK_KEY and PROBECTL_IR_UNLOCK_KEY_ID require PROBECTL_IR_PRIVATE_KEY_DIR")
		}
		return
	}
	if strings.TrimSpace(cfg.IRPublicKeyDir) == "" {
		l.errf("PROBECTL_IR_PRIVATE_KEY_DIR requires PROBECTL_IR_PUBLIC_KEY_DIR")
	}
	if strings.TrimSpace(cfg.IRUnlockKey) == "" ||
		strings.TrimSpace(cfg.IRUnlockKeyID) == "" {
		l.errf("PROBECTL_IR_PRIVATE_KEY_DIR requires PROBECTL_IR_UNLOCK_KEY and PROBECTL_IR_UNLOCK_KEY_ID")
		return
	}
	if _, err := crypto.NewStaticKeyProviderFromBase64(
		cfg.IRUnlockKeyID,
		cfg.IRUnlockKey,
	); err != nil {
		l.errf("PROBECTL_IR_UNLOCK_KEY must be a base64-encoded 32-byte key with a non-empty PROBECTL_IR_UNLOCK_KEY_ID")
	}
}

func validateDatastoreTLS(l *loader, c *Config) {
	if c.DeploymentProfile == "single" {
		return
	}
	validatePostgresURLTLS(l, c.DeploymentProfile, "PROBECTL_DATABASE_URL", c.DatabaseURL)
	validatePostgresURLTLS(l, c.DeploymentProfile, "PROBECTL_DATABASE_READ_URL", c.DatabaseReadURL)
	if c.TSDBMode == "prometheus" && strings.TrimSpace(c.TSDBURL) != "" {
		validatePrometheusURLTLS(l, c.DeploymentProfile, "PROBECTL_TSDB_URL", c.TSDBURL)
	}
	for _, lane := range []struct {
		modeEnv string
		mode    string
		urlEnv  string
		rawURL  string
	}{
		{modeEnv: "PROBECTL_PATHSTORE_MODE", mode: c.PathStoreMode, urlEnv: "PROBECTL_PATHSTORE_URL", rawURL: c.PathStoreURL},
		{modeEnv: "PROBECTL_FLOWSTORE_MODE", mode: c.FlowStoreMode, urlEnv: "PROBECTL_FLOWSTORE_URL", rawURL: c.FlowStoreURL},
		{modeEnv: "PROBECTL_OTELSTORE_MODE", mode: c.OTelStoreMode, urlEnv: "PROBECTL_OTELSTORE_URL", rawURL: c.OTelStoreURL},
		{modeEnv: "PROBECTL_EBPFSTORE_MODE", mode: c.EBPFStoreMode, urlEnv: "PROBECTL_EBPFSTORE_URL", rawURL: c.EBPFStoreURL},
		{modeEnv: "PROBECTL_ENDPOINTSTORE_MODE", mode: c.EndpointStoreMode, urlEnv: "PROBECTL_ENDPOINTSTORE_URL", rawURL: c.EndpointStoreURL},
	} {
		if lane.mode != "clickhouse" || strings.TrimSpace(lane.rawURL) == "" {
			continue
		}
		validateClickHouseURLTLS(l, c.DeploymentProfile, lane.urlEnv, lane.rawURL)
	}
	validateDataPlaneURLTLS(l, c)
}

// validatePostgresURLTLS fails closed unless a multi-tenant/regulated
// PostgreSQL DSN verifies the server certificate and its hostname (CRY-05,
// docs/guardrails.md G7-12). sslmode=require does not verify the peer;
// verify-ca checks its issuer but not its hostname. Under production-like
// profiles only verify-full WITH an sslrootcert trust anchor is accepted.
// require/prefer/allow/disable and an omitted mode are single-profile dev only
// (validateDatastoreTLS already returns early for the single profile, so this
// function only ever runs for multi-tenant/regulated).
func validatePostgresURLTLS(l *loader, profile, name, raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		l.errf("PROBECTL_DEPLOYMENT_PROFILE=%s requires %s to be a postgres:// or postgresql:// URL with sslmode=verify-full and sslrootcert set", profile, name)
		return
	}
	query := u.Query()
	if _, present := query["host"]; present {
		l.errf("PROBECTL_DEPLOYMENT_PROFILE=%s requires %s to use its URL authority host; query host overrides are not allowed", profile, name)
		return
	}
	// pgx/libpq let the last occurrence win, while url.Values.Get reads the
	// first. Repeated TLS settings or the ssl=true alias could therefore make
	// the connection plaintext after this validation accepted verify-full.
	if len(query["sslmode"]) != 1 || len(query["sslrootcert"]) != 1 || len(query["ssl"]) != 0 {
		l.errf("PROBECTL_DEPLOYMENT_PROFILE=%s requires %s to set sslmode=verify-full and sslrootcert exactly once without an ssl alias", profile, name)
		return
	}
	mode := strings.ToLower(strings.TrimSpace(query.Get("sslmode")))
	switch mode {
	case "verify-full":
		if strings.TrimSpace(query.Get("sslrootcert")) == "" {
			l.errf("PROBECTL_DEPLOYMENT_PROFILE=%s requires %s to pin a trust anchor: sslmode=%s needs sslrootcert set so the PostgreSQL server certificate is verified", profile, name, mode)
		}
	default:
		l.errf("PROBECTL_DEPLOYMENT_PROFILE=%s requires %s to verify the PostgreSQL server certificate and hostname: set sslmode=verify-full with sslrootcert; verify-ca omits hostname verification and weaker modes (require, prefer, allow, disable, or omitted) are single-profile dev only", profile, name)
	}
}

func validateClickHouseURLTLS(l *loader, profile, name, raw string) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Scheme != "https" || u.User != nil {
		l.errf("PROBECTL_DEPLOYMENT_PROFILE=%s requires %s to be an https:// ClickHouse endpoint with no URL credentials; plaintext http:// or URL userinfo is forbidden in this profile", profile, name)
	}
}

func validatePrometheusURLTLS(l *loader, profile, name, raw string) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Scheme != "https" || u.User != nil {
		l.errf("PROBECTL_DEPLOYMENT_PROFILE=%s requires %s to be an https:// Prometheus/VictoriaMetrics endpoint with no URL credentials; plaintext http:// or URL userinfo is forbidden in this profile", profile, name)
	}
}

func validateDataPlaneURLTLS(l *loader, c *Config) {
	if strings.TrimSpace(c.DataPlanes) == "" {
		return
	}
	for _, item := range strings.Split(c.DataPlanes, ";") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		parts := strings.SplitN(item, "=", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			l.errf("PROBECTL_DATAPLANES entries must be name=https://clickhouse-url in PROBECTL_DEPLOYMENT_PROFILE=%s", c.DeploymentProfile)
			continue
		}
		validateClickHouseURLTLS(l, c.DeploymentProfile, "PROBECTL_DATAPLANES", parts[1])
	}
}

func validateExternalEndpoints(l *loader, cfg *Config) {
	validateServiceNowTenant(l, cfg)
	if cfg.CTEnabled {
		if err := validateHTTPSOrLoopbackHTTP(cfg.CTEndpoint, "PROBECTL_CT_ENDPOINT"); err != nil {
			l.errf("%v", err)
		}
	}
	if cfg.CMDBProvider != "" {
		if cfg.CMDBURL == "" || cfg.CMDBSecret == "" {
			l.errf("PROBECTL_CMDB_PROVIDER=%s requires PROBECTL_CMDB_URL and PROBECTL_CMDB_SECRET", cfg.CMDBProvider)
		} else if err := validateCMDBEndpoint(cfg.CMDBURL); err != nil {
			l.errf("%v", err)
		}
	}
	validateCMDBCAFile(l, cfg)
	if cfg.TrustctlURL != "" {
		// WEB-14: the UI deep-links cert findings to this base for renewal; a
		// plaintext base would send operators off-site over http. Enforce https
		// (loopback http stays allowed for dev), matching CMDB/SIEM endpoints.
		if err := validateHTTPSOrLoopbackHTTP(cfg.TrustctlURL, "PROBECTL_TRUSTCTL_URL"); err != nil {
			l.errf("%v", err)
		}
	}
	if cfg.SIEMEnabled && cfg.SIEMEndpoint != "" {
		if err := validateHTTPSOrLoopbackHTTP(cfg.SIEMEndpoint, "PROBECTL_SIEM_ENDPOINT"); err != nil {
			l.errf("%v", err)
		}
	}
	if (cfg.OTLPGRPCAddr != "" || cfg.OTLPHTTPAddr != "") && !cfg.OTLPEnabled() {
		l.errf("the OTLP receiver is TLS-only and authenticated: set PROBECTL_OTLP_TLS_CERT_FILE and PROBECTL_OTLP_TLS_KEY_FILE alongside an address; PROBECTL_OTLP_TOKENS is optional legacy/bootstrap because DB-backed /v1/otlp-tokens can be the only token source")
	}
	if len(cfg.OTLPFreshnessHMACKey) > 0 && cfg.OTLPFreshnessWindow <= 0 {
		l.errf("PROBECTL_OTLP_FRESHNESS_WINDOW must be positive when PROBECTL_OTLP_FRESHNESS_HMAC_KEY is set")
	}
	validateOTLPExport(l, cfg)
	validateSyslog(l, cfg)
	if cfg.AIModelEnabled() && cfg.AIModelEndpoint == "" {
		l.errf("PROBECTL_AI_MODEL_PROVIDER=%s requires PROBECTL_AI_MODEL_ENDPOINT (a remote endpoint must be https; loopback may be http for a local model)", cfg.AIModelProvider)
	}
	if cfg.AIModelEnabled() && cfg.AIModelEndpoint != "" {
		u, err := url.Parse(strings.TrimSpace(cfg.AIModelEndpoint))
		if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
			l.errf("PROBECTL_AI_MODEL_ENDPOINT must be an http(s) URL with a host and no embedded credentials (remote endpoints must be https; loopback may be http for a local model)")
		} else if u.Scheme != "https" && !isLoopbackHostname(u.Hostname()) {
			l.errf("PROBECTL_AI_MODEL_ENDPOINT must be https:// for a remote AI model endpoint; plaintext http:// is allowed only for loopback local models")
		}
	}
	if remoteAIEndpoint(cfg) && cfg.AIEgressAck != AIEgressAckPhrase {
		l.errf("PROBECTL_AI_MODEL_ENDPOINT is a REMOTE endpoint: tenant telemetry would leave the network. "+
			"Acknowledge explicitly with PROBECTL_AI_EGRESS_ACK=%q (see docs/ai-egress.md), or use a loopback local model / the builtin", AIEgressAckPhrase)
	}
	if strings.TrimSpace(cfg.AIModelCAFile) != "" {
		if _, err := crypto.HardenedClientTLSConfigWithCAFile(cfg.AIModelCAFile); err != nil {
			l.errf("PROBECTL_AI_MODEL_CA_FILE must be a readable PEM bundle with at least one certificate: %v", err)
		}
	}
	if strings.TrimSpace(cfg.OIDCCAFile) != "" {
		if _, err := crypto.HardenedClientTLSConfigWithCAFile(cfg.OIDCCAFile); err != nil {
			l.errf("PROBECTL_OIDC_CA_FILE must be a readable PEM bundle with at least one certificate: %v", err)
		}
	}
	if cfg.OIDCConnectAddr != "" {
		if host, port, err := net.SplitHostPort(cfg.OIDCConnectAddr); err != nil || host == "" || port == "" || cfg.OIDCIssuer == "" {
			l.errf("PROBECTL_OIDC_CONNECT_ADDR must be the host:port at which this server reaches PROBECTL_OIDC_ISSUER")
		}
	}
	if cfg.MCPHTTPAddr != "" && !cfg.MCPEnabled() {
		l.errf("the MCP HTTP transport is TLS-only and authenticated: set PROBECTL_MCP_TLS_CERT_FILE and PROBECTL_MCP_TLS_KEY_FILE alongside PROBECTL_MCP_HTTP_ADDR")
	}
}

// validateOTLPExport enforces the OTLP re-export egress posture (guardrail 12 +
// RTP-06). TLS: a remote endpoint must be encrypted (the shape the ARCH-007
// validation already had, now reused for per-tenant targets too). Tenant
// isolation: a SHARED endpoint re-exports EVERY tenant's telemetry to one
// collector, so it is refused under the multi-tenant/regulated profiles — those
// deployments must configure per-tenant, tenant-scoped endpoints instead, so one
// tenant's telemetry can never reach another tenant's (or the provider's)
// collector (guardrail 7.1, fail closed).
func validateOTLPExport(l *loader, cfg *Config) {
	if cfg.OTLPExportCAFile != "" && cfg.OTLPExportEndpoint == "" {
		l.errf("PROBECTL_OTLP_EXPORT_CA_FILE requires PROBECTL_OTLP_EXPORT_ENDPOINT")
	}
	if cfg.OTLPExportCAFile != "" && cfg.OTLPExportInsecure {
		l.errf("PROBECTL_OTLP_EXPORT_CA_FILE cannot be combined with PROBECTL_OTLP_EXPORT_INSECURE")
	}
	if cfg.OTLPExportEndpoint != "" && len(cfg.OTLPExportTenantEndpoints) > 0 {
		l.errf("PROBECTL_OTLP_EXPORT_ENDPOINT (shared) and PROBECTL_OTLP_EXPORT_TENANT_ENDPOINTS (per-tenant) are mutually exclusive; set exactly one")
	}
	if cfg.OTLPExportEndpoint != "" && cfg.DeploymentProfile != "single" {
		l.errf("PROBECTL_OTLP_EXPORT_ENDPOINT is a SHARED export endpoint and is refused under PROBECTL_DEPLOYMENT_PROFILE=%s: it would re-export every tenant's telemetry to one collector, crossing tenants (guardrail 7.1). Configure per-tenant, tenant-scoped endpoints via PROBECTL_OTLP_EXPORT_TENANT_ENDPOINTS instead.", cfg.DeploymentProfile)
	}
	if cfg.OTLPExportEndpoint != "" {
		validateOTLPExportEndpoint(l, "PROBECTL_OTLP_EXPORT_ENDPOINT", "PROBECTL_OTLP_EXPORT_INSECURE", cfg.OTLPExportEndpoint, cfg.OTLPExportProtocol, cfg.OTLPExportInsecure)
	}
	for tenant, tgt := range cfg.OTLPExportTenantEndpoints {
		name := fmt.Sprintf("PROBECTL_OTLP_EXPORT_TENANT_ENDPOINTS[%s].endpoint", tenant)
		insecureName := fmt.Sprintf("PROBECTL_OTLP_EXPORT_TENANT_ENDPOINTS[%s].insecure", tenant)
		if tgt.CAFile != "" && tgt.Insecure {
			l.errf("PROBECTL_OTLP_EXPORT_TENANT_ENDPOINTS[%s].ca_file cannot be combined with insecure", tenant)
		}
		validateOTLPExportEndpoint(l, name, insecureName, tgt.Endpoint, tgt.Protocol, tgt.Insecure)
	}
}

// validateOTLPExportEndpoint fails closed unless an OTLP export endpoint is
// encrypted: for http a remote endpoint must be https://; for grpc the Insecure
// flag is refused for a remote (non-loopback) endpoint. A loopback collector may
// use plaintext/Insecure for a co-located sidecar. name/insecureName are the
// config keys quoted in the error so an operator sees exactly what to change.
func validateOTLPExportEndpoint(l *loader, name, insecureName, endpoint, protocol string, insecure bool) {
	if endpoint == "" {
		return
	}
	switch protocol {
	case "http":
		if strings.HasPrefix(endpoint, "http://") && isLoopbackOTLPEndpoint(endpoint) {
			if !insecure {
				l.errf("%s requires %s=true for an explicit plaintext loopback OTLP/HTTP collector", name, insecureName)
			}
			return
		}
		if !strings.HasPrefix(endpoint, "https://") {
			l.errf("%s must be https:// for a remote OTLP/HTTP collector — plaintext http:// would egress tenant telemetry + the bearer token in the clear (guardrail 12). Plain http is allowed only for a loopback endpoint.", name)
		}
		if insecure {
			l.errf("%s is only allowed for plaintext loopback OTLP/HTTP, not %q", insecureName, endpoint)
		}
	default:
		if insecure && !isLoopbackOTLPEndpoint(endpoint) {
			l.errf("%s is only allowed for a loopback OTLP/gRPC collector, not %q (guardrail 12)", insecureName, endpoint)
		}
	}
}

// validateSyslog enforces the authenticated TLS syslog ingest posture (RTP-09 +
// guardrails G7-4/G7-12), failing closed: a listen address demands a server
// cert+key and at least one source; every source must carry a credential (TLS
// client-cert subject or HMAC secret) and resolve to a non-empty tenant (its own
// or the default); a client-cert source demands a client-CA bundle so the
// listener can request and verify client certificates.
func validateSyslog(l *loader, cfg *Config) {
	hasListenerConfig := cfg.SyslogListenAddr != "" ||
		cfg.SyslogTLSCertFile != "" || cfg.SyslogTLSKeyFile != "" || len(cfg.SyslogSources) > 0
	if !hasListenerConfig {
		return
	}
	if cfg.SyslogListenAddr == "" {
		l.errf("PROBECTL_SYSLOG_LISTEN_ADDR is required to enable the TLS syslog receiver")
	}
	if cfg.SyslogTLSCertFile == "" || cfg.SyslogTLSKeyFile == "" {
		l.errf("the syslog receiver is TLS-only: set PROBECTL_SYSLOG_TLS_CERT_FILE and PROBECTL_SYSLOG_TLS_KEY_FILE alongside PROBECTL_SYSLOG_LISTEN_ADDR (guardrail 12)")
	}
	if len(cfg.SyslogSources) == 0 {
		l.errf("PROBECTL_SYSLOG_SOURCES must list at least one authenticated source when the syslog receiver is enabled; an unauthenticated listener is refused (guardrail 12)")
	}
	for _, src := range cfg.SyslogSources {
		if src.TLSClientSubject == "" && src.HMACSecret == "" {
			l.errf("PROBECTL_SYSLOG_SOURCES: source %q needs tls_client_subject or hmac_secret — an unauthenticated source is refused (guardrail 12)", src.Name)
		}
		if src.TenantID == "" && cfg.SyslogDefaultTenantID == "" {
			l.errf("PROBECTL_SYSLOG_SOURCES: source %q needs tenant_id (or set PROBECTL_SYSLOG_DEFAULT_TENANT_ID) so every ingested line is tenant-scoped (guardrail 7.1)", src.Name)
		}
	}
	if cfg.SyslogClientCertRequired() && cfg.SyslogTLSCAFile == "" {
		l.errf("PROBECTL_SYSLOG_TLS_CA_FILE is required when a syslog source authenticates by tls_client_subject: the listener must verify the client certificate against it (guardrail 12)")
	}
}

func validateHTTPSOrLoopbackHTTP(endpoint, name string) error {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("%s must be an http(s) URL with a host", name)
	}
	if u.Scheme != "https" && !isLoopbackHostname(u.Hostname()) {
		return fmt.Errorf("%s must be https:// for remote endpoints; plaintext http:// is allowed only for loopback test fixtures", name)
	}
	return nil
}

// BusSecurity renders the Kafka transport policy (U-010) for bus.New.
func (c *Config) BusSecurity() bus.Security {
	return bus.Security{
		TLSEnabled:         c.BusTLSEnabled,
		CAFile:             c.BusTLSCAFile,
		CertFile:           c.BusTLSCertFile,
		KeyFile:            c.BusTLSKeyFile,
		SASLMechanism:      c.BusSASLMechanism,
		SASLUser:           c.BusSASLUser,
		SASLPassword:       c.BusSASLPassword,
		AllowPlaintext:     c.BusAllowPlaintext,
		MaxBufferedRecords: c.BusMaxBuffered,
		Stream: bus.StreamPolicy{
			MaxAge:            c.BusStreamMaxAge,
			Replicas:          c.BusStreamReplicas,
			InactiveThreshold: c.BusConsumerIdle,
		},
	}
}

// AIEgressAckPhrase is the exact operator acknowledgment required to run a
// REMOTE model endpoint (U-013): proof the off-network data flow is a
// deliberate decision, not a default.
const AIEgressAckPhrase = "yes-send-tenant-data-to-the-remote-model"

// remoteAIEndpoint reports whether the configured model endpoint leaves the
// host (non-loopback). The builtin provider and loopback Ollama/vLLM do not.
func remoteAIEndpoint(c *Config) bool {
	if !c.AIModelEnabled() || c.AIModelEndpoint == "" {
		return false
	}
	u, err := url.Parse(c.AIModelEndpoint)
	if err != nil || u.Hostname() == "" {
		return false // unparseable endpoints fail other validations
	}
	return !isLoopbackHostname(u.Hostname())
}

func isLoopbackHostname(host string) bool {
	if host == "localhost" {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.IsLoopback() {
		return true
	}
	return false
}

// VolatileAckPhrase is the exact operator acknowledgment (PROBECTL_ALLOW_VOLATILE)
// that marks a memory-backed deployment as a deliberate dev/test choice. It
// never makes storage durable — it only tells the operator-facing surfaces that
// the volatility is understood. Any production-like profile still refuses memory
// modes outright (volatileProductionModes).
const VolatileAckPhrase = "i-understand-data-is-not-durable"

// VolatileStores returns the memory-backed telemetry planes for this config,
// REGARDLESS of deployment profile — every plane whose data lives only in RAM
// and is erased on any restart/upgrade/OOM/node-drain. It is the single source
// of truth for the boot WARN, /readyz, /v1/diagnostics and preflight
// (PLAT-01/RTO-04). Empty means every plane is durable.
func (c *Config) VolatileStores() []string {
	var volatile []string
	for _, m := range []struct{ env, mode string }{
		{"PROBECTL_BUS_MODE", c.BusMode},
		{"PROBECTL_TSDB_MODE", c.TSDBMode},
		{"PROBECTL_PATHSTORE_MODE", c.PathStoreMode},
		{"PROBECTL_FLOWSTORE_MODE", c.FlowStoreMode},
		{"PROBECTL_OTELSTORE_MODE", c.OTelStoreMode},
		{"PROBECTL_EBPFSTORE_MODE", c.EBPFStoreMode},
		{"PROBECTL_ENDPOINTSTORE_MODE", c.EndpointStoreMode},
	} {
		if m.mode == "memory" {
			volatile = append(volatile, m.env+"=memory")
		}
	}
	return volatile
}

// VolatileAcknowledged reports whether the operator explicitly accepted running
// on volatile stores via PROBECTL_ALLOW_VOLATILE=VolatileAckPhrase.
func (c *Config) VolatileAcknowledged() bool {
	return strings.TrimSpace(c.AllowVolatile) == VolatileAckPhrase
}

// volatileProductionModes is the HARD gate: production-like profiles refuse
// memory modes at config load (the deployment would silently lose all telemetry
// per restart). The default "single" profile is allowed to run volatile — it is
// the dev/sovereign quickstart — but never silently: VolatileStores drives the
// loud operator-facing surfaces instead.
func volatileProductionModes(c *Config) []string {
	if c.DeploymentProfile == "single" {
		return nil
	}
	return c.VolatileStores()
}

func productionSessionCookiesEnabled(c *Config) bool {
	// AUTHZ-31: auth_mode=session mints real session tokens and stores their
	// digest in the DB. The 32-byte HMAC key (KEYS-002) is the ONLY thing that
	// keeps a read of the session table from being an offline second-preimage
	// oracle; without it internal/auth falls back to UNKEYED SHA-256. That
	// risk is identical in EVERY session-mode deployment — a single-profile
	// install with no OIDC still mints and stores session-token digests — so
	// the key is required whenever session auth is enabled, not only for
	// multi-tenant/regulated profiles or OIDC-configured single profiles. Fail
	// closed (docs/guardrails.md G7-6) rather than silently hashing unkeyed.
	return c.AuthMode == "session"
}

func sessionHMACRequirementReason(c *Config) string {
	return fmt.Sprintf("PROBECTL_AUTH_MODE=session under the %s deployment profile", c.DeploymentProfile)
}

func validateClickHouseTenantReaders(l *loader, c *Config) {
	if c.DeploymentProfile == "single" {
		return
	}
	for _, lane := range []struct {
		modeEnv, modeValue, scopingEnv, readerEnv, readerUser string
		scoping                                               bool
	}{
		{modeEnv: "PROBECTL_PATHSTORE_MODE", modeValue: c.PathStoreMode, scopingEnv: "PROBECTL_PATHSTORE_TENANT_SCOPING", readerEnv: "PROBECTL_PATHSTORE_READER_USER", readerUser: c.PathCHReaderUser, scoping: c.PathCHTenantScoping},
		{modeEnv: "PROBECTL_FLOWSTORE_MODE", modeValue: c.FlowStoreMode, scopingEnv: "PROBECTL_FLOWSTORE_TENANT_SCOPING", readerEnv: "PROBECTL_FLOWSTORE_READER_USER", readerUser: c.FlowCHReaderUser, scoping: c.FlowCHTenantScoping},
		{modeEnv: "PROBECTL_OTELSTORE_MODE", modeValue: c.OTelStoreMode, scopingEnv: "PROBECTL_OTELSTORE_TENANT_SCOPING", readerEnv: "PROBECTL_OTELSTORE_READER_USER", readerUser: c.OTelCHReaderUser, scoping: c.OTelCHTenantScoping},
		{modeEnv: "PROBECTL_EBPFSTORE_MODE", modeValue: c.EBPFStoreMode, scopingEnv: "PROBECTL_EBPFSTORE_TENANT_SCOPING", readerEnv: "PROBECTL_EBPFSTORE_READER_USER", readerUser: c.EBPFCHReaderUser, scoping: c.EBPFCHTenantScoping},
		{modeEnv: "PROBECTL_ENDPOINTSTORE_MODE", modeValue: c.EndpointStoreMode, scopingEnv: "PROBECTL_ENDPOINTSTORE_TENANT_SCOPING", readerEnv: "PROBECTL_ENDPOINTSTORE_READER_USER", readerUser: c.EndpointCHReaderUser, scoping: c.EndpointCHTenantScoping},
	} {
		if lane.modeValue != "clickhouse" {
			continue
		}
		if !lane.scoping {
			l.errf("PROBECTL_DEPLOYMENT_PROFILE=%s requires %s=true when %s=clickhouse", c.DeploymentProfile, lane.scopingEnv, lane.modeEnv)
		}
		if strings.TrimSpace(lane.readerUser) == "" {
			l.errf("PROBECTL_DEPLOYMENT_PROFILE=%s requires %s when %s=clickhouse and %s=true", c.DeploymentProfile, lane.readerEnv, lane.modeEnv, lane.scopingEnv)
		}
	}
}

// validateClickHouseReaderCredential (DPR-285) fails closed at config load:
// a ClickHouse lane with tenant scoping on reads tenants' rows only as the
// reader login, so it needs that login's credential. Whether the file's
// username matches each lane's reader user is checked at boot, when the file
// is read.
func validateClickHouseReaderCredential(l *loader, c *Config) {
	file := strings.TrimSpace(c.ClickHouseReaderBasicAuthFile)
	scoped := ""
	for _, lane := range []struct {
		mode, scopingEnv string
		scoping          bool
	}{
		{c.PathStoreMode, "PROBECTL_PATHSTORE_TENANT_SCOPING", c.PathCHTenantScoping},
		{c.FlowStoreMode, "PROBECTL_FLOWSTORE_TENANT_SCOPING", c.FlowCHTenantScoping},
		{c.OTelStoreMode, "PROBECTL_OTELSTORE_TENANT_SCOPING", c.OTelCHTenantScoping},
		{c.EBPFStoreMode, "PROBECTL_EBPFSTORE_TENANT_SCOPING", c.EBPFCHTenantScoping},
		{c.EndpointStoreMode, "PROBECTL_ENDPOINTSTORE_TENANT_SCOPING", c.EndpointCHTenantScoping},
	} {
		if lane.mode == "clickhouse" && lane.scoping && scoped == "" {
			scoped = lane.scopingEnv
		}
	}
	switch {
	case scoped != "" && file == "":
		l.errf("%s=true requires PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE: tenant-scoped ClickHouse reads run only as the reader login the row policy binds, never as the control login", scoped)
	case file != "" && scoped == "":
		l.errf("PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE requires a ClickHouse-backed store with *_TENANT_SCOPING=true")
	case file != "" && strings.TrimSpace(c.ClickHouseBasicAuthFile) != "" && filepath.Clean(file) == filepath.Clean(c.ClickHouseBasicAuthFile):
		l.errf("PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE must not be PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE: the reader is a separate least-privilege login")
	}
}

// LoadFromEnv resolves configuration from the process environment.
func LoadFromEnv() (*Config, error) { return Load(os.Getenv) }

// TLSEnabled reports whether the API should serve HTTPS directly — both a
// certificate and a key are configured. When false, TLS terminates at the ingress.
func (c *Config) TLSEnabled() bool { return c.TLSCertFile != "" && c.TLSKeyFile != "" }

// CookieSecure (SEC-009) decides the Secure attribute on every cookie: true
// when this process serves TLS itself OR the deployment edge does
// (PROBECTL_PUBLIC_TLS behind a TLS-terminating ingress). Browsers only see
// the edge, so the edge — not the app listener — is the right signal.
func (c *Config) CookieSecure() bool { return c.TLSEnabled() || c.PublicTLS }

// TenantScopingComplete reports whether every high-cardinality ClickHouse plane
// AND the bus strict-lane are tenant-scoped at the storage layer — the
// chTenantScoped signal tenancy.AssertDeploymentProfilePosture consumes at boot
// (builders.go) and ee/provider consumes at tenant-creation time (TEN-04/VER-02).
// When true the single-tenant profile is no longer degraded (the DB-enforced
// boundary is on across the pooled planes), so the one-tenant posture ceiling
// does not apply. Single source of truth so the boot check and the provider
// runtime check can never drift apart (add a plane here and both see it).
func (c *Config) TenantScopingComplete() bool {
	return c.FlowCHTenantScoping && c.OTelCHTenantScoping &&
		c.EBPFCHTenantScoping && c.PathCHTenantScoping &&
		c.EndpointCHTenantScoping && c.IngestStrictTenantLanes
}

// AgentTransportEnabled reports whether the agent gRPC transport should run — an
// address and the full mTLS material (cert, key, CA) are configured.
func (c *Config) AgentTransportEnabled() bool {
	return c.AgentGRPCAddr != "" && c.AgentTLSCertFile != "" && c.AgentTLSKeyFile != "" && c.AgentTLSCAFile != ""
}

// AgentPort is the port on which agents reach this control plane: the listener's own, unless
// something in front of it maps another one there. 0 = the listener is off.
func (c *Config) AgentPort() int {
	if !c.AgentTransportEnabled() {
		return 0
	}
	if c.AgentPublicPort != 0 {
		return c.AgentPublicPort
	}
	_, port, err := net.SplitHostPort(c.AgentGRPCAddr)
	if err != nil {
		return 0
	}
	number, err := strconv.Atoi(port)
	if err != nil {
		return 0
	}
	return number
}

// OTLPEnabled reports whether the OTLP receiver should run — an address and
// TLS cert+key are configured. Authentication is still mandatory at request
// time: tokens may come from the DB-backed /v1/otlp-tokens store only, without
// any static PROBECTL_OTLP_TOKENS bootstrap secret (WIRE-003).
func (c *Config) OTLPEnabled() bool {
	return (c.OTLPGRPCAddr != "" || c.OTLPHTTPAddr != "") &&
		c.OTLPTLSCertFile != "" && c.OTLPTLSKeyFile != ""
}

// SyslogEnabled reports whether the authenticated TLS syslog receiver should run
// (RTP-09) — a listen address, server cert+key, and at least one source are all
// configured. Authentication is mandatory: the receiver rejects a sender that
// matches no source (fail closed).
func (c *Config) SyslogEnabled() bool {
	return c.SyslogListenAddr != "" &&
		c.SyslogTLSCertFile != "" && c.SyslogTLSKeyFile != "" &&
		len(c.SyslogSources) > 0
}

// SyslogClientCertRequired reports whether any configured syslog source
// authenticates by TLS client-certificate subject, which requires the listener
// to request and verify client certs against PROBECTL_SYSLOG_TLS_CA_FILE.
func (c *Config) SyslogClientCertRequired() bool {
	for _, src := range c.SyslogSources {
		if src.TLSClientSubject != "" {
			return true
		}
	}
	return false
}

// OTLPExportEnabled reports whether the config-driven OTLP export pipeline
// should run (ARCH-007) — a shared or per-tenant external collector endpoint is
// configured.
func (c *Config) OTLPExportEnabled() bool {
	return c.OTLPExportEndpoint != "" || len(c.OTLPExportTenantEndpoints) > 0
}

// AIModelEnabled reports whether the AI assistant should call an external model
// endpoint. False means the default in-process built-in synthesizer — fully
// air-gapped, no network (docs/guardrails.md G7-2).
func (c *Config) AIModelEnabled() bool {
	return c.AIModelProvider != "" && c.AIModelProvider != "builtin"
}

// MCPEnabled reports whether the MCP HTTP transport should run — an address and
// TLS cert+key are configured. The transport is TLS-only and bearer-authenticated
// (docs/guardrails.md G7-12); the stdio transport is separate (local).
func (c *Config) MCPEnabled() bool {
	return c.MCPHTTPAddr != "" && c.MCPTLSCertFile != "" && c.MCPTLSKeyFile != ""
}

// LogValue implements slog.LogValuer so the config can be logged at startup
// without leaking the database password (docs/guardrails.md G7-6).
func (c *Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("http_addr", c.HTTPAddr),
		slog.String("database_url", redactURL(c.DatabaseURL)),
		slog.Int("database_max_conns", int(c.DatabaseMaxConns)),
		slog.Bool("migrate_on_boot", c.MigrateOnBoot),
		slog.String("log_level", c.LogLevel),
		slog.String("log_format", c.LogFormat),
		slog.Bool("hsts_enabled", c.HSTSEnabled),
		slog.Bool("tls", c.TLSEnabled()),
		slog.Bool("agent_transport", c.AgentTransportEnabled()),
		slog.Bool("otlp_freshness", len(c.OTLPFreshnessHMACKey) == crypto.KeySize),
		slog.String("bus_mode", c.BusMode),
		slog.String("tsdb_mode", c.TSDBMode),
		slog.Int("flow_query_library_bytes", c.FlowQueryLibraryBytes),
		slog.Duration("alert_dependency_publication_timeout", c.AlertDependencyPublicationTimeout),
		slog.Int("agent_max_receive_bytes", c.AgentMaxReceiveBytes),
		slog.Int("public_routing_memory_bytes", c.PublicRoutingMemoryBytes),
		slog.Int("public_routing_work_units", c.PublicRoutingWorkUnits),
		slog.Int("bgp_routing_state_bytes", c.BGPRoutingStateBytes),
		slog.Int("bgp_routing_capture_state_bytes", c.BGPRoutingCaptureStateBytes),
		slog.Int("device_counter_capture_state_bytes", c.DeviceCounterCaptureStateBytes),
		slog.Int("device_counter_memory_bytes", c.DeviceCounterMemoryBytes),
		slog.Int("device_counter_work_units", c.DeviceCounterWorkUnits),
		slog.Duration("device_counter_timeout", c.DeviceCounterTimeout),
		slog.Int("device_counter_tenant_memory_bytes", c.DeviceCounterTenantMemoryBytes),
		slog.Int("device_counter_total_memory_bytes", c.DeviceCounterTotalMemoryBytes),
		slog.Duration("public_routing_max_age", c.PublicRoutingMaxAge),
		slog.Bool("flow_enrich_rpki", c.FlowEnrichRPKIFile != ""),
		slog.Duration("flow_enrich_rpki_max_age", c.FlowEnrichRPKIMaxAge),
		slog.Int("flow_enrich_rpki_memory_bytes", c.FlowEnrichRPKIMemoryBytes),
		slog.Int("flow_enrich_rpki_work_units", c.FlowEnrichRPKIWorkUnits),
		slog.Bool("flow_enrich_service", c.FlowEnrichServiceFile != ""),
		slog.Duration("flow_enrich_service_max_age", c.FlowEnrichServiceMaxAge),
		slog.Int("flow_enrich_service_memory_bytes", c.FlowEnrichServiceMemoryBytes),
	)
}

// Redacted returns a safe-to-share snapshot of the configuration for the
// support bundle (S-EE4). It is an ALLOWLIST: only known-non-secret
// operational settings are included, DSNs are password-redacted, and NO
// secret field (envelope key, OIDC/CMDB/SIEM/AI secrets, bootstrap/OTLP/MCP
// tokens, webhook secrets) is ever reflected — a new secret field added later
// cannot leak because it is simply not on the list.
func (c *Config) Redacted() map[string]any {
	return map[string]any{
		"http_addr":                  c.HTTPAddr,
		"database_url":               redactURL(c.DatabaseURL),
		"database_read_url":          redactURL(c.DatabaseReadURL),
		"database_max_conns":         c.DatabaseMaxConns,
		"database_min_conns":         c.DatabaseMinConns,
		"migrate_on_boot":            c.MigrateOnBoot,
		"log_level":                  c.LogLevel,
		"log_format":                 c.LogFormat,
		"theme_overrides_configured": len(c.ThemeOverrides) > 0,
		"auth_mode":                  c.AuthMode,
		"hsts_enabled":               c.HSTSEnabled,
		"tls_enabled":                c.TLSEnabled(),
		"agent_transport":            c.AgentTransportEnabled(),
		"bus_mode":                   c.BusMode,
		"tsdb_mode":                  c.TSDBMode,
		"otlp_enabled":               c.OTLPEnabled(),
		"otlp_freshness_enabled":     len(c.OTLPFreshnessHMACKey) == crypto.KeySize,
		"ai_model_enabled":           c.AIModelEnabled(),
		"mcp_enabled":                c.MCPEnabled(),
		"mcp_allowed_origin_count":   len(c.MCPAllowedOrigins),
		"mcp_stdio_cost": map[string]any{
			"workers": c.MCPStdioWorkers, "queued": c.MCPStdioQueued,
		},
		"mcp_http_work_cost": map[string]any{
			"timeout": c.MCPHTTPWorkTimeout.String(), "active_requests": c.MCPHTTPActiveRequests,
		},
		"flow_query_cost": map[string]any{
			"timeout": c.FlowQueryExecutionLimit.String(), "read_bytes": c.FlowQueryReadBytes,
			"read_rows": c.FlowQueryReadRows, "response_bytes": c.FlowQueryResponseBytes,
			"memory_bytes": c.FlowQueryMemoryBytes, "intermediate_groups": c.FlowQueryIntermediateGroups,
			"interface_items": c.FlowQueryInterfaceItems, "threads": c.FlowQueryThreads,
			"library_bytes": c.FlowQueryLibraryBytes,
		},
		"report_output_cost": map[string]any{
			"csv_rows": c.ReportCSVRows, "pdf_rows": c.ReportPDFRows, "bytes": c.ReportMaxBytes,
			"render_memory_bytes": c.ReportRenderMemoryBytes, "operation_timeout": c.ReportOperationTimeout.String(),
		},
		"flow_snapshot_cost": map[string]any{
			"lifetime": c.FlowSnapshotLifetime.String(), "tenant_bytes": c.FlowSnapshotTenantBytes,
			"snapshot_bytes": c.FlowSnapshotBytes, "object_bytes": c.FlowSnapshotObjectBytes,
			"export_bytes": c.FlowSnapshotExportBytes,
		},
		"flow_mcp_render_cost": map[string]any{
			"source_bytes": c.FlowMCPSourceBytes, "wire_bytes": c.FlowMCPWireBytes,
			"result_nodes": c.FlowMCPResultNodes, "csv_page_bytes": c.FlowMCPCSVPageBytes,
		},
		"flow_question_cost": map[string]any{
			"bytes": c.FlowQuestionMaxBytes, "syntactic_tokens": c.FlowQuestionMaxTokens,
			"nesting": c.FlowQuestionMaxNesting, "model_response_bytes": c.FlowQuestionModelResponseBytes,
			"model_output_tokens": c.FlowQuestionModelOutputTokens, "openai_token_parameter": c.FlowQuestionModelTokenParameter,
		},
		"oidc_issuer":           c.OIDCIssuer, // an issuer URL is not a secret
		"region":                c.Region,
		"regions":               c.Regions,
		"residency":             c.Residency,
		"replication_mode":      c.ReplicationMode,
		"flow_retention_days":   c.FlowRetentionDays,
		"flow_enrich_cache_max": c.FlowEnrichCacheMax,
		"flow_enrich_asn":       c.FlowEnrichASN,
		"flow_enrich_geoip_db":  c.FlowEnrichGeoDB != "", // a boolean, never the operator's path
		"flow_enrich_rir_dir":   c.FlowEnrichRIRDir != "",
		"flow_enrich_asn_file":  c.FlowEnrichASNFile != "", // a boolean, never the operator's path
		"flow_enrich_ixp":       c.FlowEnrichIXP,
		"flow_enrich_rpki": map[string]any{
			"configured": c.FlowEnrichRPKIFile != "", "max_age": c.FlowEnrichRPKIMaxAge.String(),
			"memory_bytes": c.FlowEnrichRPKIMemoryBytes, "work_units": c.FlowEnrichRPKIWorkUnits,
		},
		"flow_enrich_service": map[string]any{
			"configured": c.FlowEnrichServiceFile != "", "max_age": c.FlowEnrichServiceMaxAge.String(),
			"memory_bytes": c.FlowEnrichServiceMemoryBytes,
		},
		"alert_smtp_configured":       c.AlertSMTPAddr != "", // a boolean, never address or credentials
		"alert_smtp_tls_mode":         c.AlertSMTPTLSMode,
		"backup_retention_note":       c.BackupRetentionNote,
		"data_planes_configured":      c.DataPlanes != "",
		"envelope_key_configured":     c.envelopeKeySource() != "none", // RTO-06: resolved keyring (env key OR key file), never the key
		"envelope_key_source":         c.envelopeKeySource(),           // non-secret label: "env" | "file" | "none"
		"session_hmac_key_configured": len(c.SessionHMACKey) == crypto.KeySize,
		// AUTHZ-25: a boolean only — the token value is never reflected.
		"metrics_scrape_token_configured": c.MetricsScrapeToken != "",
	}
}

// deploymentInfraRedactedKeys are the Redacted() fields that describe the
// deployment's own INFRASTRUCTURE — the database and listener endpoints (and
// the DB user they carry), the DB pool sizing, the deployment IdP issuer, the
// backup/DR note, and the region topology. They are deployment-global: the same
// for every tenant and never a tenant's own data. The provider plane is one
// privilege domain over the whole deployment and legitimately sees them, but a
// customer tenant-admin must not — in an MSP deployment that would hand every
// tenant the provider's DB endpoint/user, IdP issuer and posture
// (docs/guardrails.md G7-1: tenant isolation is the outermost boundary, and the
// provider's infrastructure is not a tenant's to read). RedactedForTenant drops
// exactly these.
var deploymentInfraRedactedKeys = []string{
	"http_addr",
	"database_url",
	"database_read_url",
	"database_max_conns",
	"database_min_conns",
	"oidc_issuer",
	"backup_retention_note",
	"region",
	"regions",
	"residency",
	"replication_mode",
}

// RedactedForTenant is the tenant-plane view of Redacted(): the same
// secret-stripped allowlist with every deployment-global infrastructure field
// (deploymentInfraRedactedKeys) removed. A tenant-scoped support bundle keeps
// only operational posture that is safe for a customer tenant-admin to read
// (TLS/HSTS on, telemetry durability, which planes/adapters are enabled); it
// never discloses the provider's endpoints, DB user, IdP issuer or DR posture
// (docs/guardrails.md G7-1). The full Redacted() view remains for the provider
// plane, which spans the whole deployment.
func (c *Config) RedactedForTenant() map[string]any {
	full := c.Redacted()
	for _, k := range deploymentInfraRedactedKeys {
		delete(full, k)
	}
	return full
}

// envelopeKeySource reports the NON-SECRET origin of the deployment envelope
// (at-rest) KEK so the support bundle can show whether at-rest encryption is
// actually configured (RTO-06). It mirrors the serve-path resolution in
// cmd/probectl-control (builders) and the preflight check: an explicit
// PROBECTL_ENVELOPE_KEY (inline, or a key a deployment secret manager / KMS
// injected into that env var) always wins; otherwise the shipped-default key
// file (PROBECTL_ENVELOPE_KEY_FILE, SEC-002) supplies the KEK. It returns only
// the source label — never the key material and never the file path:
//
//	"env"  — PROBECTL_ENVELOPE_KEY is set (includes KMS/secret-manager injection)
//	"file" — only PROBECTL_ENVELOPE_KEY_FILE is set (encryption-by-default)
//	"none" — no deployment KEK is resolvable (keyless; only AllowKeylessDev boots)
func (c *Config) envelopeKeySource() string {
	switch {
	case c.EnvelopeKey != "":
		return "env"
	case c.EnvelopeKeyFile != "":
		return "file"
	default:
		return "none"
	}
}

func redactURL(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	u, err := parseDatabaseURL(raw)
	if err != nil {
		return "invalid-database-url"
	}
	if u.User != nil {
		if _, hasPW := u.User.Password(); hasPW {
			u.User = url.UserPassword(u.User.Username(), "xxxxx")
		}
	}
	query := u.Query()
	queryChanged := false
	for key, values := range query {
		if !isDatabaseCredentialQueryKey(key) {
			continue
		}
		for i := range values {
			values[i] = "xxxxx"
		}
		query[key] = values
		queryChanged = true
	}
	if queryChanged {
		u.RawQuery = query.Encode()
	}
	return u.String()
}

// DatabaseCredentialValues returns the database credentials that support
// bundles must scrub as defense in depth. It covers writer and reader DSNs,
// both URL userinfo and PostgreSQL's password/sslpassword query forms across
// serve, reader, migration and key-store connections. Callers
// must use the values only as in-memory scrub targets and must never log them.
func (c *Config) DatabaseCredentialValues() []string {
	if c == nil {
		return nil
	}
	var out []string
	for _, raw := range []string{c.DatabaseURL, c.DatabaseReadURL, c.MigrateDatabaseURL, c.KeyDatabaseURL} {
		u, err := parseDatabaseURL(raw)
		if err != nil {
			continue
		}
		if u.User != nil {
			if password, ok := u.User.Password(); ok && password != "" {
				out = append(out, password)
			}
		}
		for key, values := range u.Query() {
			if !isDatabaseCredentialQueryKey(key) {
				continue
			}
			for _, value := range values {
				if value != "" {
					out = append(out, value)
				}
			}
		}
	}
	return out
}

// SupportBundleSecretValues is the shared final scrub inventory for live and
// offline support bundles. It contains resolved in-memory credentials only;
// callers must never log or return these values. The bundle's allowlisted
// source fields remain the primary protection.
func (c *Config) SupportBundleSecretValues() []string {
	if c == nil {
		return nil
	}
	candidates := []string{
		c.EnvelopeKey, c.EnvelopeOpenerKeys, c.KeyDatabasePassword,
		c.MetricsScrapeToken, c.BusSASLPassword, c.WormSigningKey, c.IRUnlockKey,
		c.ObjectStoreS3AccessKey, c.ObjectStoreS3SecretKey, c.ObjectStoreS3SessionToken,
		c.TestSyncSigningKey, c.EvidenceSigningKey, c.AlertSMTPPassword,
		c.OIDCClientSecret, c.CMDBSecret, c.OTLPExportToken, c.AIModelToken,
		c.OutageRadarToken, c.ProviderBootstrapToken, c.SIEMToken, c.SIEMProviderToken,
	}
	candidates = append(candidates, c.DatabaseCredentialValues()...)
	for _, key := range [][]byte{c.SessionHMACKey, c.OTLPFreshnessHMACKey} {
		if len(key) > 0 {
			candidates = append(candidates, hex.EncodeToString(key))
		}
	}
	for _, item := range strings.Split(c.EnvelopeOpenerKeys, ",") {
		if _, key, ok := strings.Cut(item, "="); ok {
			candidates = append(candidates, strings.TrimSpace(key))
		}
	}
	for token := range c.OTLPTokens {
		candidates = append(candidates, token)
	}
	for _, target := range c.OTLPExportTenantEndpoints {
		candidates = append(candidates, target.Token, target.Endpoint)
	}
	for _, source := range c.SyslogSources {
		candidates = append(candidates, source.HMACSecret)
	}
	for _, webhook := range c.ChangeWebhooks {
		candidates = append(candidates, webhook.Secret)
	}
	for _, connector := range c.NotifyConnectors {
		candidates = append(candidates, connector.Secret, connector.Endpoint)
	}
	for _, inbound := range c.NotifyInbound {
		candidates = append(candidates, inbound.Secret)
	}
	out := candidates[:0]
	for _, value := range candidates {
		if value != "" {
			out = append(out, value)
		}
	}
	return out
}

// parseDatabaseURL accepts the one PostgreSQL connection-string form that the
// configuration redactor can safely decompose. pgx also understands libpq
// keyword/value strings, but accepting those here would let password and
// sslpassword fields bypass URL userinfo/query redaction.
func parseDatabaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	if (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Opaque != "" {
		return nil, errors.New("database connection string is not a PostgreSQL URL")
	}
	return u, nil
}

func isDatabaseCredentialQueryKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "password", "sslpassword":
		return true
	default:
		return false
	}
}

// loader reads keys and accumulates validation errors.
type loader struct {
	getenv  func(string) string
	errs    []error
	oneShot bool // see LoadOneShot
}

// isLoopbackOTLPEndpoint reports whether an OTLP export endpoint targets a
// loopback host. The endpoint may carry an https://, http://, or grpc://
// scheme prefix, or none at all (gRPC dial targets are often host:port).
func isLoopbackOTLPEndpoint(ep string) bool {
	host := ep
	for _, p := range []string{"https://", "http://", "grpc://"} {
		host = strings.TrimPrefix(host, p)
	}
	if i := strings.IndexAny(host, "/"); i >= 0 {
		host = host[:i]
	}
	// Strip the port if present (handle bare IPv6 in brackets too).
	if strings.HasPrefix(host, "[") {
		if i := strings.IndexByte(host, ']'); i >= 0 {
			host = host[1:i]
		}
	} else if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func (l *loader) str(key, def string) string {
	if v := l.getenv(key); v != "" {
		return v
	}
	return def
}

// Feed mirrors are operator-supplied endpoints. Reject plaintext and URL
// credentials before any refresher starts (docs/guardrails.md G7-6, G7-12).
func (l *loader) feedMirror(key string) string {
	base := strings.TrimSpace(l.str(key, ""))
	if base == "" {
		return ""
	}
	if !strings.Contains(base, "://") {
		if !filepath.IsAbs(base) {
			l.errf("%s: mirror must be an absolute directory, file:// URL, or https:// URL", key)
		}
		return base
	}
	u, err := url.Parse(base)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		l.errf("%s: mirror URL must have no credentials, query, or fragment", key)
		return base
	}
	switch u.Scheme {
	case "https":
		if u.Hostname() != "" {
			return base
		}
	case "file":
		if u.Host == "" && filepath.IsAbs(u.Path) {
			return base
		}
	}
	l.errf("%s: mirror must be an absolute directory, file:// URL, or https:// URL", key)
	return base
}

func (l *loader) dur(key string, def time.Duration) time.Duration {
	v := l.getenv(key)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		l.errf("%s: invalid duration %q: %v", key, v, err)
		return def
	}
	if d < 0 {
		l.errf("%s: must not be negative", key)
		return def
	}
	return d
}

func (l *loader) float(key string, def float64) float64 {
	v := l.getenv(key)
	if v == "" {
		return def
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		l.errf("%s: invalid number %q: %v", key, v, err)
		return def
	}
	if f < 0 {
		l.errf("%s: must not be negative", key)
		return def
	}
	return f
}

func (l *loader) intRange(key string, def, lo, hi int) int {
	v := l.getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		l.errf("%s: invalid integer %q", key, v)
		return def
	}
	if n < lo || n > hi {
		l.errf("%s: %d out of range [%d,%d]", key, n, lo, hi)
		return def
	}
	return n
}

// uint32Range preserves integer configuration syntax and validates the
// destination width before converting the value.
func (l *loader) uint32Range(key string, def, lo, hi uint32) uint32 {
	v := l.getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.ParseUint(strings.TrimPrefix(v, "+"), 10, 32)
	switch {
	case errors.Is(err, strconv.ErrRange):
		l.errf("%s: %s out of range [%d,%d]", key, v, lo, hi)
	case err != nil:
		l.errf("%s: invalid unsigned integer %q", key, v)
	case n < uint64(lo) || n > uint64(hi):
		l.errf("%s: %d out of range [%d,%d]", key, n, lo, hi)
	default:
		return uint32(n)
	}
	return def
}

// int32Range is intRange for an int32 field. The value is parsed at 32 bits, so
// it already fits the field when the [lo,hi] check runs and the conversion
// below cannot truncate.
func (l *loader) int32Range(key string, def, lo, hi int32) int32 {
	v := l.getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 32)
	if !l.sizedIntInRange(key, v, n, err, int64(lo), int64(hi)) {
		return def
	}
	return int32(n)
}

// int16Range is int32Range for an int16 field, parsed at 16 bits.
func (l *loader) int16Range(key string, def, lo, hi int16) int16 {
	v := l.getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 16)
	if !l.sizedIntInRange(key, v, n, err, int64(lo), int64(hi)) {
		return def
	}
	return int16(n)
}

// sizedIntInRange records intRange's errors for a value parsed at a fixed
// width. A value too wide for the field (strconv.ErrRange) lies outside
// [lo,hi] too, so it is reported as out of range, the same message intRange
// gives it.
func (l *loader) sizedIntInRange(key, v string, n int64, err error, lo, hi int64) bool {
	switch {
	case errors.Is(err, strconv.ErrRange):
		l.errf("%s: %s out of range [%d,%d]", key, v, lo, hi)
	case err != nil:
		l.errf("%s: invalid integer %q", key, v)
	case n < lo || n > hi:
		l.errf("%s: %d out of range [%d,%d]", key, n, lo, hi)
	default:
		return true
	}
	return false
}

// list parses a comma-separated value into a trimmed, non-empty slice.
func (l *loader) list(key string) []string {
	v := l.getenv(key)
	if v == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// tokenMap parses "token1=tenant1,token2=tenant2" into a bearer-token→tenant map.
func (l *loader) tokenMap(key string) map[string]string {
	v := l.getenv(key)
	if v == "" {
		return nil
	}
	out := map[string]string{}
	for _, pair := range strings.Split(v, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		eq := strings.IndexByte(pair, '=')
		token, tenant := "", ""
		if eq > 0 {
			token = strings.TrimSpace(pair[:eq])
			tenant = strings.TrimSpace(pair[eq+1:])
		}
		if token == "" || tenant == "" {
			l.errf("%s: %q must be token=tenant", key, pair)
			continue
		}
		out[token] = tenant
	}
	return out
}

// stringMapJSON parses a JSON object whose keys and values are strings. JSON
// keeps CSS values containing commas intact; the owning subsystem validates
// the allowed key/value grammar after parsing.
func (l *loader) stringMapJSON(key string) map[string]string {
	raw := strings.TrimSpace(l.getenv(key))
	if raw == "" {
		return nil
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		l.errf("%s: must be a JSON object with string values: %v", key, err)
		return nil
	}
	if out == nil {
		return map[string]string{}
	}
	return out
}

// otlpExportTargets parses the per-tenant OTLP re-export map (RTP-06) from a JSON
// object keyed by tenant id: {"tenant-a":{"endpoint":"https://a:4318",...}}. JSON
// keeps endpoints/tokens with reserved characters intact. The TLS/profile grammar
// of each target is validated after parsing (validateExternalEndpoints); here we
// only reject structurally broken input and empty endpoints.
func (l *loader) otlpExportTargets(key string) map[string]OTLPExportTarget {
	raw := strings.TrimSpace(l.getenv(key))
	if raw == "" {
		return nil
	}
	var parsed map[string]OTLPExportTarget
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		l.errf("%s: must be a JSON object of tenant -> {endpoint, token?, protocol?, insecure?, ca_file?}: %v", key, err)
		return nil
	}
	out := make(map[string]OTLPExportTarget, len(parsed))
	for tenant, tgt := range parsed {
		tenant = strings.TrimSpace(tenant)
		if tenant == "" {
			l.errf("%s: a tenant key must not be empty", key)
			continue
		}
		tgt.Endpoint = strings.TrimSpace(tgt.Endpoint)
		tgt.CAFile = strings.TrimSpace(tgt.CAFile)
		if tgt.Endpoint == "" {
			l.errf("%s: tenant %q has no endpoint", key, tenant)
			continue
		}
		tgt.Protocol = strings.ToLower(strings.TrimSpace(tgt.Protocol))
		switch tgt.Protocol {
		case "":
			tgt.Protocol = "grpc"
		case "grpc", "http":
		default:
			l.errf("%s: tenant %q protocol %q must be grpc or http", key, tenant, tgt.Protocol)
			continue
		}
		out[tenant] = tgt
	}
	return out
}

// syslogSources parses the authenticated TLS syslog senders (RTP-09) from a JSON
// array: [{"name":"edge-fw","tenant_id":"t-a","tls_client_subject":"CN=edge-fw,O=probectl"}].
// JSON keeps subjects/secrets with reserved characters intact; the full
// credential + tenant-resolution grammar is enforced in validateSyslog after
// parsing. Here we only reject structurally broken input and empty names.
func (l *loader) syslogSources(key string) []SyslogSourceConfig {
	raw := strings.TrimSpace(l.getenv(key))
	if raw == "" {
		return nil
	}
	var parsed []SyslogSourceConfig
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		l.errf("%s: must be a JSON array of {name, tenant_id?, address?, tls_client_subject?, hmac_secret?, rate_limit?}: %v", key, err)
		return nil
	}
	out := make([]SyslogSourceConfig, 0, len(parsed))
	for _, src := range parsed {
		src.Name = strings.TrimSpace(src.Name)
		src.TenantID = strings.TrimSpace(src.TenantID)
		src.Address = strings.TrimSpace(src.Address)
		src.TLSClientSubject = strings.TrimSpace(src.TLSClientSubject)
		if src.Name == "" {
			l.errf("%s: a source name must not be empty", key)
			continue
		}
		out = append(out, src)
	}
	return out
}

// knownChangeProviders is the allowlist a change-webhook credential's provider
// must name. Kept here (rather than importing internal/change) so config stays a
// low-level package; it is asserted against the change registry in tests.
var knownChangeProviders = map[string]bool{"generic": true, "github": true, "gitlab": true}

// changeWebhooks parses "id:tenant:provider:secret,..." into a webhook-id→credential
// map (S29). The secret is the last field (SplitN=4) so it may contain ':' but not
// ','; generate URL-safe (hex/base64) secrets. The id is a non-secret URL selector;
// the tenant is bound here, never taken from the payload.
func (l *loader) changeWebhooks(key string) map[string]ChangeWebhook {
	v := l.getenv(key)
	if v == "" {
		return nil
	}
	out := map[string]ChangeWebhook{}
	for _, entry := range strings.Split(v, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		f := strings.SplitN(entry, ":", 4)
		if len(f) != 4 {
			l.errf("%s: %q must be id:tenant:provider:secret", key, entry)
			continue
		}
		id, tenant, provider, secret := strings.TrimSpace(f[0]), strings.TrimSpace(f[1]), strings.ToLower(strings.TrimSpace(f[2])), f[3]
		if id == "" || tenant == "" || provider == "" || secret == "" {
			l.errf("%s: %q has an empty field (id:tenant:provider:secret)", key, entry)
			continue
		}
		if !knownChangeProviders[provider] {
			l.errf("%s: unknown provider %q (want generic|github|gitlab)", key, provider)
			continue
		}
		if len(secret) < minWebhookSecretBytes && !secrets.IsRef(secret) {
			// AUTHZ-19: fail closed at load — a short HMAC/token secret is online
			// brute-forceable on an unauthenticated ingress. References are
			// checked against the resolved bytes at startup.
			l.errf("%s: secret for webhook %q must be at least %d bytes", key, id, minWebhookSecretBytes)
			continue
		}
		out[id] = ChangeWebhook{TenantID: tenant, Provider: provider, Secret: secret}
	}
	return out
}

// knownNotifyProviders is the supported on-call/ITSM connector set (S33).
var knownNotifyProviders = map[string]bool{
	"pagerduty": true, "opsgenie": true, "slack": true,
	"teams": true, "servicenow": true, "jira": true,
	"psa": true, "autotask": true, "halopsa": true,
}

// notifyConnectors parses "tenant|provider|endpoint|secret,..." into outbound
// connectors (S33). Fields are pipe-delimited because the endpoint is a URL (it
// contains ':'); entries are comma-separated. The secret is the last field and may
// contain '|' but not ',' — use URL-safe tokens.
func (l *loader) notifyConnectors(key string) []NotifyConnector {
	v := l.getenv(key)
	if v == "" {
		return nil
	}
	var out []NotifyConnector
	registered := map[[2]string]bool{}
	for i, entry := range strings.Split(v, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		f := strings.SplitN(entry, "|", 4)
		if len(f) != 4 {
			l.errf("%s entry %d: expected tenant|provider|endpoint|secret", key, i+1)
			continue
		}
		tenant, provider, endpoint, secret := strings.TrimSpace(f[0]), strings.ToLower(strings.TrimSpace(f[1])), strings.TrimSpace(f[2]), f[3]
		if tenant == "" || provider == "" || endpoint == "" {
			l.errf("%s entry %d: tenant, provider and endpoint are required", key, i+1)
			continue
		}
		if !knownNotifyProviders[provider] {
			l.errf("%s entry %d: unknown provider", key, i+1)
			continue
		}
		if provider == "psa" && strings.TrimSpace(secret) == "" {
			l.errf("%s: psa connector requires a non-empty HMAC signing secret", key)
			continue
		}
		if err := validateNotifyEndpoint(endpoint); err != nil {
			l.errf("%s entry %d: %v", key, i+1, err)
			continue
		}
		if provider == "autotask" || provider == "halopsa" {
			owner := [2]string{tenant, provider}
			if strings.TrimSpace(secret) == "" {
				l.errf("%s entry %d: %s connector requires a connection secret", key, i+1, provider)
				continue
			}
			if registered[owner] {
				l.errf("%s entry %d: only one %s connector can own a tenant's ticket links", key, i+1, provider)
				continue
			}
			registered[owner] = true
		}
		out = append(out, NotifyConnector{TenantID: tenant, Provider: provider, Endpoint: endpoint, Secret: secret})
	}
	return out
}

func validateNotifyEndpoint(endpoint string) error {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("notify connector endpoint must be an http(s) URL with a host")
	}
	if u.Scheme != "https" && !isLoopbackHostname(u.Hostname()) {
		return fmt.Errorf("notify connector endpoint must be https:// for remote provider URLs; plaintext http:// is allowed only for loopback dev endpoints")
	}
	return nil
}

// notifyInbound parses "id:tenant:provider:secret,..." into inbound status-sync
// credentials (S33). No endpoint (the URL is probectl's own), so it mirrors the
// change-webhook colon form: the secret is last and may contain ':' but not ','.
func (l *loader) notifyInbound(key string) map[string]NotifyInbound {
	v := l.getenv(key)
	if v == "" {
		return nil
	}
	out := map[string]NotifyInbound{}
	for i, entry := range strings.Split(v, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		f := strings.SplitN(entry, ":", 4)
		if len(f) != 4 {
			l.errf("%s entry %d: expected id:tenant:provider:secret", key, i+1)
			continue
		}
		id, tenant, provider, secret := strings.TrimSpace(f[0]), strings.TrimSpace(f[1]), strings.ToLower(strings.TrimSpace(f[2])), f[3]
		if id == "" || tenant == "" || provider == "" || secret == "" {
			l.errf("%s entry %d: id, tenant, provider and secret are required", key, i+1)
			continue
		}
		if !knownNotifyProviders[provider] {
			l.errf("%s entry %d: unknown provider", key, i+1)
			continue
		}
		if len(secret) < minWebhookSecretBytes && !secrets.IsRef(secret) {
			// AUTHZ-19: fail closed at load — a short HMAC/token secret is online
			// brute-forceable on an unauthenticated ingress. References are
			// checked against the resolved bytes at startup.
			l.errf("%s entry %d: inbound webhook secret must be at least %d bytes", key, i+1, minWebhookSecretBytes)
			continue
		}
		out[id] = NotifyInbound{TenantID: tenant, Provider: provider, Secret: secret}
	}
	return out
}

func (l *loader) boolean(key string, def bool) bool {
	v := l.getenv(key)
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		l.errf("%s: invalid boolean %q", key, v)
		return def
	}
	return b
}

func (l *loader) enum(key, def string, allowed ...string) string {
	v := l.getenv(key)
	if v == "" {
		return def
	}
	v = strings.ToLower(v)
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	l.errf("%s: %q is not one of [%s]", key, v, strings.Join(allowed, ", "))
	return def
}

func (l *loader) errf(format string, args ...any) {
	l.errs = append(l.errs, fmt.Errorf(format, args...))
}

func (l *loader) err() error { return errors.Join(l.errs...) }

// hexBytes decodes a hex-encoded byte slice from an env var. Returns nil when
// the env var is unset; records a validation error when set but not valid hex or
// not exactly wantLen bytes long.
func (l *loader) hexBytes(key string, wantLen int) []byte {
	v := l.getenv(key)
	if v == "" {
		return nil
	}
	b, err := hex.DecodeString(v)
	if err != nil {
		l.errf("%s: invalid hex encoding: %v", key, err)
		return nil
	}
	if wantLen > 0 && len(b) != wantLen {
		l.errf("%s: key must be exactly %d bytes (%d hex chars), got %d bytes", key, wantLen, wantLen*2, len(b))
		return nil
	}
	return b
}

// parseNamedValues reads the "name=value[;name=value...]" grammar shared by
// PROBECTL_DATAPLANES and PROBECTL_DATAPLANE_BASIC_AUTH_FILES. Malformed
// entries are dropped here and reported by the validators that know what the
// value must be.
func parseNamedValues(raw string) map[string]string {
	out := map[string]string{}
	for _, item := range strings.Split(raw, ";") {
		name, value, ok := strings.Cut(strings.TrimSpace(item), "=")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || name == "" || value == "" {
			continue
		}
		out[name] = value
	}
	return out
}

// ParseEnvelopeOpenerKeys parses the PROBECTL_ENVELOPE_OPENER_KEYS keyring spec
// ("keyID=base64,keyID2=base64") into a keyID→base64-KEK map. Unlike
// parseNamedValues it fails closed on a malformed or duplicate entry, so a
// retired opener key cannot be silently dropped. It is the single parser shared
// by the control host's envelope-rewrap/BYOK paths and the provider service
// (so both open values sealed under a retired key during a rotation overlap).
func ParseEnvelopeOpenerKeys(spec string) (map[string]string, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	out := map[string]string{}
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		keyID, keyB64, ok := strings.Cut(item, "=")
		keyID = strings.TrimSpace(keyID)
		keyB64 = strings.TrimSpace(keyB64)
		if !ok || keyID == "" || keyB64 == "" {
			return nil, fmt.Errorf("envelope opener key %q must be keyID=base64", item)
		}
		if _, exists := out[keyID]; exists {
			return nil, fmt.Errorf("duplicate envelope opener key id %q", keyID)
		}
		out[keyID] = keyB64
	}
	return out, nil
}

// EnvelopeOpenerKeyring parses this deployment's configured opener keyring.
func (c *Config) EnvelopeOpenerKeyring() (map[string]string, error) {
	return ParseEnvelopeOpenerKeys(c.EnvelopeOpenerKeys)
}

// validateDataPlaneCredentials (DPR-044) makes the credential model for routed
// ClickHouse origins explicit: the pooled credential file stays pinned to the
// pooled store origins, every data plane names its own owner-only file, and a
// plane that shares the pooled origin names the same file. Before this the
// pooled file was simply refused next to PROBECTL_DATAPLANES, which left a
// siloed tenant no way to authenticate at all.
func validateDataPlaneCredentials(l *loader, cfg *Config) {
	planes := parseNamedValues(cfg.DataPlanes)
	for name := range cfg.DataPlaneBasicAuthFiles {
		if _, ok := planes[name]; !ok {
			l.errf("PROBECTL_DATAPLANE_BASIC_AUTH_FILES names data plane %q which is not in PROBECTL_DATAPLANES", name)
		}
	}
	if len(planes) == 0 {
		return
	}
	if len(cfg.DataPlaneBasicAuthFiles) > 0 && cfg.ClickHouseBasicAuthFile == "" {
		l.errf("PROBECTL_DATAPLANE_BASIC_AUTH_FILES requires PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE: the pooled ClickHouse stores share the client the data-plane credentials attach to")
	}
	pooledOrigins := pooledClickHouseOrigins(cfg)
	for name, raw := range planes {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			continue // validateDataPlaneURLTLS reports the malformed URL
		}
		file, ok := cfg.DataPlaneBasicAuthFiles[name]
		origin := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
		loopbackDev := u.Scheme == "http" && isLoopbackHost(u.Hostname())
		switch {
		case !ok && !loopbackDev:
			l.errf("PROBECTL_DATAPLANES plane %q has no credential file: add %s=/path/to/credential.json to PROBECTL_DATAPLANE_BASIC_AUTH_FILES (a routed ClickHouse origin is never reached with the pooled credential)", name, name)
		case ok && !filepath.IsAbs(file):
			l.errf("PROBECTL_DATAPLANE_BASIC_AUTH_FILES entry %q must be an absolute path", name)
		case ok && pooledOrigins[origin] && cfg.ClickHouseBasicAuthFile != "" && filepath.Clean(file) != filepath.Clean(cfg.ClickHouseBasicAuthFile):
			l.errf("PROBECTL_DATAPLANES plane %q shares the pooled ClickHouse origin %s, so its credential file must be PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE (%s), not %s", name, origin, cfg.ClickHouseBasicAuthFile, file)
		}
	}
}

// validateDataPlaneTSDBs (FX-48, F34) checks each residency plane's own TSDB:
// it needs the prometheus TSDB mode, a URL that is not the default TSDB (a
// plane on the default TSDB declares metrics in-region instead), and, when
// the default TSDB is authenticated, its own owner-only credential file, so
// the default credential never reaches a plane's origin.
func validateDataPlaneTSDBs(l *loader, cfg *Config) {
	urls := parseNamedValues(cfg.DataPlaneTSDBURLs)
	for name := range cfg.DataPlaneTSDBBasicAuthFiles {
		if _, ok := urls[name]; !ok {
			l.errf("PROBECTL_DATAPLANE_TSDB_BASIC_AUTH_FILES names plane %q which is not in PROBECTL_DATAPLANE_TSDB_URLS", name)
		}
	}
	if len(urls) == 0 {
		return
	}
	if cfg.TSDBMode != "prometheus" {
		l.errf("PROBECTL_DATAPLANE_TSDB_URLS needs PROBECTL_TSDB_MODE=prometheus")
		return
	}
	defaultOrigin := ""
	if u, err := url.Parse(cfg.TSDBURL); err == nil && u.Host != "" {
		defaultOrigin = strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	}
	for name, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
			l.errf("PROBECTL_DATAPLANE_TSDB_URLS plane %q needs an http(s) URL with no credentials in it", name)
			continue
		}
		if cfg.DeploymentProfile != "single" {
			validatePrometheusURLTLS(l, cfg.DeploymentProfile, "PROBECTL_DATAPLANE_TSDB_URLS plane "+name, raw)
		}
		if strings.ToLower(u.Scheme)+"://"+strings.ToLower(u.Host) == defaultOrigin {
			l.errf("PROBECTL_DATAPLANE_TSDB_URLS plane %q is the default TSDB: declare metrics in PROBECTL_DATAPLANE_IN_REGION instead", name)
		}
		file, ok := cfg.DataPlaneTSDBBasicAuthFiles[name]
		loopbackDev := u.Scheme == "http" && isLoopbackHost(u.Hostname())
		switch {
		case ok && !filepath.IsAbs(file):
			l.errf("PROBECTL_DATAPLANE_TSDB_BASIC_AUTH_FILES entry %q must be an absolute path", name)
		case !ok && cfg.TSDBBasicAuthFile != "" && !loopbackDev:
			l.errf("PROBECTL_DATAPLANE_TSDB_URLS plane %q has no credential file: add %s=/path/to/credential.json to PROBECTL_DATAPLANE_TSDB_BASIC_AUTH_FILES (a plane's TSDB is never reached with the default TSDB's credential)", name, name)
		}
	}
}

// pooledClickHouseOrigins are the scheme://host origins of the pooled stores.
func pooledClickHouseOrigins(cfg *Config) map[string]bool {
	origins := map[string]bool{}
	for _, raw := range []string{cfg.PathStoreURL, cfg.FlowStoreURL, cfg.OTelStoreURL, cfg.EBPFStoreURL, cfg.EndpointStoreURL} {
		if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Host != "" {
			origins[strings.ToLower(u.Scheme)+"://"+strings.ToLower(u.Host)] = true
		}
	}
	return origins
}

// validateDataPlaneReaderCredentials (DPR-323) checks the reader-login twin
// of PROBECTL_DATAPLANE_BASIC_AUTH_FILES for well-formedness: known planes, an
// absolute path, never a control credential, the reader's own file on the
// pooled origin. Whether a plane NEEDS an entry depends on whether a siloed or
// hybrid tenant lives there, which only the tenant registry knows, so that is
// checked at boot and at provisioning (DataPlaneReaderGap, DPR-327): an
// install with residency planes but no tenants on them needs nothing new.
func validateDataPlaneReaderCredentials(l *loader, cfg *Config) {
	planes := parseNamedValues(cfg.DataPlanes)
	readerFile := strings.TrimSpace(cfg.ClickHouseReaderBasicAuthFile)
	for name := range cfg.DataPlaneReaderBasicAuthFiles {
		if _, ok := planes[name]; !ok {
			l.errf("PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES names data plane %q which is not in PROBECTL_DATAPLANES", name)
		}
	}
	if len(cfg.DataPlaneReaderBasicAuthFiles) > 0 && readerFile == "" {
		l.errf("PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES requires PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE: the plane credentials attach to the reader login's client")
	}
	if readerFile == "" {
		return
	}
	pooledOrigins := pooledClickHouseOrigins(cfg)
	for name, raw := range planes {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			continue // validateDataPlaneURLTLS reports the malformed URL
		}
		file, ok := cfg.DataPlaneReaderBasicAuthFiles[name]
		onPooled := pooledOrigins[strings.ToLower(u.Scheme)+"://"+strings.ToLower(u.Host)]
		switch {
		case !ok:
			// Required only where a tenant lives (DataPlaneReaderGap).
		case !filepath.IsAbs(file):
			l.errf("PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES entry %q must be an absolute path", name)
		case onPooled && filepath.Clean(file) != filepath.Clean(readerFile):
			l.errf("PROBECTL_DATAPLANES plane %q shares the pooled ClickHouse origin, so its reader credential file must be PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE (%s), not %s", name, readerFile, file)
		case sameFile(file, cfg.DataPlaneBasicAuthFiles[name]) || sameFile(file, cfg.ClickHouseBasicAuthFile):
			l.errf("PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES entry %q names a control credential file; the reader is a separate least-privilege login", name)
		}
	}
}

// The PROBECTL_SILO_FAILURE_MODE values (D-62).
const (
	// SiloFailureStop refuses startup for every tenant when one siloed or
	// hybrid tenant's isolation targets cannot be proven.
	SiloFailureStop = "stop"
	// SiloFailureQuarantine quarantines only the affected tenants.
	SiloFailureQuarantine = "quarantine"
)

// DefaultSiloFailureMode quarantines only the affected tenant, since v0.7.0
// (D-66). Operators can explicitly select SiloFailureStop.
const DefaultSiloFailureMode = SiloFailureQuarantine

// QuarantineOnSiloFailure reports whether an unprovable silo quarantines its
// tenant instead of refusing startup.
func (c *Config) QuarantineOnSiloFailure() bool { return c.SiloFailureMode == SiloFailureQuarantine }

// DataPlaneReaderGap (DPR-327) reports why the reader login cannot reach data
// plane name, or nil when it can or need not. With tenant scoping on (the
// reader credential set), a siloed or hybrid tenant's reads on that plane run
// as the reader, through each tenant-scoped ClickHouse store's reader client.
// That client sends the reader's credential only to its own store's origin
// and to planes pinned in PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES, so a
// plane with no entry is reachable only if it shares every scoped store's
// origin. The boot catch-up and provisioning call this for the planes that
// actually host a tenant, and refuse with this error.
func (c *Config) DataPlaneReaderGap(name string) error {
	if strings.TrimSpace(c.ClickHouseReaderBasicAuthFile) == "" {
		return nil // no scoped lane: no read runs as the reader
	}
	raw, ok := parseNamedValues(c.DataPlanes)[name]
	if !ok {
		return fmt.Errorf("data plane %q is not in PROBECTL_DATAPLANES", name)
	}
	if _, ok := c.DataPlaneReaderBasicAuthFiles[name]; ok {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("data plane %q has a malformed URL", name)
	}
	origin := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	for _, lane := range []struct {
		env, mode, url string
		scoped         bool
	}{
		{"PROBECTL_FLOWSTORE_URL", c.FlowStoreMode, c.FlowStoreURL, c.FlowCHTenantScoping},
		{"PROBECTL_PATHSTORE_URL", c.PathStoreMode, c.PathStoreURL, c.PathCHTenantScoping},
		{"PROBECTL_OTELSTORE_URL", c.OTelStoreMode, c.OTelStoreURL, c.OTelCHTenantScoping},
		{"PROBECTL_EBPFSTORE_URL", c.EBPFStoreMode, c.EBPFStoreURL, c.EBPFCHTenantScoping},
		{"PROBECTL_ENDPOINTSTORE_URL", c.EndpointStoreMode, c.EndpointStoreURL, c.EndpointCHTenantScoping},
	} {
		if lane.mode != "clickhouse" || !lane.scoped {
			continue
		}
		su, err := url.Parse(strings.TrimSpace(lane.url))
		if err != nil || strings.ToLower(su.Scheme)+"://"+strings.ToLower(su.Host) != origin {
			return fmt.Errorf("a siloed or hybrid tenant lives on data plane %q, whose reads run as the reader login, but the reader has no credential there: add %s=/path/to/reader-credential.json to PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES (the %s store's reader reaches only its own origin and pinned planes)", name, name, lane.env)
		}
	}
	return nil
}

func sameFile(a, b string) bool {
	return strings.TrimSpace(b) != "" && filepath.Clean(a) == filepath.Clean(b)
}

func isLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && addr.Unmap().IsLoopback()
}

// HTTPSOrigin says whether address is one: https, a host and maybe a port, and nothing else.
func HTTPSOrigin(address string) bool {
	u, err := url.Parse(address)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == ""
}
