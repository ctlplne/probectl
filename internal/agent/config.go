// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/ctlplne/probectl/internal/agentlabel"
	"github.com/ctlplne/probectl/internal/browsercanary"
	"github.com/ctlplne/probectl/internal/configschema"
	"github.com/ctlplne/probectl/internal/entity"
	"github.com/ctlplne/probectl/internal/testspec"
)

const (
	defaultBufferMaxRecords       = 10000
	defaultDrainMaxRecords        = 500
	defaultDrainMaxBytes    int64 = 8 << 20 // 8 MiB per StreamResults call
	defaultDrainPace              = 150 * time.Millisecond
	ConfigAPIVersion              = "probectl.io/agent/v1"
	maxConfigFileBytes            = 1 << 20
	maxJoinTokenFileBytes         = 64 << 10
)

// Duration is a time.Duration that unmarshals from a YAML string like "30s".
type Duration time.Duration

// UnmarshalYAML parses a Go duration string.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	*d = Duration(parsed)
	return nil
}

// Std returns the standard time.Duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// Config is the probectl-agent configuration (a YAML file plus PROBECTL_AGENT_* env
// overrides). It is the agent config-file schema contract.
type Config struct {
	APIVersion    string              `yaml:"apiVersion"`
	SchemaVersion int                 `yaml:"schema_version,omitempty"`
	ControlPlane  ControlPlaneConfig  `yaml:"control_plane"`
	TLS           TLSConfig           `yaml:"tls"`
	Identity      IdentityConfig      `yaml:"identity"`
	Enroll        EnrollConfig        `yaml:"enroll"`
	Agent         Meta                `yaml:"agent"`
	Evidence      EvidenceConfig      `yaml:"evidence,omitempty"`
	Buffer        BufferConfig        `yaml:"buffer"`
	ArtifactStore ArtifactStoreConfig `yaml:"artifact_store"`
	Browser       BrowserConfig       `yaml:"browser"`
	Canaries      []CanaryConfig      `yaml:"canaries"`
	A2A           A2AConfig           `yaml:"a2a"`
	TestSync      TestSyncConfig      `yaml:"test_sync"`
	Path          PathConfig          `yaml:"path"`
	Routes        RoutesConfig        `yaml:"routes,omitempty"`
	Security      SecurityConfig      `yaml:"security"`

	ProspectCollectionEndsAt configschema.ProspectCollectionEnd `yaml:"prospect_collection_ends_at,omitempty"`
}

// TestSyncConfig governs central test distribution (G9, D-41,
// docs/adr/central-test-distribution.md): the agent PULLS its tenant's test set
// over its mTLS channel, verifies the bundle's signature against PublicKeyFile,
// checks the bundle names its own certificate's tenant, and admits only tests
// this policy allows. The policy is the agent operator's bound on what a
// control plane can make the agent probe; the control plane cannot change it.
type TestSyncConfig struct {
	// Enabled defaults to true when PublicKeyFile exists (enrollment writes
	// it). Explicit true without a key is a configuration error (fail closed);
	// false keeps the agent on its local canaries only.
	Enabled *bool `yaml:"enabled"`
	// PublicKeyFile is the deployment's test-bundle public key (PEM). Default:
	// testsync.pub beside tls.cert_file, where `probectl-agent enroll` writes it.
	PublicKeyFile string `yaml:"public_key_file"`
	// Interval is the pull cadence (default 30s); a heartbeat nudge pulls sooner.
	Interval Duration `yaml:"interval"`
	// AllowedTypes limits central tests to these canary types. Default: every
	// type compiled into this agent.
	AllowedTypes []string `yaml:"allowed_types"`
	// AllowPrivateTargets lets central tests that carry the audited per-test
	// allow_private_targets override probe private/loopback/link-local
	// targets. Default false: such tests, and literal private targets, are
	// refused.
	AllowPrivateTargets bool `yaml:"allow_private_targets"`
	// MinInterval refuses central tests scheduled more often than this
	// (default 10s).
	MinInterval Duration `yaml:"min_interval"`
	// MaxTests refuses a whole bundle with more tests than this (default 200).
	MaxTests int `yaml:"max_tests"`
	// StateDir holds the last verified bundle (0600), re-verified at start so
	// central tests survive restarts and control-plane outages. Default:
	// <buffer.dir>/testsync.
	StateDir string `yaml:"state_dir"`
	// ICMPEgress pins selected registered tests to locally provisioned links.
	ICMPEgress map[string]ProbeEgressConfig `yaml:"icmp_egress,omitempty"`
}

// SecurityConfig retains legacy safety-key decoding so old configurations fail
// with an actionable validation error instead of an unknown-field parse error.
type SecurityConfig struct {
	// AllowInsecureSkipVerify is prohibited. It remains in the schema solely to
	// reject historical attempts to relax outbound certificate verification.
	AllowInsecureSkipVerify bool `yaml:"allow_insecure_skip_verify"`
}

// IdentityConfig wires automatic SVID rotation (Sprint 11): when Server is
// set, the runtime rotates the TLS material in place at ~2/3 of the leaf
// lifetime via POST /enroll/agent/rotate, proving the current identity. The
// files come from `probectl-agent enroll`; ClientMTLSConfigRotating hot-reads
// the swap, so rotation never restarts the agent.
type IdentityConfig struct {
	// Server is the control-plane HTTPS base URL (https://host:8443). Empty
	// disables automatic rotation (operator-managed certs keep working).
	Server string `yaml:"server"`
	// AutoRotate defaults true when Server is set; set false to only enroll.
	AutoRotate *bool `yaml:"auto_rotate"`
}

// EnrollConfig wires OPTIONAL first-boot enrollment. When the agent starts with
// NO identity yet and a one-time join token is available (the
// PROBECTL_AGENT_JOIN_TOKEN env var or TokenFile), it enrolls before running —
// so a container/DaemonSet can ship a token (e.g. a mounted Secret) instead of
// a pre-provisioned identity. It is strictly idempotent: once an identity
// exists it is never re-enrolled or overwritten (renewal is the rotation loop's
// job). With no token, behavior is unchanged (you enroll out of band).
type EnrollConfig struct {
	// TokenFile is a path to a file holding the one-time join token (a mounted
	// secret, read once). The PROBECTL_AGENT_JOIN_TOKEN env var takes precedence.
	TokenFile string `yaml:"token_file"`
	// Server overrides the enrollment target; defaults to identity.server.
	Server string `yaml:"server"`
	// CAPin optionally pins the server certificate on first contact (hex
	// sha256); otherwise tls.ca_file verifies the server.
	CAPin string `yaml:"ca_pin"`
	// ExpectedTenant refuses a token of any other tenant before spending it.
	ExpectedTenant string `yaml:"expected_tenant,omitempty"`
	// AllowPlaintextLoopback is a dev/test escape hatch for http://localhost
	// enrollment only. Production bootstrap remains HTTPS-only.
	AllowPlaintextLoopback bool `yaml:"allow_plaintext_loopback"`
}

// A2AConfig controls participation in brokered agent-to-agent tests. When
// enabled, the agent polls the control plane for coordination tasks and can act
// as a responder or initiator.
type A2AConfig struct {
	Enabled bool `yaml:"enabled"`
	// AdvertiseHost is the address peers use to reach this agent: its A2A
	// responder, and the address agent-to-agent tests probe (reported at
	// registration). Empty auto-detects: the responder uses a non-loopback IP,
	// and registration the local address the agent reaches the control plane
	// from. Set it explicitly behind NAT.
	AdvertiseHost string   `yaml:"advertise_host"`
	PollInterval  Duration `yaml:"poll_interval"`
	ResponderTTL  Duration `yaml:"responder_ttl"`
	// AllowPrivateTargets lets the initiator dial a responder on a private /
	// internal address (ING-30). Default false denies private/loopback/metadata
	// responder endpoints so a compromised peer cannot turn the initiator into
	// an internal port scanner; set true for deployments whose agents legitimately
	// measure each other across a private network (the dial is still guarded
	// against loopback/metadata smuggling at resolve time).
	AllowPrivateTargets bool `yaml:"allow_private_targets"`
}

// validate checks the address peers probe in agent-to-agent tests: the
// control plane refuses a registration that carries a malformed one.
func (c A2AConfig) validate() error {
	if c.AdvertiseHost != "" && !testspec.ValidAdvertiseAddress(c.AdvertiseHost) {
		return fmt.Errorf("a2a.advertise_host must be an IP address or a hostname, without a port")
	}
	return nil
}

// ControlPlaneConfig is the control-plane connection.
type ControlPlaneConfig struct {
	GRPCAddr string `yaml:"grpc_addr"`
}

// TLSConfig is the agent's mTLS material. The agent's tenant + id are derived
// from CertFile's SPIFFE identity.
type TLSConfig struct {
	CertFile   string `yaml:"cert_file"`
	KeyFile    string `yaml:"key_file"`
	CAFile     string `yaml:"ca_file"`
	ServerName string `yaml:"server_name"`
	// CanaryCADir allowlists the ONE directory probe ca_file parameters may
	// reference (RED-008). Empty = the ca_file param is refused (default).
	CanaryCADir string `yaml:"canary_ca_dir"`
}

// Meta is agent-level metadata.
type Meta struct {
	Hostname          string            `yaml:"hostname"`
	Capabilities      []string          `yaml:"capabilities"`
	Labels            map[string]string `yaml:"labels,omitempty"`
	HeartbeatInterval Duration          `yaml:"heartbeat_interval"`
}

// EvidenceConfig opts the synthetic agent's site and ICMP observations into the
// restricted D-179 identity RPC. This certificate is separate from the agent
// plane's test/heartbeat/result SVID and cannot call those methods.
type EvidenceConfig struct {
	ControlAddr string `yaml:"control_addr"`
	CertFile    string `yaml:"cert_file"`
	KeyFile     string `yaml:"key_file"`
	CAFile      string `yaml:"ca_file"`
	ServerName  string `yaml:"server_name"`
}

func (e EvidenceConfig) Enabled() bool {
	return e.ControlAddr != "" || e.CertFile != "" || e.KeyFile != "" ||
		e.CAFile != "" || e.ServerName != ""
}

func (e EvidenceConfig) validate() error {
	if !e.Enabled() {
		return nil
	}
	if e.ControlAddr == "" || e.CertFile == "" || e.KeyFile == "" || e.CAFile == "" {
		return fmt.Errorf("config: evidence.control_addr, cert_file, key_file and ca_file are required together")
	}
	if filepath.Dir(e.CertFile) != filepath.Dir(e.KeyFile) ||
		filepath.Dir(e.CertFile) != filepath.Dir(e.CAFile) ||
		e.CertFile == e.KeyFile || e.CertFile == e.CAFile || e.KeyFile == e.CAFile {
		return fmt.Errorf("config: evidence certificate, key and CA must be distinct files in one dedicated directory")
	}
	if filepath.Base(e.CertFile) != IdentityCertFile ||
		filepath.Base(e.KeyFile) != IdentityKeyFile ||
		filepath.Base(e.CAFile) != IdentityServerCAFile {
		return fmt.Errorf("config: evidence identity uses cert.pem, key.pem and server-ca.pem in its dedicated directory for atomic rotation")
	}
	return nil
}

// BufferConfig is the store-and-forward buffer.
type BufferConfig struct {
	Dir        string `yaml:"dir"`
	MaxRecords int    `yaml:"max_records"`
	// MaxBytes bounds the on-disk footprint (RESIL-009). 0 ⇒ the package
	// default (256 MiB); negative ⇒ unbounded by bytes (records-only).
	MaxBytes        int64    `yaml:"max_bytes"`
	DrainMaxRecords int      `yaml:"drain_max_records"`
	DrainMaxBytes   int64    `yaml:"drain_max_bytes"`
	DrainPace       Duration `yaml:"drain_pace"`
}

// ArtifactStoreConfig is the optional tenant artifact store used by browser
// canaries. Operators mount this to the same self-hosted object-store backend
// the control plane lifecycle engine inventories and erases.
type ArtifactStoreConfig struct {
	Mode         string `yaml:"mode"`
	Dir          string `yaml:"dir"`
	Endpoint     string `yaml:"endpoint"`
	Bucket       string `yaml:"bucket"`
	Region       string `yaml:"region"`
	AccessKey    string `yaml:"access_key"`
	SecretKey    string `yaml:"secret_key"`
	SessionToken string `yaml:"session_token"`
	Prefix       string `yaml:"prefix"`
	// Isolation declares the agent's tenant isolation model as provisioned
	// (pooled, hybrid or siloed). An agent cannot learn it from the control
	// plane (no config push, docs/adr/config-push.md), so a hybrid or siloed
	// tenant's agents declare it here and write artifacts under
	// silo/<tenant-id>/, the namespace the tenant's isolation status names.
	Isolation string `yaml:"isolation"`
}

func (a ArtifactStoreConfig) validate() error {
	switch a.Mode {
	case "filesystem":
	case "s3":
		if a.Dir != "" {
			return fmt.Errorf("config: artifact_store.mode=s3 cannot be combined with dir")
		}
		if a.Endpoint == "" || a.Bucket == "" || a.AccessKey == "" || a.SecretKey == "" {
			return fmt.Errorf("config: artifact_store.mode=s3 requires endpoint, bucket, access_key, and secret_key")
		}
	default:
		return fmt.Errorf("config: artifact_store.mode must be filesystem or s3 (got %q)", a.Mode)
	}
	switch a.Isolation {
	case "", "pooled", "hybrid", "siloed":
	default:
		return fmt.Errorf("config: artifact_store.isolation must be pooled, hybrid or siloed (got %q)", a.Isolation)
	}
	return nil
}

// BrowserConfig selects the implementation used for browser transaction
// canaries. "http" is the lightweight non-rendering driver. "browser" invokes
// the local Playwright worker through stdin/stdout; the worker is validated at
// startup so a rendered test can never silently fall back to HTTP.
type BrowserConfig struct {
	Driver string                             `yaml:"driver"`
	Worker BrowserWorkerConfig                `yaml:"worker"`
	API    browsercanary.APITransactionConfig `yaml:"api,omitempty"`
}

// BrowserWorkerConfig identifies the rendering worker for the browser-capable
// agent. In the default single-container shape the agent executes Command with
// Path as its first argument for each isolated transaction (stdin/stdout). When
// Socket is set (SUP-02/D-36 sidecar split), the worker runs in a SEPARATE
// container listening on that UNIX socket and the agent drives it over the
// socket instead — so the agent's mTLS identity need not share a container with
// the Chromium renderer. Socket and Command/Path are mutually exclusive.
type BrowserWorkerConfig struct {
	Command     string   `yaml:"command"`
	Path        string   `yaml:"path"`
	Args        []string `yaml:"args"`
	Socket      string   `yaml:"socket"`
	StepTimeout Duration `yaml:"step_timeout"`
}

// CanaryConfig configures one scheduled canary.
type CanaryConfig struct {
	TestID   string            `yaml:"test_id,omitempty"`
	Type     string            `yaml:"type"`
	Target   string            `yaml:"target"`
	Interval Duration          `yaml:"interval"`
	Timeout  Duration          `yaml:"timeout"`
	Params   map[string]string `yaml:"params"`
}

// Load reads, defaults, and validates the agent config from a YAML file.
func Load(path string) (*Config, error) {
	raw, err := readConfigFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg Config
	if err := decodeConfigYAML(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	return cfg.complete()
}

func (c *Config) complete() (*Config, error) {
	c.applyEnv()
	c.applyDefaults()
	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func readConfigFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, maxConfigFileBytes+1))
	closeErr := f.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if len(raw) > maxConfigFileBytes {
		return nil, fmt.Errorf("config file exceeds %d-byte limit", maxConfigFileBytes)
	}
	return raw, nil
}

func decodeConfigYAML(raw []byte, cfg *Config) error {
	if err := configschema.DecodeStrictYAML(raw, cfg); err != nil {
		return err
	}
	apiVersion, err := configschema.ResolveAPIVersion("agent", cfg.APIVersion, cfg.SchemaVersion, ConfigAPIVersion)
	if err != nil {
		return err
	}
	cfg.APIVersion = apiVersion
	return nil
}

// JoinToken returns the one-time enrollment token for optional first-boot
// enrollment, from PROBECTL_AGENT_JOIN_TOKEN (preferred) or enroll.token_file.
// An empty string means none is configured (the agent expects a
// pre-provisioned identity), or that the agent has joined: it needs no token
// any more, and "probectl-agent join" has removed the file by then. The token
// is never logged.
func (c *Config) JoinToken() (string, error) {
	if t := strings.TrimSpace(os.Getenv("PROBECTL_AGENT_JOIN_TOKEN")); t != "" {
		return t, nil
	}
	if c.Enroll.TokenFile != "" && !identityPresent(filepath.Dir(c.TLS.CertFile)) {
		b, err := readJoinTokenFile(c.Enroll.TokenFile)
		if err != nil {
			return "", fmt.Errorf("read enroll.token_file: %w", err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return "", nil
}

func readJoinTokenFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, maxJoinTokenFileBytes+1))
	closeErr := f.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if len(raw) > maxJoinTokenFileBytes {
		return nil, fmt.Errorf("enrollment token file exceeds %d-byte limit", maxJoinTokenFileBytes)
	}
	return raw, nil
}

func (c *Config) applyEnv() {
	override := func(env string, dst *string) {
		if v := os.Getenv(env); v != "" {
			*dst = v
		}
	}
	override("PROBECTL_AGENT_GRPC_ADDR", &c.ControlPlane.GRPCAddr)
	override("PROBECTL_AGENT_HOSTNAME", &c.Agent.Hostname)
	override("PROBECTL_AGENT_ROUTES_LISTEN", &c.Routes.Listen)
	override("PROBECTL_AGENT_TLS_CERT_FILE", &c.TLS.CertFile)
	override("PROBECTL_AGENT_IDENTITY_SERVER", &c.Identity.Server)
	override("PROBECTL_AGENT_CANARY_CA_DIR", &c.TLS.CanaryCADir)
	override("PROBECTL_AGENT_TLS_KEY_FILE", &c.TLS.KeyFile)
	override("PROBECTL_AGENT_TLS_CA_FILE", &c.TLS.CAFile)
	override("PROBECTL_AGENT_EVIDENCE_CONTROL_ADDR", &c.Evidence.ControlAddr)
	override("PROBECTL_AGENT_EVIDENCE_CERT_FILE", &c.Evidence.CertFile)
	override("PROBECTL_AGENT_EVIDENCE_KEY_FILE", &c.Evidence.KeyFile)
	override("PROBECTL_AGENT_EVIDENCE_CA_FILE", &c.Evidence.CAFile)
	override("PROBECTL_AGENT_EVIDENCE_SERVER_NAME", &c.Evidence.ServerName)
	override("PROBECTL_AGENT_BUFFER_DIR", &c.Buffer.Dir)
	override("PROBECTL_AGENT_OBJECTSTORE_DIR", &c.ArtifactStore.Dir)
	override("PROBECTL_AGENT_OBJECTSTORE_MODE", &c.ArtifactStore.Mode)
	override("PROBECTL_AGENT_OBJECTSTORE_S3_ENDPOINT", &c.ArtifactStore.Endpoint)
	override("PROBECTL_AGENT_OBJECTSTORE_S3_BUCKET", &c.ArtifactStore.Bucket)
	override("PROBECTL_AGENT_OBJECTSTORE_S3_REGION", &c.ArtifactStore.Region)
	override("PROBECTL_AGENT_OBJECTSTORE_S3_ACCESS_KEY", &c.ArtifactStore.AccessKey)
	override("PROBECTL_AGENT_OBJECTSTORE_S3_SECRET_KEY", &c.ArtifactStore.SecretKey)
	override("PROBECTL_AGENT_OBJECTSTORE_S3_SESSION_TOKEN", &c.ArtifactStore.SessionToken)
	override("PROBECTL_AGENT_OBJECTSTORE_S3_PREFIX", &c.ArtifactStore.Prefix)
	override("PROBECTL_AGENT_OBJECTSTORE_ISOLATION", &c.ArtifactStore.Isolation)
	override("PROBECTL_AGENT_BROWSER_DRIVER", &c.Browser.Driver)
	// The sidecar chart explicitly clears the image's local worker settings.
	// Only these two overrides treat a present empty value as intentional.
	if v, ok := os.LookupEnv("PROBECTL_AGENT_BROWSER_WORKER_COMMAND"); ok {
		c.Browser.Worker.Command = v
	}
	if v, ok := os.LookupEnv("PROBECTL_AGENT_BROWSER_WORKER_PATH"); ok {
		c.Browser.Worker.Path = v
	}
	override("PROBECTL_AGENT_BROWSER_WORKER_SOCKET", &c.Browser.Worker.Socket)
	override("PROBECTL_AGENT_ENROLL_TOKEN_FILE", &c.Enroll.TokenFile)
	override("PROBECTL_AGENT_ENROLL_SERVER", &c.Enroll.Server)
	override("PROBECTL_AGENT_ENROLL_CA_PIN", &c.Enroll.CAPin)
	override("PROBECTL_AGENT_ENROLL_EXPECTED_TENANT", &c.Enroll.ExpectedTenant)
}

// DefaultBufferDir is the store-and-forward buffer path when none is configured.
// It lives under the packaged systemd unit's StateDirectory
// (/var/lib/probectl-agent, deploy/packaging/systemd/probectl-agent.service), so
// the hardened unit — which makes the rest of the filesystem read-only — can
// create and write the buffer. A path outside ReadWritePaths makes MkdirAll fail
// and the agent never starts (ING-29).
const DefaultBufferDir = "/var/lib/probectl-agent/buffer"

func (c *Config) applyDefaults() {
	if c.Agent.Hostname == "" {
		if h, err := os.Hostname(); err == nil {
			c.Agent.Hostname = h
		}
	}
	if c.Agent.HeartbeatInterval == 0 {
		c.Agent.HeartbeatInterval = Duration(30 * time.Second)
	}
	if c.Buffer.Dir == "" {
		c.Buffer.Dir = DefaultBufferDir
	}
	if c.Buffer.MaxRecords == 0 {
		c.Buffer.MaxRecords = defaultBufferMaxRecords
	}
	if c.Buffer.DrainMaxRecords == 0 {
		c.Buffer.DrainMaxRecords = defaultDrainMaxRecords
	}
	if c.Buffer.DrainMaxBytes == 0 {
		c.Buffer.DrainMaxBytes = defaultDrainMaxBytes
	}
	if c.Buffer.DrainPace == 0 {
		c.Buffer.DrainPace = Duration(defaultDrainPace)
	}
	if c.Browser.Driver == "" {
		c.Browser.Driver = "http"
	}
	if c.ArtifactStore.Mode == "" {
		c.ArtifactStore.Mode = "filesystem"
	}
	if c.ArtifactStore.Region == "" {
		c.ArtifactStore.Region = "us-east-1"
	}
	if c.ArtifactStore.Prefix == "" {
		c.ArtifactStore.Prefix = "probectl"
	}
	if c.Browser.Worker.Command == "" && c.Browser.Worker.Socket == "" {
		c.Browser.Worker.Command = "node"
	}
	if c.Browser.Worker.StepTimeout == 0 {
		c.Browser.Worker.StepTimeout = Duration(15 * time.Second)
	}
	for i := range c.Canaries {
		if c.Canaries[i].Interval == 0 {
			c.Canaries[i].Interval = Duration(30 * time.Second)
		}
	}
	if c.A2A.PollInterval == 0 {
		c.A2A.PollInterval = Duration(2 * time.Second)
	}
	if c.A2A.ResponderTTL == 0 {
		c.A2A.ResponderTTL = Duration(15 * time.Second)
	}
	c.TestSync.applyDefaults(c.TLS.CertFile, c.Buffer.Dir)
}

// Test-sync defaults (G9).
const (
	TestSyncPublicKeyFileName  = "testsync.pub"
	defaultTestSyncInterval    = 30 * time.Second
	defaultTestSyncMinInterval = 10 * time.Second
	defaultTestSyncMaxTests    = 200
)

func (t *TestSyncConfig) applyDefaults(certFile, bufferDir string) {
	if t.PublicKeyFile == "" && certFile != "" {
		t.PublicKeyFile = filepath.Join(filepath.Dir(certFile), TestSyncPublicKeyFileName)
	}
	if t.Interval == 0 {
		t.Interval = Duration(defaultTestSyncInterval)
	}
	if t.MinInterval == 0 {
		t.MinInterval = Duration(defaultTestSyncMinInterval)
	}
	if t.MaxTests == 0 {
		t.MaxTests = defaultTestSyncMaxTests
	}
	if t.StateDir == "" {
		t.StateDir = filepath.Join(bufferDir, "testsync")
	}
}

func (t TestSyncConfig) validate() error {
	if t.Interval < 0 || t.MinInterval < 0 {
		return fmt.Errorf("config: test_sync.interval and test_sync.min_interval must be positive")
	}
	if t.MaxTests < 0 {
		return fmt.Errorf("config: test_sync.max_tests must be positive")
	}
	for i, typ := range t.AllowedTypes {
		if strings.TrimSpace(typ) == "" {
			return fmt.Errorf("config: test_sync.allowed_types[%d] is empty", i)
		}
	}
	for testID, egress := range t.ICMPEgress {
		if _, err := egress.binding(testID); err != nil {
			return fmt.Errorf("config: test_sync.icmp_egress[%q]: %w", testID, err)
		}
	}
	return nil
}

// Active reports whether central test sync runs: explicitly enabled, or not
// configured and the public key is present. Explicitly enabled without a
// readable key is an error — the agent must never run central tests it cannot
// verify.
func (t TestSyncConfig) Active() (bool, error) {
	_, statErr := os.Stat(t.PublicKeyFile)
	switch {
	case t.Enabled != nil && !*t.Enabled:
		return false, nil
	case t.Enabled != nil && *t.Enabled:
		if t.PublicKeyFile == "" || statErr != nil {
			return false, fmt.Errorf("config: test_sync.enabled is true but the test-bundle public key %q is unavailable "+
				"(enrollment writes it; or run `probectl-control testsync public-key`)", t.PublicKeyFile)
		}
		return true, nil
	default:
		return t.PublicKeyFile != "" && statErr == nil, nil
	}
}

func (c *Config) validate() error {
	if c.Security.AllowInsecureSkipVerify {
		return fmt.Errorf("config: security.allow_insecure_skip_verify is no longer supported; outbound certificate verification cannot be disabled")
	}
	if c.ControlPlane.GRPCAddr == "" {
		return fmt.Errorf("config: control_plane.grpc_addr is required")
	}
	if c.TLS.CertFile == "" || c.TLS.KeyFile == "" || c.TLS.CAFile == "" {
		return fmt.Errorf("config: tls.cert_file, tls.key_file, and tls.ca_file are required (mTLS)")
	}
	if err := c.Path.validate(); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := c.A2A.validate(); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := c.Routes.Validate(); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if c.Buffer.DrainMaxRecords < 0 {
		return fmt.Errorf("config: buffer.drain_max_records must be >= 0")
	}
	if c.Buffer.DrainMaxBytes < 0 {
		return fmt.Errorf("config: buffer.drain_max_bytes must be >= 0")
	}
	if c.Buffer.DrainPace < 0 {
		return fmt.Errorf("config: buffer.drain_pace must be >= 0")
	}
	labels, err := agentlabel.Normalize(c.Agent.Labels)
	if err != nil {
		return fmt.Errorf("config: agent.labels: %w", err)
	}
	c.Agent.Labels = labels
	if err := c.validateEvidence(); err != nil {
		return err
	}
	if c.Identity.Server != "" {
		if _, err := enrollmentEndpoint(c.Identity.Server, "/enroll/agent/rotate", false); err != nil {
			return fmt.Errorf("config: identity.server: %w", err)
		}
	}
	if c.Enroll.Server != "" {
		if _, err := enrollmentEndpoint(c.Enroll.Server, "/enroll/agent", c.Enroll.AllowPlaintextLoopback); err != nil {
			return fmt.Errorf("config: enroll.server: %w", err)
		}
	}
	switch c.Browser.Driver {
	case "http":
		// The single-binary agent needs no browser runtime in HTTP mode.
	case "browser":
		if c.Browser.Worker.Socket != "" {
			if c.Browser.Worker.Command != "" || c.Browser.Worker.Path != "" {
				return fmt.Errorf("config: browser worker must use either socket or command/path, not both")
			}
		} else {
			if c.Browser.Worker.Path == "" {
				return fmt.Errorf("config: browser.worker.path is required when browser.driver=browser")
			}
			if _, err := exec.LookPath(c.Browser.Worker.Command); err != nil {
				return fmt.Errorf("config: browser worker command %q is unavailable: %w", c.Browser.Worker.Command, err)
			}
			info, err := os.Stat(c.Browser.Worker.Path)
			if err != nil {
				return fmt.Errorf("config: browser worker path %q is unavailable: %w", c.Browser.Worker.Path, err)
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("config: browser worker path %q is not a regular file", c.Browser.Worker.Path)
			}
		}
		if c.Browser.Worker.StepTimeout <= 0 {
			return fmt.Errorf("config: browser.worker.step_timeout must be positive")
		}
	default:
		return fmt.Errorf("config: browser.driver must be http or browser (got %q)", c.Browser.Driver)
	}
	if err := c.ArtifactStore.validate(); err != nil {
		return err
	}
	if err := c.TestSync.validate(); err != nil {
		return err
	}
	if len(c.TestSync.ICMPEgress) > 0 && (!c.Evidence.Enabled() || (c.TestSync.Enabled != nil && !*c.TestSync.Enabled)) {
		return fmt.Errorf("config: test_sync.icmp_egress requires central tests and sender-bound evidence")
	}
	testIDs := make(map[string]int, len(c.Canaries))
	for i, cc := range c.Canaries {
		if cc.Type == "" {
			return fmt.Errorf("config: canaries[%d].type is required", i)
		}
		if cc.TestID == "" {
			continue
		}
		if err := checkTestID(cc.TestID); err != nil {
			return fmt.Errorf("config: canaries[%d].test_id %w", i, err)
		}
		if previous, exists := testIDs[cc.TestID]; exists {
			return fmt.Errorf("config: canaries[%d].test_id duplicates canaries[%d]", i, previous)
		}
		testIDs[cc.TestID] = i
	}
	return nil
}

// validateEvidence checks what an agent needs that signs its evidence.
func (c *Config) validateEvidence() error {
	if err := c.Evidence.validate(); err != nil || !c.Evidence.Enabled() {
		return err
	}
	if c.Agent.Labels["site"] == "" {
		return fmt.Errorf("config: agent.labels.site is required for evidence")
	}
	if err := ValidateDistinctIdentityDirs(c.Evidence.CertFile, c.TLS.CertFile); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if c.Identity.Server == "" || c.Identity.AutoRotate != nil && !*c.Identity.AutoRotate {
		return fmt.Errorf("config: evidence requires identity.server and automatic SVID rotation")
	}
	if err := ValidateEvidenceRotation(c.Identity.Server, c.Evidence.CertFile, c.Evidence.KeyFile, c.Evidence.CAFile); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if _, err := (entity.AliasKey{Kind: entity.AgentSiteAlias, Value: c.Agent.Labels["site"]}).Normalize(); err != nil {
		return fmt.Errorf("config: agent.labels.site cannot be canonical evidence: %w", err)
	}
	return nil
}

// checkTestID validates a schedule identity stamped on every result as
// probectl.test.id: 1-128 unpadded characters from a conservative set. Local
// canaries and central tests (G9) share the rule.
func checkTestID(id string) error {
	if id == "" || strings.TrimSpace(id) != id || len(id) > 128 {
		return fmt.Errorf("must be 1-128 unpadded characters")
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == ':' {
			continue
		}
		return fmt.Errorf("contains unsupported character %q", r)
	}
	return nil
}
