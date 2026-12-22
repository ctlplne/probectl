// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/configschema"
	"github.com/ctlplne/probectl/internal/l7redact"
)

const (
	ConfigAPIVersion   = "probectl.io/ebpf-agent/v1"
	maxConfigFileBytes = 1 << 20
)

// Config is the eBPF agent configuration: a YAML file with PROBECTL_EBPF_*
// environment overrides. Every key is documented in docs/configuration.md.
type Config struct {
	APIVersion    string `yaml:"apiVersion"`
	SchemaVersion int    `yaml:"schema_version,omitempty"`

	// TenantID binds every emitted flow to one tenant (F50). It comes from the
	// agent's deployment configuration — rendered from the enrollment-issued
	// values (Helm sets it from the tenant-bound registration; rendering fails
	// closed without it) — NOT from a SPIFFE client certificate: unlike the
	// canary agent's gRPC lane, this agent publishes straight to the bus. The
	// runtime refuses any source-asserted foreign tenant, and the
	// tenant-verifying pipeline consumer re-checks every batch downstream, so
	// a lying payload cannot cross the tenant boundary either way.
	TenantID string `yaml:"tenant_id"`
	Host     string `yaml:"host"`

	// AgentID is the registry identity every published record carries as
	// agent_id: the collector id the tenant minted with register-collector /
	// POST /v1/collectors/register (DPR-051). The control plane verifies the
	// (tenant_id, agent_id) pair against the tenant's registry before it
	// accepts a batch (TENANT-101), so an unregistered identity means every
	// batch is rejected. Empty falls back to Host, the single-node lightweight
	// mode where the pipeline runs without a registry binding.
	AgentID string `yaml:"agent_id"`

	// Bus is where flow + service-edge batches are published (probectl.ebpf.flows).
	Bus BusConfig `yaml:"bus"`

	// ControlPlane is the agent's mTLS channel to the control plane's agent
	// gRPC service (D-43 refinement 3). It carries policy only: the tenant's
	// L7 capture redaction floor in, the agent's capture posture out. Flows
	// still go to the bus. Consented live L7 capture requires it (D-43 S1):
	// with an empty grpc_addr the agent refuses consented live capture.
	ControlPlane ControlPlaneConfig `yaml:"control_plane"`
	// KubernetesInventory enables a separate read-only, namespaced inventory
	// source on the evidence mTLS channel. Nil leaves collection disabled.
	KubernetesInventory *KubernetesInventoryConfig `yaml:"kubernetes_inventory,omitempty"`
	// RolloutEvidence lets a rollout verify the image this agent's Pod runs. Off
	// when absent.
	RolloutEvidence *RolloutEvidenceConfig `yaml:"rollout_evidence,omitempty"`

	// FixturePath, when set, replays recorded flows instead of loading eBPF —
	// the no-kernel path used by CI, macOS, and unprivileged containers.
	FixturePath string `yaml:"fixture_path"`

	// FixtureReplay, when > 0, replays the fixture_path recording again about
	// every interval (each wait varies, so a sample does not tick like a
	// beacon) instead of once, so a sample producer (the evaluation stack's)
	// keeps reporting like a live agent and does not read as offline. 0 (the
	// default) replays once and exits, as CI expects.
	FixtureReplay time.Duration `yaml:"fixture_replay"`

	// L7FixturePath, when set, replays recorded L7 events (the no-kernel path for
	// L7 visibility, S21). Live L7 capture otherwise requires -tags ebpf.
	L7FixturePath string `yaml:"l7_fixture_path"`

	// ProcRoot is the procfs root used for enrichment ("" => /proc).
	ProcRoot string `yaml:"proc_root"`

	// FlushInterval is how often accumulated flows + the service map are emitted.
	FlushInterval time.Duration `yaml:"flush_interval"`

	// Map bounds (EBPF-001/SCALE-003/FUZZ-001). On a busy or hostile host the
	// service map and the L7 per-connection maps would otherwise grow without
	// limit. MaxServiceEdges caps the live service-edge set (LRU evict);
	// MaxL7Conns caps live L7 trackers; L7ConnIdleTTL abandons a connection idle
	// for this long (also the service-map idle window). Zero leaves a bound
	// UNSET (unbounded — lightweight/test mode only); Default() sets sane caps.
	MaxServiceEdges int           `yaml:"max_service_edges"`
	MaxL7Conns      int           `yaml:"max_l7_conns"`
	L7ConnIdleTTL   time.Duration `yaml:"l7_conn_idle_ttl"`

	// MaxBatchBytes bounds one published FlowBatch record (DPR-071): a flush
	// larger than this is split into several records, so the cumulative
	// service map can never grow a record past the bus's per-message limit
	// (Kafka: 1,000,012 bytes client-side, 1 MiB broker default). 0 =
	// unbounded (one record per flush; lightweight/test only).
	MaxBatchBytes int `yaml:"max_batch_bytes"`

	// HealthAddr is a legacy setting retained only so old plaintext probe
	// configs fail with a migration error. Use HealthStateDir instead (G7-12).
	HealthAddr string `yaml:"health_addr"`

	// HealthStateDir writes exec-probe health state files, avoiding any
	// plaintext listener in Kubernetes. Empty disables file health.
	HealthStateDir string `yaml:"health_state_dir"`

	// SpoolDir (FX-48, F11) keeps a shutdown flush the bus did not take in an
	// owner-only file there, delivered by the next start. Empty counts the
	// undelivered batch and loses it.
	SpoolDir string `yaml:"spool_dir"`

	// RingBufferBytes sizes the L4 kernel ring buffer (live source only); it is
	// rounded to a valid power-of-two page multiple at load (U-050) and must
	// not exceed maxRingBufferBytes (EBPF-005). 0 = the 16 MiB default.
	RingBufferBytes int `yaml:"ring_buffer_bytes"`

	// L7RingBufferBytes sizes the TLS/plaintext L7 kernel ring buffer
	// (tls_chunks). It has the same rounding and 256 MiB cap as the L4 ring,
	// but is a separate bucket because L7 chunks have different burst behavior.
	// 0 = the 16 MiB default.
	L7RingBufferBytes int `yaml:"l7_ring_buffer_bytes"`

	// TLS-plaintext capture policy (U-003 + EBPF-001/002): live sslsniff
	// capture is OFF by default and requires THREE explicit statements — the
	// enable flag, a per-tenant consent naming this agent's tenant, and a
	// process-scope allowlist naming the opted-in workloads (host-wide
	// capture is not expressible). L7CaptureRedaction selects the boundary
	// policy (D-43). Live metadata/headers currently run at effective length
	// until connection start and framing can be proven (G7-6): no plaintext
	// or parsed calls leave the agent. Fixture replay also reduces to length
	// because its event boundaries do not prove framing. Full is consented
	// debugging only and refused
	// under the regulated profile.
	L7CaptureEnabled       bool   `yaml:"l7_capture_enabled"`
	L7CaptureConsentTenant string `yaml:"l7_capture_consent_tenant"`
	L7CaptureRedaction     string `yaml:"l7_capture_redaction"`
	// L7CaptureIdentityHeaderFragments extends the built-in identity-header
	// deny fragments (user, email, subject, employee, account, customer,
	// session, person). Matching header values are zeroed in headers mode.
	L7CaptureIdentityHeaderFragments []string `yaml:"l7_capture_identity_header_fragments"`
	// L7CaptureHashAllHeaderValues replaces every non-denied header value with
	// a length-preserving sha256 fingerprint in headers mode. Denied secret and
	// identity header values are still zeroed.
	L7CaptureHashAllHeaderValues bool `yaml:"l7_capture_hash_all_header_values"`

	// L7CaptureScope is the EXPLICIT workload opt-in (EBPF-001/RED-003):
	// entries pid:<n>, exe:/abs/path, cgroup:/abs/cgroup-dir. The kernel
	// program drops everything else before copying a byte. Container/pod
	// scoping is the cgroup form (a container IS a cgroup).
	L7CaptureScope []string `yaml:"l7_capture_scope"`

	// L7CaptureHostRoot names a read-only mount of the NODE's filesystem
	// inside a containerized agent (DPR-124). TLS uprobes attach to an inode,
	// and the distroless agent image has no libssl of its own, so without this
	// a DaemonSet agent can never resolve "the system TLS libraries" it is
	// documented to attach to. Empty = search the agent's own namespace
	// (correct for a host-installed agent). Must be absolute when set.
	L7CaptureHostRoot string `yaml:"l7_capture_host_root"`

	// L7CaptureKernelWindow is retained for config compatibility. Live
	// metadata/headers now use a zero plaintext window until trusted
	// connection-start and framing evidence exists (G7-6). Full mode uses
	// 4095; this setting cannot override either boundary.
	L7CaptureKernelWindow int `yaml:"l7_capture_kernel_window"`
}

// ControlPlaneConfig is the agent's mTLS policy channel (D-43). The client
// certificate is the agent's registered identity: its SPIFFE id names the
// tenant and the collector agent_id, and the control plane reads the tenant
// from it, never from a request.
type ControlPlaneConfig struct {
	GRPCAddr   string `yaml:"grpc_addr"`
	CertFile   string `yaml:"cert_file"`
	KeyFile    string `yaml:"key_file"`
	CAFile     string `yaml:"ca_file"`
	ServerName string `yaml:"server_name"`
	// RotateURL is the control plane's https:// API base URL; the agent renews
	// its certificate there (POST /enroll/agent/rotate) at two thirds of its
	// lifetime (D-43 R2). Required with GRPCAddr: the certificate is
	// short-lived, so a channel that cannot renew it stops within a day.
	RotateURL string `yaml:"rotate_url"`
	// IdentitySeedDir is an optional read-only directory (the chart's Secret
	// mount) holding the registration's cert.pem and key.pem; at start they
	// are copied into CertFile/KeyFile when those are missing, name another
	// identity, or expire sooner than the seed.
	IdentitySeedDir string `yaml:"identity_seed_dir"`
	// PolicyInterval is how often the agent re-reads the floor and
	// re-reports its posture; a floor that tightened past the running mode
	// stops capture at once. 0 = 5m.
	PolicyInterval time.Duration `yaml:"policy_interval"`
}

// BusConfig selects the bus backend for emission.
type BusConfig struct {
	Mode    string   `yaml:"mode"`    // nats | kafka, or memory to send nothing; the agent refuses to start without one
	Brokers []string `yaml:"brokers"` // nats or kafka mode
	// Namespace routes this tenant's batches onto its SILOED bus lane
	// (TENANT-107): topics become probectl.<namespace>.<...>. Empty = the
	// shared (pooled) lane. A malformed value refuses agent start (RED-006).
	Namespace string `yaml:"namespace"`
}

// Default returns the built-in defaults (no bus, /proc, 10s flush, 16 MiB ring).
func Default() *Config {
	host, _ := os.Hostname()
	return &Config{
		Host:               host,
		ProcRoot:           "/proc",
		FlushInterval:      10 * time.Second,
		RingBufferBytes:    1 << 24,
		L7RingBufferBytes:  1 << 24,
		L7CaptureRedaction: RedactMetadata, // U-003 + D-43: capture off by default; metadata only when on
		// EBPF-001/SCALE-003/FUZZ-001: bound the live maps by default so the
		// shipped production agent enforces the cap (not just tests).
		MaxServiceEdges: 50_000,
		MaxL7Conns:      8192,
		L7ConnIdleTTL:   5 * time.Minute,
		MaxBatchBytes:   DefaultMaxBatchBytes,
	}
}

// Load reads the YAML config at path (if non-empty), applies PROBECTL_EBPF_*
// environment overrides, and validates the result.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path != "" {
		data, err := readConfigFile(path)
		if err != nil {
			return nil, fmt.Errorf("read ebpf config: %w", err)
		}
		if err := decodeConfigYAML(data, cfg); err != nil {
			return nil, fmt.Errorf("parse ebpf config: %w", err)
		}
	}
	cfg.applyEnv(os.Getenv)
	// D-43: an explicitly empty l7_capture_redaction means the default, never
	// a mode looser than it.
	cfg.L7CaptureRedaction = l7redact.Normalize(cfg.L7CaptureRedaction)
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return cfg, nil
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
	apiVersion, err := configschema.ResolveAPIVersion("ebpf", cfg.APIVersion, cfg.SchemaVersion, ConfigAPIVersion)
	if err != nil {
		return err
	}
	cfg.APIVersion = apiVersion
	return nil
}

func (c *Config) applyEnv(getenv func(string) string) {
	if v := getenv("PROBECTL_EBPF_TENANT_ID"); v != "" {
		c.TenantID = v
	}
	if v := getenv("PROBECTL_EBPF_HOST"); v != "" {
		c.Host = v
	}
	if v := getenv("PROBECTL_EBPF_AGENT_ID"); v != "" {
		c.AgentID = v
	}
	if v := getenv("PROBECTL_EBPF_BUS_MODE"); v != "" {
		c.Bus.Mode = v
	}
	if v := getenv("PROBECTL_EBPF_BUS_BROKERS"); v != "" {
		c.Bus.Brokers = splitComma(v)
	}
	if v := getenv("PROBECTL_EBPF_BUS_NAMESPACE"); v != "" {
		c.Bus.Namespace = v
	}
	c.applyControlPlaneEnv(getenv)
	if v := getenv("PROBECTL_EBPF_FIXTURE_PATH"); v != "" {
		c.FixturePath = v
	}
	if v := getenv("PROBECTL_EBPF_FIXTURE_REPLAY"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			c.FixtureReplay = d
		} else {
			c.FixtureReplay = -1 // refused by validate, never silently ignored
		}
	}
	if v := getenv("PROBECTL_EBPF_L7_FIXTURE_PATH"); v != "" {
		c.L7FixturePath = v
	}
	if v := getenv("PROBECTL_EBPF_PROC_ROOT"); v != "" {
		c.ProcRoot = v
	}
	if v := getenv("PROBECTL_EBPF_RING_BUFFER_BYTES"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			c.RingBufferBytes = n
		}
	}
	if v := getenv("PROBECTL_EBPF_L7_RING_BUFFER_BYTES"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			c.L7RingBufferBytes = n
		}
	}
	if v := getenv("PROBECTL_EBPF_FLUSH_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			c.FlushInterval = d
		}
	}
	if v := getenv("PROBECTL_EBPF_MAX_SERVICE_EDGES"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			c.MaxServiceEdges = n
		}
	}
	if v := getenv("PROBECTL_EBPF_MAX_BATCH_BYTES"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			c.MaxBatchBytes = n
		}
	}
	if v := getenv("PROBECTL_EBPF_MAX_L7_CONNS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			c.MaxL7Conns = n
		}
	}
	if v := getenv("PROBECTL_EBPF_L7_CONN_IDLE_TTL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			c.L7ConnIdleTTL = d
		}
	}
	if v := getenv("PROBECTL_EBPF_HEALTH_ADDR"); v != "" {
		c.HealthAddr = v
	}
	if v := getenv("PROBECTL_EBPF_HEALTH_STATE_DIR"); v != "" {
		c.HealthStateDir = v
	}
	if v := getenv("PROBECTL_EBPF_SPOOL_DIR"); v != "" {
		c.SpoolDir = v
	}
	if v := getenv("PROBECTL_EBPF_L7_CAPTURE"); v != "" {
		c.L7CaptureEnabled = v == "true"
	}
	if v := getenv("PROBECTL_EBPF_L7_CONSENT_TENANT"); v != "" {
		c.L7CaptureConsentTenant = v
	}
	if v := getenv("PROBECTL_EBPF_L7_REDACTION"); v != "" {
		c.L7CaptureRedaction = v
	}
	if v := getenv("PROBECTL_EBPF_L7_IDENTITY_HEADER_FRAGMENTS"); v != "" {
		c.L7CaptureIdentityHeaderFragments = splitComma(v)
	}
	if v := getenv("PROBECTL_EBPF_L7_HASH_ALL_HEADER_VALUES"); v != "" {
		c.L7CaptureHashAllHeaderValues = v == "true"
	}
	if v := getenv("PROBECTL_EBPF_L7_SCOPE"); v != "" {
		c.L7CaptureScope = splitComma(v)
	}
	if v := getenv("PROBECTL_EBPF_L7_HOST_ROOT"); v != "" {
		c.L7CaptureHostRoot = v
	}
	if v := getenv("PROBECTL_EBPF_L7_KERNEL_WINDOW"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			c.L7CaptureKernelWindow = n
		}
	}
}

// applyControlPlaneEnv applies the PROBECTL_EBPF_CONTROL_PLANE_* overrides.
func (c *Config) applyControlPlaneEnv(getenv func(string) string) {
	cp := &c.ControlPlane
	if v := getenv("PROBECTL_EBPF_CONTROL_PLANE_GRPC_ADDR"); v != "" {
		cp.GRPCAddr = v
	}
	if v := getenv("PROBECTL_EBPF_CONTROL_PLANE_CERT_FILE"); v != "" {
		cp.CertFile = v
	}
	if v := getenv("PROBECTL_EBPF_CONTROL_PLANE_KEY_FILE"); v != "" {
		cp.KeyFile = v
	}
	if v := getenv("PROBECTL_EBPF_CONTROL_PLANE_CA_FILE"); v != "" {
		cp.CAFile = v
	}
	if v := getenv("PROBECTL_EBPF_CONTROL_PLANE_SERVER_NAME"); v != "" {
		cp.ServerName = v
	}
	if v := getenv("PROBECTL_EBPF_CONTROL_PLANE_ROTATE_URL"); v != "" {
		cp.RotateURL = v
	}
	if v := getenv("PROBECTL_EBPF_CONTROL_PLANE_IDENTITY_SEED_DIR"); v != "" {
		cp.IdentitySeedDir = v
	}
	if v := getenv("PROBECTL_EBPF_CONTROL_PLANE_POLICY_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			cp.PolicyInterval = d
		}
	}
}

// minPolicyInterval bounds how often an agent may re-read the floor and
// re-report its posture (review note N1).
const minPolicyInterval = 30 * time.Second

// validateControlPlane refuses a half-configured policy channel: an address
// without the full mTLS identity would otherwise fail at the first call, and
// the agent would quietly run without a floor (D-43, docs/guardrails.md G7-4).
func (c *Config) validateControlPlane() error {
	cp := c.ControlPlane
	if cp.GRPCAddr == "" {
		return nil
	}
	if c.AgentID == "" {
		return fmt.Errorf("ebpf: control_plane.grpc_addr requires agent_id (the registered collector id its certificate names)")
	}
	if !strings.HasPrefix(cp.RotateURL, "https://") {
		return fmt.Errorf("ebpf: control_plane.grpc_addr requires control_plane.rotate_url (the control plane's https:// API, where the short-lived certificate is renewed)")
	}
	if cp.CertFile == "" || cp.KeyFile == "" || cp.CAFile == "" {
		return fmt.Errorf("ebpf: control_plane.grpc_addr requires control_plane.cert_file, key_file and ca_file (the agent's mTLS identity; no plaintext agent channel)")
	}
	if filepath.Dir(cp.CertFile) != filepath.Dir(cp.KeyFile) || filepath.Base(cp.CertFile) == filepath.Base(cp.KeyFile) {
		return fmt.Errorf("ebpf: control_plane.cert_file and key_file must be two files in one directory: the agent rotates them as one unit (R3)")
	}
	if cp.PolicyInterval != 0 && cp.PolicyInterval < minPolicyInterval {
		return fmt.Errorf("ebpf: control_plane.policy_interval must be 0 (the 5m default) or at least %s", minPolicyInterval)
	}
	return nil
}

// identity is the agent_id stamped on every emitted record: the registered
// collector id when configured, else the host name (DPR-051).
func (c *Config) identity() string {
	if c.AgentID != "" {
		return c.AgentID
	}
	return c.Host
}

// maxAgentIDBytes bounds agent_id: the registry mints UUIDs, and the value is
// a bus record key and a log field, so it is kept short and printable.
const maxAgentIDBytes = 128

func (c *Config) validate() error {
	if c.HealthAddr != "" {
		return fmt.Errorf("ebpf: health_addr plaintext listener is removed; use health_state_dir and exec healthcheck probes")
	}
	if c.TenantID == "" {
		return fmt.Errorf("ebpf: tenant_id is required (PROBECTL_EBPF_TENANT_ID or config)")
	}
	if c.SpoolDir != "" && !filepath.IsAbs(c.SpoolDir) {
		return fmt.Errorf("ebpf: spool_dir must be an absolute path")
	}
	if len(c.AgentID) > maxAgentIDBytes || strings.ContainsFunc(c.AgentID, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return fmt.Errorf("ebpf: agent_id must be the registered collector id (printable, no whitespace, at most %d bytes)", maxAgentIDBytes)
	}
	// Every bus-based agent speaks the same buses: the durable lightweight NATS
	// bus works here as it does for the flow, device and endpoint agents.
	switch c.Bus.Mode {
	case "", "memory", "nats", "kafka":
	default:
		return fmt.Errorf("ebpf: invalid bus mode %q (memory|nats|kafka)", c.Bus.Mode)
	}
	if c.Bus.Mode != "" && c.Bus.Mode != "memory" && len(c.Bus.Brokers) == 0 {
		return fmt.Errorf("ebpf: %s bus requires brokers", c.Bus.Mode)
	}
	if c.FlushInterval <= 0 {
		return fmt.Errorf("ebpf: flush_interval must be > 0")
	}
	if c.FixtureReplay != 0 && (c.FixturePath == "" || c.FixtureReplay < c.FlushInterval) {
		return fmt.Errorf("ebpf: fixture_replay needs fixture_path and a duration of at least flush_interval (%s)", c.FlushInterval)
	}
	if c.L7CaptureRedaction != "" && !validRedactionMode(c.L7CaptureRedaction) {
		return fmt.Errorf("ebpf: l7_capture_redaction %q (want %s)", c.L7CaptureRedaction, strings.Join(l7redact.Modes(), "|"))
	}
	if c.L7CaptureEnabled && c.L7CaptureConsentTenant == "" {
		return fmt.Errorf("ebpf: l7_capture_enabled requires l7_capture_consent_tenant (the EXPLICIT per-tenant consent)")
	}
	if c.L7CaptureEnabled && len(c.L7CaptureScope) == 0 {
		return fmt.Errorf("ebpf: l7_capture_enabled requires l7_capture_scope — name the opted-in workloads (pid:<n>|exe:/path|cgroup:/path); host-wide capture is not expressible")
	}
	if _, err := ParseScopeEntries(c.L7CaptureScope); err != nil {
		return err
	}
	if err := c.validateControlPlane(); err != nil {
		return err
	}
	if err := c.validateRolloutEvidence(); err != nil {
		return err
	}
	if err := c.validateKubernetesInventory(); err != nil {
		return err
	}
	if r := c.L7CaptureHostRoot; r != "" && !strings.HasPrefix(r, "/") {
		return fmt.Errorf("ebpf: l7_capture_host_root %q must be an absolute path (the in-container mount point of the node filesystem, e.g. /host)", r)
	}
	if w := c.L7CaptureKernelWindow; w != 0 && (w < minKernelWindow || w > maxKernelWindow) {
		return fmt.Errorf("ebpf: l7_capture_kernel_window %d out of bounds (%d..%d, 0 = no override)", w, minKernelWindow, maxKernelWindow)
	}
	// EBPF-005: cap the ring buffers. ringBufferBytes() rounds UP to the next
	// power of two, so an over-large request would silently pin hundreds of MiB
	// (or more) of unswappable kernel memory per agent. Refuse them at config
	// time with clear bounds errors rather than rounding them up at Load().
	if c.RingBufferBytes > maxRingBufferBytes {
		return fmt.Errorf("ebpf: ring_buffer_bytes %d exceeds the maximum %d (256 MiB); pick a smaller size (0 = default %d)", c.RingBufferBytes, maxRingBufferBytes, 1<<24)
	}
	if c.L7RingBufferBytes > maxRingBufferBytes {
		return fmt.Errorf("ebpf: l7_ring_buffer_bytes %d exceeds the maximum %d (256 MiB); pick a smaller size (0 = default %d)", c.L7RingBufferBytes, maxRingBufferBytes, 1<<24)
	}
	return nil
}

func splitComma(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
