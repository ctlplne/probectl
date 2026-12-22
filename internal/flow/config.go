// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flow

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/configschema"
)

const (
	ConfigAPIVersion   = "probectl.io/flow-agent/v1"
	maxConfigFileBytes = 1 << 20
)

// ListenerConfig is one protocol listener.
type ListenerConfig struct {
	Enabled bool   `yaml:"enabled"`
	Listen  string `yaml:"listen"`
	// AllowedSources is the exporter source ACL. CIDR prefixes and literal IPs
	// are accepted. Empty is allowed only for loopback-only listeners, or where
	// the console names the routers (senders).
	AllowedSources []string `yaml:"allowed_sources"`
}

// BusConfig selects the bus backend for emission: memory (VOLATILE, dev only),
// nats (the DURABLE lightweight bus — NATS with JetStream) or kafka (DPR-119).
type BusConfig struct {
	Mode    string   `yaml:"mode"`
	Brokers []string `yaml:"brokers"`
	// Namespace routes this tenant's batches onto its SILOED bus lane
	// (TENANT-107): topics become probectl.<namespace>.<...>. Empty = the
	// shared (pooled) lane. A malformed value refuses agent start (RED-006).
	Namespace string `yaml:"namespace"`
}

// EvidenceConfig enables the restricted, sender-bound entity channel for
// explicitly configured exporter IPs. The UDP listener ACL remains a separate
// admission control and can be broader than this canonical evidence list.
type EvidenceConfig struct {
	ControlAddr string   `yaml:"control_addr"`
	RotateURL   string   `yaml:"rotate_url"`
	CertFile    string   `yaml:"cert_file"`
	KeyFile     string   `yaml:"key_file"`
	CAFile      string   `yaml:"ca_file"`
	ServerName  string   `yaml:"server_name"`
	Exporters   []string `yaml:"exporters"`
}

func (e EvidenceConfig) Enabled() bool {
	return e.ControlAddr != "" || e.RotateURL != "" || e.CertFile != "" || e.KeyFile != "" ||
		e.CAFile != "" || e.ServerName != "" || len(e.Exporters) != 0
}

func (e EvidenceConfig) validate() error {
	if !e.Enabled() {
		return nil
	}
	if e.ControlAddr == "" || e.RotateURL == "" || e.CertFile == "" || e.KeyFile == "" ||
		e.CAFile == "" || len(e.Exporters) == 0 {
		return errors.New("flow: evidence requires control_addr, rotate_url, cert_file, key_file, ca_file and exporters together")
	}
	seen := make(map[netip.Addr]struct{}, len(e.Exporters))
	for _, raw := range e.Exporters {
		addr, err := netip.ParseAddr(raw)
		if err != nil || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() {
			return fmt.Errorf("flow: evidence exporter %q must be a literal unicast IP", raw)
		}
		addr = addr.Unmap()
		if _, ok := seen[addr]; ok {
			return fmt.Errorf("flow: duplicate evidence exporter %q", raw)
		}
		seen[addr] = struct{}{}
	}
	return nil
}

// Config is the flow-collector configuration: a YAML file with PROBECTL_FLOW_*
// environment overrides. Every key is documented in docs/configuration.md.
type Config struct {
	APIVersion    string `yaml:"apiVersion"`
	SchemaVersion int    `yaml:"schema_version,omitempty"`

	// TenantID binds every emitted record to one tenant (F50) — required. It
	// comes from this file, not from a certificate: the control plane checks the
	// (tenant, agent) pair of every batch against its registry, and an evidence
	// certificate must name the same tenant.
	TenantID string `yaml:"tenant_id"`

	ProspectCollectionEndsAt configschema.ProspectCollectionEnd `yaml:"prospect_collection_ends_at,omitempty"`

	AgentID string `yaml:"agent_id"`

	Bus      BusConfig      `yaml:"bus"`
	Evidence EvidenceConfig `yaml:"evidence,omitempty"`
	Senders  SendersConfig  `yaml:"senders,omitempty"`

	// NetFlow serves v5 AND v9 (version-sniffed) on one socket; IPFIX and
	// sFlow have their own IANA ports. Disable any listener you don't run.
	NetFlow ListenerConfig `yaml:"netflow"`
	IPFIX   ListenerConfig `yaml:"ipfix"`
	SFlow   ListenerConfig `yaml:"sflow"`

	// CloudImport loads one local file or explicitly configured cloud object, emits it
	// to the bus under this agent's tenant binding, and exits.
	CloudImport CloudImportConfig `yaml:"cloud_import"`

	// Batching: a flush goes out when BatchSize records accumulate or
	// FlushInterval elapses, whichever is first.
	BatchSize     int           `yaml:"batch_size"`
	FlushInterval time.Duration `yaml:"flush_interval"`

	// Template state bounds (v9/IPFIX; untrusted input — docs/guardrails.md).
	TemplateTTL  time.Duration `yaml:"template_ttl"`
	MaxTemplates int           `yaml:"max_templates"`

	// High-volume ingest tuning.
	ReadBufferBytes int `yaml:"read_buffer_bytes"` // kernel socket buffer
	QueueSize       int `yaml:"queue_size"`        // decode -> flush channel
	Workers         int `yaml:"workers"`           // readers per socket
}

// Default returns the built-in defaults: all three listeners on loopback at
// their IANA ports, memory bus, 1k/2s batching, 30m template TTL, 4 MiB
// socket buffers. External exporters require an explicit bind and source ACL.
func Default() *Config {
	host, _ := os.Hostname()
	return &Config{
		AgentID:         host,
		NetFlow:         ListenerConfig{Enabled: true, Listen: "127.0.0.1:2055"},
		IPFIX:           ListenerConfig{Enabled: true, Listen: "127.0.0.1:4739"},
		SFlow:           ListenerConfig{Enabled: true, Listen: "127.0.0.1:6343"},
		BatchSize:       1000,
		FlushInterval:   2 * time.Second,
		TemplateTTL:     30 * time.Minute,
		MaxTemplates:    4096,
		ReadBufferBytes: 4 << 20,
		QueueSize:       65536,
		Workers:         2,
	}
}

// Load reads the YAML config at path (if non-empty) over the defaults, then
// applies PROBECTL_FLOW_* environment overrides, then validates.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path != "" {
		raw, err := readConfigFile(path)
		if err != nil {
			return nil, fmt.Errorf("flow: read config: %w", err)
		}
		if err := decodeConfigYAML(raw, cfg); err != nil {
			return nil, fmt.Errorf("flow: parse config: %w", err)
		}
	}
	// Shipped examples use agent_id: "" to request the documented hostname
	// default. Strict YAML decoding replaces the preloaded default, so restore
	// it before environment overrides and validation.
	if strings.TrimSpace(cfg.AgentID) == "" {
		cfg.AgentID, _ = os.Hostname()
	}
	if err := cfg.applyEnv(os.LookupEnv); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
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
	apiVersion, err := configschema.ResolveAPIVersion("flow", cfg.APIVersion, cfg.SchemaVersion, ConfigAPIVersion)
	if err != nil {
		return err
	}
	cfg.APIVersion = apiVersion
	return nil
}

// applyEnv layers PROBECTL_FLOW_* overrides. An explicitly set malformed
// tuning value fails startup instead of silently retaining a YAML/default value.
func (c *Config) applyEnv(lookup func(string) (string, bool)) error {
	getenv := func(key string) string {
		v, _ := lookup(key)
		return v
	}
	set := func(key string, dst *string) {
		if v := getenv(key); v != "" {
			*dst = v
		}
	}
	setBool := func(key string, dst *bool) error {
		if v, present := lookup(key); present {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return fmt.Errorf("flow: %s must be a boolean", key)
			}
			*dst = b
		}
		return nil
	}
	setInt := func(key string, dst *int) error {
		if v, present := lookup(key); present {
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				return fmt.Errorf("flow: %s must be a positive integer", key)
			}
			*dst = n
		}
		return nil
	}
	setDur := func(key string, dst *time.Duration) error {
		if v, present := lookup(key); present {
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 {
				return fmt.Errorf("flow: %s must be a positive duration", key)
			}
			*dst = d
		}
		return nil
	}

	// PROBECTL_FLOW_TENANT_ID matches the other agents' name; the older
	// PROBECTL_FLOW_TENANT keeps working, and the canonical name wins.
	set("PROBECTL_FLOW_TENANT", &c.TenantID)
	set("PROBECTL_FLOW_TENANT_ID", &c.TenantID)
	set("PROBECTL_FLOW_BUS_NAMESPACE", &c.Bus.Namespace)
	set("PROBECTL_FLOW_AGENT_ID", &c.AgentID)
	set("PROBECTL_FLOW_EVIDENCE_CONTROL_ADDR", &c.Evidence.ControlAddr)
	set("PROBECTL_FLOW_EVIDENCE_ROTATE_URL", &c.Evidence.RotateURL)
	set("PROBECTL_FLOW_EVIDENCE_CERT_FILE", &c.Evidence.CertFile)
	set("PROBECTL_FLOW_EVIDENCE_KEY_FILE", &c.Evidence.KeyFile)
	set("PROBECTL_FLOW_EVIDENCE_CA_FILE", &c.Evidence.CAFile)
	set("PROBECTL_FLOW_EVIDENCE_SERVER_NAME", &c.Evidence.ServerName)
	if v := getenv("PROBECTL_FLOW_EVIDENCE_EXPORTERS"); v != "" {
		c.Evidence.Exporters = splitCSV(v)
	}
	set("PROBECTL_FLOW_SENDERS_API_URL", &c.Senders.APIURL)
	set("PROBECTL_FLOW_SENDERS_CA_FILE", &c.Senders.CAFile)
	set("PROBECTL_FLOW_SENDERS_TOKEN_FILE", &c.Senders.TokenFile)
	set("PROBECTL_FLOW_SENDERS_ADDRESS", &c.Senders.Address)
	if err := setDur("PROBECTL_FLOW_SENDERS_INTERVAL", &c.Senders.Interval); err != nil {
		return err
	}
	set("PROBECTL_FLOW_BUS_MODE", &c.Bus.Mode)
	if v := getenv("PROBECTL_FLOW_BUS_BROKERS"); v != "" {
		c.Bus.Brokers = splitCSV(v)
	}
	if err := setBool("PROBECTL_FLOW_NETFLOW_ENABLED", &c.NetFlow.Enabled); err != nil {
		return err
	}
	set("PROBECTL_FLOW_NETFLOW_LISTEN", &c.NetFlow.Listen)
	if v := getenv("PROBECTL_FLOW_NETFLOW_ALLOWED_SOURCES"); v != "" {
		c.NetFlow.AllowedSources = splitCSV(v)
	}
	if err := setBool("PROBECTL_FLOW_IPFIX_ENABLED", &c.IPFIX.Enabled); err != nil {
		return err
	}
	set("PROBECTL_FLOW_IPFIX_LISTEN", &c.IPFIX.Listen)
	if v := getenv("PROBECTL_FLOW_IPFIX_ALLOWED_SOURCES"); v != "" {
		c.IPFIX.AllowedSources = splitCSV(v)
	}
	if err := setBool("PROBECTL_FLOW_SFLOW_ENABLED", &c.SFlow.Enabled); err != nil {
		return err
	}
	set("PROBECTL_FLOW_SFLOW_LISTEN", &c.SFlow.Listen)
	if v := getenv("PROBECTL_FLOW_SFLOW_ALLOWED_SOURCES"); v != "" {
		c.SFlow.AllowedSources = splitCSV(v)
	}
	set("PROBECTL_FLOW_CLOUD_PROVIDER", &c.CloudImport.Provider)
	set("PROBECTL_FLOW_CLOUD_FILE", &c.CloudImport.Path)
	if err := setInt("PROBECTL_FLOW_BATCH_SIZE", &c.BatchSize); err != nil {
		return err
	}
	if err := setDur("PROBECTL_FLOW_FLUSH_INTERVAL", &c.FlushInterval); err != nil {
		return err
	}
	if err := setDur("PROBECTL_FLOW_TEMPLATE_TTL", &c.TemplateTTL); err != nil {
		return err
	}
	if err := setInt("PROBECTL_FLOW_MAX_TEMPLATES", &c.MaxTemplates); err != nil {
		return err
	}
	if err := setInt("PROBECTL_FLOW_READ_BUFFER_BYTES", &c.ReadBufferBytes); err != nil {
		return err
	}
	if err := setInt("PROBECTL_FLOW_QUEUE_SIZE", &c.QueueSize); err != nil {
		return err
	}
	if err := setInt("PROBECTL_FLOW_WORKERS", &c.Workers); err != nil {
		return err
	}
	return nil
}

// Validate enforces the invariants New depends on.
func (c *Config) Validate() error {
	if err := c.Evidence.validate(); err != nil {
		return err
	}
	if err := c.Senders.validate(); err != nil {
		return err
	}
	if c.TenantID == "" {
		return errors.New("flow: tenant_id is required (PROBECTL_FLOW_TENANT_ID)")
	}
	if strings.TrimSpace(c.AgentID) == "" || len(c.AgentID) > 128 {
		return errors.New("flow: bounded agent_id is required (PROBECTL_FLOW_AGENT_ID)")
	}
	cloud := c.cloudImportEnabled()
	if cloud && c.Evidence.Enabled() {
		return errors.New("flow: cloud import cannot use UDP exporter evidence")
	}
	if !c.NetFlow.Enabled && !c.IPFIX.Enabled && !c.SFlow.Enabled && !cloud {
		return errors.New("flow: no listener or cloud import enabled")
	}
	for _, listener := range []struct {
		name   string
		config ListenerConfig
	}{
		{"netflow", c.NetFlow},
		{"ipfix", c.IPFIX},
		{"sflow", c.SFlow},
	} {
		if err := validateListener(listener.name, listener.config, c.Senders.Enabled()); err != nil {
			return err
		}
	}
	if cloud {
		if err := c.CloudImport.Validate(); err != nil {
			return err
		}
		if (c.CloudImport.Object != nil || c.CloudImport.Queue != nil) && c.Bus.Mode != "kafka" && c.Bus.Mode != "nats" {
			return errors.New("flow: a remote cloud import requires a durable Kafka or NATS bus")
		}
	}
	if c.BatchSize <= 0 || c.QueueSize <= 0 || c.FlushInterval <= 0 {
		return errors.New("flow: batch_size, queue_size and flush_interval must be positive")
	}
	if c.TemplateTTL <= 0 || c.MaxTemplates <= 0 || c.ReadBufferBytes <= 0 || c.Workers <= 0 {
		return errors.New("flow: template_ttl, max_templates, read_buffer_bytes and workers must be positive")
	}
	return nil
}

func validateListener(name string, l ListenerConfig, console bool) error {
	if !l.Enabled {
		return nil
	}
	if l.Listen == "" {
		return fmt.Errorf("flow: %s.listen is required", name)
	}
	host, _, err := net.SplitHostPort(l.Listen)
	if err != nil {
		return fmt.Errorf("flow: %s.listen %q must be host:port: %w", name, l.Listen, err)
	}
	sources, err := parseSourcePrefixes(l.AllowedSources)
	if err != nil {
		return fmt.Errorf("flow: %s.allowed_sources: %w", name, err)
	}
	if len(l.AllowedSources) == 0 && !console && !isLoopbackListenHost(host) {
		return fmt.Errorf("flow: %s.allowed_sources is required for non-loopback UDP listener %q, unless senders takes the routers added in the console", name, l.Listen)
	}
	if isLoopbackListenHost(host) {
		for _, source := range sources {
			if !source.Addr().IsLoopback() {
				return fmt.Errorf("flow: %s.allowed_sources contains a remote exporter but %s.listen is loopback-only", name, name)
			}
		}
	}
	return nil
}

func isLoopbackListenHost(host string) bool {
	if host == "localhost" {
		return true
	}
	if host == "" {
		return false
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

func parseSourcePrefixes(raw []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(raw))
	for _, item := range raw {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if p, err := netip.ParsePrefix(item); err == nil {
			out = append(out, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("%q is not a CIDR prefix or IP address", item)
		}
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		out = append(out, netip.PrefixFrom(addr, bits))
	}
	return out, nil
}

func (c *Config) cloudImportEnabled() bool {
	return c.CloudImport.Provider != "" || c.CloudImport.Path != "" || c.CloudImport.Object != nil || c.CloudImport.Queue != nil
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
