// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flow

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/bus"
	flowv1 "github.com/ctlplne/probectl/internal/gen/probectl/flow/v1"
)

// captureBus records every Publish for assertions.
type captureBus struct {
	topic string
	key   []byte
	value []byte
	n     int
}

func (c *captureBus) Publish(_ context.Context, topic string, key, value []byte) error {
	c.topic, c.key, c.value = topic, key, value
	c.n++
	return nil
}
func (c *captureBus) Subscribe(context.Context, string, string, bus.Handler) error { return nil }
func (c *captureBus) Close() error                                                 { return nil }

// TestBusEmitterTenantTaggedBatch: records land on probectl.flow.events,
// tenant-keyed, as a decodable FlowBatch with sampling-scaled counters.
func TestBusEmitterTenantTaggedBatch(t *testing.T) {
	cb := &captureBus{}
	em := NewBusEmitter(cb, "t-acme")

	if err := em.Emit(context.Background(), nil); err != nil || cb.n != 0 {
		t.Fatalf("empty batch must be a no-op (n=%d err=%v)", cb.n, err)
	}

	recs := []Record{{
		TenantID: "t-acme", AgentID: "a1", Exporter: "203.0.113.1",
		Protocol: ProtoNetFlow5, Bytes: 100, Packets: 2, SamplingRate: 8,
		ObservedAt: testTime, Start: testTime, End: testTime,
	}}
	if err := em.Emit(context.Background(), recs); err != nil {
		t.Fatalf("emit: %v", err)
	}
	// The key is the bucketed tenant key (SCALE-007): tenant|bN, with the agent
	// id as entropy. Build the expected value the same way emit.go does, so this
	// asserts the keying contract instead of a stale pre-bucketing literal.
	wantKey := bus.TenantKey("t-acme", "a1")
	if cb.topic != bus.FlowEventsTopic || string(cb.key) != string(wantKey) {
		t.Fatalf("published to %q key %q (want tenant-keyed %q)", cb.topic, cb.key, wantKey)
	}
	var batch flowv1.FlowBatch
	if err := proto.Unmarshal(cb.value, &batch); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(batch.Flows) != 1 || batch.Flows[0].GetBytesScaled() != 800 || batch.Flows[0].GetTenantId() != "t-acme" {
		t.Fatalf("batch = %+v", batch.Flows)
	}
}

func TestBusEmitterRejectsForeignOrMixedIdentitiesBeforePublish(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tenant string
		recs   []Record
	}{
		{"foreign tenant", "tenant-a", []Record{{TenantID: "tenant-b", AgentID: "agent-a"}}},
		{"mixed tenants", "tenant-a", []Record{{TenantID: "tenant-a", AgentID: "agent-a"}, {TenantID: "tenant-b", AgentID: "agent-a"}}},
		{"mixed agents", "tenant-a", []Record{{TenantID: "tenant-a", AgentID: "agent-a"}, {TenantID: "tenant-a", AgentID: "agent-b"}}},
		{"blank emitter tenant", "", []Record{{TenantID: "tenant-a", AgentID: "agent-a"}}},
		{"blank record agent", "tenant-a", []Record{{TenantID: "tenant-a"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cb := &captureBus{}
			em := NewBusEmitter(cb, tc.tenant)
			if err := em.Emit(t.Context(), tc.recs); err == nil || cb.n != 0 {
				t.Fatalf("invalid batch published or succeeded: err=%v publishes=%d", err, cb.n)
			}
		})
	}
}

func TestBusEmitterPublishesVersionedTenantTaggedSecretFreeQualityReceipt(t *testing.T) {
	cb := &captureBus{}
	em, err := NewNamespacedBusEmitter(cb, "tenant-a", "silo-a")
	if err != nil {
		t.Fatal(err)
	}
	receipt := validQualityReceipt()
	receipt.TenantID = "tenant-a"
	if err := em.EmitQuality(context.Background(), []QualityReceipt{receipt}); err != nil {
		t.Fatalf("emit quality: %v", err)
	}
	wantTopic, err := bus.TopicFor("silo-a", bus.FlowIngestQualityTopic)
	if err != nil {
		t.Fatal(err)
	}
	if cb.topic != wantTopic || string(cb.key) != string(bus.TenantKey("tenant-a", receipt.AgentID)) {
		t.Fatalf("quality publish topic=%q key=%q", cb.topic, cb.key)
	}
	var batch flowv1.FlowIngestQualityBatch
	if err := proto.Unmarshal(cb.value, &batch); err != nil {
		t.Fatal(err)
	}
	if batch.GetContractVersion() != QualityContractVersion || len(batch.GetReceipts()) != 1 {
		t.Fatalf(
			"quality batch contract_version=%q receipts=%d",
			batch.GetContractVersion(),
			len(batch.GetReceipts()),
		)
	}
	raw := string(cb.value)
	for _, forbidden := range []string{"community", "password", "raw_datagram", "source_address"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("quality payload retained forbidden field %q", forbidden)
		}
	}
}

// TestConfigEnvOverrides: env wins over defaults, listeners toggle, validation
// catches the missing tenant.
func TestConfigEnvOverrides(t *testing.T) {
	cfg := Default()
	env := map[string]string{
		"PROBECTL_FLOW_TENANT":                "t-env",
		"PROBECTL_FLOW_BUS_MODE":              "kafka",
		"PROBECTL_FLOW_BUS_BROKERS":           "k1:9092, k2:9092",
		"PROBECTL_FLOW_SFLOW_ENABLED":         "false",
		"PROBECTL_FLOW_NETFLOW_LISTEN":        "127.0.0.1:9555",
		"PROBECTL_FLOW_IPFIX_LISTEN":          ":4739",
		"PROBECTL_FLOW_IPFIX_ALLOWED_SOURCES": "10.0.0.0/8,192.0.2.10",
		"PROBECTL_FLOW_BATCH_SIZE":            "42",
		"PROBECTL_FLOW_FLUSH_INTERVAL":        "5s",
		"PROBECTL_FLOW_TEMPLATE_TTL":          "1h",
		"PROBECTL_FLOW_QUEUE_SIZE":            "100",
		"PROBECTL_FLOW_WORKERS":               "4",
		"PROBECTL_FLOW_MAX_TEMPLATES":         "9",
		"PROBECTL_FLOW_READ_BUFFER_BYTES":     "1024",
		"PROBECTL_FLOW_CLOUD_PROVIDER":        ProtoAWSVPCFlowLogs,
		"PROBECTL_FLOW_CLOUD_FILE":            "/var/lib/probectl/aws-vpc-flow.log",
	}
	if err := cfg.applyEnv(func(k string) (string, bool) { v, ok := env[k]; return v, ok }); err != nil {
		t.Fatal(err)
	}

	if cfg.TenantID != "t-env" || cfg.Bus.Mode != "kafka" {
		t.Errorf("tenant/bus = %q/%q", cfg.TenantID, cfg.Bus.Mode)
	}
	if len(cfg.Bus.Brokers) != 2 || cfg.Bus.Brokers[1] != "k2:9092" {
		t.Errorf("brokers = %v", cfg.Bus.Brokers)
	}
	if cfg.SFlow.Enabled || !cfg.NetFlow.Enabled || cfg.NetFlow.Listen != "127.0.0.1:9555" ||
		len(cfg.IPFIX.AllowedSources) != 2 {
		t.Errorf("listeners = %+v / %+v", cfg.NetFlow, cfg.SFlow)
	}
	if cfg.BatchSize != 42 || cfg.FlushInterval != 5*time.Second || cfg.TemplateTTL != time.Hour {
		t.Errorf("batching = %d/%v/%v", cfg.BatchSize, cfg.FlushInterval, cfg.TemplateTTL)
	}
	if cfg.QueueSize != 100 || cfg.Workers != 4 || cfg.MaxTemplates != 9 || cfg.ReadBufferBytes != 1024 {
		t.Errorf("tuning = %+v", cfg)
	}
	if cfg.CloudImport.Provider != ProtoAWSVPCFlowLogs || cfg.CloudImport.Path != "/var/lib/probectl/aws-vpc-flow.log" {
		t.Errorf("cloud import = %+v", cfg.CloudImport)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("validate: %v", err)
	}

	bad := Default()
	if err := bad.Validate(); err == nil {
		t.Error("missing tenant must fail validation")
	}
}

func TestFlowConfigRejectsMalformedExplicitEnvironment(t *testing.T) {
	t.Setenv("PROBECTL_FLOW_TENANT", "flow-config-test")
	for _, key := range []string{
		"PROBECTL_FLOW_NETFLOW_LISTEN",
		"PROBECTL_FLOW_IPFIX_LISTEN",
		"PROBECTL_FLOW_SFLOW_LISTEN",
	} {
		t.Setenv(key, "127.0.0.1:0")
	}
	if _, err := Load(""); err != nil {
		t.Fatalf("valid baseline config: %v", err)
	}
	for _, tc := range []struct {
		key   string
		value string
	}{
		{"PROBECTL_FLOW_NETFLOW_ENABLED", "maybe"},
		{"PROBECTL_FLOW_NETFLOW_ENABLED", ""},
		{"PROBECTL_FLOW_BATCH_SIZE", "not-a-number"},
		{"PROBECTL_FLOW_QUEUE_SIZE", "0"},
		{"PROBECTL_FLOW_FLUSH_INTERVAL", "-2s"},
		{"PROBECTL_FLOW_TEMPLATE_TTL", "0"},
		{"PROBECTL_FLOW_MAX_TEMPLATES", "0"},
		{"PROBECTL_FLOW_READ_BUFFER_BYTES", "-1"},
		{"PROBECTL_FLOW_WORKERS", "too-many"},
	} {
		t.Run(tc.key+"/"+tc.value, func(t *testing.T) {
			t.Setenv(tc.key, tc.value)
			if _, err := Load(""); err == nil || !strings.Contains(err.Error(), tc.key) {
				t.Errorf("Load with %s=%q: got %v, want a named startup error", tc.key, tc.value, err)
			}
		})
	}
}

func TestFlowDefaultListenersRunOnlyOnLoopbackWithoutSourceACL(t *testing.T) {
	cfg := Default()
	cfg.TenantID = "tenant-a"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default with required tenant must be a safe runnable config: %v", err)
	}
	for name, listener := range map[string]ListenerConfig{
		"netflow": cfg.NetFlow,
		"ipfix":   cfg.IPFIX,
		"sflow":   cfg.SFlow,
	} {
		if !listener.Enabled || len(listener.AllowedSources) != 0 || !strings.HasPrefix(listener.Listen, "127.0.0.1:") {
			t.Errorf("%s default must be enabled, loopback-only and ACL-free: %+v", name, listener)
		}
	}
}

func TestFlowLoopbackDefaultRejectsRemoteSourceListWithoutExplicitBind(t *testing.T) {
	cfg := Default()
	cfg.TenantID = "tenant-a"
	cfg.IPFIX.AllowedSources = []string{"192.0.2.10"}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "ipfix.allowed_sources") {
		t.Fatalf("remote source with loopback listener must fail instead of losing telemetry silently: %v", err)
	}
	cfg.IPFIX.Listen = ":4739"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("explicit non-loopback bind with source ACL must work: %v", err)
	}
}

func TestFlowConfigReportsFirstInvalidListenerDeterministically(t *testing.T) {
	cfg := Default()
	cfg.TenantID = "tenant-a"
	cfg.NetFlow.Listen = ""
	cfg.IPFIX.Listen = ""
	for range 100 {
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "netflow.listen") {
			t.Fatalf("first invalid listener must be netflow: %v", err)
		}
	}
}

func TestFlowConfigRejectsNonPositiveTemplateAndListenerTuning(t *testing.T) {
	base := Default()
	base.TenantID = "flow-tuning-test"
	base.NetFlow.Listen = "127.0.0.1:0"
	base.IPFIX.Listen = "127.0.0.1:0"
	base.SFlow.Listen = "127.0.0.1:0"
	if err := base.Validate(); err != nil {
		t.Fatalf("valid baseline config: %v", err)
	}
	for _, tc := range []struct {
		name   string
		change func(*Config)
	}{
		{"template_ttl", func(c *Config) { c.TemplateTTL = 0 }},
		{"max_templates", func(c *Config) { c.MaxTemplates = 0 }},
		{"read_buffer_bytes", func(c *Config) { c.ReadBufferBytes = -1 }},
		{"workers", func(c *Config) { c.Workers = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := *base
			tc.change(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Errorf("%s accepted a non-positive explicit value", tc.name)
			}
		})
	}
}

func TestConfigCloudImportCanRunWithoutUDPListeners(t *testing.T) {
	cfg := Default()
	cfg.TenantID = "t-cloud"
	cfg.NetFlow.Enabled, cfg.IPFIX.Enabled, cfg.SFlow.Enabled = false, false, false
	cfg.CloudImport = CloudImportConfig{Provider: ProtoGCPVPCFlowLogs, Path: "-"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cloud import should be valid without UDP listeners: %v", err)
	}

	cfg.CloudImport.Provider = "aws"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "unknown cloud_import.provider") {
		t.Fatalf("unknown provider should fail closed, got %v", err)
	}

	cfg.CloudImport.Provider = ProtoAzureNSGFlowLogs
	cfg.CloudImport.Path = ""
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "cloud_import.path") {
		t.Fatalf("missing path should fail closed, got %v", err)
	}
}

func TestConfigCloudImportBindsQueueAndObjectToTheSelectedProvider(t *testing.T) {
	const queueCredential = "env:FLOW_QUEUE_READ"
	const objectCredential = "env:FLOW_OBJECT_READ"
	const prefix = "logs/flow/"
	dir := t.TempDir()
	for _, tc := range []struct {
		provider   string
		queue      CloudQueueConfig
		version    string
		badVersion string
	}{
		{ProtoAWSVPCFlowLogs, CloudQueueConfig{
			Account: "111122223333", Region: "eu-west-1", Name: "flow-notifications",
			Object: CloudObjectConfig{Bucket: "flow-archive", Region: "eu-west-1", ExpectedOwner: "111122223333"},
		}, "s3-version-01", "null"},
		{ProtoAzureVNetFlowLogs, CloudQueueConfig{
			Account: "flowarchive1", Name: "flow-notifications",
			Object: CloudObjectConfig{Bucket: "flow-archive", Account: "flowarchive1"},
		}, "2026-11-21T00:12:01.0000001Z", "latest"},
		{ProtoGCPVPCFlowLogs, CloudQueueConfig{
			Project: "flowproject", Subscription: "flow-notifications",
			Object: CloudObjectConfig{Bucket: "flow-archive"},
		}, "9223372036854775807", "092"},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			queue := tc.queue
			queue.Prefix, queue.StateDir = prefix, dir
			queue.CredentialRef, queue.Object.CredentialRef = queueCredential, objectCredential
			if err := (CloudImportConfig{Provider: tc.provider, Queue: &queue}).Validate(); err != nil {
				t.Fatalf("owned notification scope was refused: %v", err)
			}
			for _, change := range []struct {
				name string
				edit func(*CloudQueueConfig)
			}{
				{"missing secrets reference", func(q *CloudQueueConfig) { q.CredentialRef = "" }},
				{"relative checkpoint", func(q *CloudQueueConfig) { q.StateDir = "relative" }},
				{"ambiguous prefix", func(q *CloudQueueConfig) { q.Prefix = "logs/../" }},
				{"preselected object version", func(q *CloudQueueConfig) { q.Object.Version = tc.version }},
				{"cross-provider bucket scope", func(q *CloudQueueConfig) { q.Object.Bucket = "same/cloud" }},
			} {
				t.Run(change.name, func(t *testing.T) {
					invalid := queue
					change.edit(&invalid)
					if err := (CloudImportConfig{Provider: tc.provider, Queue: &invalid}).Validate(); err == nil {
						t.Fatal("invalid queue configuration was accepted")
					}
				})
			}
			object := queue.Object
			object.Key, object.Version = prefix+"2026-11-21.json", tc.version
			if err := (CloudImportConfig{Provider: tc.provider, Object: &object}).Validate(); err != nil {
				t.Fatalf("immutable object was refused: %v", err)
			}
			object.Version = tc.badVersion
			if err := (CloudImportConfig{Provider: tc.provider, Object: &object}).Validate(); err == nil {
				t.Fatal("ambiguous object version was accepted")
			}
		})
	}
}

func TestConfigLoadRequiresVersionAndRejectsUnknownKeys(t *testing.T) {
	missingVersion := writeFlowConfig(t, "tenant_id: t\nbus:\n  mode: memory\n")
	_, err := Load(missingVersion)
	if err == nil || !strings.Contains(err.Error(), "apiVersion is required") {
		t.Fatalf("missing apiVersion should fail, got %v", err)
	}

	unknown := writeFlowConfig(t, "apiVersion: "+ConfigAPIVersion+"\ntenant_id: t\nold_removed_key: true\nbus:\n  mode: memory\n")
	_, err = Load(unknown)
	if err == nil || !strings.Contains(err.Error(), "field old_removed_key not found") {
		t.Fatalf("unknown key should fail strict YAML decode, got %v", err)
	}
}

func TestConfigLoadAcceptsSchemaVersionAlias(t *testing.T) {
	path := writeFlowConfig(t, "schema_version: 1\ntenant_id: t\nbus:\n  mode: memory\nnetflow:\n  enabled: true\n  listen: \"127.0.0.1:2055\"\nipfix:\n  enabled: false\nsflow:\n  enabled: false\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("schema_version alias should load: %v", err)
	}
	if cfg.APIVersion != ConfigAPIVersion {
		t.Fatalf("apiVersion = %q, want %q", cfg.APIVersion, ConfigAPIVersion)
	}
}

func TestLoadBoundsConfigFile(t *testing.T) {
	const limit = 1 << 20
	valid := []byte("apiVersion: " + ConfigAPIVersion + "\ntenant_id: t-size-bound\nbus:\n  mode: memory\nnetflow:\n  enabled: true\n  listen: \"127.0.0.1:2055\"\nipfix:\n  enabled: false\nsflow:\n  enabled: false\n")
	pad := func(size int) []byte {
		t.Helper()
		if size < len(valid)+2 {
			t.Fatalf("fixture size %d is too small", size)
		}
		return append(append(append([]byte{}, valid...), '\n', '#'), bytes.Repeat([]byte{'x'}, size-len(valid)-2)...)
	}

	t.Run("maximum", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "maximum.yaml")
		if err := os.WriteFile(path, pad(limit), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err != nil {
			t.Fatalf("maximum-sized flow config rejected: %v", err)
		}
	})

	t.Run("one past maximum", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "oversized.yaml")
		if err := os.WriteFile(path, pad(limit+1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "exceeds 1048576-byte limit") {
			t.Fatalf("one-past-maximum flow config error = %v", err)
		}
	})
}

func TestShippedFlowConfigsLoadStrictly(t *testing.T) {
	t.Setenv("PROBECTL_FLOW_TENANT", "t-packaged")
	for _, path := range []string{
		filepath.Join("..", "..", "deploy", "agent", "probectl-flow-agent.example.yml"),
		filepath.Join("..", "..", "deploy", "packaging", "config", "flow-agent.yaml"),
	} {
		t.Run(path, func(t *testing.T) {
			cfg, err := Load(path)
			if err != nil {
				t.Fatalf("load shipped config: %v", err)
			}
			if cfg.APIVersion != ConfigAPIVersion {
				t.Fatalf("apiVersion = %q, want %q", cfg.APIVersion, ConfigAPIVersion)
			}
		})
	}
}

func writeFlowConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "flow.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
