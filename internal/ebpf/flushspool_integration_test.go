// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package ebpf

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/bus"
	ebpfv1 "github.com/ctlplne/probectl/internal/gen/probectl/ebpf/v1"
	"github.com/ctlplne/probectl/internal/testsupport"
)

// TestShippedAgentDeliversAShutdownFlushTheBusRefused (FX-48, F11) runs the
// shipped probectl-ebpf-agent binary twice on one spool directory. The first
// run publishes to a broker that is not there, so its shutdown flush is
// refused and kept; the second run reaches the real Kafka broker and
// delivers the kept flows, tenant-keyed, before anything else, then retires
// the file.
func TestShippedAgentDeliversAShutdownFlushTheBusRefused(t *testing.T) {
	brokers := testsupport.KafkaBrokers()
	if len(brokers) == 0 {
		testsupport.SkipOrFatal(t, "PROBECTL_TEST_KAFKA is not set")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	agent := filepath.Join(work, "probectl-ebpf-agent")
	build := exec.Command("go", "build", "-o", agent, "./cmd/probectl-ebpf-agent")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the shipped agent: %v\n%s", err, out)
	}
	tenant, agentID := uuid.NewString(), "spool-"+uuid.NewString()[:8]
	marker := fmt.Sprintf("10.%d.%d.", 100+time.Now().Second()%100, time.Now().Nanosecond()%200)
	var flows []map[string]any
	for i := range 3 {
		flows = append(flows, map[string]any{"tenant_id": tenant, "agent_id": agentID, "host": "spool-node",
			"source_address": marker + fmt.Sprint(5+i), "source_port": 51000 + i, "destination_address": "10.2.0.9",
			"destination_port": 5432, "network_transport": "tcp", "network_type": "ipv4", "bytes": 2048,
			"packets": 12, "direction": "egress", "state": "established"})
	}
	writeFixture := func(name string, rows []map[string]any) string {
		path := filepath.Join(work, name)
		raw, err := json.Marshal(rows)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	spool := filepath.Join(work, "spool")
	// run starts the shipped agent once; with an unreachable broker its exit
	// reports the failed bus flush, which is that run's expected outcome.
	run := func(name string, brokerList []string, fixture string, mustSucceed bool) string {
		t.Helper()
		list, _ := json.Marshal(brokerList)
		config := filepath.Join(work, name+".yml")
		body := fmt.Sprintf(`apiVersion: probectl.io/ebpf-agent/v1
tenant_id: %q
agent_id: %q
host: spool-node
bus:
  mode: kafka
  brokers: %s
fixture_path: %q
proc_root: %q
flush_interval: 1h
health_state_dir: %q
spool_dir: %q
`, tenant, agentID, list, fixture, t.TempDir(), t.TempDir(), spool)
		if err := os.WriteFile(config, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, agent, "--config", config)
		cmd.Env = append(os.Environ(), "PROBECTL_EBPF_BUS_ALLOW_PLAINTEXT=true")
		out, err := cmd.CombinedOutput()
		if ctx.Err() != nil || (err != nil && mustSucceed) {
			t.Fatalf("%s agent run: %v\n%s", name, err, out)
		}
		return string(out)
	}

	refused := run("refused", []string{"127.0.0.1:1"}, writeFixture("flows.json", flows), false)
	kept, _ := filepath.Glob(filepath.Join(spool, "final-flush-*.json"))
	if len(kept) != 1 || !strings.Contains(refused, "undelivered final flush spooled") {
		t.Fatalf("the refused shutdown flush was not kept (%v):\n%s", kept, refused)
	}

	delivered := run("delivered", brokers, writeFixture("none.json", []map[string]any{}), true)
	if left, _ := filepath.Glob(filepath.Join(spool, "final-flush-*")); len(left) != 0 ||
		!strings.Contains(delivered, "spooled flush delivered") {
		t.Fatalf("the next start did not deliver and retire the batch (%v):\n%s", left, delivered)
	}

	consumer, err := bus.NewKafka(brokers, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer consumer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var mu sync.Mutex
	seen := map[string]bool{}
	go func() {
		_ = consumer.Subscribe(ctx, bus.EBPFFlowsTopic, "spool-proof-"+uuid.NewString(), func(_ context.Context, msg bus.Message) error {
			var batch ebpfv1.FlowBatch
			if proto.Unmarshal(msg.Value, &batch) != nil {
				return nil
			}
			mu.Lock()
			defer mu.Unlock()
			for _, flow := range batch.GetFlows() {
				if flow.GetTenantId() == tenant && strings.HasPrefix(flow.GetSourceAddress(), marker) {
					if flow.GetAgentId() != agentID || !strings.HasPrefix(string(msg.Key), tenant) {
						t.Errorf("delivered flow lost its identity or tenant key: %v key=%s", flow, msg.Key)
					}
					seen[flow.GetSourceAddress()] = true
				}
			}
			if len(seen) == len(flows) {
				cancel()
			}
			return nil
		})
	}()
	<-ctx.Done()
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != len(flows) {
		t.Fatalf("Kafka holds %d of the %d spooled flows", len(seen), len(flows))
	}
}
