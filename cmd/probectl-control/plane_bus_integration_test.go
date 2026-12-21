// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration && !probectl_core

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/logging"
	"github.com/ctlplne/probectl/internal/objectstore"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testsupport"
)

// TestPinnedTenantLanesRunOnTheirPlanesBrokers (FX-48, F34) drives the
// shipped wiring: the configuration, each plane's bus client, the silo attach
// every command runs, and the result bus serve opens. The deployment's
// default brokers are the real bus; the eu plane's brokers are a second one;
// the ap plane's brokers are unreachable. An eu tenant's lanes are created,
// published and consumed on eu's brokers and never exist on the default
// brokers; a pooled tenant's lanes stay on the default brokers; a us tenant,
// whose plane accounts for no bus, is refused; registering an eu collector
// names eu's brokers; and the bus health probe names the plane whose brokers
// are down.
//
// Kafka: the default is PROBECTL_TEST_KAFKA and eu is PROBECTL_TEST_KAFKA_PLANE.
// NATS: the default is PROBECTL_TEST_NATS and eu is PROBECTL_TEST_NATS_PLANE.
// CI boots the second Kafka and NATS for the lane that runs this package.
func TestPinnedTenantLanesRunOnTheirPlanesBrokers(t *testing.T) {
	for _, tc := range []struct{ mode, defaultEnv, planeEnv, unreachable string }{
		{"kafka", "PROBECTL_TEST_KAFKA", "PROBECTL_TEST_KAFKA_PLANE", "127.0.0.1:1"},
		{"nats", "PROBECTL_TEST_NATS", "PROBECTL_TEST_NATS_PLANE", "nats://127.0.0.1:1"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			defaultBrokers := splitNonEmpty(os.Getenv(tc.defaultEnv))
			planeBrokers := splitNonEmpty(os.Getenv(tc.planeEnv))
			if len(defaultBrokers) == 0 || len(planeBrokers) == 0 {
				testsupport.SkipOrFatal(t, "%s and %s must name two %s clusters — the plane bus receipt needs a real bus per region",
					tc.defaultEnv, tc.planeEnv, tc.mode)
			}
			planeBusReceipt(t, tc.mode, defaultBrokers, planeBrokers, tc.unreachable)
		})
	}
}

// laneLister reads which lanes a bus's brokers hold.
type laneLister interface {
	bus.Bus
	TopicsMissing(ctx context.Context, topics []string) ([]string, error)
}

func planeBusReceipt(t *testing.T, mode string, defaultBrokers, planeBrokers []string, unreachable string) {
	db := setupBootstrapAdminDB(t)
	pool := db.Pool()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	stamp := time.Now().UnixNano()
	mk := func(name, model, residency string) (string, string) {
		t.Helper()
		slug := fmt.Sprintf("planebus-%s-%s-%d", mode, name, stamp)
		var id string
		if err := pool.QueryRow(ctx, `INSERT INTO tenants (slug, name, isolation_model, residency) VALUES ($1, $1, $2, $3) RETURNING id::text`,
			slug, model, residency).Scan(&id); err != nil {
			t.Fatalf("tenant %s: %v", name, err)
		}
		t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM tenants WHERE id = $1::uuid`, id) })
		return id, tenancy.BusNamespaceFor(slug)
	}
	eu, euNS := mk("eu", "hybrid", "eu")
	us, _ := mk("us", "hybrid", "us")
	_, pooledNS := mk("pooled", "pooled", "")

	env := map[string]string{
		"PROBECTL_DATABASE_URL":         "postgres://probectl:test-only@localhost:5432/probectl?sslmode=require",
		"PROBECTL_SESSION_HMAC_KEY":     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		"PROBECTL_BUS_MODE":             mode,
		"PROBECTL_BUS_BROKERS":          strings.Join(defaultBrokers, ","),
		"PROBECTL_BUS_ALLOW_PLAINTEXT":  "true",
		"PROBECTL_BUS_TOPIC_PARTITIONS": "1",
		"PROBECTL_DATAPLANES":           "eu=https://ch-eu:8443;us=https://ch-us:8443;ap=https://ch-ap:8443",
		// Named, never read: no ClickHouse is reached here.
		"PROBECTL_OTELSTORE_MODE":             "clickhouse",
		"PROBECTL_OTELSTORE_URL":              "https://clickhouse.example:8443",
		"PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE": "/run/secrets/ch.json",
		"PROBECTL_DATAPLANE_BASIC_AUTH_FILES": "eu=/run/secrets/ch-eu.json;us=/run/secrets/ch-us.json;ap=/run/secrets/ch-ap.json",
		"PROBECTL_DATAPLANE_BUS_BROKERS":      "eu=" + strings.Join(planeBrokers, ",") + ";ap=" + unreachable,
		"PROBECTL_DATAPLANE_IN_REGION":        "eu=postgres,metrics,objects;ap=postgres,metrics,objects",
		"PROBECTL_TSDB_MODE":                  "memory",
	}
	cfg, err := config.Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	log := logging.New(io.Discard, "error", "json")

	// What every command runs first, then what serve opens.
	if err := attachEETenancyRouter(cfg, pool, log); err != nil {
		t.Fatalf("attach: %v", err)
	}
	t.Cleanup(func() {
		tenancy.SetRouter(nil)
		bus.SetNamespaceRouter(nil)
		objectstore.SetTenantRouter(nil)
	})
	resultBus, err := openResultBus(ctx, cfg, log)
	if err != nil {
		t.Fatalf("open the result bus: %v", err)
	}
	defer resultBus.Close()
	ensureLaneTopics(ctx, log, []string{euNS, pooledNS})

	direct := func(brokers []string) laneLister {
		b, err := bus.New(cfg.BusMode, brokers, cfg.BusSecurity())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = b.Close() })
		return b.(laneLister)
	}
	defaultBrokersBus, planeBrokersBus := direct(defaultBrokers), direct(planeBrokers)
	euLanes, pooledLanes := busLaneTopics([]string{euNS}), busLaneTopics([]string{pooledNS})
	awaitTopics(ctx, t, "eu's brokers", planeBrokersBus, euLanes)
	awaitTopics(ctx, t, "the default brokers", defaultBrokersBus, pooledLanes)
	if missing, err := defaultBrokersBus.TopicsMissing(ctx, euLanes); err != nil || len(missing) != len(euLanes) {
		t.Fatalf("the eu tenant's lanes exist on the default brokers: missing only %v of %d, %v", missing, len(euLanes), err)
	}
	t.Logf("receipt: %d lanes of %s created on eu's brokers %v, none on the default brokers %v; %s's lanes on the default brokers",
		len(euLanes), euNS, planeBrokers, defaultBrokers, pooledNS)

	// The agent transport's publish: the lane its tenant's targets name.
	lane := func(tenant string) string {
		targets, err := tenancy.CurrentRouter().TargetsFor(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		topic, err := bus.TopicFor(targets.BusNamespace, bus.NetworkResultsTopic)
		if err != nil {
			t.Fatal(err)
		}
		return topic
	}
	euLane := lane(eu)
	if err := resultBus.Publish(ctx, euLane, bus.TenantKey(eu, "agent-1"), []byte("eu result")); err != nil {
		t.Fatal(err)
	}
	if err := resultBus.(bus.Flusher).Flush(ctx); err != nil {
		t.Fatal(err)
	}
	// The silo refusal (ErrResidencyUnaccounted; core never imports ee/).
	err = resultBus.Publish(ctx, lane(us), bus.TenantKey(us, "agent-1"), []byte("us result"))
	if err == nil || !strings.Contains(err.Error(), "residency plane does not account for this store") {
		t.Fatalf("the us tenant's lane was published: %v", err)
	}
	t.Logf("receipt: the us tenant's publish is refused: %v", err)
	got := make(chan string, 1)
	subCtx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		_ = resultBus.Subscribe(subCtx, euLane, fmt.Sprintf("planebus-%d", stamp), func(_ context.Context, m bus.Message) error {
			select {
			case got <- string(m.Value):
			default:
			}
			return nil
		})
	}()
	select {
	case v := <-got:
		if v != "eu result" {
			t.Fatalf("consumed %q", v)
		}
		t.Logf("receipt: %s published and consumed on eu's brokers: %q", euLane, v)
	case <-ctx.Done():
		t.Fatal("the eu lane's record was not consumed from eu's brokers")
	}
	stop()
	if missing, err := defaultBrokersBus.TopicsMissing(ctx, []string{euLane}); err != nil || len(missing) != 1 {
		t.Fatalf("after the publish, the eu lane exists on the default brokers: %v %v", missing, err)
	}

	line := collectorBrokersLine(ctx, "flow", euNS)
	if !strings.Contains(line, "{brokers: ["+strings.Join(planeBrokers, ", ")+"]}") || !strings.Contains(line, "PROBECTL_FLOW_BUS_BROKERS") {
		t.Fatalf("collector registration for the eu tenant printed %q", line)
	}
	t.Logf("receipt: register-collector -plane flow for the eu tenant prints:\n%s", line)
	if line := collectorBrokersLine(ctx, "flow", pooledNS); line != "" {
		t.Fatalf("collector registration for the pooled tenant printed %q", line)
	}

	probeCtx, probeCancel := context.WithTimeout(ctx, 5*time.Second)
	defer probeCancel()
	health := busReachabilityProbe(resultBus)(probeCtx)
	if health == nil || !strings.HasPrefix(health.Error(), "plane ap bus: ") || strings.Contains(health.Error(), "plane eu") {
		t.Fatalf("bus health = %v, want only the ap plane named", health)
	}
	t.Logf("receipt: bus health with ap's brokers down: %v", health)
}

// awaitTopics waits until the brokers serve every topic: a topic Kafka has
// just created reports no leader for a moment, which the lookup counts as
// missing.
func awaitTopics(ctx context.Context, t *testing.T, where string, k laneLister, topics []string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		missing, err := k.TopicsMissing(ctx, topics)
		if err == nil && len(missing) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("lanes not on %s: missing %v, %v", where, missing, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
