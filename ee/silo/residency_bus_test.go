// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package silo

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kfake"

	"github.com/ctlplne/probectl/internal/bus"
)

func kafkaCluster(t *testing.T) (*bus.Kafka, []string) {
	t.Helper()
	cluster, err := kfake.NewCluster()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cluster.Close)
	client, err := bus.NewKafka(cluster.ListenAddrs(), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client, cluster.ListenAddrs()
}

// FX-48 (F34): a plane's brokers are configured per plane, and a plane may not
// both pin its bus and declare the default bus in-region.
func TestPlaneBusConfiguration(t *testing.T) {
	opened := 0
	open := func([]string) (bus.Bus, error) { opened++; return bus.NewMemory(), nil }
	planes := twoPlanes(t)
	if err := ConfigurePlaneBuses(planes, "eu=kafka-eu-1:9093, kafka-eu-2:9093", open); err != nil {
		t.Fatal(err)
	}
	if opened != 1 || planes["eu"].Placement()[StoreBus] != PlacementPinned ||
		strings.Join(planes["eu"].BusBrokers, ",") != "kafka-eu-1:9093,kafka-eu-2:9093" {
		t.Fatalf("eu bus: %+v", planes["eu"])
	}
	for _, tc := range []struct{ inRegion, brokers, want string }{
		{"", "mars=kafka:9093", "unknown plane"},
		{"", "eu= , ", "no bus brokers"},
		{"eu=bus", "eu=kafka-eu:9093", "both pins and declares"},
	} {
		planes := twoPlanes(t)
		if err := ConfigureResidency(planes, "", tc.inRegion); err != nil {
			t.Fatal(err)
		}
		if err := ConfigurePlaneBuses(planes, tc.brokers, open); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("in-region=%q brokers=%q: %v, want %q", tc.inRegion, tc.brokers, err, tc.want)
		}
	}
}

// A pinned tenant's lanes are created on, published to and consumed from its
// plane's own Kafka cluster; an unpinned tenant and the shared lanes stay on
// the default cluster; a plane that cannot carry the lane, or a namespace no
// tenant owns, gets nothing. Two in-process Kafka clusters stand in for the
// two regions' brokers.
func TestResidencyBusKeepsPinnedLanesOnTheirPlanesBrokers(t *testing.T) {
	defaultBus, _ := kafkaCluster(t)
	euBus, _ := kafkaCluster(t)
	planes := map[string]DataPlane{
		"eu": {Name: "eu", CHURL: "https://ch-eu:8443", Bus: euBus},
		"us": {Name: "us", CHURL: "https://ch-us:8443", InRegion: map[string]bool{StoreBus: true}},
		"ap": {Name: "ap", CHURL: "https://ch-ap:8443"},
	}
	refreshes := 0
	residencies := map[string]string{"t-eu": "eu", "t-us": "us", "t-ap": "ap", "t-pooled": ""}
	router := &residencyBus{planes: planes, now: time.Now, index: func(context.Context) (map[string]string, error) {
		refreshes++
		return residencies, nil
	}}
	bus.SetNamespaceRouter(router)
	t.Cleanup(func() { bus.SetNamespaceRouter(nil) })
	routed := bus.Routed(defaultBus)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	euLane, _ := bus.TopicFor("t-eu", bus.NetworkResultsTopic)
	usLane, _ := bus.TopicFor("t-us", bus.NetworkResultsTopic)
	ensurer := routed.(interface {
		EnsureTopics(context.Context, []string, int32, int16) ([]string, error)
	})
	if _, err := ensurer.EnsureTopics(ctx, []string{euLane, usLane, bus.NetworkResultsTopic}, 1, 1); err != nil {
		t.Fatal(err)
	}
	if missing, err := euBus.TopicsMissing(ctx, []string{euLane}); err != nil || len(missing) != 0 {
		t.Fatalf("the eu lane was not created on eu's brokers: %v %v", missing, err)
	}
	if missing, err := defaultBus.TopicsMissing(ctx, []string{euLane}); err != nil || len(missing) != 1 {
		t.Fatalf("the eu lane exists on the default brokers: %v %v", missing, err)
	}
	if missing, err := defaultBus.TopicsMissing(ctx, []string{usLane, bus.NetworkResultsTopic}); err != nil || len(missing) != 0 {
		t.Fatalf("the declared and shared lanes were not created on the default brokers: %v %v", missing, err)
	}

	if err := routed.Publish(ctx, euLane, []byte("t-eu"), []byte("eu result")); err != nil {
		t.Fatal(err)
	}
	if err := routed.(bus.Flusher).Flush(ctx); err != nil {
		t.Fatal(err)
	}
	received := make(chan string, 1)
	subCtx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		_ = routed.Subscribe(subCtx, euLane, "residency-proof", func(_ context.Context, m bus.Message) error {
			select {
			case received <- string(m.Value):
			default:
			}
			return nil
		})
	}()
	select {
	case got := <-received:
		if got != "eu result" {
			t.Fatalf("consumed %q", got)
		}
	case <-ctx.Done():
		t.Fatal("the eu lane's record was not consumed from eu's brokers")
	}

	apLane, _ := bus.TopicFor("t-ap", bus.NetworkResultsTopic)
	if err := routed.Publish(ctx, apLane, nil, []byte("x")); !errors.Is(err, ErrResidencyUnaccounted) {
		t.Fatalf("a lane its plane cannot carry was published: %v", err)
	}
	before := refreshes
	strangerLane, _ := bus.TopicFor("t-stranger", bus.NetworkResultsTopic)
	if err := routed.Publish(ctx, strangerLane, nil, []byte("x")); !errors.Is(err, ErrResidencyUnaccounted) || refreshes != before+1 {
		t.Fatalf("an unknown namespace was published, or the index was not re-read for it: %v (%d re-reads)", err, refreshes-before)
	}
}
