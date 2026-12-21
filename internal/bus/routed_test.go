// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package bus

import (
	"context"
	"errors"
	"sort"
	"sync"
	"testing"
)

// recordingBus records what reaches it and offers the optional capabilities
// a broker-backed bus has.
type recordingBus struct {
	mu        sync.Mutex
	published []string
	subscribe []string
	ensured   []string
	flushed   int
	produced  uint64
}

func (b *recordingBus) Publish(_ context.Context, topic string, _, _ []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.published = append(b.published, topic)
	return nil
}

func (b *recordingBus) Subscribe(_ context.Context, topic, _ string, _ Handler) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.subscribe = append(b.subscribe, topic)
	return nil
}

func (b *recordingBus) Close() error { return nil }

func (b *recordingBus) Flush(context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.flushed++
	return nil
}

func (b *recordingBus) Stats() PublishStats {
	b.mu.Lock()
	defer b.mu.Unlock()
	return PublishStats{Produced: b.produced}
}

func (b *recordingBus) TopicsMissing(_ context.Context, topics []string) ([]string, error) {
	return topics, nil
}

func (b *recordingBus) EnsureTopics(_ context.Context, topics []string, _ int32, _ int16) ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ensured = append(b.ensured, topics...)
	return topics, nil
}

var errLaneRefused = errors.New("lane refused")

// laneRouter pins namespace t-eu to plane, keeps t-pooled on the default bus
// and refuses t-ap.
type laneRouter struct{ plane Bus }

func (r laneRouter) BusFor(_ context.Context, namespace string) (Bus, error) {
	switch namespace {
	case "t-eu":
		return r.plane, nil
	case "t-ap":
		return nil, errLaneRefused
	default:
		return nil, nil
	}
}

func (r laneRouter) Buses() map[string]Bus { return map[string]Bus{"eu": r.plane, "eu-again": r.plane} }

// FX-48 (F34): a pinned tenant's lanes are published, consumed and created on
// its plane's brokers; shared lanes and other tenants stay on the default bus;
// a refused lane gets nothing; flushing and statistics cover every bus.
func TestRoutedBusPlacesEachNamespacesLanesOnItsPlane(t *testing.T) {
	ctx := context.Background()
	def, plane := &recordingBus{produced: 2}, &recordingBus{produced: 3}
	routed := Routed(def)
	eu, _ := TopicFor("t-eu", NetworkResultsTopic)
	pooled, _ := TopicFor("t-pooled", NetworkResultsTopic)
	ap, _ := TopicFor("t-ap", NetworkResultsTopic)
	if err := routed.Publish(ctx, eu, nil, nil); err != nil || len(def.published) != 1 {
		t.Fatal("with no router installed, the routed bus is the default bus")
	}
	SetNamespaceRouter(laneRouter{plane: plane})
	t.Cleanup(func() { SetNamespaceRouter(nil) })

	for _, topic := range []string{eu, pooled, NetworkResultsTopic} {
		if err := routed.Publish(ctx, topic, nil, nil); err != nil {
			t.Fatal(err)
		}
		if err := routed.(DurablePublisher).PublishDurable(ctx, topic, nil, nil); err != nil {
			t.Fatal(err)
		}
		if err := routed.Subscribe(ctx, topic, "g", nil); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{eu, eu}; !equal(plane.published, want) || !equal(plane.subscribe, []string{eu}) {
		t.Fatalf("plane got published=%v subscribed=%v", plane.published, plane.subscribe)
	}
	if len(def.published) != 5 || len(def.subscribe) != 2 {
		t.Fatalf("default got published=%v subscribed=%v", def.published, def.subscribe)
	}
	if err := routed.Publish(ctx, ap, nil, nil); !errors.Is(err, errLaneRefused) {
		t.Fatalf("a refused lane was published: %v", err)
	}
	if err := routed.Subscribe(ctx, ap, "g", nil); !errors.Is(err, errLaneRefused) {
		t.Fatalf("a refused lane was consumed: %v", err)
	}

	ensurer := routed.(interface {
		EnsureTopics(context.Context, []string, int32, int16) ([]string, error)
		TopicsMissing(context.Context, []string) ([]string, error)
	})
	created, err := ensurer.EnsureTopics(ctx, []string{eu, pooled, NetworkResultsTopic}, 1, 1)
	if err != nil || len(created) != 3 || !equal(plane.ensured, []string{eu}) || !equal(def.ensured, []string{pooled, NetworkResultsTopic}) {
		t.Fatalf("topics not created where their lanes run: created=%v plane=%v default=%v %v", created, plane.ensured, def.ensured, err)
	}
	if _, err := ensurer.TopicsMissing(ctx, []string{ap}); !errors.Is(err, errLaneRefused) {
		t.Fatalf("a refused lane's topics were looked up: %v", err)
	}
	if err := routed.(Flusher).Flush(ctx); err != nil || def.flushed != 1 || plane.flushed != 1 {
		t.Fatalf("flush did not cover every bus: %d %d %v", def.flushed, plane.flushed, err)
	}
	if got := routed.(StatsReporter).Stats().Produced; got != 5 {
		t.Fatalf("stats did not sum the buses: %d", got)
	}
}

func equal(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	a, b := append([]string(nil), got...), append([]string(nil), want...)
	sort.Strings(a)
	sort.Strings(b)
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Routing tells a tenant lane from a shared topic by its "t-" namespace
// segment, so no shared topic may start that way.
func TestNoSharedTopicLooksLikeATenantLane(t *testing.T) {
	for _, topic := range AllTopics() {
		if ns, ok := laneNamespace(topic); ok {
			t.Errorf("shared topic %s would route as tenant namespace %q", topic, ns)
		}
		lane, err := TopicFor("t-acme", topic)
		if err != nil {
			continue
		}
		if ns, ok := laneNamespace(lane); !ok || ns != "t-acme" {
			t.Errorf("tenant lane %s routes as %q %v", lane, ns, ok)
		}
	}
}

// sickBus is a plane bus whose brokers are down.
type sickBus struct {
	recordingBus
	closed bool
}

var errBrokersDown = errors.New("brokers unreachable")

func (b *sickBus) Healthy(context.Context) error { return errBrokersDown }

func (b *sickBus) Close() error { b.closed = true; return errBrokersDown }

func (b *sickBus) ListEmptyGroups(context.Context) ([]string, error) { return nil, errBrokersDown }

func (b *sickBus) DeleteGroups(context.Context, []string) ([]string, error) {
	return nil, errBrokersDown
}

type planeRouter map[string]Bus

func (r planeRouter) BusFor(context.Context, string) (Bus, error) { return nil, nil }

func (r planeRouter) Buses() map[string]Bus { return r }

// healthyBus is a default bus that answers health probes and group upkeep.
type healthyBus struct {
	recordingBus
	closed  bool
	deleted []string
}

func (b *healthyBus) Healthy(context.Context) error { return nil }

func (b *healthyBus) Close() error { b.closed = true; return nil }

func (b *healthyBus) ListEmptyGroups(context.Context) ([]string, error) {
	return []string{"view-gone"}, nil
}

func (b *healthyBus) DeleteGroups(_ context.Context, groups []string) ([]string, error) {
	b.deleted = append(b.deleted, groups...)
	return groups, nil
}

// One plane's brokers being down is named in health and upkeep errors, and
// never stops the other buses from being closed or tended.
func TestRoutedBusNamesTheFailingPlaneAndTendsTheRest(t *testing.T) {
	ctx := context.Background()
	def, sick := &healthyBus{}, &sickBus{}
	SetNamespaceRouter(planeRouter{"eu": sick})
	t.Cleanup(func() { SetNamespaceRouter(nil) })
	routed := Routed(def)

	err := routed.(interface{ Healthy(context.Context) error }).Healthy(ctx)
	if !errors.Is(err, errBrokersDown) || err.Error() != "plane eu bus: brokers unreachable" {
		t.Fatalf("health = %v, want the eu plane named", err)
	}
	janitor := routed.(GroupJanitor)
	groups, err := janitor.ListEmptyGroups(ctx)
	if !errors.Is(err, errBrokersDown) || !equal(groups, []string{"view-gone"}) {
		t.Fatalf("listing = %v %v, want the default bus's groups and the eu failure", groups, err)
	}
	deleted, err := janitor.DeleteGroups(ctx, []string{"view-gone"})
	if !errors.Is(err, errBrokersDown) || !equal(deleted, []string{"view-gone"}) || !equal(def.deleted, []string{"view-gone"}) {
		t.Fatalf("deletion = %v %v, want the default bus tended despite eu", deleted, err)
	}
	if err := routed.Close(); !errors.Is(err, errBrokersDown) || !def.closed || !sick.closed {
		t.Fatalf("close = %v (default closed %v, eu closed %v), want both closed", err, def.closed, sick.closed)
	}
}
