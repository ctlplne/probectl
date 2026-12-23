// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package bus

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// Residency routing (FX-48, F34). A deployment can run several bus clusters:
// its default brokers and one set per residency plane. Routed wraps the
// default bus; once a NamespaceRouter is installed (the silo attach seam does
// it), every topic of a tenant namespace, probectl.t-<slug>.<lane>, is
// published to and consumed from the brokers that tenant's residency names.
// Shared topics stay on the default brokers. With no router installed the
// routed bus behaves as the default bus.

// NamespaceRouter places one tenant namespace's lanes.
type NamespaceRouter interface {
	// BusFor returns the bus that carries namespace's lanes, nil for the
	// default bus, or an error to refuse (fail closed).
	BusFor(ctx context.Context, namespace string) (Bus, error)
	// Buses names, by residency plane, the buses besides the default that
	// flushing, closing, health, statistics and group upkeep must cover.
	Buses() map[string]Bus
}

type namespaceRouterBox struct{ r NamespaceRouter }

var namespaceRouter atomic.Pointer[namespaceRouterBox]

// SetNamespaceRouter installs r for every routed bus (nil removes it).
func SetNamespaceRouter(r NamespaceRouter) {
	if r == nil {
		namespaceRouter.Store(nil)
		return
	}
	namespaceRouter.Store(&namespaceRouterBox{r: r})
}

// LaneBrokerRouter is a NamespaceRouter that can also name the brokers it
// places a namespace's lanes on.
type LaneBrokerRouter interface {
	LaneBrokers(ctx context.Context, namespace string) (plane string, brokers []string, err error)
}

// LaneBrokers returns the residency plane and brokers that carry a tenant
// namespace's lanes when its plane has its own brokers: a collector of that
// tenant must publish there and nowhere else. No brokers means the lanes are
// on the deployment's default bus; an error means they are refused.
func LaneBrokers(ctx context.Context, namespace string) (string, []string, error) {
	if r, ok := currentNamespaceRouter().(LaneBrokerRouter); ok {
		return r.LaneBrokers(ctx, namespace)
	}
	return "", nil, nil
}

func currentNamespaceRouter() NamespaceRouter {
	if box := namespaceRouter.Load(); box != nil {
		return box.r
	}
	return nil
}

type routedBus struct{ def Bus }

// Routed returns a bus that places each tenant namespace's topics through the
// installed NamespaceRouter and every shared topic on def.
func Routed(def Bus) Bus { return &routedBus{def: def} }

// laneNamespace returns the tenant namespace of a tenant lane,
// probectl.t-<slug>.<lane>. Tenant namespaces are "t-" plus the slug
// (tenancy.BusNamespaceFor), and no shared topic's first segment starts with
// "t-" (TestNoSharedTopicLooksLikeATenantLane), so a shared topic such as
// probectl.network.results is never taken for a namespace.
func laneNamespace(topic string) (string, bool) {
	ns, _, ok := splitNamespaced(topic)
	if !ok || !strings.HasPrefix(ns, "t-") {
		return "", false
	}
	return ns, true
}

// busFor resolves the bus carrying topic.
func (b *routedBus) busFor(ctx context.Context, topic string) (Bus, error) {
	router := currentNamespaceRouter()
	if router == nil {
		return b.def, nil
	}
	ns, ok := laneNamespace(topic)
	if !ok {
		return b.def, nil
	}
	target, err := router.BusFor(ctx, ns)
	if err != nil {
		return nil, err
	}
	if target == nil {
		return b.def, nil
	}
	return target, nil
}

// namedBus is one of the buses a routed bus spans; plane is "" for the
// default bus.
type namedBus struct {
	plane string
	bus   Bus
}

// label names the plane in an error from its bus.
func (n namedBus) label(err error) error {
	if err == nil || n.plane == "" {
		return err
	}
	return fmt.Errorf("plane %s bus: %w", n.plane, err)
}

// all lists the default bus, then each plane's bus by plane name, each client
// once.
func (b *routedBus) all() []namedBus {
	out := []namedBus{{bus: b.def}}
	router := currentNamespaceRouter()
	if router == nil {
		return out
	}
	buses := router.Buses()
	planes := make([]string, 0, len(buses))
	for plane := range buses {
		planes = append(planes, plane)
	}
	sort.Strings(planes)
	for _, plane := range planes {
		if candidate := buses[plane]; candidate != nil && !spans(out, candidate) {
			out = append(out, namedBus{plane: plane, bus: candidate})
		}
	}
	return out
}

func spans(buses []namedBus, candidate Bus) bool {
	for _, n := range buses {
		if n.bus == candidate {
			return true
		}
	}
	return false
}

func (b *routedBus) Publish(ctx context.Context, topic string, key, value []byte) error {
	target, err := b.busFor(ctx, topic)
	if err != nil {
		return err
	}
	return target.Publish(ctx, topic, key, value)
}

// PublishDurable confirms the record on the bus that carries its topic; a bus
// without confirmation publishes as Publish does.
func (b *routedBus) PublishDurable(ctx context.Context, topic string, key, value []byte) error {
	target, err := b.busFor(ctx, topic)
	if err != nil {
		return err
	}
	if durable, ok := target.(DurablePublisher); ok {
		return durable.PublishDurable(ctx, topic, key, value)
	}
	return target.Publish(ctx, topic, key, value)
}

func (b *routedBus) Subscribe(ctx context.Context, topic, group string, handler Handler) error {
	target, err := b.busFor(ctx, topic)
	if err != nil {
		return err
	}
	return target.Subscribe(ctx, topic, group, handler)
}

func (b *routedBus) SubscribeBatch(ctx context.Context, topic, group string, handler BatchHandler) error {
	target, err := b.busFor(ctx, topic)
	if err != nil {
		return err
	}
	return SubscribeBatch(ctx, target, topic, group, handler)
}

// Close closes every bus at once, each draining what it buffered.
func (b *routedBus) Close() error {
	buses := b.all()
	errs := make([]error, len(buses))
	var wg sync.WaitGroup
	for i, n := range buses {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = n.label(n.bus.Close())
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

// Flush flushes every bus that buffers.
func (b *routedBus) Flush(ctx context.Context) error {
	var errs []error
	for _, n := range b.all() {
		if flusher, ok := n.bus.(Flusher); ok {
			errs = append(errs, n.label(flusher.Flush(ctx)))
		}
	}
	return errors.Join(errs...)
}

// Healthy probes every bus that can be probed and names the plane whose
// brokers fail.
func (b *routedBus) Healthy(ctx context.Context) error {
	var errs []error
	for _, n := range b.all() {
		if probe, ok := n.bus.(interface{ Healthy(context.Context) error }); ok {
			errs = append(errs, n.label(probe.Healthy(ctx)))
		}
	}
	return errors.Join(errs...)
}

func (b *routedBus) WaitForSubscribers(ctx context.Context, topic string, n int) bool {
	target, err := b.busFor(ctx, topic)
	if err != nil {
		return false
	}
	if waiter, ok := target.(SubscriberWaiter); ok {
		return waiter.WaitForSubscribers(ctx, topic, n)
	}
	return true
}

// ListEmptyGroups lists the empty groups of every bus; a bus that cannot be
// listed is reported alongside what the others hold.
func (b *routedBus) ListEmptyGroups(ctx context.Context) ([]string, error) {
	var groups []string
	var errs []error
	for _, n := range b.all() {
		if janitor, ok := n.bus.(GroupJanitor); ok {
			found, err := janitor.ListEmptyGroups(ctx)
			groups = append(groups, found...)
			errs = append(errs, n.label(err))
		}
	}
	return groups, errors.Join(errs...)
}

// DeleteGroups asks every bus to delete the groups; a bus that does not hold
// a group skips it.
func (b *routedBus) DeleteGroups(ctx context.Context, groups []string) ([]string, error) {
	var deleted []string
	var errs []error
	for _, n := range b.all() {
		if janitor, ok := n.bus.(GroupJanitor); ok {
			gone, err := janitor.DeleteGroups(ctx, groups)
			deleted = append(deleted, gone...)
			errs = append(errs, n.label(err))
		}
	}
	return deleted, errors.Join(errs...)
}

func (b *routedBus) Stats() PublishStats {
	var sum PublishStats
	for _, n := range b.all() {
		if reporter, ok := n.bus.(StatsReporter); ok {
			s := reporter.Stats()
			sum.Produced += s.Produced
			sum.Failed += s.Failed
			sum.Shed += s.Shed
			sum.Buffered += s.Buffered
			sum.HandlerErrors += s.HandlerErrors
			sum.HandlerPanics += s.HandlerPanics
			sum.AckErrors += s.AckErrors
			sum.AckUnconfirmed += s.AckUnconfirmed
			sum.NakErrors += s.NakErrors
			sum.NakUnconfirmed += s.NakUnconfirmed
		}
	}
	return sum
}

// ConsumerLag reports the largest lag of any bus.
func (b *routedBus) ConsumerLag() (int64, int, bool) {
	var maxLag int64
	var assignments int
	known := false
	for _, n := range b.all() {
		if reporter, ok := n.bus.(LagReporter); ok {
			if lag, count, ok := reporter.ConsumerLag(); ok {
				known = true
				maxLag = max(maxLag, lag)
				assignments += count
			}
		}
	}
	return maxLag, assignments, known
}

func (b *routedBus) PublishFailures() (uint64, uint64, error) {
	var failed, shed uint64
	var last error
	for _, n := range b.all() {
		if reporter, ok := n.bus.(PublishFailureReporter); ok {
			f, s, err := reporter.PublishFailures()
			failed, shed = failed+f, shed+s
			if err != nil {
				last = n.label(err)
			}
		}
	}
	return failed, shed, last
}

func (b *routedBus) NoSubscriberDrops() uint64 {
	var drops uint64
	for _, n := range b.all() {
		if reporter, ok := n.bus.(NoSubscriberReporter); ok {
			drops += reporter.NoSubscriberDrops()
		}
	}
	return drops
}

// topicEnsurer is what a broker-backed bus offers for creating lanes.
type topicEnsurer interface {
	EnsureTopics(ctx context.Context, topics []string, partitions int32, replication int16) ([]string, error)
	TopicsMissing(ctx context.Context, topics []string) ([]string, error)
}

// topicGroup is the topics one bus carries.
type topicGroup struct {
	namedBus
	topics []string
}

// byBus groups topics by the bus that carries them, in first-seen order.
func (b *routedBus) byBus(ctx context.Context, topics []string) ([]topicGroup, error) {
	spanned := b.all()
	var groups []topicGroup
	for _, topic := range topics {
		target, err := b.busFor(ctx, topic)
		if err != nil {
			return nil, err
		}
		i := 0
		for i < len(groups) && groups[i].bus != target {
			i++
		}
		if i == len(groups) {
			n := namedBus{bus: target}
			for _, s := range spanned {
				if s.bus == target {
					n = s
				}
			}
			groups = append(groups, topicGroup{namedBus: n})
		}
		groups[i].topics = append(groups[i].topics, topic)
	}
	return groups, nil
}

// TopicsMissing asks each bus about the topics it carries.
func (b *routedBus) TopicsMissing(ctx context.Context, topics []string) ([]string, error) {
	groups, err := b.byBus(ctx, topics)
	if err != nil {
		return nil, err
	}
	var missing []string
	for _, g := range groups {
		if ensurer, ok := g.bus.(topicEnsurer); ok {
			found, err := ensurer.TopicsMissing(ctx, g.topics)
			if err != nil {
				return nil, g.label(err)
			}
			missing = append(missing, found...)
		}
	}
	return missing, nil
}

// EnsureTopics creates each topic on the bus that carries it.
func (b *routedBus) EnsureTopics(ctx context.Context, topics []string, partitions int32, replication int16) ([]string, error) {
	groups, err := b.byBus(ctx, topics)
	if err != nil {
		return nil, err
	}
	var created []string
	for _, g := range groups {
		if ensurer, ok := g.bus.(topicEnsurer); ok {
			made, err := ensurer.EnsureTopics(ctx, g.topics, partitions, replication)
			if err != nil {
				return created, g.label(err)
			}
			created = append(created, made...)
		}
	}
	return created, nil
}
