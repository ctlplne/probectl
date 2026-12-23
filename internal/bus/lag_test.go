// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package bus

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kfake"
)

func awaitLag(t *testing.T, b LagReporter, what string, want func(lag int64, assignments int, ok bool) bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		lag, assignments, ok := b.ConsumerLag()
		if want(lag, assignments, ok) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: lag %d over %d assignments, available %v", what, lag, assignments, ok)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// proveLagShowsAStuckConsumer drives one consumer that hangs in its handler
// beside one that is idle. The lag used to be noted when records arrived, and
// both consumers wrote the same number: the hung one received nothing more, so
// the backlog behind it was reported as whatever its last batch, or the idle
// neighbor, had said.
func proveLagShowsAStuckConsumer(t *testing.T, b interface {
	Bus
	LagReporter
}, busy, idle, run string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	entered, release := make(chan struct{}, 1), make(chan struct{})
	go func() {
		_ = b.Subscribe(ctx, busy, "lag-stuck-"+run, func(ctx context.Context, _ Message) error {
			select {
			case entered <- struct{}{}:
			default:
			}
			select {
			case <-release:
			case <-ctx.Done():
			}
			return nil
		})
	}()
	go func() {
		_ = b.Subscribe(ctx, idle, "lag-idle-"+run, func(context.Context, Message) error { return nil })
	}()
	awaitLag(t, b, "two idle consumers", func(lag int64, n int, ok bool) bool { return ok && lag == 0 && n >= 2 }) // one or more partitions each

	publish := func(count int) {
		t.Helper()
		for range count {
			if err := b.Publish(ctx, busy, []byte("tenant-a"), []byte("x")); err != nil {
				t.Fatal(err)
			}
		}
	}
	publish(1)
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("the record never reached the handler")
	}
	publish(40) // these pile up behind the hung handler
	awaitLag(t, b, "a hung consumer", func(lag int64, _ int, ok bool) bool { return ok && lag >= 41 })
	close(release)
	awaitLag(t, b, "a consumer that caught up", func(lag int64, _ int, ok bool) bool { return ok && lag == 0 })

	cancel()
	awaitLag(t, b, "no consumer left", func(_ int64, n int, ok bool) bool { return !ok && n == 0 })
}

func TestKafkaLagShowsAStuckConsumer(t *testing.T) {
	cluster, err := kfake.NewCluster(kfake.SeedTopics(1, NetworkResultsTopic, OTLPMetricsTopic))
	if err != nil {
		t.Fatal(err)
	}
	defer cluster.Close()
	b, err := NewKafka(cluster.ListenAddrs(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	b.every = 25 * time.Millisecond
	proveLagShowsAStuckConsumer(t, b, NetworkResultsTopic, OTLPMetricsTopic, "kfake")
}

// An unanswered question is not a zero, and one unmeasured consumer makes the
// whole number unavailable: the reading exists to be alerted on.
func TestLagIsUnavailableWhileAnyConsumerIsUnmeasured(t *testing.T) {
	book := &lagBook{every: 10 * time.Millisecond}
	ctx, cancel := context.WithCancel(t.Context())
	fail := make(chan bool, 1)
	fail <- false
	done := make(chan struct{})
	go func() {
		defer close(done)
		book.watch(ctx, func(context.Context) (int64, int, error) {
			broken := <-fail
			fail <- broken
			if broken {
				return 0, 0, errors.New("the broker does not answer")
			}
			return 7, 1, nil
		})
	}()
	awaitLag(t, book, "a measured consumer", func(lag int64, n int, ok bool) bool { return ok && lag == 7 && n == 1 })
	<-fail
	fail <- true
	awaitLag(t, book, "a broker that stopped answering", func(lag int64, _ int, ok bool) bool { return !ok && lag == 0 })
	cancel()
	<-done
	if lag, n, ok := book.ConsumerLag(); ok || lag != 0 || n != 0 {
		t.Fatalf("a finished consumer is still counted: %d over %d, %v", lag, n, ok)
	}
}
