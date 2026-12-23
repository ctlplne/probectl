// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package bus

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/testsupport"
)

// TestBatchesOnRealBrokers: a consumer that takes a tenth of a second for each call would need half
// a minute for 300 messages one by one. In batches it has them in a fraction of that, in the order
// of each key. What it finished does not come again after a restart, and what it failed does.
func TestBatchesOnRealBrokers(t *testing.T) {
	topic := fmt.Sprintf("probectl.test-%d.batches", time.Now().UnixNano())
	t.Run("nats", func(t *testing.T) {
		proveBatches(t, topic, func(t *testing.T) Bus { return testNATS(t) })
	})
	t.Run("kafka", func(t *testing.T) {
		brokers := testsupport.KafkaBrokers()
		if len(brokers) == 0 {
			testsupport.SkipOrFatal(t, "no Kafka brokers configured")
		}
		open := func(t *testing.T) Bus {
			b, err := NewKafka(brokers, 0)
			if err != nil {
				t.Fatal(err)
			}
			return b.WithSubscribeWorkers(4)
		}
		b := open(t)
		defer func() { _ = b.Close() }()
		if _, err := b.(*Kafka).EnsureTopics(t.Context(), []string{topic}, 1, 1); err != nil {
			t.Fatal(err)
		}
		proveBatches(t, topic, open)
	})
}

func proveBatches(t *testing.T, topic string, open func(t *testing.T) Bus) {
	t.Helper()
	const each = 150
	producer := open(t)
	defer func() { _ = producer.Close() }()
	for i := range each {
		for _, tenant := range []string{"red", "blue"} {
			if err := PublishDurable(t.Context(), producer, topic, []byte(tenant), []byte(fmt.Sprintf("%s-%03d", tenant, i))); err != nil {
				t.Fatal(err)
			}
		}
	}
	// consume reads until enough came, or for a while when less is expected.
	consume := func(want int, wait time.Duration, fail string) (got map[string][]string, calls int) {
		t.Helper()
		b := open(t)
		defer func() { _ = b.Close() }()
		ctx, cancel := context.WithTimeout(t.Context(), wait)
		defer cancel()
		var mu sync.Mutex
		got = map[string][]string{}
		done := make(chan error, 1)
		go func() {
			done <- SubscribeBatch(ctx, b, topic, "store", func(_ context.Context, msgs []Message) []error {
				time.Sleep(100 * time.Millisecond)
				mu.Lock()
				defer mu.Unlock()
				calls++
				errs := make([]error, len(msgs))
				total := 0
				for i, msg := range msgs {
					key := string(msg.Key)
					if msg.DeliveryID == "" || slices.ContainsFunc(msgs, func(m Message) bool { return string(m.Key) != key }) {
						t.Errorf("a call without delivery IDs, or with two keys: %v", msg)
					}
					if string(msg.Value) == fail {
						errs[i] = errors.New("the store refuses it")
						continue
					}
					got[key] = append(got[key], string(msg.Value))
				}
				for _, values := range got {
					total += len(values)
				}
				if total >= want {
					time.AfterFunc(time.Second, cancel) // time for the last commits
				}
				return errs
			})
		}()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		return got, calls
	}

	// The last message of blue fails, so blue's others are done and it is not.
	last := fmt.Sprintf("blue-%03d", each-1)
	got, calls := consume(2*each-1, 40*time.Second, last)
	for tenant, want := range map[string]int{"red": each, "blue": each - 1} {
		if len(got[tenant]) != want || !slices.IsSorted(got[tenant]) {
			t.Errorf("%s: %d messages, want %d in order", tenant, len(got[tenant]), want)
		}
	}
	if calls > each {
		t.Errorf("%d calls for %d messages", calls, 2*each)
	}
	t.Logf("%d messages in %d calls", 2*each-1, calls)

	again, _ := consume(1, 20*time.Second, "")
	if !slices.Contains(again["blue"], last) || len(again["blue"])+len(again["red"]) > 2 {
		t.Errorf("after a restart %v came again, want the failed %s", again, last)
	}
}
