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
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestABatchHoldsWhatWaitsForOneKey: while a handler works, messages wait. It gets
// all of them next, in order, and never those of two keys in one call.
func TestABatchHoldsWhatWaitsForOneKey(t *testing.T) {
	b := NewMemory()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var mu sync.Mutex
	var calls [][]string
	got := func() (all []string) {
		mu.Lock()
		defer mu.Unlock()
		for _, call := range calls {
			all = append(all, call...)
		}
		return all
	}
	working, goOn := make(chan struct{}), make(chan struct{})
	go func() {
		_ = SubscribeBatch(ctx, Routed(b), FlowEventsTopic, "store", func(_ context.Context, msgs []Message) []error {
			var call []string
			for _, msg := range msgs {
				call = append(call, string(msg.Key)+string(msg.Value))
			}
			mu.Lock()
			calls = append(calls, call)
			first := len(calls) == 1
			mu.Unlock()
			if first {
				close(working)
				<-goOn
			}
			return make([]error, len(msgs))
		})
	}()
	if !b.WaitForSubscribers(ctx, FlowEventsTopic, 1) {
		t.Fatal("no subscriber")
	}
	send := func(key, value string) {
		if err := b.Publish(ctx, FlowEventsTopic, []byte(key), []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	send("a", "0")
	<-working
	for i := range 3 {
		send("a", fmt.Sprint(i+1))
		send("b", fmt.Sprint(i+1))
	}
	close(goOn)
	for deadline := time.Now().Add(5 * time.Second); len(got()) < 7 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	want := [][]string{{"a0"}, {"a1", "a2", "a3"}, {"b1", "b2", "b3"}}
	if !slices.EqualFunc(calls, want, slices.Equal) {
		t.Errorf("the handler got %v, want %v", calls, want)
	}
}

// TestOneBadMessageDoesNotFailItsBatch: a panic, or an answer that does not fit,
// sends the messages one by one, and only the bad one fails.
func TestOneBadMessageDoesNotFailItsBatch(t *testing.T) {
	msgs := []Message{{Value: []byte("1")}, {Value: []byte("poison")}, {Value: []byte("3")}}
	for name, bad := range map[string]func() []error{
		"a panic":          func() []error { panic("poison") },
		"a missing answer": func() []error { return nil },
	} {
		var panics atomic.Uint64
		errs := recoverBatch(t.Context(), func(_ context.Context, msgs []Message) []error {
			for _, msg := range msgs {
				if string(msg.Value) == "poison" {
					return bad()
				}
			}
			return make([]error, len(msgs))
		}, msgs, &panics)
		if len(errs) != 3 || errs[0] != nil || errs[1] == nil || errs[2] != nil {
			t.Errorf("%s: %v", name, errs)
		}
		if want := map[bool]uint64{true: 1, false: 0}[name == "a panic"]; panics.Load() != want {
			t.Errorf("%s: %d panics counted, want %d", name, panics.Load(), want)
		}
	}
}

// TestAFailedMessageOfABatchComesAgain: the others of its batch do not.
func TestAFailedMessageOfABatchComesAgain(t *testing.T) {
	b := NewMemory()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var mu sync.Mutex
	seen := map[string]int{}
	go func() {
		_ = b.SubscribeBatch(ctx, FlowEventsTopic, "store", func(_ context.Context, msgs []Message) []error {
			mu.Lock()
			defer mu.Unlock()
			errs := make([]error, len(msgs))
			for i, msg := range msgs {
				seen[string(msg.Value)]++
				if string(msg.Value) == "late" && seen["late"] < 3 {
					errs[i] = errors.New("the store is away")
				}
			}
			return errs
		})
	}()
	if !b.WaitForSubscribers(ctx, FlowEventsTopic, 1) {
		t.Fatal("no subscriber")
	}
	for _, value := range []string{"one", "late", "two"} {
		if err := b.Publish(ctx, FlowEventsTopic, []byte("a"), []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if seen["one"] != 1 || seen["two"] != 1 || seen["late"] != 3 {
		t.Errorf("deliveries: %v", seen)
	}
}
