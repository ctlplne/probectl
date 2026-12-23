// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package bus

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
)

// BatchHandler takes several messages of one key at once, in their order, and
// answers for each of them as a Handler answers for one: nil means that the
// message is safely handled, an error that it must come again.
type BatchHandler func(ctx context.Context, msgs []Message) []error

// BatchSubscriber is a bus that hands over all the messages that wait. A store
// that takes about as long for a few rows as for many falls behind for good when
// its consumer takes one message after another.
type BatchSubscriber interface {
	SubscribeBatch(ctx context.Context, topic, group string, handler BatchHandler) error
}

// maxBatchMessages bounds what one call of a BatchHandler holds in memory.
const maxBatchMessages = 256

var errBatchAnswers = errors.New("bus: the handler did not answer for every message")

// SubscribeBatch subscribes with the bus's own batches, or hands over one
// message at a time on a bus that has none.
func SubscribeBatch(ctx context.Context, b Bus, topic, group string, handler BatchHandler) error {
	if batches, ok := b.(BatchSubscriber); ok {
		return batches.SubscribeBatch(ctx, topic, group, handler)
	}
	return b.Subscribe(ctx, topic, group, handler.one)
}

// one is the handler of a single message.
func (h BatchHandler) one(ctx context.Context, msg Message) error {
	if errs := h(ctx, []Message{msg}); len(errs) == 1 {
		return errs[0]
	}
	return errBatchAnswers
}

// recoverBatch runs the handler on a batch. When that panics, or does not answer
// for every message, each message goes alone, so that only the one that causes it
// fails (ING-40).
func recoverBatch(ctx context.Context, handler BatchHandler, msgs []Message, panics *atomic.Uint64) []error {
	if len(msgs) > 1 {
		if errs := tryBatch(ctx, handler, msgs); len(errs) == len(msgs) {
			return errs
		}
	}
	errs := make([]error, len(msgs))
	for i, msg := range msgs {
		errs[i] = recoverHandler(ctx, handler.one, msg, panics)
	}
	return errs
}

func tryBatch(ctx context.Context, handler BatchHandler, msgs []Message) (errs []error) {
	defer func() {
		if r := recover(); r != nil {
			slog.Default().Error("bus: recovered panic in batch handler; its messages go one by one", "topic", msgs[0].Topic, "messages", len(msgs))
			errs = nil
		}
	}()
	return handler(ctx, msgs)
}

// eachKey calls handle with the positions of the messages of one key, in their
// order and at most maxBatchMessages at a time.
func eachKey(msgs []Message, handle func(positions []int)) {
	var keys []string
	byKey := map[string][]int{}
	for i, msg := range msgs {
		key := string(msg.Key)
		if _, seen := byKey[key]; !seen {
			keys = append(keys, key)
		}
		byKey[key] = append(byKey[key], i)
	}
	for _, key := range keys {
		for rest := byKey[key]; len(rest) > 0; {
			n := min(len(rest), maxBatchMessages)
			handle(rest[:n])
			rest = rest[n:]
		}
	}
}

func pick(msgs []Message, positions []int) []Message {
	out := make([]Message, len(positions))
	for i, at := range positions {
		out[i] = msgs[at]
	}
	return out
}
