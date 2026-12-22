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
	"sync"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
)

// lagInterval is how often a subscription asks its broker how far behind it is.
const lagInterval = 30 * time.Second

// lagBook holds what the broker last said about each subscription's backlog
// (DPR-141). The broker is asked, because a consumer that has stopped receives
// nothing it could measure itself: a number taken from what arrives freezes at
// the last good value exactly when it matters.
type lagBook struct {
	every time.Duration // 0 = lagInterval; tests shorten it

	mu   sync.Mutex
	next int
	subs map[int]lagReading
}

type lagReading struct {
	lag         int64
	assignments int
	known       bool
}

// watch refreshes one subscription's reading until ctx ends. A question the
// broker does not answer makes the reading unknown; it never keeps an old one.
func (b *lagBook) watch(ctx context.Context, ask func(context.Context) (lag int64, assignments int, err error)) {
	every := b.every
	if every <= 0 {
		every = lagInterval
	}
	b.mu.Lock()
	if b.subs == nil {
		b.subs = map[int]lagReading{}
	}
	id := b.next
	b.next++
	b.subs[id] = lagReading{}
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		delete(b.subs, id)
		b.mu.Unlock()
	}()
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		askCtx, cancel := context.WithTimeout(ctx, every)
		lag, assignments, err := ask(askCtx)
		cancel()
		b.mu.Lock()
		b.subs[id] = lagReading{lag: max(lag, 0), assignments: assignments, known: err == nil}
		b.mu.Unlock()
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return
		}
	}
}

// ConsumerLag implements LagReporter: the largest backlog of any subscription,
// and unavailable while any of them has not been measured.
func (b *lagBook) ConsumerLag() (maxLag int64, assignments int, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	ok = len(b.subs) > 0
	for _, r := range b.subs {
		if !r.known {
			ok = false
			continue
		}
		maxLag = max(maxLag, r.lag)
		assignments += r.assignments
	}
	return maxLag, assignments, ok
}

// natsLag reads a durable consumer's backlog: what it was not sent yet, and what
// it was sent and has not acknowledged.
func natsLag(consumer jetstream.Consumer) func(context.Context) (int64, int, error) {
	return func(ctx context.Context) (int64, int, error) {
		info, err := consumer.Info(ctx)
		if err != nil {
			return 0, 0, err
		}
		return int64(info.NumPending) + int64(info.NumAckPending), 1, nil
	}
}

// kafkaLag compares a group's committed offset with the end of each partition,
// and returns the largest gap.
func (k *Kafka) kafkaLag(cl *kgo.Client, topic, group string) func(context.Context) (int64, int, error) {
	return func(ctx context.Context) (int64, int, error) {
		var partitions []int32
		for p := int32(0); ; p++ {
			leader, _, err := cl.PartitionLeader(topic, p)
			if err != nil {
				return 0, 0, err
			}
			if leader < 0 {
				break
			}
			partitions = append(partitions, p)
		}
		if len(partitions) == 0 {
			return 0, 0, errors.New("bus: the topic's partitions are not known yet")
		}
		committed, err := committedOffsets(ctx, cl, topic, group, partitions)
		if err != nil {
			return 0, 0, err
		}
		end, err := listOffsets(ctx, cl, topic, partitions, -1)
		if err != nil {
			return 0, 0, err
		}
		start, err := listOffsets(ctx, cl, topic, partitions, -2)
		if err != nil {
			return 0, 0, err
		}
		var lag int64
		for _, p := range partitions {
			at, ok := committed[p]
			switch {
			case !ok && k.consumeFromEnd:
				continue
			case !ok || at < start[p]: // never committed, or retention passed it
				at = start[p]
			}
			lag = max(lag, end[p]-at)
		}
		return lag, len(partitions), nil
	}
}

func committedOffsets(ctx context.Context, cl *kgo.Client, topic, group string, partitions []int32) (map[int32]int64, error) {
	req := kmsg.NewPtrOffsetFetchRequest()
	req.Group = group
	asked := kmsg.NewOffsetFetchRequestTopic()
	asked.Topic, asked.Partitions = topic, partitions
	req.Topics = append(req.Topics, asked)
	resp, err := req.RequestWith(ctx, cl)
	if err != nil {
		return nil, fmt.Errorf("bus: kafka committed offsets of %s: %w", group, err)
	}
	if err := kerr.ErrorForCode(resp.ErrorCode); err != nil {
		return nil, fmt.Errorf("bus: kafka committed offsets of %s: %w", group, err)
	}
	out := map[int32]int64{}
	for _, t := range resp.Topics {
		for _, p := range t.Partitions {
			if err := kerr.ErrorForCode(p.ErrorCode); err != nil {
				return nil, fmt.Errorf("bus: kafka committed offset of %s on %s/%d: %w", group, topic, p.Partition, err)
			}
			if p.Offset >= 0 {
				out[p.Partition] = p.Offset
			}
		}
	}
	return out, nil
}

// listOffsets reads one end of every partition: -1 is the next offset to be
// written, -2 the oldest still kept.
func listOffsets(ctx context.Context, cl *kgo.Client, topic string, partitions []int32, which int64) (map[int32]int64, error) {
	req := kmsg.NewPtrListOffsetsRequest()
	req.ReplicaID = -1
	asked := kmsg.NewListOffsetsRequestTopic()
	asked.Topic = topic
	for _, p := range partitions {
		part := kmsg.NewListOffsetsRequestTopicPartition()
		part.Partition, part.Timestamp = p, which
		asked.Partitions = append(asked.Partitions, part)
	}
	req.Topics = append(req.Topics, asked)
	out := map[int32]int64{}
	for _, shard := range cl.RequestSharded(ctx, req) {
		if shard.Err != nil {
			return nil, fmt.Errorf("bus: kafka offsets of %s: %w", topic, shard.Err)
		}
		for _, t := range shard.Resp.(*kmsg.ListOffsetsResponse).Topics {
			for _, p := range t.Partitions {
				if err := kerr.ErrorForCode(p.ErrorCode); err != nil {
					return nil, fmt.Errorf("bus: kafka offsets of %s/%d: %w", topic, p.Partition, err)
				}
				out[p.Partition] = p.Offset
			}
		}
	}
	if len(out) != len(partitions) {
		return nil, fmt.Errorf("bus: kafka answered for %d of %d partitions of %s", len(out), len(partitions), topic)
	}
	return out, nil
}
