// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package bus

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

// ING-19: the in-memory bus is a LIVE pub/sub with no backlog. A standalone
// collector process has no in-process consumer, so every Publish finds no
// subscriber and the batch is discarded. That loss must be COUNTED, never
// reported as a silent Publish success.
func TestMemoryPublishWithoutSubscriberCountsLoss(t *testing.T) {
	b := NewMemory()
	defer func() { _ = b.Close() }()

	// A memory bus satisfies the NoSubscriberReporter capability, so the agent
	// metrics seam can surface the loss.
	if _, ok := Bus(b).(NoSubscriberReporter); !ok {
		t.Fatalf("*Memory must implement NoSubscriberReporter so the loss is surfaced")
	}

	ctx := context.Background()
	const n = 3
	for i := 0; i < n; i++ {
		if err := b.Publish(ctx, NetworkResultsTopic, []byte("t-acme"), []byte("payload")); err != nil {
			t.Fatalf("publish %d: unexpected error: %v", i, err)
		}
	}
	if got := b.NoSubscriberDrops(); got != n {
		t.Fatalf("no-subscriber publishes must be counted as loss: got %d, want %d", got, n)
	}

	// With a subscriber present the record is delivered, not dropped, so the loss
	// counter must NOT advance — the count is specific to the no-consumer case.
	received := make(chan struct{}, 1)
	subCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		_ = b.Subscribe(subCtx, NetworkResultsTopic, "g", func(context.Context, Message) error {
			received <- struct{}{}
			return nil
		})
	}()
	waitForSubscriberCount(t, b, NetworkResultsTopic, 1)

	before := b.NoSubscriberDrops()
	if err := b.Publish(ctx, NetworkResultsTopic, []byte("t-acme"), []byte("payload")); err != nil {
		t.Fatalf("publish with subscriber: unexpected error: %v", err)
	}
	<-received
	if got := b.NoSubscriberDrops(); got != before {
		t.Fatalf("a delivered record must not count as a no-subscriber drop: got %d, want %d", got, before)
	}
}

// ING-19: a collector nobody gave a bus must not start, and one told to use the
// in-process memory bus must warn LOUDLY: either way it delivers nothing.
func TestCheckStandaloneRefusesNoBusAndWarnsOnMemory(t *testing.T) {
	check := func(mode string) (string, error) {
		var buf bytes.Buffer
		log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
		err := CheckStandalone(log, "probectl-test", mode)
		return buf.String(), err
	}
	if _, err := check(""); err == nil || !strings.Contains(err.Error(), "probectl-test: no bus is configured") || !strings.Contains(err.Error(), "nats or kafka") {
		t.Fatalf("a collector without a bus = %v, want a refusal that says what to set", err)
	}
	out, err := check("memory")
	if err != nil {
		t.Fatalf("memory chosen by name was refused: %v", err)
	}
	for _, want := range []string{"level=WARN", "finding=ING-19", "bus_mode=memory", "component=probectl-test"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the warning must contain %q; got %q", want, out)
		}
	}
	for _, mode := range []string{"nats", "kafka"} {
		if out, err := check(mode); out != "" || err != nil {
			t.Fatalf("durable mode %q = %q, %v; want neither a warning nor a refusal", mode, out, err)
		}
	}
	// A nil logger must never panic: a collector may check before it has one.
	if err := CheckStandalone(nil, "probectl-test", "memory"); err != nil {
		t.Fatal(err)
	}
}
