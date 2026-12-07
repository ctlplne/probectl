// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package pipeline

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/store/tsdb"
)

// permWriter always returns a permanent (4xx) remote-write rejection.
type permWriter struct {
	mu    sync.Mutex
	calls int
}

func (w *permWriter) Write(context.Context, []tsdb.Series) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.calls++
	return fmt.Errorf("tsdb: remote-write status 400: out of order: %w", tsdb.ErrPermanentReject)
}
func (w *permWriter) Close() error { return nil }

// CORRECT-003: a permanent (4xx other than 429) remote-write rejection must
// NOT be retried. An out-of-order/too-old sample cannot succeed unchanged;
// the retry loop must short-circuit so the terminal path counts it once.
func TestPermanentRejectNotRetried(t *testing.T) {
	w := &permWriter{}
	c := &Consumer{tsdb: w, maxRetries: 3, retryBase: time.Millisecond, sleep: func(context.Context, time.Duration) {}}
	err := c.writeWithRetry(context.Background(), []tsdb.Series{{Metric: "x", Value: 1, TimeMillis: 1}})
	if err == nil {
		t.Fatal("expected the permanent reject to surface as an error")
	}
	if !permanentWrite(err) {
		t.Fatalf("error lost its permanent marker: %v", err)
	}
	if w.calls != 1 {
		t.Fatalf("permanent reject was retried: %d Write calls, want exactly 1", w.calls)
	}
	if c.retried.Load() != 0 {
		t.Fatalf("retried counter moved on a permanent reject: %d, want 0", c.retried.Load())
	}
}
