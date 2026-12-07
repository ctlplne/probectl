// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package bus

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRecoveredHandlerPanicDoesNotExposePayloadInLogOrError(t *testing.T) {
	var log bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	secret := "secret-canary-from-untrusted-bus-record"
	for _, panicValue := range []any{secret, errors.New(secret)} {
		log.Reset()
		var panics atomic.Uint64
		err := recoverHandler(t.Context(), func(context.Context, Message) error {
			panic(panicValue)
		}, Message{Topic: "probectl.flow.events", Value: []byte(secret)}, &panics)
		if err == nil || panics.Load() != 1 {
			t.Fatalf("panic was not counted and returned as a handler error: %v", err)
		}
		if strings.Contains(log.String(), secret) || strings.Contains(err.Error(), secret) {
			t.Fatalf("recovered panic disclosed a record-derived value: log=%q error=%q", log.String(), err)
		}
	}
}
