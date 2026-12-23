// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestAConsumerWaitsForTheMetricsStore(t *testing.T) {
	down := errors.New("connection refused")
	for _, tc := range []struct {
		name     string
		answers  []error // what each probe finds; the last one repeats
		cancel   int     // stop the server at this probe
		limit    time.Duration
		probes   int
		says     string
		neverSay string
	}{
		{name: "a store that is up costs one question", answers: []error{nil}, limit: time.Minute, probes: 1, neverSay: "waiting"},
		{name: "a store that is starting is waited for", answers: []error{down, down, down, nil}, limit: time.Minute, probes: 4, says: "the metrics store answers", neverSay: "WARN"},
		{name: "a store that stays away stops holding work", answers: []error{down}, limit: 0, probes: 2, says: "taking measurements anyway"},
		{name: "a stopping server does not wait", answers: []error{down}, cancel: 2, limit: time.Minute, probes: 2, neverSay: "WARN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			var out bytes.Buffer
			probes := 0
			awaitMetricsStore(ctx, slog.New(slog.NewTextHandler(&out, nil)), "results", func(context.Context) error {
				probes++
				if probes == tc.cancel {
					stop()
				}
				return tc.answers[min(probes, len(tc.answers))-1]
			}, tc.limit, time.Millisecond)
			if probes != tc.probes {
				t.Errorf("asked the store %d times, want %d", probes, tc.probes)
			}
			if tc.says != "" && !strings.Contains(out.String(), tc.says) {
				t.Errorf("the log does not say %q:\n%s", tc.says, out.String())
			}
			if tc.neverSay != "" && strings.Contains(out.String(), tc.neverSay) {
				t.Errorf("the log says %q:\n%s", tc.neverSay, out.String())
			}
		})
	}
	awaitMetricsStore(t.Context(), slog.New(slog.DiscardHandler), "results", nil, time.Minute, time.Minute) // in-process store: returns at once
}
