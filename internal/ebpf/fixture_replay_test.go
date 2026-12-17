// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The evaluation stack's sample eBPF agent replayed its recording once and
// exited, so a few minutes into every fresh stack the default "Agent offline"
// rule paged for it. With fixture_replay it keeps reporting like a live agent.
func TestFixtureReplaysUntilStopped(t *testing.T) {
	src := (&FixtureSource{flows: []Flow{{Host: "a"}, {Host: "b"}}}).WithReplay(10 * time.Millisecond)
	ctx, cancel := context.WithCancel(t.Context())
	ch, err := src.Flows(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := 0
	deadline := time.After(5 * time.Second)
	for got < 6 {
		select {
		case _, ok := <-ch:
			if !ok {
				t.Fatalf("closed after %d flows; a replaying source runs until stopped", got)
			}
			got++
		case <-deadline:
			t.Fatalf("only %d flows in 5s; want three passes", got)
		}
	}
	cancel()
	for range ch { //nolint:revive // drain until the source sees the cancel
	}
}

func TestFixtureSinglePassByDefault(t *testing.T) {
	src := &FixtureSource{flows: []Flow{{Host: "a"}, {Host: "b"}}}
	ch, err := src.Flows(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got := 0
	for range ch {
		got++
	}
	if got != 2 {
		t.Fatalf("got %d flows, want one pass of 2", got)
	}
}

func TestFixtureReplayNeedsAFixtureAndAFlushInterval(t *testing.T) {
	for _, tc := range []struct {
		name, replay, fixture string
		ok                    bool
	}{
		{"replays every minute", "60s", "/flows.json", true},
		{"shorter than a flush", "5s", "/flows.json", false},
		{"without a fixture", "60s", "", false},
		{"not a duration", "every minute", "/flows.json", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PROBECTL_EBPF_TENANT_ID", "tenant-a")
			t.Setenv("PROBECTL_EBPF_FIXTURE_REPLAY", tc.replay)
			t.Setenv("PROBECTL_EBPF_FIXTURE_PATH", tc.fixture)
			cfg, err := Load("")
			if tc.ok {
				if err != nil || cfg.FixtureReplay != time.Minute {
					t.Fatalf("Load = %v, replay %s", err, cfg.FixtureReplay)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "fixture_replay") {
				t.Fatalf("Load accepted %q with fixture %q: %v", tc.replay, tc.fixture, err)
			}
		})
	}
}
