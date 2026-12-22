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

	"github.com/ctlplne/probectl/internal/threat"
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

// DPR-1103: the sample stack raised a C2 alert against its own recording,
// because it repeated on the dot every 60 seconds. A day of replays must stay
// quiet, while the same day on the dot still fires, so the detector is awake.
func TestFixtureReplayDoesNotLookLikeABeacon(t *testing.T) {
	rules, err := threat.LoadRules("")
	if err != nil {
		t.Fatal(err)
	}
	day := func(wait func(pass int) time.Duration) (fired int) {
		engine, at := threat.NewEngine(rules, nil, nil), time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
		for pass, end := 0, at.Add(24*time.Hour); at.Before(end); pass++ {
			at = at.Add(wait(pass))
			for _, s := range engine.ObserveFlow("t1", threat.FlowObservation{Src: "10.0.1.5", Dst: "10.0.3.3", DstPort: 5432, Bytes: 8192, At: at}) {
				if s.Kind == "ndr.beaconing" {
					fired++
				}
			}
		}
		return fired
	}
	if on := day(func(int) time.Duration { return time.Minute }); on == 0 {
		t.Fatal("an exact minute raised nothing; the check has stopped seeing beacons")
	}
	for run := range 50 {
		if n := day(func(pass int) time.Duration { return replayWait(time.Minute, pass) }); n != 0 {
			t.Fatalf("run %d: the varied replay raised %d beaconing signals", run, n)
		}
	}
	var total time.Duration
	for pass := range 1000 {
		w := replayWait(time.Minute, pass)
		if w < 15*time.Second || w > 105*time.Second {
			t.Fatalf("waited %s, outside a quarter to one and three quarters of a minute", w)
		}
		total += w
	}
	if mean := total / 1000; mean < 55*time.Second || mean > 65*time.Second {
		t.Fatalf("the waits average %s, want about a minute", mean)
	}
}
