// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/lifecycle"
)

func executableTarget(executables map[string]string) VerifiedArtifact {
	return VerifiedArtifact{Version: "v0.2.1", Digest: "sha256:" + strings.Repeat("d", 64),
		Method: "cosign verify-blob checksums.txt", VerifiedBy: "op", Executables: executables}
}

func TestExecutableRolloutVerifiesOnlyFreshMatchingMeasurements(t *testing.T) {
	amd, arm, other := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64), "sha256:"+strings.Repeat("c", 64)
	planned := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	released := planned.Add(time.Minute)
	verifyAt := released.Add(2 * time.Minute)
	fleet := []FleetAgent{{ID: "agent-1", Version: "v0.2.0", Platform: "linux/amd64", ExecutableDigest: other,
		LastSeen: planned, ExecutableMeasuredAt: planned}}
	cases := map[string]struct {
		after FleetAgent
		want  string // straggler reason fragment; "" = the wave completes
	}{
		"fresh matching measurement": {FleetAgent{Version: "v0.2.1", Platform: "linux/amd64", ExecutableDigest: amd,
			ExecutableMeasuredAt: verifyAt.Add(-time.Second)}, ""},
		"target version, old binary": {FleetAgent{Version: "v0.2.1", Platform: "linux/amd64", ExecutableDigest: other,
			ExecutableMeasuredAt: verifyAt.Add(-time.Second)}, "runs executable " + other + ", not the expected " + amd},
		"another platform's digest": {FleetAgent{Version: "v0.2.1", Platform: "linux/amd64", ExecutableDigest: arm,
			ExecutableMeasuredAt: verifyAt.Add(-time.Second)}, "not the expected " + amd},
		"no measurement": {FleetAgent{Version: "v0.2.1", LastSeen: verifyAt.Add(-time.Second)},
			"has not reported a measured executable digest"},
		"platform without an expected digest": {FleetAgent{Version: "v0.2.1", Platform: "linux/riscv64", ExecutableDigest: amd,
			ExecutableMeasuredAt: verifyAt.Add(-time.Second)}, "carries no expected executable digest"},
		"measured before the release": {FleetAgent{Version: "v0.2.1", Platform: "linux/amd64", ExecutableDigest: amd,
			LastSeen: verifyAt.Add(-time.Second), ExecutableMeasuredAt: released.Add(-time.Second)}, "awaiting a heartbeat after wave release"},
		"measurement gone stale": {FleetAgent{Version: "v0.2.1", Platform: "linux/amd64", ExecutableDigest: amd,
			ExecutableMeasuredAt: released.Add(time.Second)}, "no heartbeat for"},
		"right binary, old version label": {FleetAgent{Version: "v0.2.0", Platform: "linux/amd64", ExecutableDigest: amd,
			ExecutableMeasuredAt: verifyAt.Add(-time.Second)}, "still on v0.2.0"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			plan, err := PlanRolloutAt(fleet, executableTarget(map[string]string{"linux/amd64": amd, "linux/arm64": arm}),
				lifecycle.DefaultSplit(), "v0.2.1", lifecycle.DefaultPolicy(), planned)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := plan.Advance(released); err != nil {
				t.Fatal(err)
			}
			now := verifyAt
			if name == "measurement gone stale" {
				now = released.Add(10 * time.Minute)
			}
			after := tc.after
			after.ID = "agent-1"
			complete, err := plan.Verify([]FleetAgent{after}, now)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if !complete || len(plan.Stragglers) != 0 {
					t.Fatalf("a fresh matching measurement did not complete the wave: %v", plan.Stragglers)
				}
				return
			}
			if complete || len(plan.Stragglers) != 1 || !strings.Contains(plan.Stragglers[0], "agent-1") ||
				!strings.Contains(plan.Stragglers[0], tc.want) {
				t.Fatalf("complete=%v stragglers=%v; want agent-1 held with %q", complete, plan.Stragglers, tc.want)
			}
		})
	}
}

func TestExecutableRolloutPlansOnlyItsPlatformsAndRefusesMalformedDigests(t *testing.T) {
	amd := "sha256:" + strings.Repeat("a", 64)
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	fleet := []FleetAgent{
		{ID: "amd", Version: "v0.2.0", Platform: "linux/amd64", ExecutableDigest: amd, LastSeen: now, ExecutableMeasuredAt: now},
		{ID: "unmeasured", Version: "v0.1.9", LastSeen: now},
		{ID: "arm", Version: "v0.2.0", Platform: "linux/arm64", ExecutableDigest: amd, LastSeen: now, ExecutableMeasuredAt: now},
		{ID: "laptop", Version: "v0.2.0", EndpointPlatform: "darwin/arm64", LastSeen: now},
		{ID: "current", Version: "v0.2.1", Platform: "linux/amd64", ExecutableDigest: amd, LastSeen: now, ExecutableMeasuredAt: now},
	}
	plan, err := PlanRolloutAt(fleet, executableTarget(map[string]string{"linux/amd64": amd}),
		lifecycle.Split{CanaryPercent: 100}, "v0.2.1", lifecycle.DefaultPolicy(), now)
	if err != nil {
		t.Fatal(err)
	}
	var members []string
	for _, wave := range plan.Waves {
		members = append(members, wave.AgentIDs...)
	}
	if strings.Join(members, ",") != "amd,unmeasured" {
		t.Fatalf("plan members = %v; want the amd64 agent and the not-yet-measuring agent only", members)
	}
	for name, target := range map[string]VerifiedArtifact{
		"a digest that is not sha256": executableTarget(map[string]string{"linux/amd64": "sha1:abc"}),
		"a key that is not os/arch":   executableTarget(map[string]string{"amd64": amd}),
		"endpoint and executables set": func() VerifiedArtifact {
			a := executableTarget(map[string]string{"linux/amd64": amd})
			a.Endpoint = &EndpointArtifact{Platform: "darwin/arm64", ExecutableIdentity: "cdhash:" + strings.Repeat("c", 40)}
			return a
		}(),
	} {
		if _, err := PlanRolloutAt(fleet, target, lifecycle.DefaultSplit(), "v0.2.1", lifecycle.DefaultPolicy(), now); err == nil {
			t.Fatalf("%s was planned", name)
		}
	}
	// Without expected executable digests nothing loosens: the wave still
	// waits for a deployed digest and names the agent.
	legacy, err := PlanRolloutAt(fleet[:1], executableTarget(nil), lifecycle.DefaultSplit(), "v0.2.1", lifecycle.DefaultPolicy(), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Advance(now); err != nil {
		t.Fatal(err)
	}
	upgraded := fleet[0]
	upgraded.Version, upgraded.LastSeen, upgraded.ExecutableMeasuredAt = "v0.2.1", now.Add(time.Minute), now.Add(time.Minute)
	if complete, _ := legacy.Verify([]FleetAgent{upgraded}, now.Add(2*time.Minute)); complete ||
		len(legacy.Stragglers) != 1 || !strings.Contains(legacy.Stragglers[0], "has not reported the deployed artifact digest") {
		t.Fatalf("a rollout without executable digests completed or lost its straggler: %v", legacy.Stragglers)
	}
}

func TestExecutableRolloutLeavesOutRecordedCollectorsOnly(t *testing.T) {
	amd := "sha256:" + strings.Repeat("a", 64)
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	fleet := []FleetAgent{
		{ID: "agent-measured", Version: "v0.2.0", Platform: "linux/amd64", ExecutableDigest: amd, LastSeen: now, ExecutableMeasuredAt: now},
		{ID: "agent-unmeasured", Version: "v0.2.0", LastSeen: now},
		{ID: "flow-collector", LastSeen: now, CollectorPlane: "flow"},
		{ID: "bmp-listener", LastSeen: now, CollectorPlane: "bmp"},
	}
	members := func(p *RolloutPlan) string {
		var ids []string
		for _, w := range p.Waves {
			ids = append(ids, w.AgentIDs...)
		}
		sort.Strings(ids)
		return strings.Join(ids, ",")
	}
	plan, err := PlanRolloutAt(fleet, executableTarget(map[string]string{"linux/amd64": amd}),
		lifecycle.DefaultSplit(), "v0.2.1", lifecycle.DefaultPolicy(), now)
	if err != nil {
		t.Fatal(err)
	}
	if got := members(plan); got != "agent-measured,agent-unmeasured" || plan.ExcludedCollectors != 2 {
		t.Fatalf("executables rollout members = %q, excluded collectors = %d; want both gRPC agents and 2 collectors left out", got, plan.ExcludedCollectors)
	}
	plain, err := PlanRolloutAt(fleet, executableTarget(nil), lifecycle.DefaultSplit(), "v0.2.1", lifecycle.DefaultPolicy(), now)
	if err != nil {
		t.Fatal(err)
	}
	if got := members(plain); got != "agent-measured,agent-unmeasured,bmp-listener,flow-collector" || plain.ExcludedCollectors != 0 {
		t.Fatalf("rollout without executables members = %q, excluded = %d; want every row as before", got, plain.ExcludedCollectors)
	}
}
