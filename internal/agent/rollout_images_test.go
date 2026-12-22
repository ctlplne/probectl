// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/lifecycle"
)

// A rollout of a container image completes only when every Pod of the agent runs
// the signed index or a platform manifest it names, on evidence that is newer
// than the release of the wave and still fresh.
func TestImageRolloutJudgesEveryPodOfTheAgent(t *testing.T) {
	index, amd, old := "sha256:"+strings.Repeat("d", 64), "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("0", 64)
	target := VerifiedArtifact{Version: "v0.2.1", Digest: index, Kubernetes: true, Manifests: map[string]string{"linux/amd64": amd},
		Method: "cosign verify ghcr.io/example/agent", VerifiedBy: "operator@example.test"}
	released := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	now := released.Add(4 * time.Minute)
	good := FleetAgent{ID: "a", CollectorPlane: "ebpf", Version: "v0.2.1", LastSeen: now, Images: []string{index, amd}, ImagesAt: now.Add(-time.Minute)}
	for name, tc := range map[string]struct {
		change func(*FleetAgent)
		want   string // "" completes the wave
	}{
		"index and platform manifest": {func(*FleetAgent) {}, ""},
		"one Pod still on the old image": {func(a *FleetAgent) { a.Images = append(a.Images, old) },
			"runs image " + old},
		"no evidence, and why": {func(a *FleetAgent) { a.Images, a.ImageProblem = nil, "Pod agent-x7k2 has not proved itself" },
			"Pod agent-x7k2 has not proved itself"},
		"no evidence at all": {func(a *FleetAgent) { a.Images, a.ImagesAt = nil, time.Time{} },
			"has not reported the deployed artifact digest"},
		"evidence from before the release": {func(a *FleetAgent) { a.ImagesAt = released.Add(-time.Second) },
			"awaiting a heartbeat after wave release"},
		"stale evidence": {func(a *FleetAgent) { a.ImagesAt = released.Add(time.Second); a.LastSeen = now.Add(time.Hour) },
			"no heartbeat for"},
		"right image, old version label": {func(a *FleetAgent) { a.Version = "v0.2.0" }, "still on v0.2.0"},
	} {
		t.Run(name, func(t *testing.T) {
			before := FleetAgent{ID: "a", CollectorPlane: "ebpf", Version: "v0.2.0", LastSeen: released, Images: []string{old}, ImagesAt: released}
			plan, err := PlanRolloutAt([]FleetAgent{before}, target, lifecycle.DefaultSplit(), "v0.2.1", lifecycle.Policy{Window: 1}, released)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := plan.Advance(released); err != nil {
				t.Fatal(err)
			}
			member, at := good, now
			member.Images = append([]string(nil), good.Images...)
			tc.change(&member)
			if name == "stale evidence" {
				at = now.Add(time.Minute + 2*time.Second) // past the heartbeat limit, inside the wave's window
			}
			complete, err := plan.Verify([]FleetAgent{member}, at)
			if err != nil {
				t.Fatal(err)
			}
			if complete != (tc.want == "") || (tc.want != "" && (len(plan.Stragglers) != 1 || !strings.Contains(plan.Stragglers[0], tc.want))) {
				t.Errorf("complete=%v, stragglers %q; want %q", complete, plan.Stragglers, tc.want)
			}
		})
	}
	for what, change := range map[string]func(*VerifiedArtifact){
		"executable digests beside an image": func(a *VerifiedArtifact) { a.Executables = map[string]string{"linux/amd64": amd} },
		"a manifest that is no digest":       func(a *VerifiedArtifact) { a.Manifests = map[string]string{"linux/amd64": "latest"} },
		"manifests outside Kubernetes":       func(a *VerifiedArtifact) { a.Kubernetes = false },
	} {
		mixed := target
		change(&mixed)
		if err := mixed.Validate(); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}

	// Agents on hosts have no Pods to verify, so the plan leaves them out.
	fleet := []FleetAgent{
		{ID: "in-kubernetes", CollectorPlane: "ebpf", Version: "v0.2.0", LastSeen: released, Images: []string{old}, ImagesAt: released},
		{ID: "not-proved", CollectorPlane: "ebpf", Version: "v0.2.0", LastSeen: released, ImageProblem: "Pod x has not proved itself", ImagesAt: released},
		{ID: "on-a-host", Version: "v0.2.0", LastSeen: released, Platform: "linux/amd64", ExecutableDigest: old, ExecutableMeasuredAt: released},
	}
	plan, err := PlanRolloutAt(fleet, target, lifecycle.DefaultSplit(), "v0.2.1", lifecycle.Policy{Window: 1}, released)
	if err != nil {
		t.Fatal(err)
	}
	var members []string
	for _, wave := range plan.Waves {
		members = append(members, wave.AgentIDs...)
	}
	slices.Sort(members)
	if !slices.Equal(members, []string{"in-kubernetes", "not-proved"}) {
		t.Errorf("the plan takes %v", members)
	}
	if _, err := PlanRolloutAt(fleet[2:], target, lifecycle.DefaultSplit(), "v0.2.1", lifecycle.Policy{Window: 1}, released); err == nil {
		t.Error("a plan without one agent in Kubernetes was accepted")
	}
}
