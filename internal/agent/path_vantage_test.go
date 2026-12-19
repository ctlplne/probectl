// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/canary"
	"github.com/ctlplne/probectl/internal/path"
)

func stubPathSeams(t *testing.T, resolved map[string]string) *[]path.Config {
	t.Helper()
	var traced []path.Config
	oldRun, oldResolve := runPath, resolveIPv4
	runPath = func(_ context.Context, cfg path.Config) (*path.Path, error) {
		traced = append(traced, cfg)
		return &path.Path{Target: cfg.Target, TargetIP: cfg.Target, Mode: cfg.Mode, Vantage: "spoofed",
			Hops: []path.Hop{{TTL: 1, Nodes: []path.HopNode{{IP: "192.0.2.1", Sent: 3, Received: 3}}}}}, nil
	}
	resolveIPv4 = func(_ context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr(resolved[host])}, nil
	}
	t.Cleanup(func() { runPath, resolveIPv4 = oldRun, oldResolve })
	return &traced
}

// G1: the agent traces each test's own host under that test's SSRF guard and
// reports it keyed by the host; the control plane, not the agent, names the
// vantage.
func TestAgentTracesItsTestsUnderTheirOwnGuard(t *testing.T) {
	traced := stubPathSeams(t, map[string]string{
		"shop.example": "203.0.113.10", "rebind.example": "127.0.0.1", "intranet.example": "10.1.2.3",
	})
	a := &Agent{cfg: &Config{}, log: slog.New(slog.DiscardHandler)}
	report, err := a.tracePathTo(context.Background(), pathTarget{testID: "t1", target: "https://shop.example/cart"})
	if err != nil {
		t.Fatal(err)
	}
	var p path.Path
	if err := json.Unmarshal(report.payload, &p); err != nil {
		t.Fatal(err)
	}
	if report.testID != "t1" || p.Target != "shop.example" || p.Vantage != "" || len(*traced) != 1 ||
		(*traced)[0].Target != "203.0.113.10" || !(*traced)[0].Privileged || (*traced)[0].ProbesPerHop != 3 {
		t.Fatalf("report = %+v, traced %+v", p, *traced)
	}
	for _, tc := range []pathTarget{
		{testID: "t2", target: "127.0.0.1:443"},
		{testID: "t3", target: "rebind.example"},
		{testID: "t4", target: "https://169.254.169.254/"},
		{testID: "t5", target: "intranet.example"},
	} {
		if _, err := a.tracePathTo(context.Background(), tc); err == nil {
			t.Errorf("%s (%s): traced, want the SSRF guard's refusal", tc.testID, tc.target)
		}
	}
	// The test's audited exception admits a private target, never loopback.
	allow := map[string]string{canary.AllowPrivateParam: "true"}
	if _, err := a.tracePathTo(context.Background(), pathTarget{testID: "t6", target: "intranet.example", params: allow}); err != nil {
		t.Errorf("an allowed private target was refused: %v", err)
	}
	if len(*traced) != 2 {
		t.Fatalf("a refused target reached the tracer: %d traces", len(*traced))
	}
}

func TestPathConfigValidation(t *testing.T) {
	if err := (PathConfig{Enabled: true, Interval: Duration(30 * time.Second)}).validate(); err == nil || !strings.Contains(err.Error(), "at least") {
		t.Fatalf("a 30s interval = %v, want refused", err)
	}
	if (PathConfig{Enabled: true}).interval() != defaultPathInterval {
		t.Fatal("default interval")
	}
}

func TestPathTargetsListsOnlyTestsWithATarget(t *testing.T) {
	h := &Host{
		scheduled: []scheduled{{testID: "static", target: "a.example"}, {target: "no-id.example"}},
		central:   map[string]*centralTest{"c1": {sched: scheduled{testID: "c1", target: "b.example"}}, "noop": {sched: scheduled{testID: "noop"}}},
	}
	got := map[string]string{}
	for _, pt := range h.pathTargets() {
		got[pt.testID] = pt.target
	}
	if len(got) != 2 || got["static"] != "a.example" || got["c1"] != "b.example" {
		t.Fatalf("pathTargets = %v", got)
	}
}

func TestPathQueueKeepsTheNewestRoundPerTest(t *testing.T) {
	var q pathQueue
	q.put(pathReport{testID: "a", payload: []byte("old")})
	q.put(pathReport{testID: "a", payload: []byte("new")})
	q.put(pathReport{testID: "b", payload: []byte("b")})
	got := map[string]string{}
	for _, r := range q.take(8) {
		got[r.testID] = string(r.payload)
	}
	if len(got) != 2 || got["a"] != "new" || got["b"] != "b" || len(q.take(8)) != 0 {
		t.Fatalf("queue = %v", got)
	}
}
