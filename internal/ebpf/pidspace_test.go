// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/bus"
)

// procOf makes a /proc: the name of process 2 (none when empty), and the PID namespace that the reader is in.
func procOf(t *testing.T, second, own string) string {
	t.Helper()
	root := t.TempDir()
	if second != "" {
		if err := os.MkdirAll(filepath.Join(root, "2"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "2", "comm"), []byte(second+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "self", "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(own, filepath.Join(root, "self", "ns", "pid")); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestKernelProcessNumbers(t *testing.T) {
	const nested = "pid:[4026533252]" // of a kind node, as seen on 25 December 2026
	for name, tc := range map[string]struct {
		second, own string
		want        bool
	}{
		"a host, or a pod with hostPID on one":     {"kthreadd", initialPIDNamespace, true},
		"a host that hides other users' processes": {"", initialPIDNamespace, true},
		"the host's /proc mounted into a pod":      {"kthreadd", nested, true},
		"a pod with numbers of its own":            {"", nested, false},
		"a kind node, even with hostPID":           {"systemd-journal", nested, false},
	} {
		if got := kernelProcessNumbers(procOf(t, tc.second, tc.own)); got != tc.want {
			t.Errorf("%s: %t, want %t", name, got, tc.want)
		}
	}
	if kernelProcessNumbers(t.TempDir()) {
		t.Error("a /proc that says nothing must count as another numbering")
	}
}

// TestScopeByProcessNeedsTheKernelsNumbers: an exe: or pid: entry ends as a number in the kernel's allowlist. Where
// the agent's numbers are others, the named program was never read while the agent said "capturing", and a program
// that nobody named could have been (DPR-1309).
func TestScopeByProcessNeedsTheKernelsNumbers(t *testing.T) {
	for _, tc := range []struct {
		scope         []string
		kernelNumbers bool
		refused       bool
	}{
		{[]string{"exe:/usr/sbin/nginx", "pid:42", "cgroup:/sys/fs/cgroup/app.slice"}, true, false},
		{[]string{"cgroup:/sys/fs/cgroup/app.slice"}, false, false},
		{[]string{"cgroup:/sys/fs/cgroup/app.slice", "exe:/usr/sbin/nginx"}, false, true},
		{[]string{"pid:42"}, false, true},
	} {
		entries, err := ParseScopeEntries(tc.scope)
		if err != nil {
			t.Fatal(err)
		}
		err = checkScopeNumbers(entries, tc.kernelNumbers)
		if (err != nil) != tc.refused {
			t.Errorf("%v with the kernel's numbers %t: %v, want refused %t", tc.scope, tc.kernelNumbers, err, tc.refused)
		}
		if err != nil && !strings.Contains(err.Error(), "cgroup:/abs/path") {
			t.Errorf("the refusal does not say what to use instead: %v", err)
		}
	}
}

// TestAForeignNumberNamesNobody: in a pod with numbers of its own, the process with a flow's number is another one.
// The flow then keeps what the kernel said about its owner, and gets no container or pod.
func TestAForeignNumberNamesNobody(t *testing.T) {
	const pod = "11111111-2222-4333-8444-555555555555"
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "42"), 0o755); err != nil {
		t.Fatal(err)
	}
	for file, content := range map[string]string{
		"comm":   "agent\n",
		"cgroup": "0::/kubepods.slice/kubepods-pod" + strings.ReplaceAll(pod, "-", "_") + ".slice/cri-containerd-" + strings.Repeat("a", 64) + ".scope\n",
	} {
		if err := os.WriteFile(filepath.Join(root, "42", file), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	own := Endpoint{PID: 42, Process: "nginx"}
	NewProcEnricher(root).EnrichEndpoint(&own)
	if own.Workload != "k8s-pod:111111112222/nginx@aaaaaaaaaaaa" {
		t.Fatalf("with the kernel's numbers the owner is %q", own.Workload)
	}
	foreign := NewProcEnricher(root)
	foreign.Foreign = true
	for name, tc := range map[string]struct {
		in   Endpoint
		want string
	}{
		"the kernel named the owner": {Endpoint{PID: 42, Process: "nginx"}, "nginx"},
		"nobody named it":            {Endpoint{PID: 42}, ""},
	} {
		got := tc.in
		foreign.EnrichEndpoint(&got)
		if got.Workload != tc.want || got.Container != "" || got.Process != tc.in.Process {
			t.Errorf("%s: %+v, want the workload %q and nothing of process 42 here", name, got, tc.want)
		}
	}
}

// TestALiveAgentKnowsWhoseNumbersItReads: a replayed recording names its own processes, so only a live agent asks.
func TestALiveAgentKnowsWhoseNumbersItReads(t *testing.T) {
	for name, tc := range map[string]struct {
		root, fixture string
		foreign       bool
	}{
		"a pod with numbers of its own": {procOf(t, "", "pid:[4026533252]"), "", true},
		"a host":                        {procOf(t, "kthreadd", initialPIDNamespace), "", false},
		"a replay":                      {procOf(t, "", "pid:[4026533252]"), "flows.json", false},
	} {
		cfg := Default()
		cfg.TenantID, cfg.ProcRoot, cfg.FixturePath = "tenant-a", tc.root, tc.fixture
		var log strings.Builder
		agent, err := newAgent(cfg, bus.NewMemory(), slog.New(slog.NewTextHandler(&log, nil)), &sliceSource{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := agent.enricher.(*ProcEnricher).Foreign; got != tc.foreign || strings.Contains(log.String(), "host's PID namespace") != tc.foreign {
			t.Errorf("%s: foreign numbers %t, want %t, and the log must say so:\n%s", name, got, tc.foreign, log.String())
		}
	}
}
