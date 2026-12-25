// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build linux && ebpf

package ebpf

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// libcPath is the C library that this rootfs starts programs with.
func libcPath(t *testing.T) string {
	t.Helper()
	child := exec.Command("sleep", "30")
	if err := child.Start(); err != nil {
		t.Fatalf("start a program that uses the C library: %v", err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", child.Process.Pid))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(maps), "\n") {
			if _, path, ok := strings.Cut(line, "/"); ok && strings.Contains(path, "/libc") && strings.Contains(path, ".so") {
				return "/" + path
			}
		}
	}
	t.Fatal("no C library is mapped into a started program")
	return ""
}

// hitCounter is a program that counts how often it ran on each CPU, and nothing else.
func hitCounter(t *testing.T, cpus []int) (program *cebpf.Program, onCPU func(cpu int) uint64) {
	t.Helper()
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	hits, err := cebpf.NewMap(&cebpf.MapSpec{Type: cebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: uint32(slices.Max(cpus) + 1)})
	if err != nil {
		t.Fatalf("make the counter: %v", err)
	}
	t.Cleanup(func() { _ = hits.Close() })
	program, err = cebpf.NewProgram(&cebpf.ProgramSpec{Name: "count_hits", Type: cebpf.Kprobe, License: "Dual MIT/GPL", Instructions: asm.Instructions{
		asm.FnGetSmpProcessorId.Call(),
		asm.StoreMem(asm.RFP, -4, asm.R0, asm.Word),
		asm.LoadMapPtr(asm.R1, hits.FD()),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -4),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "out"),
		asm.Mov.Imm(asm.R1, 1),
		asm.StoreXAdd(asm.R0, asm.R1, asm.DWord),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("out"),
		asm.Return(),
	}})
	if err != nil {
		t.Fatalf("load the counter: %v", err)
	}
	t.Cleanup(func() { _ = program.Close() })
	return program, func(cpu int) (n uint64) {
		if err := hits.Lookup(uint32(cpu), &n); err != nil {
			t.Fatalf("read the counter of CPU %d: %v", cpu, err)
		}
		return n
	}
}

// TestLiveTracefsProbeRunsOnEveryCPU attaches the way the agent does under its documented privileges, on a real
// kernel. That way set its program again for every CPU, which the kernel refuses, and nobody saw it here: this
// lane runs as root, where the usual way works, and its machine had one CPU (DPR-1130).
func TestLiveTracefsProbeRunsOnEveryCPU(t *testing.T) {
	cpus, err := onlineCPUs()
	if err != nil {
		t.Fatal(err)
	}
	if len(cpus) < 2 {
		t.Fatalf("this test needs a machine with two CPUs or more, and this one has %v: start it with vimto -smp cpus=2", cpus)
	}
	if dir, err := findTracefs(); err != nil {
		t.Fatalf("%v", err)
	} else {
		t.Logf("%d CPUs, tracefs at %s", len(cpus), dir)
	}
	program, onCPU := hitCounter(t, cpus)

	// A child starts on the CPU that its parent is held on.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var before unix.CPUSet
	if err := unix.SchedGetaffinity(0, &before); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.SchedSetaffinity(0, &before) }()
	// callOn has a program call getgid() on that CPU, and says how often the counter ran there.
	callOn := func(cpu int) uint64 {
		t.Helper()
		var only unix.CPUSet
		only.Set(cpu)
		if err := unix.SchedSetaffinity(0, &only); err != nil {
			t.Fatalf("hold this thread on CPU %d: %v", cpu, err)
		}
		start := onCPU(cpu)
		if out, err := exec.Command("id", "-rg").CombinedOutput(); err != nil {
			t.Fatalf("id: %v\n%s", err, out)
		}
		return onCPU(cpu) - start
	}

	for _, cpu := range cpus {
		if n := callOn(cpu); n != 0 {
			t.Fatalf("the counter ran %d times on CPU %d before it was attached", n, cpu)
		}
	}
	probe, err := attachUprobeViaTracefs(libcPath(t), "getgid", program, false)
	if err != nil {
		t.Fatalf("attach through tracefs with %d CPUs: %v", len(cpus), err)
	}
	seen := map[int]uint64{}
	for _, cpu := range cpus {
		seen[cpu] = callOn(cpu)
	}
	if err := probe.Close(); err != nil {
		t.Fatalf("detach: %v", err)
	}
	for _, cpu := range cpus {
		if seen[cpu] == 0 || seen[cpu] != seen[cpus[0]] {
			t.Errorf("calls seen per CPU: %v; every CPU must see the same calls, once each", seen)
			break
		}
	}
	for _, cpu := range cpus {
		if n := callOn(cpu); n != 0 {
			t.Errorf("the counter still runs on CPU %d after it was detached", cpu)
		}
	}
	t.Logf("calls seen per CPU: %v", seen)
}

// runSelf starts this test binary again for one test, in the way that wrap says, and returns what it printed. A child
// that skipped its test did not prove anything, so it counts as failed.
func runSelf(t *testing.T, test string, wrap ...string) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("run as root: the test takes privileges away from itself (the kernel-matrix VM runs go test under sudo)")
	}
	if _, err := exec.LookPath(wrap[0]); err != nil {
		t.Fatalf("%s (util-linux) is required: %v", wrap[0], err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	args := append(slices.Clone(wrap[1:]), nonRootSelfPath, "-test.run=^"+test+"$", "-test.v", "-test.count=1")
	child := exec.CommandContext(ctx, wrap[0], args...)
	child.ExtraFiles = []*os.File{nonRootSelfFD(t)} // fd 3 in the child: nonRootSelfPath
	child.Env = append(os.Environ(), runSelfEnv+"="+test)
	out, err := child.CombinedOutput()
	t.Logf("%s:\n%s", strings.Join(wrap, " "), out)
	if err != nil || !strings.Contains(string(out), "--- PASS: "+test) || strings.Contains(string(out), "--- SKIP") {
		t.Fatalf("%s did not pass there: %v", test, err)
	}
	return string(out)
}

const runSelfEnv = "PROBECTL_TEST_RUN_SELF" // names the test that a child of runSelf is for

// TestLiveScopedCaptureWithTheChartsPrivileges runs TestLiveScopeAllowlistAttach, real TLS calls of a program that is
// in scope and of one that is not, with what the agent chart grants for consented capture and nothing more. Then only
// the way through tracefs is open, on a machine with more than one CPU (DPR-1130).
func TestLiveScopedCaptureWithTheChartsPrivileges(t *testing.T) {
	const chart = "-all,+bpf,+perfmon,+sys_ptrace" // deploy/helm/probectl-agent/templates/daemonset.yaml
	out := runSelf(t, "TestLiveScopeAllowlistAttach", "setpriv", "--bounding-set="+chart, "--inh-caps=-all", "--")
	if !strings.Contains(out, "mechanism="+attachViaTracefs) {
		t.Fatal("the capture did not attach through tracefs, so this run does not prove that way")
	}
}

// TestLiveNestedNumbersAreRefused: in a PID namespace of its own, such as a kind node, the agent refuses a scope that
// ends as process numbers, and takes one that names a cgroup (DPR-1309).
func TestLiveNestedNumbersAreRefused(t *testing.T) {
	if os.Getenv(runSelfEnv) != "TestLiveNestedNumbersAreRefused" {
		if !kernelProcessNumbers("") {
			t.Fatal("this machine does not see the kernel's process numbers, so the test cannot tell a nested namespace from it")
		}
		runSelf(t, "TestLiveNestedNumbersAreRefused", "unshare", "--pid", "--fork", "--mount-proc", "--")
		return
	}
	if kernelProcessNumbers("") {
		t.Fatal("process numbers of a nested namespace count as the kernel's")
	}
	source := func(scope string) (L7Source, error) {
		cfg := Default()
		cfg.TenantID, cfg.L7CaptureConsentTenant, cfg.L7CaptureEnabled = "kernel-matrix", "kernel-matrix", true
		cfg.L7CaptureScope = []string{scope}
		return newLiveL7Source(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}
	for _, scope := range []string{"pid:1", "exe:/usr/bin/openssl"} {
		src, err := source(scope)
		if err == nil {
			_ = src.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "cgroup:/abs/path") {
			t.Errorf("scope %s in a nested namespace: %v, want a refusal that names cgroup:", scope, err)
		}
	}
	src, err := source("cgroup:/sys/fs/cgroup")
	if err != nil {
		t.Fatalf("a cgroup means the same everywhere, and was refused: %v", err)
	}
	_ = src.Close()
}
