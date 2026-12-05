# Agent overhead

> - **Kind:** Reference
> - **What it is:** The method, the regression tripwire and the recorded numbers for the cost of the [eBPF](glossary.md#ebpf) (extended Berkeley Packet Filter) host agent, split into the part CI can measure and the part that needs a live kernel.
> - **Why it exists:** "Lightweight" is an adjective. This page replaces it with a reproducible method, a test that fails the build on a large slowdown, and a dated table of numbers, so a reader can check the claim and a regression cannot land unnoticed.
> - **Use it when:** You need the measured cost of the agent, you want to reproduce it on your own hardware, or you are changing the agent's event pipeline and want to know which test will object.
> - **Read before:** [eBPF host agent](ebpf-agent.md), for what the agent is and the ring buffer it reads.
> - **Read after:** [eBPF build and kernel-matrix CI](ebpf-agent-build.md), for how CI loads the programs on real kernels, and [Agent security whitepaper](security/agent-whitepaper.md), which quotes these figures.

## What is measured, and where

The agent's cost splits into two halves. They run in different places, so this
page measures and labels them separately. A cheap number for one half must not
hide an expensive number for the other.

| Half | What it covers | Where it is measured | Status |
| --- | --- | --- | --- |
| Userspace pipeline | Everything the agent does per flow event after the kernel hands the event up: `Record` and `ObserveEdge` (the per-flow counters and the service map), `Drain`, protobuf encoding, bus publish | `TestAgentOverheadReport` and three benchmarks in [`internal/ebpf/bench_test.go`](../internal/ebpf/bench_test.go), on any machine, CI included | Measured. See [Measured numbers](#measured-numbers) |
| Kernel and ring buffer | The BPF programs and the drain of the ring buffer | `TestLiveOverheadReport`, on a Linux host with real traffic | Pending. See [Measuring the live ring-buffer path](#measuring-the-live-ring-buffer-path) |

Four terms, defined once:

- **Userspace** is where ordinary programs run, outside the privileged
  **kernel** core of the operating system.
- The **ring buffer** is the fixed-size queue the kernel fills and the agent
  empties ([eBPF host agent](ebpf-agent.md)).
- **Heap** is the memory the Go runtime manages for the program's data.
- **RSS** (resident set size) is the process's total physical memory as the
  operating system accounts it. `Getrusage` is the operating system's own
  per-process count of CPU seconds and peak RSS.

### The userspace half

The test pushes 200,000 synthetic events through the pipeline
([`bench_test.go:123`](../internal/ebpf/bench_test.go)). The traffic profile is
one host talking to 50 destination peers on 8 ports, with a mix of ingress
(one event in three) and egress, and flow sizes that vary from 512 bytes up
([`trafficProfile`, `bench_test.go:38-57`](../internal/ebpf/bench_test.go)).
It drains and publishes every 4,096 events to an in-memory bus
([`bench_test.go:60`](../internal/ebpf/bench_test.go)). It reports wall-clock
throughput, CPU time from `Getrusage`, heap and peak RSS.

Run the userspace half anywhere:

```sh
scripts/bench/agent_overhead.sh results.txt   # host context + benches + report
```

The script ([`scripts/bench/agent_overhead.sh`](../scripts/bench/agent_overhead.sh))
prints the host (date, kernel, architecture, CPU, CPU count), runs the three
benchmarks three times at 200,000 iterations each, then runs
`TestAgentOverheadReport`. It keeps the `AGENT OVERHEAD` line, the share-of-one-core
line and the PASS/FAIL lines (`grep -E "AGENT OVERHEAD|core|PASS|FAIL"`,
[`agent_overhead.sh:23`](../scripts/bench/agent_overhead.sh)). It writes the
same text to the file you name, so a result stays interpretable later.

The kernel half needs a live kernel with real traffic, so ordinary CI cannot
price it. CI proves something smaller: the `ebpf-kernel-matrix` job loads and
attaches the BPF programs on real Linux kernels (5.15, 6.6 and 6.6 with kernel
lockdown set to integrity, all x86_64; arm64 is compile-verified only)
([`ci.yml:1072-1127`](../.github/workflows/ci.yml)).

## The regression tripwire

`TestAgentOverheadReport` runs twice in `make test`
([`Makefile:160-167`](../Makefile), [`Makefile:169-175`](../Makefile)):

1. The normal unit sweep runs it with Go's race detector. The detector
   instruments every memory access, so wall time under it says nothing about
   product speed. The test still runs the full 200,000-event exercise for
   correctness, logs the numbers, and returns before it checks the floor
   ([`bench_test.go:166-169`](../internal/ebpf/bench_test.go)).
2. After the concurrent sweep finishes, `make test-performance` runs the same
   test alone, without `-race`. It **fails the build** if throughput drops
   below **20,000 events/s** ([`bench_test.go:62-64`](../internal/ebpf/bench_test.go),
   [`bench_test.go:174-176`](../internal/ebpf/bench_test.go)).

`TestAgentOverheadFloor` pins the boundary: 19,999 fails and 20,000 passes
([`bench_test.go:66-73`](../internal/ebpf/bench_test.go)).

The floor is deliberately loose, about 44 times below the recorded 881k
events/s, because CI runners are shared and noisy. It is a smoke alarm, not a
thermometer. It catches a regression of tens of times, not a few percent. Run
alone and without `-race`, a healthy pipeline passes it with room to spare, and
a commit that makes the agent much heavier cannot land unnoticed.

A separate CI step compiles and runs the three benchmarks at 1,000 iterations
each, so a benchmark that stops compiling or running is caught
([`ci.yml:390-392`](../.github/workflows/ci.yml)). That step checks nothing
about speed.

## Measured numbers

> These are a recorded run on **one** machine (Go 1.26, arm64 dev container,
> 4 vCPU, plain build). They are reproducible with the script above, but they are
> **hardware-specific** — treat them as a representative data point, not a
> guaranteed spec. The dated table below is the record; rerun on your own
> hardware to get your own row.

| Metric | Value |
|---|---|
| Pipeline throughput (wall) | **881k events/s** |
| CPU per event (user+sys) | **1.75 µs** → ~**0.18% of one core at 1k flows/s** |
| `Observe` (map + queue) | 827 ns/op, 2 allocs |
| `Observe→Drain→Emit` (full cycle) | 1.21 µs/op, 3 allocs |
| [L7](glossary.md#l4-and-l7) redaction (`RedactHeaders`, ~1.1 KiB) | 73 ns/op, 0 allocs |
| Heap in use after 200k events | 3.6 MiB (Go `Sys` 17 MiB) |
| Process max RSS during run | 29 MiB |

**How to read this:** at the flow rates a host actually sees (hundreds to a few
thousand flows/s), the agent's *userspace* cost is a low single-digit percentage
of one core and tens of MiB of memory. For comparison, the shipped [Helm](glossary.md#helm) chart's
default limits are 500m CPU and 256Mi memory — an order of magnitude of headroom
above these measured figures.

| Date | Host | Profile | Pipeline events/s | CPU/event | Max RSS | Live ring-buffer events/s |
|---|---|---|---|---|---|---|
| 2026-06-07 | dev container, 4 vCPU arm64 | synthetic 50×8 | 881k | 1.75 µs | 29 MiB | n/a (no kernel) |
| _continuous_ | CI runner (`make test-performance`, uninstrumented and isolated) | synthetic 50×8 | see job log (floor 20k) | see job log | see job log | n/a |
| _pending_ | reference host (the [agent whitepaper](security/agent-whitepaper.md) numbers) | iperf3 + wrk defined mix | — | — | — | — |

The reference-host row is intentionally left for a human to fill: run the script
on real hardware with live traffic and paste the row. That is also the only way to
populate the **live ring-buffer** column the synthetic table marks `n/a`. The live
test below produces that row.

### Re-run at the current commit

The 2026-06-07 row above predates the current benchmark code, so a re-run does
not reproduce its per-operation figures (see [Source of the recorded
figures](#source-of-the-recorded-figures)). This is a real run of the same test
and benchmarks at commit `e4aa2d0` (`internal/ebpf` and `scripts/bench` are
unchanged since), on a shared Apple M1 Max Mac (macOS,
arm64) with other work running on it. Treat it as a second data point on a noisy
host, not as a replacement row.

```sh
go test -count=1 -run '^TestAgentOverheadReport$' -v ./internal/ebpf/
go test -bench . -benchtime 200000x -count 1 -run '^$' ./internal/ebpf/
```

```text
AGENT OVERHEAD (userspace pipeline, 200000 events, profile: 50 peers × 8 ports): 69167 events/s wall; 2.97 µs CPU/event (0.59s CPU total); heap_inuse=8.0 MiB sys=30.6 MiB; maxrss=40566784 KiB
at 1k flows/s this CPU cost is ~0.297% of one core

BenchmarkAggregatorObserve-10           200000     5091 ns/op    1300 B/op   4 allocs/op
BenchmarkPipelineObserveDrainEmit-10    200000     6421 ns/op    1774 B/op   5 allocs/op
BenchmarkRedactPayloadHeaders-10        200000     5707 ns/op  198.19 MB/s   0 B/op   0 allocs/op
```

The `maxrss=40566784 KiB` figure on this macOS run is bytes, about 38.7 MiB:
read as KiB it would be about 38.7 GiB for a process whose heap is a few MiB.
The test labels the value `KiB` on every platform
([`bench_test.go:163`](../internal/ebpf/bench_test.go)), and the Linux live
smoke treats the same field as KiB (`Maxrss/1024` reported as MiB,
[`live_smoke_ebpf_test.go:700`](../internal/ebpf/live_smoke_ebpf_test.go)).
Read that field as KiB only on Linux. The run passed the 20,000 events/s floor.

### Source of the recorded figures

The 2026-06-07 row has no raw output committed in the repository: no results
file from `agent_overhead.sh` exists, and the figures appear only on this page
and in the [whitepaper](security/agent-whitepaper.md). Treat them as a dated
claim *(unverified: no committed run output)*. The three benchmarks have changed
since: they now call `Record` and `ObserveEdge` together and the first one
allocates 4 times per operation, not the 2 recorded. The hand-pasted table is
not a gate, and only the 20,000 events/s floor is enforced.

The "500m CPU and 256Mi memory" limits in that block are the eBPF agent chart's
defaults ([`deploy/helm/probectl-agent/values.yaml:295-297`](../deploy/helm/probectl-agent/values.yaml)),
not the control-plane chart's.

**Audit status:** until a supported Linux host with [BTF](glossary.md#btf) plus `CAP_BPF` and
`CAP_PERFMON` produces an `OVERHEAD ROW`, the live ring-buffer reference result
is **blocked**, not estimated. Do not convert the synthetic userspace row, a
Docker Desktop run, or a skipped kernel test into a live-overhead claim.

## Measuring the live ring-buffer path

`TestLiveOverheadReport` measures the real kernel path that the synthetic table
marks `n/a`. It is in
[`internal/ebpf/live_smoke_ebpf_test.go`](../internal/ebpf/live_smoke_ebpf_test.go)
and builds only with the `linux` and `ebpf` tags. It does five things:

1. Loads and attaches the BPF programs through `newLiveSource`. If the host
   lacks the privilege or the kernel support, it **skips cleanly**
   ([`live_smoke_ebpf_test.go:624-636`](../internal/ebpf/live_smoke_ebpf_test.go)).
2. Opens loopback [TCP](glossary.md#tcp-and-udp) connections in a loop for a window set by
   `PROBECTL_OVERHEAD_SECONDS` (default 10), so the connect and close
   tracepoints fire.
3. Drains the ring buffer into a count of events.
4. Samples CPU (`Getrusage` user plus system) and peak RSS across the window.
5. Prints one `OVERHEAD ROW` log line with CPU percent, heap and max RSS
   ([`live_smoke_ebpf_test.go:698-700`](../internal/ebpf/live_smoke_ebpf_test.go)).

It runs wherever the kernel-matrix smoke runs, and on a reference host:

```sh
# on a reference Linux host (root, or CAP_BPF+CAP_PERFMON):
make ebpf-agent   # generates vmlinux.h, bpf2go bindings, and object digests

PROBECTL_OVERHEAD_SECONDS=60 go test -tags ebpf -count=1 -v \
  -run '^TestLiveOverheadReport$' ./internal/ebpf/
```

`CAP_BPF` and `CAP_PERFMON` are [Linux capabilities](glossary.md#linux-capability).
The `make ebpf-agent` step matters on a source checkout. It dumps the kernel's
[BTF](glossary.md#btf) (BPF Type Format) into `vmlinux.h`, runs `bpf2go`, and
writes the object digest manifest
([`Makefile:138-146`](../Makefile)). The live Go files link against the
generated `*_bpfel.go` bindings, and Git ignores those files
([`internal/ebpf/.gitignore:5`](../internal/ebpf/.gitignore)), so without
the step the test does not build.

Rows from Docker Desktop, CI-scale build checks, or a run that skipped because
the host lacked BTF/capabilities do **not** populate the reference-host row.
Only paste a row from a supported Linux host running the defined traffic mix.

Paste the logged row into the table above. The "Live ring-buffer events/s"
column stops being `n/a` the first time this runs on real hardware.

The tests that keep this page honest: `TestAgentOverheadRunbookDocumentsLivePrerequisites`
([`docs/agent_overhead_test.go`](agent_overhead_test.go)) fails if the commands
and warnings above are removed.

## Failure modes

| Symptom | Cause | What to do |
| --- | --- | --- |
| `make test-performance` fails with "below the 20k floor" | The plain pipeline got much slower, or the runner was starved | Re-run the test alone with `go test -count=1 -run '^TestAgentOverheadReport$' -v ./internal/ebpf/`. If it still fails, profile the change; do not lower the floor |
| `TestLiveOverheadReport` logs a skip | No BTF, no `CAP_BPF`/`CAP_PERFMON`, or an unsupported kernel | Run it on a supported Linux host. A skipped run is not a result |
| `OVERHEAD ROW` shows zero events | Tracepoint coverage for loopback is missing on this kernel | The test logs a note to that effect ([`live_smoke_ebpf_test.go:701-703`](../internal/ebpf/live_smoke_ebpf_test.go)) |
| Test does not build with `-tags ebpf` | The generated bindings are missing | Run `make ebpf-agent` |
