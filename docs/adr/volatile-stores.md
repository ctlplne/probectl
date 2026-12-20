# ADR: rebuild-on-restart for the in-process derived stores

- **Status:** Accepted — 2026-06-07. **Addendum:** the one durability gap this
  ADR tracked (alert silences/acks, the exception below) has since been closed
  — they now persist in a tenant-scoped Postgres table and are restored on
  boot. The rebuild-on-restart decision for the three *derived* stores is
  unchanged.
- **Context:** a review noted that topology, threat detections, and alert
  firing state live in process memory and are lost when the control plane
  restarts. This ADR — an architecture decision record, a dated note capturing
  a decision and its why, kept even after the code moves on — decides whether
  that is a bug to fix or a property to accept.

## The plain version

A **volatile** store lives in process RAM and vanishes when the process exits;
a **durable** one is written to disk or a database and survives. Some of
probectl's state is volatile: it lives only in RAM inside the control plane,
and when the process restarts, that RAM is gone. The question is: do we add a
database to persist it, or is losing it actually fine?

The answer for three of these stores is: **it's fine, because they are
*derived* — they are a cache of something durable, not the original copy.**
Think of them like a search index over your email: if the index is wiped, you
don't lose any email; the index just rebuilds itself by re-reading the mailbox.
Same here. So we **formally adopt rebuild-on-restart** for them rather than
adding persistence — and we prove the **cold-start** behavior (what each store
looks like in the first moments after a restart, before anything has been
re-derived) with tests. One genuinely non-derivable piece of state (alert
silences/acks) is the exception: it was called out as a tracked gap rather
than silently dropped, and has since been fixed with a small persisted table
(see the exception section).

## Decision

Three in-process stores are **derived views of a durable source**, not systems
of record (the system of record is the authoritative copy you would restore
from — these are never that):

| Store | What it holds | Durable source it re-derives from | Restart behavior |
|---|---|---|---|
| `internal/topology` (`MemoryStore` / `IndexedStore`) | the tenant-scoped temporal graph | the bus stream (`probectl.ebpf.flows` and friends) plus the path/flow stores it observes; the topology consumer re-subscribes at boot | **rebuilds** as new observations arrive; a cold start is an empty graph that refills within the stream/retention window |
| `internal/threat` (`DetectionStore`) | DB-less/lightweight fallback for recent detections | production reads attributed threat signals from the tenant-scoped `incident_signals` table; the in-memory fallback re-derives from the stream | production survives replica churn through the shared store; fallback **rebuilds** from the stream |
| `internal/alert` (`Engine` firing state) | per-series firing/pending state | re-derived on the **next evaluation** against the metric source | firing state **re-derives** automatically (see the exception below) |

## Why rebuild rather than persist

These are **caches of a stream**, not the system of record. The authoritative
data already lives durably: flows and paths in ClickHouse, metric series in the
TSDB (the time-series database), the detections' forensic copy in incidents
plus the SIEM export (security information and event management — the
organization's central security-event collector), and the audit trail in its
tamper-evident chain.

Persisting a *second* copy of a derived view would buy us nothing and cost
three things:

1. **Write-path cost** — every observation would have to be written twice.
2. **A schema to migrate** — more migrations, more surface.
3. **A consistency problem** — the persisted snapshot and the live stream can
   disagree, and now you have to reconcile them.

…all for state that is correct again within one evaluation or observation
cycle. Rebuild-on-restart is the simpler, correct choice — and it is now a
**decided, tested** property instead of an implicit one.

Cross-tenant isolation is unaffected. Each store is keyed by tenant, and a cold
start cannot surface another tenant's data: it surfaces *nothing* until it has
re-derived from that tenant's own inputs.

## The exception: alert silences and acknowledgments

A **silence** mutes an alert's notifications until a chosen time; an **ack**
(acknowledgment) marks who has taken ownership of it. Both are **operator
inputs**, not derivable from any stream. Re-deriving firing state can
reconstruct *what is firing*, but it cannot reconstruct "operator X silenced
this alert until 3pm" — that fact existed only because a human typed it. When
this ADR was accepted, silences/acks were in-process and **lost on restart** —
deliberately failing in the safe direction, **louder, not quieter**: a restart
could never *hide* a firing alert; the worst case was a human re-applying a
silence.

That tracked follow-up has since landed. Silences and acks now ride a small
tenant-scoped Postgres table (`alert_ops`, migration `0043_alert_ops.sql`,
RLS-confined — row-level security, where the database itself filters every
query to the calling tenant's rows) the same way alert *rules* already do:
written when the operator acts, reloaded at boot, re-applied when their series
fires again, and deleted when the episode resolves — so restart-restored state
never outlives the episode semantics the in-memory engine always had. The
fail-louder ordering is preserved: if the reload itself fails, alerting
continues without the saved silences (logged loudly) rather than blocking on
the table.

## Consequences

- A control-plane restart shows a briefly empty topology/detection view while
  the streams re-fill — expected and documented. Firing alerts re-derive on
  the first evaluation, with persisted silences/acks re-applied as their
  series fire.
- No new migration, write path, or snapshot-consistency surface for *derived*
  state. (The silences/acks fix is exactly the carve-out the exception
  predicted: one small table for non-derivable operator input — not a second
  copy of any stream.)
- The cold-start contract is enforced by tests in `internal/topology` and
  `internal/alert`: a fresh store is empty and correct, and re-derives from its
  inputs.
- Topology rebuild has an explicit performance receipt in `internal/perf`: a
  fresh `IndexedStore` replays tier-shaped observations, then checks per-tenant
  completeness and an empty ghost tenant. S/M/L run in CI; XL/XXL use the same
  benchmark driver as heavier reference receipts.
- **Addendum, 2026-12-20 (FX-48, F42).** The SLO engine's minute buckets
  (`internal/slo`) follow the same rule. Their durable source is the
  `probectl_probe_success` sample the pipeline writes for every result, so a
  restart rebuilds each SLO window from the metric store instead of emptying it
  for a whole budget window. A handover minute keeps a result from being counted
  both from the store and live, and the rebuild raises no burn-rate signal
  ([SLOs](../slo.md#restarts-and-window-filling)).
- **Addendum, 2026-12-20 (FX-48, F41).** The cost engine's totals
  (`internal/cost`) follow it too. Their durable source is the flow store, so a
  restart rebuilds each tenant's month to date from the stored flows, read as
  bytes per source, destination and hour. A handover time keeps a flow from
  being counted both from the store and live, and the rebuild raises no budget
  signal ([FinOps](../finops.md#mechanics)).
- **Addendum, 2026-12-21 (FX-48, F43).** The segmentation validator's state
  (`internal/compliance`) follows it as well, when a segmentation policy is
  configured. A restart rebuilds each tenant's verdicts, violation evidence and
  coverage from up to 30 days of stored flows, read as conversations, behind
  the same kind of handover. eBPF records count from the restart only, because
  no store keeps their addresses
  ([Compliance](../compliance.md#how-it-works)).

## Topology rebuild targets

The rebuild target is the time to replay one tenant's topology observations into
a fresh store after a control-plane restart. The total ceiling protects the whole
fixture; the p95 ceilings protect tenants from a few large neighbors hiding a
bad tail.

| Tier | Fixture | Replay p95 | Snapshot p95 | Total rebuild |
| --- | --- | ---: | ---: | ---: |
| S | 1 tenant x 25 agents x 10 edges/agent | 250 ms | 75 ms | 1 s |
| M | 8 tenants x 40 agents x 10 edges/agent | 500 ms | 100 ms | 3 s |
| L | 32 tenants x 100 agents x 10 edges/agent | 2 s | 250 ms | 10 s |
| XL | 64 tenants x 300 agents x 10 edges/agent | 5 s | 500 ms | 30 s |
| XXL | 100 tenants x 1000 agents x 10 edges/agent | 10 s | 1 s | 2 min |

CI receipt: `go test ./internal/perf -run '^TestTopologyRebuildTargets$' -count=1 -v`
logs all three raw S/M/L samples and gates timing on their median, so one host
scheduler pause cannot impersonate a sustained regression. Correctness is not
aggregated: every sample must rebuild every tenant exactly and keep the ghost
tenant empty. This fast CI receipt is a regression guard, not buyer-facing
performance evidence. For the strict reference-hardware receipt and heavier
fixtures, run
`PROBECTL_SCALE_TIER=XL go test ./internal/perf -bench '^BenchmarkTopologyRebuild$' -run '^$' -benchmem`
or `PROBECTL_SCALE_TIER=XXL ...` on reference hardware.

## Tests proving cold start

- `internal/topology`: a new `MemoryStore` returns an empty snapshot for any
  tenant (no stale data, no panic) and rebuilds the graph as observations
  replay.
- `internal/alert`: a new `Engine` has no active alerts and no silences/acks at
  construction, and re-derives firing state from the metric source on the first
  evaluation after a restart (modeled as a fresh engine). The engine itself
  stays memory-only by design — durability is the wiring around it, which
  persists operator actions and restores them at boot.
