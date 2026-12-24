# Dead-letter replay

> - **Kind:** Operations
> - **What it is:** The procedure that drains a dead-letter topic back onto the topic it came from, with `probectl-control replay-deadletter`, after the store that rejected the records has recovered.
> - **Why it exists:** When a store stays down for longer than a consumer's short retry budget, the [control plane](../glossary.md#control-plane) parks each record on a dead-letter topic instead of dropping it. Parked records only reach a store again if someone replays them, and a careless replay can re-park them, count them twice or lose them.
> - **Use it when:** The `ProbectlDLQGrowth` [alert](../glossary.md#alert) fires, a `*_dead_lettered_total` counter climbs, or a store outage has ended and you need the parked telemetry back.
> - **Read before:** [Data plane: sizing and day-2 operation](data-plane.md), for the [message bus](../glossary.md#message-bus) and the stores that sit on each side of a consumer.
> - **Read after:** [Self-observability alert runbook](../runbooks/probectl-self-alerts.md), for the other alerts that fire around a store outage.

## What a dead letter is

A **consumer** is the part of the control plane that reads one topic on the
message bus and writes each record to a store. When a write fails, the consumer
does not give up at once. It retries, and only then decides where the record
goes. A **dead-letter topic** is the parking place for a record that exhausted
its retries: it holds the original key and the original payload, unchanged.

Think of a mail room. A letter that the recipient's door refuses goes into a
bin by the door, not into the shredder. A **replay** carries the bin's contents
back to the front desk, where the normal delivery rules run again.

A failed write ends in one of four places:

| Outcome | When it happens | Replayable? | What you see |
| --- | --- | --- | --- |
| Dead-lettered | The write failed on every attempt, and the failure was not a permanent reject. | Yes | `probectl_pipeline_<signal>_dead_lettered_total` rises, and the control plane logs the topic. |
| Terminally rejected | The time-series database ([TSDB](../glossary.md#tsdb)) answered a result or device write with an [HTTP](../glossary.md#http) (Hypertext Transfer Protocol) 4xx status other than 429. | No | `probectl_pipeline_results_terminally_rejected_total` or `probectl_pipeline_device_terminally_rejected_total` rises. |
| [DLQ](../glossary.md#dlq) unconfirmed | The write failed and the broker did not confirm the dead-letter publish. | The source offset stays uncommitted for redelivery; broker redelivery and retention limits still apply. | `probectl_pipeline_<signal>_dropped_total` counts the failed handling attempt, and the log says `DLQ UNCONFIRMED` or `DLQ UNAVAILABLE`. |
| Unknown outcome | The consumer's context was cancelled or its deadline passed during the write, so the write may have landed. | No. The consumer returns the error without dead-lettering or counting it, and the bus redelivers the record. | Nothing on the counters above. |

The control plane counts and logs confirmed dead letters, terminal rejects and
failed DLQ attempts; an unknown write outcome remains pending without counting
it as stored or lost ([`consumer.go`](../../internal/pipeline/consumer.go),
[`device.go`](../../internal/pipeline/device.go)).

## How a record reaches a dead-letter topic

Each consumer makes up to four write attempts: one first attempt and three
retries. The wait before the first retry is 50 ms and doubles each time, plus
random [jitter](../glossary.md#jitter) of up to half that wait, so the base waits are 50, 100 and 200 ms
([`consumer.go`](../../internal/pipeline/consumer.go) lines 172-173 and 667-682).
The result, flow, device and [OTLP](../glossary.md#otlp)
consumers all use these numbers ([`flow.go`](../../internal/pipeline/flow.go) line 105,
[`device.go`](../../internal/pipeline/device.go) line 136,
[`otlpdlq.go`](../../internal/pipeline/otlpdlq.go) line 49). A store outage that
lasts more than a fraction of a second therefore parks records. That is the
design: the dead-letter topic, not the retry loop, absorbs an outage.

Starting up is the exception. The result and device consumers ask the metrics
store for an answer before they take their first record, and wait up to two
minutes for one ([`metrics_store_wait.go`](../../cmd/probectl-control/metrics_store_wait.go)).
The broker keeps the records meanwhile, so a host that restarts everything at once
parks nothing. After two minutes they start anyway, and the log says so.

After the last attempt fails, the consumer publishes the original key and
payload to the dead-letter topic for the lane it read from, increments the
counter and logs `store write exhausted retries — result dead-lettered
(replayable)` ([`consumer.go`](../../internal/pipeline/consumer.go) lines 713-737).
A failed dead-letter publish now makes every result, flow, device, OTLP and
endpoint consumer return an error. The bus leaves the source offset uncommitted
until a broker-confirmed dead letter or durable store write succeeds. The
existing `dropped_total` counter counts each failed handling attempt, not proof
that the source record has been lost. Other terminal outcomes exist: a permanent
TSDB rejection, fairness shedding, malformed records and cardinality caps can
discard records by policy. Redelivery has limits that depend on the bus. On [NATS](../glossary.md#nats),
an ordinary poison error terminates after 5 deliveries, while a marked DLQ
outage keeps the source pending and retries at 30-second intervals
([`nats.go`](../../internal/bus/nats.go)). The in-process memory bus cannot
confirm durable dead letters, so it keeps retrying the source once per second
until the store recovers; ordinary poison is bounded to 3 redeliveries
([`memory.go`](../../internal/bus/memory.go)).
The [Kafka](../glossary.md#kafka) bus withholds the commit and redelivers after
a rebalance or restart ([`kafka.go`](../../internal/bus/kafka.go)). Operators
must restore the store or DLQ before source retention expires. The default NATS
stream keeps messages for 7 days; the memory bus is volatile and a process
restart loses its pending records. A Kafka offset alone does not preserve a
record after its topic retention expires. Investigate repeated `dropped_total`
attempts and `handler_lost_total`; none of these transports promises indefinite
retention.

A **cancelled or timed-out write** is the fourth case. The write may already have
landed, so dead-lettering it could store a second copy. The result, device and
OTLP consumers return the error instead, and the bus redelivers
([`write_outcome.go`](../../internal/pipeline/write_outcome.go) lines 21-31;
[`consumer.go`](../../internal/pipeline/consumer.go) lines 445-454;
[`device.go`](../../internal/pipeline/device.go) lines 268-269;
[`otlpdlq.go`](../../internal/pipeline/otlpdlq.go) lines 76-98).

The counters are named per signal. The names come from the integrity ledger,
which registers `<prefix>dead_lettered_total` and `<prefix>dropped_total` with
the prefix `probectl_pipeline_<signal>_`
([`integrity_ledger.go`](../../internal/pipeline/integrity_ledger.go) lines 69-79);
the OTLP consumers also register `probectl_otlp_<signal>_dead_lettered_total`
([`otlpdlq.go`](../../internal/pipeline/otlpdlq.go) lines 65-72).
The [Helm](../glossary.md#helm) alert `ProbectlDLQGrowth` fires when any counter that matches
`probectl_(pipeline|otlp)_.+_dead_lettered_total` increases within its window
([`prometheusrule.yaml`](../../deploy/helm/probectl/templates/prometheusrule.yaml)
lines 67-79). The window, event count and duration are the `dlqGrowth*` keys in
[`values.yaml`](../../deploy/helm/probectl/values.yaml), and the rule pack is off
by default.

## Which topic replays where

Each lane in the table below parks its records on its own dead-letter topic. Other
lanes, such as [eBPF](../glossary.md#ebpf) (extended Berkeley Packet Filter) flows, flow ingest quality, device counters, neighbors,
collection outcomes and traps, and [BGP](../glossary.md#bgp) (Border Gateway Protocol), have no dead-letter topic: the code
refuses to name one for them ([`bus.go`](../../internal/bus/bus.go) lines 455-465). A dead letter
therefore keeps the lane it came from, and a replay re-enters that same lane.
The endpoint lane checks agent identity again on re-entry, so a round trip
through a dead-letter topic cannot move a record into a more trusted lane
([`bus.go`](../../internal/bus/bus.go) lines 425-449).

| Dead-letter topic | Replays onto |
| --- | --- |
| `probectl.deadletter.results` | `probectl.network.results` |
| `probectl.deadletter.results.endpoint` | `probectl.endpoint.results` |
| `probectl.deadletter.results.rum` | `probectl.rum.events` |
| `probectl.deadletter.device` | `probectl.device.metrics` |
| `probectl.deadletter.flow` | `probectl.flow.events` |
| `probectl.deadletter.otlp.metrics` | `probectl.otlp.metrics` |
| `probectl.deadletter.otlp.traces` | `probectl.otlp.traces` |
| `probectl.deadletter.otlp.logs` | `probectl.otlp.logs` |

The table is the `deadLetterBySource` map in [`bus.go`](../../internal/bus/bus.go),
which `probectl-control replay-deadletter` reads in both directions. The
[bus topics table](../deploying-agents.md#bus-topics) lists every other topic.

A siloed [tenant](../glossary.md#tenant) has its own lanes, and the namespace
sits after `probectl.`. The endpoint dead-letter topic of a tenant with the
namespace `t-acme` is `probectl.t-acme.deadletter.results.endpoint`, and it
replays onto `probectl.t-acme.endpoint.results`
([`replay_tenancy_test.go`](../../internal/pipeline/replay_tenancy_test.go) lines 218-240).
The same rule applies to OTLP: `probectl.t-acme.deadletter.otlp.metrics`
replays only to `probectl.t-acme.otlp.metrics`. An unrecognized source topic
is left uncommitted rather than routed to a shared dead-letter topic.
[Isolation](../isolation.md) explains the models and the lanes.

The BGP lane has no dead-letter topic. The BGP [incident](../glossary.md#incident) consumer returns a
failure to the bus, which leaves the source offset uncommitted so [Kafka](../glossary.md#kafka)
redelivers the event ([`bus.go`](../../internal/bus/bus.go) lines 22-27).
`replay-deadletter` refuses any topic that is not in the map above.

## Replay one topic

`probectl-control replay-deadletter` drains one dead-letter topic and
publishes each record to its source topic. The normal consumers then read the
record again and apply the rules they applied the first time, including the
tenant check for that lane.

```sh
probectl-control replay-deadletter --topic probectl.deadletter.results \
  --max-rate 200 --idle 10s
```

| Flag | Default | What it does |
| --- | --- | --- |
| `--topic` | none, required | The dead-letter topic to drain. |
| `--group` | `probectl-control-dlq-replay` | Consumer group. Use the default after a temporary registry outage; a fresh group starts at the beginning of retained records and can recover older commits. |
| `--max-rate` | `0` (no limit) | The most records per second to publish. |
| `--max` | `0` (until idle) | Stop after this many records. |
| `--idle` | `5s` | Stop after this long with no new record. |

Flag definitions: [`replaydlq.go`](../../cmd/probectl-control/replaydlq.go).

Use a fresh `--group` only to recover retained records that an older replayer
already committed past. It reads the whole retained topic from the start, so
review the records and plan for duplicates before running it. A temporary
registry outage in this version leaves the default group's offset uncommitted;
restore the registry and run the same command again.

### What happens inside

1. The program loads the same `PROBECTL_*` configuration as the server, runs the
   cryptographic self-test, resolves secret references and opens the [Postgres](../glossary.md#postgres)
   database named by `PROBECTL_DATABASE_URL`. It does all of this before it reads
   `--topic`, for every topic ([`main.go`](../../cmd/probectl-control/main.go)
   lines 73-136). Without a reachable database, the command stops there.
2. It checks `--topic` against the map. A missing flag stops with
   `replay-deadletter: --topic is required (one of [...])`, and an unknown topic
   with `replay-deadletter: "<topic>" is not a known dead-letter topic (want one
   of [...])` ([`replaydlq.go`](../../cmd/probectl-control/replaydlq.go) lines 41-46;
   [`replaydlq_test.go`](../../cmd/probectl-control/replaydlq_test.go) covers the unknown topic).
3. It connects to the bus with `PROBECTL_BUS_MODE`, `PROBECTL_BUS_BROKERS` and
   the other `PROBECTL_BUS_*` keys, the same as the server. [Configuration](../configuration.md)
   lists them.
4. It subscribes to the dead-letter topic as the consumer group
   `probectl-control-dlq-replay` ([`replay.go`](../../internal/pipeline/replay.go)
   line 129 and [`consumer.go`](../../internal/pipeline/consumer.go) line 30).
   The group keeps its position on the bus, so a second run reads records that
   were not committed in the first run plus any later records. `--group`
   changes that position.
5. For each record it waits if `--max-rate` demands it, publishes the original key
   and payload to the source topic, and, on a networked bus, waits for the bus to confirm the
   publish before it commits the dead-letter offset. The in-process memory bus
   skips that wait
   ([`replay.go`](../../internal/pipeline/replay.go) lines 175-218).
6. It stops after `--idle` with no new record, after `--max` records, or when
   interrupted. Reaching the idle limit is the normal end, not an error.

### What you should see

The command prints one line when it finishes
([`replaydlq.go`](../../cmd/probectl-control/replaydlq.go) lines 77-78):

```text
replayed <n> record(s) from probectl.deadletter.results to probectl.network.results (<m> refused re-verification)
```

The counts are not shown here because no recorded run exists in the repository.
`<m>` is non-zero only for `probectl.deadletter.results`; see
[the shared results topic](#the-shared-results-topic). While it runs, the
program logs `dead-letter replay starting` and `dead-letter replay finished`
with the same counts ([`replay.go`](../../internal/pipeline/replay.go) lines 172-173 and 226-227).

## Worked example: a Prometheus outage

The tenant `example` sends results through the control plane. [Prometheus](../glossary.md#prometheus)
(the TSDB) goes down for a few minutes and then recovers. The steps below drain
the parked results.

1. **Confirm the cause is over.** The alert `ProbectlDLQGrowth` fired because
   `probectl_pipeline_results_dead_lettered_total` rose. Check that the counter
   has stopped rising and that the TSDB accepts writes. Replaying into a store
   that is still down re-parks the records.

   ```sh
   curl -s -H "Authorization: Bearer $PROBECTL_METRICS_SCRAPE_TOKEN" \
     https://probectl.example.com/metrics | grep dead_lettered_total
   ```

   The metrics route needs the scrape token on a public listener
   ([`configuration.md`](../configuration.md) documents `PROBECTL_METRICS_SCRAPE_TOKEN`).
   The output is not shown.

2. **Replay at a measured pace.** Run the command from [Replay one
   topic](#replay-one-topic) on a host that has the control plane's environment.
   The throttle protects a store that has recently recovered.

3. **Check the result.** The summary line reports the count. Confirm that the
   counter no longer climbs, and that the tenant's series are present in the
   TSDB for the outage window.

A replayed result lands in the TSDB with the timestamp it carried. If the TSDB
rejects the timestamp as too old, the replay cannot fix that: see
[Permanent rejects](#permanent-rejects-are-not-replayable).

## The shared results topic

`probectl.deadletter.results` carries a second duty. The network lane keeps the
original shared name, and before per-lane dead-lettering the endpoint and
real-user lanes also parked their records there
([`bus.go`](../../internal/bus/bus.go) lines 425-449). It replays into the
trusted network lane, which trusts the agent identity that the control plane
stamped from the agent's certificate. Parked records are therefore re-checked
before they re-enter.

For every record on this topic the replayer decodes the result, requires a
tenant and an agent id, requires the bus key's tenant to match the payload's
tenant, and asks the agents registry whether that agent belongs to that tenant.
A record that fails any step is refused: the replayer consumes it, logs
`REFUSED dead-letter replay`, counts it, and does not publish it
([`replay.go`](../../internal/pipeline/replay.go) lines 190-197 and 236-252).
The registry check also refuses a tenant that is offboarding or deleted, and
it refuses a record when the registry lookup itself fails
([`tenantverify.go`](../../internal/pipeline/tenantverify.go) lines 185-256).

Two consequences follow.

- Real-user records have no agent id, so none can replay from this topic. New
  real-user dead letters use `probectl.deadletter.results.rum` and replay
  normally.
- A refused record is consumed. Because a rerun uses the same consumer group,
  it does not read that record again. Fix the cause (for example a database
  outage) before you replay this topic, not after.

Without a registry binding the replayer refuses to run on this topic at all
([`replay.go`](../../internal/pipeline/replay.go) lines 120-126). The command
attaches the binding from the database it opens
([`replaydlq.go`](../../cmd/probectl-control/replaydlq.go) lines 55-66).

## Why a replay does not double-count

Replay is at least once: a record may reach the store more than once. What
happens then depends on the plane.

- **Result records** are stored as time series in the TSDB. A series and a
  timestamp identify a sample, so a second copy with the same event time
  collapses into one sample. A result that carries no event time
  (`start_time_unix_nano` is 0) is stamped at ingest time, so a replayed copy
  becomes a separate sample
  ([`result.pb.go`](../../internal/gen/probectl/result/v1/result.pb.go) lines 58-72).
  The `result_id` field is an identity, not a deduplication key for results
  ([`result_dedup_contract_test.go`](../../internal/pipeline/result_dedup_contract_test.go)).
- **Flow and eBPF rows** go to [ClickHouse](../glossary.md#clickhouse) tables that collapse identical rows
  at merge time, and the aggregation queries read with `FINAL`. See
  [Data plane: read semantics](data-plane.md#read-semantics-flow-and-ebpf-aggregations).

Replay does not mix tenants. The record's key, which names the tenant, travels
with it, and the lane that reads it applies its own tenant rules again.

## Permanent rejects are not replayable

When Prometheus answers a result or device write with a 4xx status other than
429, the Remote Write 1.0 protocol treats it as terminal. A 429 stays on the
retry path because the receiver can clear the rate limit. The usual permanent
cause is a sample that is out of order or older
than the receiver's out-of-order window
([`prometheus.go`](../../internal/store/tsdb/prometheus.go) lines 391-403). The
result and device consumers do not retry it or dead-letter it. They count it on
`probectl_pipeline_results_terminally_rejected_total` or
`probectl_pipeline_device_terminally_rejected_total`, log the tenant and source
lane, and commit the offset ([`consumer.go`](../../internal/pipeline/consumer.go),
[`device.go`](../../internal/pipeline/device.go)).
Parking such a record would make replay loop: the record would return from
the source topic, be rejected again and land back on the dead-letter topic, and
the drain would never end. [`replay_permanent_reject_test.go`](../../internal/pipeline/replay_permanent_reject_test.go)
pins this behavior.

If the counter rises during or after a replay, inspect the receiver's status
and response body before changing settings: a 400 may mean an out-of-order or
too-old sample, while another permanent 4xx may mean a malformed request or
authorization problem. For old samples, widen the Prometheus receiver's
out-of-order window (`tsdb.out_of_order_time_window`) and resend the samples
from their source. Replay cannot land them until the cause is fixed. The
production Compose profile sets the window to 24 hours
([`prometheus.yml`](../../deploy/compose/prod/prometheus.yml)). Set it yourself on
any other receiver, to at least the longest outage your agents buffer through. The
same comment names a VictoriaMetrics flag
*(unverified: the repository does not show that flag's effect)*.

The device regression checks both pooled and tenant-namespaced lanes and
rejects a foreign tenant before any store or DLQ write
([`device_dlq_test.go`](../../internal/pipeline/device_dlq_test.go)).

## Failure modes

| Symptom | Cause | What to do |
| --- | --- | --- |
| The command exits before it reads `--topic` with a `load config` or database error. | The configuration or `PROBECTL_DATABASE_URL` is missing, or the database is unreachable. | Run the command with the server's environment and a reachable database. |
| The summary says `replayed 0 record(s)` on the default memory bus. | `PROBECTL_BUS_MODE` defaults to `memory`, an in-process bus. Dead letters live in the server process, and a separate command cannot see them. | Set the same bus mode and brokers as the server. See [Configuration](../configuration.md). |
| `refused re-verification` is greater than 0. | The shared results topic holds records with a permanently unverifiable or unbound tenant/agent identity. | Read the `REFUSED dead-letter replay` log lines. These records were consumed but never entered a trusted source lane. |
| The command exits with `tenant registry unavailable`. | Re-verification could not reach the registry. The DLQ offset stays pending; no record is counted as refused for this attempt. | Restore the registry and rerun with the same group. The command exits nonzero so automation can retry. |
| Records are gone from the dead-letter topic before you replay. | The bus expired them. On the [NATS](../glossary.md#nats) bus every stream keeps records for `PROBECTL_BUS_STREAM_MAX_AGE` ([Configuration](../configuration.md) has the default) ([`nats.go`](../../internal/bus/nats.go) lines 99 and 195-205). On Kafka, probectl sets no retention when it creates a topic ([`kafka.go`](../../internal/bus/kafka.go) lines 260-296), so the broker default applies. | Replay within the retention window. Size retention for the longest outage you plan to recover from. |
| The topic is not accepted. | It is not in the table above, or it is the BGP topic. | Pass a topic from the table. |
| A publish or flush error stops the run. | The bus refused or could not confirm a re-publish. The record stays on the dead-letter topic ([`replay_test.go`](../../internal/pipeline/replay_test.go) lines 115-205). | Fix the bus and run the command again. |

## Evidence

Run the focused tests to see the behavior in this page without a stack:

```sh
go test -count=1 ./internal/pipeline -run 'DeadLetter|Replay|Legacy|Siloed'
go test -count=1 ./cmd/probectl-control -run 'Replay'
```

Both commands passed at the commit this page describes.
