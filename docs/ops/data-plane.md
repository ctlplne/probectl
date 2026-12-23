# Data plane: sizing and day-2 operation

> - **Kind:** Reference
> - **What it is:** The starting sizes for the stores and the [message bus](../glossary.md#message-bus) that sit behind the [control plane](../glossary.md#control-plane), and the signals that show whether the bus and those stores keep up.
> - **Why it exists:** probectl is self-hosted, so you run the data tier. A bus or store that is too small or silently behind loses or delays telemetry long before an [API](../glossary.md#api) (application programming interface) call fails. This page gives sizing to start from and the few counters that tell you the pipeline is healthy.
> - **Use it when:** You plan the stores for a new deployment, choose a bus mode, read a bus counter on a dashboard, or investigate a `ProbectlBusShedOrHandlerErrors` [alert](../glossary.md#alert).
> - **Read before:** [Architecture](../architecture.md), for the agents, the bus and the stores this page sizes.
> - **Read after:** [Capacity model](../capacity.md), to turn your [tenant](../glossary.md#tenant), agent and event counts into disks and shards, and [Dead-letter replay](dead-letter-replay.md), for records the consumers parked when a store was down.

## What the data plane is

The **data plane** is every system that holds or carries telemetry, as opposed
to the control plane, which decides who may read or write it. A measurement
travels the same path on every deployment:

1. An agent or collector sends records. If the control plane is unreachable,
   an agent buffers results on disk. The buffer is bounded and sheds the newest
   result when it is full ([Configuration](../configuration.md) gives the
   settings and the exact rule).
2. The record enters the **bus**, a queue of named **topics** that separates
   receiving a record from storing it. A slow store then delays a consumer and
   never an agent. Topics follow `probectl.<type>.results` or
   `probectl.<type>.events`, and the
   [bus topics table](../deploying-agents.md#bus-topics) lists them all.
3. A **consumer** in the control plane reads a topic and writes each record to
   a store: the time-series database ([TSDB](../glossary.md#tsdb)) for result, device and [OTLP](../glossary.md#otlp) ([OpenTelemetry](../glossary.md#opentelemetry) Protocol) metric
   samples, [ClickHouse](../glossary.md#clickhouse) for flow, [eBPF](../glossary.md#ebpf) (extended Berkeley Packet Filter), OTLP trace
   and log, path and endpoint rows, and [Postgres](../glossary.md#postgres) for
   state ([`otlp.go`](../../internal/pipeline/otlp.go) line 29,
   [`otlpsignals.go`](../../internal/pipeline/otlpsignals.go) line 45,
   [Helm README](../../deploy/helm/README.md)). A small write to ClickHouse waits for
   others to join it, so the flow consumer stores all the messages of a tenant that
   wait with one write ([`flow.go`](../../internal/pipeline/flow.go) `handleBatch`).
   The more that waits, the more goes at once, and a burst drains.
4. If a store stays down past a consumer's retry budget, the consumer parks the
   record on a dead-letter topic. [Dead-letter replay](dead-letter-replay.md)
   covers that path.

The [Helm](../glossary.md#helm) chart does not install these systems. The operator provides them, and
the [Helm README](../../deploy/helm/README.md) lists the keys that connect the
control plane to each one. The durable compose overlay installs [NATS](../glossary.md#nats),
ClickHouse and [Prometheus](../glossary.md#prometheus) for you ([Configuration](../configuration.md)
describes it under "Durable production profile"). How each store separates
tenants is in [Isolation](../isolation.md). How the control plane runs as
several replicas is in [High availability](../ha.md), and
[Multi-region](../multi-region.md) covers a second region. Backups, restores and
recovery objectives are in [Backup and restore](backup-restore.md) and
[Disaster recovery](dr.md).

## The three bus modes

`PROBECTL_BUS_MODE` selects the bus. The code accepts three values, and the
control plane's built-in default is `memory`
([`config.go`](../../internal/config/config.go) line 1228). The Helm chart
overrides it with `kafka`
([`values.yaml`](../../deploy/helm/probectl/values.yaml) line 45).

| Mode | What it is | Survives a restart? | Use it for |
| --- | --- | --- | --- |
| `memory` | A volatile lightweight bus: in-process publish and subscribe, with no broker. | No. | Development and tests. |
| `nats` | The durable lightweight bus: one [NATS](../glossary.md#nats) server with JetStream, a persistent stream layer. Each topic is a stream of its own on disk. | Yes. A consumer's position lives on the server. | Small production deployments. |
| `kafka` | [Kafka](../glossary.md#kafka) brokers, partitioned by the record key. | Yes. | Everything larger. |

The modes are defined in [`bus.go`](../../internal/bus/bus.go) lines 321-329 and
the NATS properties in [`nats.go`](../../internal/bus/nats.go) lines 36-57.
[Configuration](../configuration.md#result-pipeline) is the home of every
`PROBECTL_BUS_*` key and default.

Both networked modes need transport security. The control plane refuses a
`kafka` or `nats` bus unless [TLS](../glossary.md#tls) (Transport Layer Security) is on or the development-only flag
`PROBECTL_BUS_ALLOW_PLAINTEXT` is set
([`security.go`](../../internal/bus/security.go) lines 65-70). In `nats` mode a message is
acknowledged only after its handler returns without an error
([`nats.go`](../../internal/bus/nats.go) lines 36-57).

A multi-replica Helm install needs a bus that every replica shares. The chart
refuses `memory` when `replicaCount` is above 1 or when autoscaling is on with
`maxReplicas` above 1
([`configmap.yaml`](../../deploy/helm/probectl/templates/configmap.yaml) lines 130-137).

## Sizing by tier

The tiers `S`, `M`, `L`, `XL` and `XXL` are the load shapes of the scale gate
([`scale.go`](../../internal/perf/scale.go) lines 100-141; [Scale gate](../scale-gate.md)).
A sizing tier is not a license tier. The tables below are starting points.
**Agents** is enrolled agents and **Events/s** is sustained bus throughput
across all planes.

| Tier | Agents | Events/s | Bus | ClickHouse | Postgres | TSDB |
| --- | --- | --- | --- | --- | --- | --- |
| S | up to 25 | up to 2k | One Kafka broker, or one NATS server with JetStream (`PROBECTL_BUS_MODE=nats`) | 1 node, 4 vCPU, 16 GiB, 200 GiB SSD | 2 vCPU, 4 GiB | In process, or one small VM |
| M | up to 250 | up to 20k | 3 brokers, replication factor 3 | 3 nodes, 8 vCPU, 32 GiB, 1 TiB NVMe each | 4 vCPU, 16 GiB, plus a replica | VictoriaMetrics, 1 node, 8 vCPU, 32 GiB |
| L | up to 2.5k | up to 200k | 5 or more brokers, replication factor 3, tiered storage | Sharded, 6 or more nodes, 16 vCPU, 64 GiB, 2 TiB NVMe | 8 vCPU, 32 GiB, plus an [HA](../glossary.md#ha) replica | VictoriaMetrics cluster, 3 or more nodes |
| XL | 10k or more | 1M or more | 9 or more brokers, dedicated KRaft or ZooKeeper quorum | Sharded and replicated, 12 or more nodes | 16 vCPU, 64 GiB, plus HA | VictoriaMetrics cluster, sharded |
| XXL | 100k | 5M or more | 15 or more brokers, dedicated KRaft quorum, tiered storage | Multi-shard replicated cluster, 24 or more nodes | Horizontally sharded, silo-aware HA | VictoriaMetrics cluster, sharded |

In the table, vCPU is a virtual central processing unit, GiB a binary gigabyte,
SSD a solid-state drive, NVMe a fast solid-state interface, HA high availability,
and KRaft Kafka Raft, a broker quorum that replaces ZooKeeper.

*(unverified: the repository has no test or recorded run that measures these
hardware sizes, agent ceilings or event rates. The scale gate's own agent counts,
which differ, are in the [Capacity model](../capacity.md#capacity-by-tier), and
the L, XL and XXL receipts are pending in the [scale gate](../scale-gate.md).)*

The Helm chart ships three control-plane value files, `small`, `medium` and
`large`. They size only the control-plane pods, and the Capacity model explains
how they relate to the tiers.

For retention, tenant count and disk, use the Capacity model, not this table.
Flow retention has a finite default, set by
`PROBECTL_FLOW_RETENTION_DAYS` (see [Configuration](../configuration.md)),
and flow data is usually the first to fill a disk
*(unverified: no measurement in the repository ranks the planes by volume)*.
Alert on ClickHouse and bus volume fill before the disk is full; 70% is a
common starting point *(unverified: a planning heuristic, not a repository value)*.

### Kafka partitions

Every record key is the tenant ID, with a hash bucket appended when the producer
supplies an entropy value such as the agent ID. A tenant's records therefore fall
into one of 16 buckets
([`bus.go`](../../internal/bus/bus.go) lines 385-410). A topic with fewer than 16
partitions limits how far one large tenant can spread. The control plane creates
topics with `PROBECTL_BUS_TOPIC_PARTITIONS` partitions and leaves existing
topics as they are ([Configuration](../configuration.md)), so raise the count
before a large tenant arrives or create the topics yourself. Set the
replication factor to 3 and `min.insync.replicas` to 2 at tier M and above, so
the loss of one broker does not lose an acknowledged record
*(unverified: this is a deployment recommendation; the repository sets only
`PROBECTL_BUS_TOPIC_REPLICATION` and never sets `min.insync.replicas`)*.

### The durable lightweight bus, measured

A two-tenant install with three planes producing (browser beacons, OTLP metrics
from a collector and [NetFlow](../glossary.md#netflow) v5) ran on one NATS 2.11 server with JetStream
file storage. The compose files pin NATS 2.11
([`probectl.prod.yml`](../../deploy/compose/probectl.prod.yml) line 89).

| Measure | Value |
| --- | --- |
| Streams and durable consumers | 54 and 304 |
| Subscriptions on the broker | 1,145 |
| Broker memory | 45 MiB resident (42.8 MiB in the control group) |
| Broker CPU | 1% of a core at this rate |
| Stored bytes | 1.03 MiB for 224 retained records |
| Slow consumers | 0 |

*(unverified: no recorded run, script or test in the repository produced these
figures, and they carry no date.)*

The bus code explains what grows. Each consumer group is one durable consumer
on a topic's stream ([`nats.go`](../../internal/bus/nats.go) `Subscribe`), so
the count rises with the number of groups. Each control-plane replica names
its own view groups, one per lane ([High availability](../ha.md#read-views-every-replica-holds-a-full-copy)),
and a siloed or hybrid tenant adds a lane of its own for each topic
([Isolation](../isolation.md)). Pooled tenants share lanes. Set
`PROBECTL_BUS_CONSUMER_IDLE` so the server retires the groups that a rolling
upgrade abandons ([Configuration](../configuration.md)). One JetStream stream is
ordered as a whole, so a single tenant's lane cannot spread across several
consumers the way Kafka partitions let it *(unverified: the repository states
the S-tier limit but not this reason)*.

## Worked example: a small durable install

The tenant `example` runs about twenty agents, well inside tier S. The
operator chooses the durable compose profile, which pairs NATS with
ClickHouse and Prometheus:

```sh
make compose-prod-durable-up
```

The target runs `docker compose` with `probectl.yml` and `probectl.prod.yml`
after an image preflight ([`Makefile`](../../Makefile) lines 605-607). The overlay
sets `PROBECTL_BUS_MODE=nats`, `PROBECTL_BUS_BROKERS=tls://nats:4222` and the
TLS and user settings; [Configuration](../configuration.md) lists the full set.
The command's output is not shown.

To confirm the bus is healthy, scrape the control plane's metrics and read the
bus counters. The route needs the scrape token on a public listener:

```sh
curl -s -H "Authorization: Bearer $PROBECTL_METRICS_SCRAPE_TOKEN" \
  https://probectl.example.com/metrics | grep '^probectl_bus_'
```

The output is not shown. Read it with the table below. On a healthy NATS bus you
expect `probectl_bus_produced` to rise, `probectl_bus_consumer_lag_max` to stay
near zero with `probectl_bus_consumer_lag_unavailable` at 0, and the shed, failed
and handler-error counters to stay flat.

## The bus counters

The control plane registers these at `GET /metrics`
([`builders.go`](../../cmd/probectl-control/builders.go) lines 1537-1596).
They carry no tenant label.

| Metric | Meaning | Modes |
| --- | --- | --- |
| `probectl_bus_produced` | Records the broker acknowledged. | Kafka, NATS |
| `probectl_bus_failed` | Records accepted into the producer buffer that later failed after retries. | Kafka, NATS |
| `probectl_bus_shed` | Records dropped because the in-flight buffer was full. | Kafka, NATS |
| `probectl_bus_buffered` | Records currently in flight in the producer. | Kafka, NATS |
| `probectl_bus_handler_errors` | Consumed records whose handler returned an error. The record stays unacknowledged and the bus redelivers it. NATS stops ordinary poison records after 5 deliveries, while `RetryableDelivery` infrastructure failures remain pending until recovery ([`nats.go`](../../internal/bus/nats.go)). Kafka withholds the commit. | Kafka, NATS |
| `probectl_coverage_evidence_retry_total` | Exact-test coverage records kept pending after a tenant-binding or PostgreSQL failure. The durable coverage consumer never acknowledges a failed write. | Kafka, NATS |
| `probectl_bus_ack_confirmation_errors_total`, `probectl_bus_ack_unconfirmed_total` | JetStream acknowledgements that failed after a handler succeeded, and messages left for redelivery after the retries. They stay raised after recovery. | NATS only (zero on Kafka) |
| `probectl_bus_nak_errors_total`, `probectl_bus_nak_unconfirmed_total` | The same two counts for the negative acknowledgements sent after a handler error. | NATS only (zero on Kafka) |
| `probectl_bus_consumer_lag_max` | The largest backlog of any consumer in this process, as the broker counts it. | All |
| `probectl_bus_consumer_lag_assignments` | How many partitions or durable consumers that lag covers. Zero means nothing was measured. | All |
| `probectl_bus_consumer_lag_unavailable` | 1 while the broker has not said how far behind one of the consumers is. | All |
| `probectl_bus_memory_dropped`, `_handler_lost`, `_handler_errors`, `_handler_panics`, `_no_subscriber` | The in-process bus's own loss and error counts. | `memory` only |

The lag number comes from the broker, which every consumer asks once in 30
seconds: Kafka's committed offset against the end of each partition, or
JetStream's pending and unacknowledged counts
([`lag.go`](../../internal/bus/lag.go)). The in-process bus reports the depth of
its channel ([`memory.go`](../../internal/bus/memory.go)). Asking does not depend
on receiving anything, so a consumer that hangs shows.

**Alert on lag, not on throughput.** Every other counter describes records a
consumer already received, so a consumer that stopped reading makes all of them
go flat, and a flat counter looks like a quiet system. A lag of zero over zero
assignments says nothing, which is why the assignments and unavailable gauges
exist. The Helm alert pack fires
[`ProbectlBusConsumerLag`](../runbooks/probectl-self-alerts.md#probectlbusconsumerlag)
on a backlog that stays, and on a broker that stops answering.

An unconfirmed JetStream acknowledgement does not by itself mean data loss. The
unacknowledged message is redelivered, up to the NATS limit of 5 deliveries. Before you call it loss, compare the
broker's consumer acknowledgement floor with `probectl_bus_handler_errors`.

### What to do when a counter rises

| Signal | What it means | What to do |
| --- | --- | --- |
| `probectl_bus_shed` rises | The bus is at its in-flight limit (`PROBECTL_BUS_MAX_BUFFERED`, [Configuration](../configuration.md)). Consumers or stores are not keeping up. | Scale the slow tier first. Do not raise the buffer without finding the slow tier. |
| `probectl_bus_handler_errors` rises | A handler failed, usually because a store write failed. | Check the stores, then the `*_dead_lettered_total` counters ([Dead-letter replay](dead-letter-replay.md)). |
| `probectl_tsdb_remote_write_rejected` rises | The TSDB refused samples with a 4xx status, usually because they were older than its out-of-order window. This counter exists only with `PROBECTL_TSDB_MODE=prometheus`. | Widen the receiver's out-of-order window ([Permanent rejects](dead-letter-replay.md#permanent-rejects-are-not-replayable)). |
| A `probectl_clickhouse_<plane>_breaker_open` gauge is 1 | The circuit breaker of a ClickHouse endpoint that plane uses is open, or the pooled one is half-open. Data planes that tenants are routed to count too. Only the open state skips calls. The matching `_trips_total` and `_short_circuits_total` count trips and skipped calls ([`builders.go`](../../cmd/probectl-control/builders.go) lines 1699-1712). | Check that ClickHouse is reachable, the pooled one and each entry of `PROBECTL_DATAPLANES`. |

The shed and handler-error counters feed the Helm alert `ProbectlBusShedOrHandlerErrors`,
which also sums the `probectl_bus_memory_*` drop, lost and error series. The
ClickHouse breaker series feed `ProbectlClickHouseWriteOrBreakerFailures`,
which also counts the `*_insert_errors_total` series
([`prometheusrule.yaml`](../../deploy/helm/probectl/templates/prometheusrule.yaml)
lines 78-124). The [alert runbook](../runbooks/probectl-self-alerts.md) describes the first
response to each alert.

ClickHouse breakers are kept per endpoint, so one siloed tenant's outage does
not open the breaker of another
([`chclient.go`](../../internal/store/chclient/chclient.go) lines 156-166). The
gauges report only the default pooled endpoint for the path and flow planes
([`builders.go`](../../cmd/probectl-control/builders.go) lines 1683-1711 and
[`chclient.go`](../../internal/store/chclient/chclient.go) line 236), so a
siloed endpoint's breaker has no gauge.

## Read semantics: flow and eBPF aggregations

Delivery on the bus is at least once, so a consumer can store the same batch
twice. The flow and eBPF tables in ClickHouse use `ReplacingMergeTree`, an engine
that collapses rows with the same sort key when it merges parts in the
background ([`flowstore/clickhouse.go`](../../internal/store/flowstore/clickhouse.go)
lines 55-70, [`ebpfstore/clickhouse.go`](../../internal/store/ebpfstore/clickhouse.go)
lines 185-196). Until a merge runs, both copies can sit in separate parts.

The aggregation queries therefore read with `FINAL`, which collapses the
duplicates at read time, before the `sum()`
([`flowstore/clickhouse.go`](../../internal/store/flowstore/clickhouse.go) lines 771-777,
[`ebpfstore/clickhouse.go`](../../internal/store/ebpfstore/clickhouse.go) line 341).
A redelivered NetFlow batch is not counted twice in top talkers or capacity
views, and the copy that arrived first keeps its labels. `FINAL` costs more as the number of parts it scans grows. The tables
partition by tenant and day, with `tenant_id` first in the sort key, which keeps
a windowed query's scan small ([`flowstore/clickhouse.go`](../../internal/store/flowstore/clickhouse.go)
lines 29-33). Do not remove `FINAL` from these reads to speed a query up: that
reintroduces double counting after a redelivery.

Result samples do not use this mechanism. They are TSDB series, and a sample is
identified by its series and timestamp. See
[Why a replay does not double-count](dead-letter-replay.md#why-a-replay-does-not-double-count).

## Connection security

The control plane connects to the bus and to each store over TLS. The bus rule is
above. For the stores, the `multi-tenant` and `regulated` deployment profiles
refuse a Postgres URL that does not verify the server certificate, and a
ClickHouse or Prometheus endpoint that is not `https://`
([`config.go`](../../internal/config/config.go) lines 1934-1950). Do not run the
data tier on plaintext outside a single-node development machine.
[Guardrails](../guardrails.md) (rule G7-12) and
[Hardening](../hardening.md) are the homes of the TLS rules.

## Failure modes

| Symptom | Cause | What to do |
| --- | --- | --- |
| The control plane refuses to start on a bus with no TLS. | `kafka` or `nats` mode with TLS off and no development flag. | Turn on bus TLS, or set the development flag only on a development machine. |
| A standalone collector publishes, and nothing reaches the stores. | The collector was told to use the `memory` bus, which delivers only inside its own process. [Agent self-metrics](../configuration.md#agent-self-metrics) explains the `probectl_agent_bus_no_subscriber_total` loss counter. | Point the collector at a `nats` or `kafka` bus ([Configuration](../configuration.md)). |
| `probectl_bus_consumer_lag_unavailable` stays at 1. | The broker does not answer how far behind a consumer is: it is unreachable, or the login may not read the group's offsets. | Treat a missing lag as unknown, not as healthy. Check the broker and the login's rights. |
| Counters flatline and nothing alerts. | A consumer stopped. Throughput counters cannot show that. | Alert on `probectl_bus_consumer_lag_max`. |
| Flow top-talker totals look doubled. | A query reads the flow table without `FINAL`. | Restore `FINAL` in the aggregation. |
| Results are rejected as too old after a long agent outage. | The TSDB's out-of-order window is narrower than the agent's buffered backlog. | Widen the window. [Dead-letter replay](dead-letter-replay.md#permanent-rejects-are-not-replayable) explains why replay cannot land them. |
