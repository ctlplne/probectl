# Hot-path performance SLO catalog

> - **Kind:** Reference
> - **What it is:** The catalog of 17 user-visible probectl hot paths. Each row has a stable ID, p50, p95 and p99 latency ceilings, a throughput floor and a receipt: a command or log field that measures it.
> - **Why it exists:** Most hot paths had no written latency target and no way to check one. A catalog in code (`internal/perf/hotpaths.go`) gives reviewers one list of "fast enough" and tests that keep every row complete.
> - **Use it when:** You tune or review a request path, write a performance test, or need the receipt command for a path.
> - **Read before:** [Performance baseline](perf-baseline.md), for the CI smoke that runs beneath this catalog.
> - **Read after:** [Scale gate](scale-gate.md), for the L/XL/XXL reference-hardware proof that this catalog does not replace.

## What the catalog is

The catalog answers one question: when a [tenant](glossary.md#tenant) clicks, queries, ingests or asks, what is fast enough?

The rows are **targets plus the way to measure them**. They are conservative general-availability objectives, not recorded results. They do not replace the reference-hardware proof in [Scale gate](scale-gate.md); the catalog's own comment in [`hotpaths.go`](../internal/perf/hotpaths.go) says so. The numbers on this page are ceilings and floors that the code defines, and only some rows are checked by a test (see [Which rows a test enforces](#which-rows-a-test-enforces)).

### How to read a row

- **p50** is the median request: half are faster and half are slower.
- **p95** is the ceiling that one request in twenty exceeds. It is the main user-experience target.
- **p99** is the tail ceiling. If it is red, a small but real slice of users feels it.
- **Throughput floor** is the least steady request or payload rate, at the normal payload shape for that path.
- **Receipt** is the runnable benchmark, load gate or log field that measures the row.

## Targets

| ID | Hot path | Served surface | p50 | p95 | p99 | Throughput floor |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `hp-agent-control-checkin` | Agent control-plane check-in and read model | `GET /v1/agents/{id}/ci` | 50 ms | 250 ms | 750 ms | 50 req/s |
| `hp-agent-result-push` | Agent result-push ingest | [gRPC](glossary.md#grpc) (Google Remote Procedure Call) over [mTLS](glossary.md#mtls) (mutual Transport Layer Security) `StreamResults` → bus → result time-series write | 100 ms | 500 ms | 2 s | 50 results/s |
| `hp-results-latest` | Latest synthetic result read model | `GET /v1/results/latest` | 75 ms | 300 ms | 1 s | 40 req/s |
| `hp-incident-feed` | Incident feed and detail | `GET /v1/incidents`, `GET /v1/incidents/{id}` | 100 ms | 500 ms | 1.5 s | 25 req/s |
| `hp-incident-correlation` | Incident cross-plane correlation | `GET /v1/incidents/{id}/cis`, [MCP](glossary.md#mcp) (Model Context Protocol) `correlate_incident` | 250 ms | 1.5 s | 3 s | 5 req/s |
| `hp-probe-result-to-incident` | Probe result to [incident](glossary.md#incident) write | `probectl.network.results` → incident | 250 ms | 2 s | 5 s | 20 signals/s |
| `hp-bgp-route-event-to-incident` | [BGP](glossary.md#bgp) (Border Gateway Protocol) route event to incident evidence | `probectl.bgp.events` → `BGPIncidentConsumer` → incident | 250 ms | 2 s | 5 s | 20 route events/s |
| `hp-flow-query` | Flow analytics query | `GET /v1/flows/top`, `/v1/flows/capacity`, `/v1/flows/anomalies`; MCP `query_flows` | 200 ms | 1 s | 2.5 s | 10 req/s |
| `hp-flow-clickhouse-insert` | [ClickHouse](glossary.md#clickhouse) flow insert | `probectl.flow.events` → `FlowConsumer` → ClickHouse | 500 ms | 2 s | 5 s | 2,000 flows/s |
| `hp-flow-clickhouse-query` | ClickHouse flow TopTalkers query | `flowstore.Store.TopTalkers` | 500 ms | 2 s | 5 s | 10 queries/s |
| `hp-topology-rebuild` | Topology cold-start replay and rebuild | topology observations → `IndexedStore` | 500 ms | 2 s | 10 s | 3,200 observations/s |
| `hp-topology-read` | Topology graph read | `GET /v1/topology`, MCP `get_path` | 250 ms | 1.5 s | 3 s | 8 req/s |
| `hp-topology-whatif` | Topology what-if simulation | `POST /v1/topology/whatif` | 300 ms | 2 s | 5 s | 3 req/s |
| `hp-ai-ask` | AI root-cause answer request | `POST /v1/ai/ask`, MCP `explain_degradation` | 1.5 s | 8 s | 20 s | 0.2 req/s |
| `hp-mcp-jsonrpc` | MCP JSON-RPC dispatch | `initialize`, `ping`, `tools/list`, `tools/call` | 50 ms | 250 ms | 1 s | 100 req/s |
| `hp-otlp-http-ingest` | [OTLP](glossary.md#otlp) ([OpenTelemetry](glossary.md#opentelemetry) Protocol) [HTTP](glossary.md#http) (Hypertext Transfer Protocol) metrics, traces and logs ingest | `POST /v1/metrics`, `POST /v1/traces`, `POST /v1/logs` | 20 ms | 100 ms | 250 ms | 200 payloads/s |
| `hp-prom-query` | Prometheus-compatible query and [federation](glossary.md#federation) | `GET /v1/grafana/api/v1/query`, `/v1/grafana/api/v1/query_range`, `/v1/prometheus/federate` | 150 ms | 750 ms | 2 s | 15 req/s |

For `hp-topology-rebuild`, the p95 is the tier-L replay p95 and the p99 is the tier-L total ceiling (`topologyRebuildTierLReplayP95` and `topologyRebuildTierLTotal` in [`topology_rebuild.go`](../internal/perf/topology_rebuild.go)). The throughput floor, 3,200 observations/s, is the tier-L fixture's 32,000 observations (32 tenants × 100 agents × 10 edges) over that 10 s ceiling. For the two flow rows, the p95 is the same constant that the flow gate asserts (`maxFlowInsertP95`, `maxFlowQueryP95` in [`fullstack_flow.go`](../internal/perf/fullstack_flow.go)).

Surface names and routes come from `HotPathCatalog()`. The OTLP row targets handler overhead after [TLS](glossary.md#tls) (Transport Layer Security) termination and authentication. Payload size and backend write scale belong to the full-stack gate. For `hp-ai-ask`, the target covers scoped evidence collection plus the adapter call. A remote model provider's latency depends on the deployment.

## Receipts

`controlTrace` below is the access-log receipt (see [The access-log receipt](#the-access-log-receipt)).

| ID | Receipt |
| --- | --- |
| `hp-agent-control-checkin` | `duration_ms` access logs, plus the `make perf-smoke` pooled query receipt |
| `hp-agent-result-push` | `go test ./internal/perf -run '^TestAgentResultPushLatency$' -count=1 -v` logs the stream acknowledgement (ack) latency. The transport flushes the bus before it acks ([`service.go`](../internal/agenttransport/service.go)), so the ack time includes the flush; the test then checks the stored series |
| `hp-results-latest` | `duration_ms` access logs grouped by method and path |
| `hp-incident-feed` | `duration_ms` access logs grouped by method and path |
| `hp-incident-correlation` | access-log `duration_ms`; `go test ./internal/ai/mcp -bench BenchmarkHandleToolCallListTests -run '^$' -benchmem` |
| `hp-probe-result-to-incident` | `go test ./internal/perf -run '^TestProbeResultToIncidentLatency$' -count=1 -v` logs ingest-to-incident, correlation-read and incident-write timings |
| `hp-bgp-route-event-to-incident` | `go test -tags integration ./internal/control -run '^TestBGPCollectorRegistrationReturnsBMPConfigAndPublishBinding$' -count=1 -v` proves tenant-bound BGP registration, topology consume and incident open |
| `hp-flow-query` | access-log `duration_ms`; the MCP tool-call benchmark |
| `hp-flow-clickhouse-insert` | `make load-test-smoke` logs insert p95 and ClickHouse row confirmation; `make load-test TIER=L` records the reference-hardware row |
| `hp-flow-clickhouse-query` | `make load-test-smoke` logs TopTalkers query p95 and tenant completeness; `make load-test TIER=L` records the reference-hardware row |
| `hp-topology-rebuild` | `TestTopologyRebuildTargets`: three raw S, M and L replay, snapshot and total samples; the median is gated and every sample must be complete. `BenchmarkTopologyRebuild` runs the tier fixture (`PROBECTL_SCALE_TIER=XL` or `XXL` for larger ones) |
| `hp-topology-read` | access-log `duration_ms`; the MCP tool-call benchmark |
| `hp-topology-whatif` | access-log `duration_ms` |
| `hp-ai-ask` | access-log `duration_ms`; the MCP tool-call benchmark; deployment traces for model-adapter time |
| `hp-mcp-jsonrpc` | `go test ./internal/ai/mcp -bench BenchmarkHandlePing -run '^$' -benchmem`; the tool-call benchmark |
| `hp-otlp-http-ingest` | `go test ./internal/otel/otlp -bench BenchmarkOTLPHTTP -run '^$' -benchmem`; `make load-test-smoke` |
| `hp-prom-query` | access-log `duration_ms`; the `make load-test-smoke` query leg |

The MCP benchmarks time protocol dispatch only, not a request through a network. The OTLP benchmarks time the HTTP handler only.

### The access-log receipt

The [control plane](glossary.md#control-plane) writes one structured `request` log line per request from `accessLog` in [`middleware.go`](../internal/control/middleware.go). The line carries `method`, `path`, `status`, `bytes`, `duration_ms`, `remote` and `client`. The `path` is the raw URL path, so group by method and a path you normalize yourself (for example, replace an agent ID with `{id}`) to derive p50, p95 and p99. Health, readiness and metrics requests log at debug level.

## Which rows a test enforces

The catalog is code. These tests keep it honest:

| Test | What it checks |
| --- | --- |
| `go test ./internal/perf -run TestHotPathCatalog` | Every audited row exists. Each row has a stable ID, ordered p50 ≤ p95 ≤ p99 ceilings, a throughput floor and at least one receipt with a kind, source and, for runnable receipts, a command. Every ID appears on this page (`TestHotPathCatalogDocumented`). |
| `go test ./internal/control -run TestHotPathCatalogControlRoutesExist` | Control [API](glossary.md#api) (application programming interface) rows still point at mounted routes. |
| `go test ./internal/perf -run TestAgentResultPushLatency -count=1 -v` | Opens the mTLS agent gRPC transport, streams results through `StreamResults`, measures the ack (the transport flushes the bus before it sends the ack), and checks the stored series under the certificate's tenant and agent identity. Fails when the measured p50, p95, p99 or throughput misses the row's target. Without `-race`. |
| `go test ./internal/perf -run TestProbeResultToIncidentLatency -count=1 -v` | Drives a probe result through ingest, incident correlation and incident write. Fails when the end-to-end p50, p95 or p99 misses the row's target. Without `-race`. |
| `go test -tags integration ./internal/control -run TestBGPCollectorRegistrationReturnsBMPConfigAndPublishBinding -count=1 -v` | The BGP collector is tenant-bound, emits a canonical `probectl.bgp.events` payload into topology, and opens a tenant-scoped incident. This is the live [BMP](glossary.md#bmp) (BGP Monitoring Protocol) route-event path. It needs the integration test stack. |
| `go test ./internal/perf -run TestTopologyRebuildTargets -count=1 -v` | Replays each S, M and L tier (the sizing tiers defined in [Scale gate](scale-gate.md)) three times into a fresh store, logs every raw sample and the median rule, and fails on a sustained timing regression. Every sample must pass tenant completeness and show an empty graph for a tenant that never sent data. Under `-race` only correctness is asserted. |
| `make load-test-smoke` | Runs the real [Kafka](glossary.md#kafka), [Prometheus](glossary.md#prometheus) and ClickHouse gate at S-tier scale. It logs flow insert p95, TopTalkers query p95, confirmed rows and ClickHouse active-part growth (the count of data parts a table holds; a steady rise means merges fall behind). |

The CI timing verdict for topology is a regression guard that resists scheduling noise. Strict benchmark receipts on reference hardware remain the authority for any buyer-facing performance claim. `make load-test TIER=L|XL|XXL` is the reference-hardware receipt for the flow rows. Its recorded rows go in [Scale gate](scale-gate.md).

What the tests do not assert:

- `hp-mcp-jsonrpc` and `hp-otlp-http-ingest` are benchmarks only. Nothing asserts a latency or throughput against them.
- The flow load gate asserts only the p95 ceilings (`fullstack_flow.go`).
- Only `TestAgentResultPushLatency` asserts its throughput floor. `TestProbeResultToIncidentLatency` asserts the p50, p95 and p99 ceilings but not the 20 signals/s floor.

The rows with no test in this table (`hp-results-latest`, `hp-incident-feed`, `hp-topology-whatif` and the other access-log rows) are targets that you measure from production logs. Nothing in the repository fails a build when they slip.

## Example: run three receipts

These runs use `go test` on a laptop (Go 1.26.11, Apple M1 Max, arm64, 2026-12-06, in-process fixtures). They show the receipt output shape. Each block is one run: figures vary between runs, so compare the shape, not the digits. They are not reference-hardware proof.

One run, 2026-12-06, Go 1.26.11, Apple M1 Max (arm64):

```sh
go test ./internal/perf -run '^TestAgentResultPushLatency$' -count=1 -v
```

```text
AGENT_RESULT_PUSH_LATENCY_RESULT id=hp-agent-result-push streams=32 ack_latency=n=32 min=106µs p50=145µs p95=193µs p99=203µs max=203µs mean=150µs throughput=6626.9 results/s stored_series=32
--- PASS: TestAgentResultPushLatency (0.01s)
```

One run, same host, Go version and date; figures vary:

```sh
go test ./internal/ai/mcp -bench 'BenchmarkHandlePing|BenchmarkHandleToolCallListTests' -run '^$' -benchmem -benchtime=2000x
```

```text
BenchmarkHandlePing-10                 	    2000	      3730 ns/op	    2019 B/op	      39 allocs/op
BenchmarkHandleToolCallListTests-10    	    2000	     10829 ns/op	    4316 B/op	      88 allocs/op
```

One run, same host, Go version and date; figures vary:

```sh
go test ./internal/otel/otlp -bench BenchmarkOTLPHTTP -run '^$' -benchmem -benchtime=500x
```

```text
BenchmarkOTLPHTTPMetricsIngest-10    	     500	      7278 ns/op	  46.30 MB/s	    9585 B/op	      81 allocs/op
BenchmarkOTLPHTTPTracesIngest-10     	     500	      3668 ns/op	  10.36 MB/s	    7637 B/op	      37 allocs/op
BenchmarkOTLPHTTPLogsIngest-10       	     500	      3572 ns/op	  10.64 MB/s	    7637 B/op	      37 allocs/op
```

Every figure sits far inside its row because these fixtures skip the network, TLS, authentication and real stores. The row targets cover the served path, not the fixture. These runs add a `-benchtime` flag to the catalog's command so they finish fast.

## BGP freshness

The live BMP and route-event path uses the `hp-bgp-route-event-to-incident` row. Archived [MRT](glossary.md#mrt) (Multi-threaded Routing Toolkit) replay and public RouteViews or [RIS](glossary.md#ris-and-routeviews) (Routing Information Service) replay are a batch freshness path with a different target. [BGP](bgp.md#performance-and-freshness) states that target, and it is not part of this catalog.
