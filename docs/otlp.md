# OTLP exposure & OBI

> - **Kind:** Reference
> - **What it is:** The reference for probectl's [OTLP](glossary.md#otlp) ([OpenTelemetry](glossary.md#opentelemetry) Protocol) surface: the receiver that takes OTLP metrics, traces and logs over [gRPC](glossary.md#grpc) and [HTTP](glossary.md#http) (Hypertext Transfer Protocol), the optional exporter that forwards them to your own collector, and the limits and failure behaviour of both.
> - **Why it exists:** An ingest surface accepts bytes from machines you do not control. You need to know, per listener, how a sender proves who it is, how the [tenant](glossary.md#tenant) is chosen, what is bounded, what happens to bad data, and where good data goes, before you open a port.
> - **Use it when:** You point an OpenTelemetry Collector at probectl, review the receiver for a security sign-off, turn on OTLP export, or debug a push that was refused.
> - **Read before:** [OTel mapping](otel-mapping.md), for how probectl's own signals map to OpenTelemetry attribute names (this page does not repeat that mapping), and [Threat model](security/threat-model.md), for the ingest guardrails this surface follows.
> - **Read after:** [Configuration](configuration.md), for every key and default named below, and [eBPF agent](ebpf-agent.md), for the [OBI](glossary.md#obi) (OpenTelemetry [eBPF](glossary.md#ebpf) Instrumentation) side.

## What this is

OTLP (the OpenTelemetry Protocol) is the standard wire
format for telemetry. It carries three signals: **metrics** (numbers over
time), **traces** (the tree of timed **spans**, one per operation, that one
request leaves behind) and **logs** (timestamped records). probectl's own
signals already use OpenTelemetry naming, so it can
speak OTLP in both directions:

- the **receiver** (`internal/otel/otlp`) takes pushes from a stock
  OpenTelemetry Collector (OpenTelemetry's relay program, which receives, batches
  and forwards telemetry) or an OBI agent;
- the **exporter** forwards telemetry to a collector that you name, for the whole server or for one tenant's test results;
- the **conversion** turns a probectl probe result into OTLP metrics.

OTLP ingest exists for correlation. probectl keeps enough of each span and log
line to join evidence across planes. It is not an application performance
monitoring (APM) product and not a log-analytics store.

## How it works

Every push takes the same path. Each step is a separate check, and a failure at
a step stops the push there.

1. **Listener.** [`Server.Run`](../internal/otel/otlp/server.go) starts a gRPC
   listener, an HTTP listener or both, depending on which addresses are set. Both
   serve [TLS](glossary.md#tls) only (`server.go:67-69`, `receiver.go:238-240`).
2. **Authenticate.** The sender's bearer token resolves to a tenant. On gRPC this
   happens in a transport hook before the runtime reads or decompresses the
   message (`receiver.go:256`, `auth.go:191`). On HTTP it happens before the body
   is read (`receiver.go:314`).
3. **Read the body, bounded.** On HTTP, the receiver reads at most 4 MiB, and a
   gzip body is bounded again after decompression (`receiver.go:387-398`,
   `receiver_gzip_test.go:62`). On gRPC, the server sets `grpc.MaxRecvMsgSize`
   to the same size (`receiver.go:258`).
4. **Check freshness**, only when the freshness key is set (see
   [Freshness and replay protection](#freshness-and-replay-protection)). On HTTP
   this runs before the message is decoded (`receiver.go:319-335`). On gRPC it
   runs in the unary interceptor, after the runtime has decoded the message
   (`auth.go:207-227`).
5. **Decode and scope to the tenant.** The protobuf (a binary message format) or
   JSON is decoded (on HTTP here, on gRPC already done), then every resource is checked against the authenticated
   tenant (`receiver.go:403-421`, `signals.go:166-200`).
6. **Validate metric kinds.** Metrics of an unsupported kind reject the whole push
   (`receiver.go:358-379`).
7. **Publish.** The batch goes to the [message bus](glossary.md#message-bus). The
   tenant is in the record key (`builders.go:1337-1349`).
8. **Consume.** A consumer per signal re-checks the tenant against the bus key,
   applies the per-tenant limits, redacts, and writes the store
   (`pipeline/otlp.go:140-215`, `pipeline/otlpsignals.go:108-160`).

The receiver replies after step 7, not after step 8. A `200` or gRPC `OK` means
the bus accepted the batch. It does not mean the store write has happened.

## The two listeners

| | OTLP/gRPC | OTLP/HTTP |
| --- | --- | --- |
| Address key | `PROBECTL_OTLP_GRPC_ADDR` | `PROBECTL_OTLP_HTTP_ADDR` |
| Services or paths | `MetricsService`, `TraceService`, `LogsService` (`receiver.go:265-267`) | `POST /v1/metrics`, `/v1/traces`, `/v1/logs` (`server.go:112-114`) |
| Body format | protobuf | protobuf, or JSON when `Content-Type` is `application/json`, which OpenTelemetry's JavaScript exporters send by default ([`encoding.go`](../internal/otel/otlp/encoding.go)); either optionally gzip (`receiver.go:389-400`) |
| Transport | TLS 1.3 minimum, from `crypto.ServerTLSConfig` (`builders.go:1170`, `crypto/tls.go:59-83`) | the same TLS configuration (`server.go:160`) |
| Client certificate | not requested | not requested |
| Sender authentication | `authorization: Bearer <token>` metadata (`auth.go:232-246`) | `Authorization: Bearer <token>` header (`receiver.go:314`) |
| Tenant source | the token, never the payload | the token, never the payload |
| Message size limit | 4 MiB (`receiver.go:43`, `:258`) | 4 MiB, before and after gzip (`receiver.go:387-398`) |
| Connection limits | 256 concurrent streams, 5 min idle, 30 min age, 1 min age grace, client pings no faster than 30 s, 20 s setup deadline (`receiver.go:52-59`) | 10 s header, 30 s read, 30 s write, 60 s idle timeouts (`server.go:30-33`) |
| Other methods | not applicable | anything but `POST` returns `405` (`receiver.go:310`) |

The two listeners are separate from the `/v1` REST [API](glossary.md#api) (application programming interface). The OTLP paths that
start with `/v1` are served by the OTLP listener, not by the REST API.

The receiver does not ask for a client certificate: `ServerTLSConfig` sets no
client authentication (`crypto/tls.go:73-84`), and nothing under
`internal/otel/otlp` sets `ClientAuth`. The sender proves itself with the bearer
token alone. [mTLS](glossary.md#mtls) (mutual TLS) and
[SPIFFE](glossary.md#spiffe) identity are what [sensors](glossary.md#sensor) use; they are not an
option on this receiver.

The size limit and the connection limits are constants. No configuration key
changes them (`builders.go:1193-1198` sets only the addresses and freshness).

## How the tenant is chosen

The token chooses the tenant. The payload cannot.

1. A database-backed token resolves to its tenant through the stored token hash
   (`store/otlptokens.go:82-115`, `auth_db.go:62-102`). A static token from
   `PROBECTL_OTLP_TOKENS` resolves to the tenant named in the map
   (`auth.go:70-78`).
2. The receiver checks each resource's `probectl.tenant.id` attribute against that
   tenant (`receiver.go:411-418`, `signals.go:166-200`):
   - no attribute: the receiver adds one holding the authenticated tenant;
   - an attribute equal to the authenticated tenant: accepted;
   - an attribute naming another tenant, more than one such attribute, or one that
     is not a string: the whole push is rejected (`signals.go:126-143`).
3. The tenant is also the bus record key. Downstream, the consumers take the
   tenant from that key or from the siloed tenant's own topic, and treat any
   `probectl.tenant.id` in the payload as something to verify, never to believe:
   a mismatch drops the batch and counts it, and the consumer then strips every
   tenant attribute and re-stamps exactly one
   (`pipeline/otlptenant.go:51-80`, `pipeline/otlp.go:165-175`).

The resource attribute therefore never selects a tenant. At most it is a label
that must agree with what the token already decided. A cross-tenant push is
`PermissionDenied` on gRPC and `403` on HTTP, and the check runs before the
metric-kind check, so a foreign tenant learns nothing about your limits
(`point_types_test.go`, `TestMetricPointTypeRejectionIsProtocolVisibleAndTenantFirst`).

## Authentication

A bearer token is a secret string: whoever carries it is let in. Two sources
exist.

| | Database-backed token | Static token |
| --- | --- | --- |
| Created by | `POST /v1/otlp-tokens` (`v1.go:140`) | `PROBECTL_OTLP_TOKENS=token=tenant,...` |
| Stored as | [SHA-256](glossary.md#sha-256) (Secure Hash Algorithm, 256-bit) hash only; the plaintext is shown once (`otlptokensapi.go:93-134`) | held as a hash in process memory (`auth.go:74`) |
| Revoked by | `DELETE /v1/otlp-tokens/{id}` (`v1.go:175`); the next request fails | remove the entry and restart |
| Expiry | none | none |
| Strength rule | 256 random bits, generated by probectl | a strength floor on length and entropy, set out in [Configuration](configuration.md#otlp-receiver); a weak token stops startup (`config.go:1997-2025`). A random secret such as the output of `openssl rand -hex 32` clears it |

Rotate without downtime in three steps: mint a new token, repoint each sender,
then revoke the old one. Static tokens can overlap during a rotation too
(`auth.go:80-93`). The receiver can run with zero static tokens, using only
database-backed ones (`config.go:2580-2587`). The authenticator checks a database token against the
database on every request, even when its in-process cache already knows the
token, so revocation needs no restart (`auth_db.go:67-85`). Static tokens are
compared in constant time over their hashes, with no early exit (`auth.go:133-162`).

The creating and revoking routes need an ordinary API credential with the
`metrics.write` permission, and the list route `metrics.read`
(`v1.go:139-175`). Both are recorded in the audit stream
(`audit_policy.go:423-434`).

A failed authentication returns gRPC `Unauthenticated` or HTTP `401`
(`auth.go:248-268`). One case differs. If the [control plane](glossary.md#control-plane) has quarantined the tenant (`tenancy.ErrTenantQuarantined`), the receiver answers gRPC `Unavailable` or HTTP `503` with
`Retry-After: 30`, so a collector keeps its data and retries instead of
discarding it (`auth.go:248-267`, `auth_quarantine_test.go`).

The `Authorization` header (HTTP) or `authorization` metadata (gRPC) must
contain the `Bearer` scheme and exactly one token. A bare token, another
scheme or extra fields returns `401` or gRPC `Unauthenticated`; the scheme
name is case-insensitive ([`auth.go`](../internal/otel/otlp/auth.go),
[`auth_scheme_test.go`](../internal/otel/otlp/auth_scheme_test.go)).

### Freshness and replay protection

Generic collectors cannot sign requests, so freshness is off by default. A
first-party sender can turn it on by setting `PROBECTL_OTLP_FRESHNESS_HMAC_KEY`
(a hex-encoded key; its format is in [Configuration](configuration.md#otlp-receiver)) and, optionally, `PROBECTL_OTLP_FRESHNESS_WINDOW`
(see [Configuration](configuration.md#otlp-receiver)). When the key is set,
every push on both listeners must carry three values (`freshness.go:26-34`):

| HTTP header | gRPC metadata key | Content |
| --- | --- | --- |
| `X-Probectl-OTLP-Sent-At` | `x-probectl-otlp-sent-at` | send time, RFC 3339 with nanoseconds |
| `X-Probectl-OTLP-Nonce` | `x-probectl-otlp-nonce` | a nonce: a value the sender uses once, at most 128 bytes |
| `X-Probectl-OTLP-Signature` | `x-probectl-otlp-signature` | `sha256=` and the hex [HMAC](glossary.md#hmac) (hash-based message authentication code) |

The signature covers a version label, the protocol, the method or path, the
timestamp, the nonce and the SHA-256 hash of the payload (`freshness.go:150-159`).
The receiver refuses a push whose timestamp is outside the window in either
direction, whose signature is wrong, or whose nonce it has already seen for that
tenant. It remembers at most 4096 nonces per tenant inside the window, and
refuses new nonces once that is full (`freshness.go:161-198`). The receiver trims whitespace around the nonce
before it checks the 128-byte limit (`freshness.go:131-136`), and an oversized
nonce is refused before it enters the cache (`freshness.go:135`). A replay is a captured valid request sent again; the nonce cache is what refuses it. A refusal is
gRPC `Unauthenticated` or HTTP `401` (`receiver.go:325-328`, `auth.go:223-226`).

## Limits

| Limit | Value | Where | Configurable |
| --- | --- | --- | --- |
| Receive size per push | 4 MiB. On HTTP the limit applies again after gzip decompression. On gRPC the server sets `grpc.MaxRecvMsgSize` to 4 MiB | `receiver.go:43`, `:258`, `:389-400` | no |
| Bus record size | `PROBECTL_BUS_MAX_MESSAGE_BYTES`; a larger batch gets a retryable `503` or `Unavailable` before publish | `receiver.go:129-143`, `builders.go:1181` | yes |
| Request rate | the receiver has no per-request rate limit of its own; per-tenant [fairness](fairness.md) admission applies, as in the next rows | n/a | n/a |
| Metric payload bytes | `PROBECTL_FAIRNESS_INGEST_BYTES_PER_SEC` meters each metrics push by size before decode; default in [Configuration](configuration.md) | `pipeline/otlp.go:142-153`, `fairness.go:177-178` | yes |
| Per-tenant admission | `PROBECTL_FAIRNESS_OTLP_SERIES_PER_SEC`; excess spans, log records and series are shed after the receiver has answered | `pipeline/otlp.go:140-150`, `:179`, `otlpsignals.go:130` | yes |
| Distinct metric series per tenant | `PROBECTL_INGEST_MAX_SERIES_PER_TENANT`; the built-in cap is in [Configuration](configuration.md). A new series over the cap is dropped and counted; known series keep flowing | `pipeline/otlp.go:112-120`, `:189`, `cardinality.go:34` | yes |
| Stored attributes per span or log row | 12 | `pipeline/otlpsignals.go:40` | no |
| Stored log body | 8 KiB, truncated | `pipeline/otlpsignals.go:43`, `:387-388` | no |
| Stored and re-exported log severity text | 256 UTF-8 bytes after tenant-policy redaction; control characters become spaces | `pipeline/otlpsignals.go`, `pipeline/otlpexportredact.go` | no |
| Labels per metric series | 12; further attributes are not added to the series | `pipeline/otlp.go:75`, `:459-477` | no |
| Label count and value length per series identity | a series with more than 32 labels is dropped and counted; a label value over 256 characters is truncated | `pipeline/cardinality.go:42-55` | no |
| Event time in the future | clamped to the receive time only when more than 5 minutes ahead; smaller skew passes through | `pipeline/clockskew.go:26`, `:40-52` | no |

The table covers the limits the code sets for OTLP; the cardinality caps apply to metrics only. Spans and logs are bounded by the
attribute, body and severity-text limits and by the admission rate. A log timestamp
outside the signed nanosecond range is normalized to receive time rather than
wrapping into 1969.

## What happens to bad data

| Condition | HTTP | gRPC |
| --- | --- | --- |
| Missing, unknown or revoked token | `401` | `Unauthenticated` |
| Tenant is quarantined | `503` and `Retry-After: 30` | `Unavailable` |
| Not `POST` | `405` | not applicable |
| Body over 4 MiB, including inflated gzip | `413` | the gRPC runtime refuses an oversize message (library behaviour, not verified here) |
| Bad gzip or unreadable body | `400` | n/a |
| Protobuf does not decode | `400` | the gRPC runtime refuses the message (library behaviour, not verified here) |
| Freshness check enabled and failed | `401` | `Unauthenticated` |
| Resource names another tenant, or carries duplicate or non-string tenant attributes | `403` | `PermissionDenied` |
| Metric of kind summary, exponential histogram or unspecified | `400`, `unsupported metric point type` | `InvalidArgument` |
| Bus did not accept the batch (oversize, shed, transport down) | `503` | `Unavailable` |
| Any other sink error | `500` | `Internal` |

Sources: `receiver.go:149-178`, `:296-352`, `:360-381`; `signals.go:166-236`;
`auth.go:248-268`. An unauthenticated sender never reaches decoding, because
authentication runs first on both transports. Nothing the receiver rejects is
stored, and nothing is acknowledged and then dropped: the unsupported-kind
rejection exists so that a collector gets an error instead of a success followed
by a silent loss. Two defensive counters remain for data that bypassed the
receiver: `probectl_otlp_metrics_summary_skipped_total` and
`probectl_otlp_metrics_exponential_histogram_skipped_total`
(`pipeline/otlp.go:93-96`).

After the receiver answers, three more things can happen to a batch:

- **Malformed on the bus.** A consumer that cannot decode a record logs a warning,
  counts it and drops it (`pipeline/otlpsignals.go:110-114`).
- **Tenant mismatch.** The consumer drops the batch and counts it
  (`pipeline/otlpsignals.go:116-125`).
- **Store write fails.** The consumer retries, then publishes the original bytes
  to the signal's dead-letter topic (a holding topic for batches that could not
  be stored). [Dead-letter replay](ops/dead-letter-replay.md#how-a-record-reaches-a-dead-letter-topic)
  holds the retry schedule and the counters. If that publish also fails, the
  batch is lost, and the error log and the `probectl_otlp_<signal>_dropped_total`
  counter say so (`pipeline/otlpdlq.go:44-120`).

## Where the data goes

| Signal | Bus topic | Dead-letter topic | Store | Read it back |
| --- | --- | --- | --- | --- |
| Metrics | `probectl.otlp.metrics` | `probectl.deadletter.otlp.metrics` | the time-series database ([TSDB](glossary.md#tsdb)) | `GET /v1/grafana/api/v1/query` |
| Traces | `probectl.otlp.traces` | `probectl.deadletter.otlp.traces` | the trace-and-log store | `GET /v1/otlp/traces` |
| Logs | `probectl.otlp.logs` | `probectl.deadletter.otlp.logs` | the trace-and-log store | `GET /v1/otlp/logs` |

Topic names are in `internal/bus/bus.go`. A [siloed tenant](isolation.md)
has its own namespaced copy of each main topic and its dead-letter topic. For
example, `probectl.t-acme.otlp.metrics` dead-letters to
`probectl.t-acme.deadletter.otlp.metrics` and replays to the original lane.
The consumer derives the destination from the consumed source topic with
`bus.DeadLetterTopicFor`; an unknown source topic is refused with its offset
uncommitted rather than falling back to a pooled topic. A dead-letter topic
holds the original bytes of a batch whose store write failed, so an operator
can replay them. All three sinks are required to start
the receiver (`server.go:73`), so no signal is silently unwired.

Traces and logs live in a separate trace-and-log store, either in memory or in
[ClickHouse](glossary.md#clickhouse) (`PROBECTL_OTELSTORE_MODE`). In ClickHouse the
tables are partitioned by `(tenant_id, day)` and expire through a delete time-to-live
set by `PROBECTL_OTEL_RETENTION_DAYS` (`store/otelstore/clickhouse.go:106-111`, `:134-135`, `:363`). The readback routes need an ordinary
API credential with `metrics.read` in the same tenant (`v1.go:137-138`). An OTLP
ingest token cannot authenticate them.

Before a span or log reaches the trace-and-log store, the span name, the service and
resource attributes, the span and log attributes, the log body and severity text go through
the governance redactor (`pipeline/otlpsignals.go:176`, `:386`, `:420-425`). The redactor
masks secrets, URL query data, email addresses and [IP](glossary.md#ip) (Internet Protocol) addresses found in text, and
masks identifying values by attribute key, such as `enduser.id`
(`govern/redact.go:179-215`, `:252-262`). Trace and span IDs are kept
as correlation keys.

If the tenant governance policy source fails, ingest and export use a temporary
drop strategy for every known data class rather than revert to the normal PII
floor. Known attribute values and recognized identity/secret shapes become
`[redacted]` while trace structure and correlation IDs remain. A missing
tenant policy row still uses the ordinary built-in PII floor
([`redact.go`](../internal/govern/redact.go)).

A stored metric's name is `probectl_otlp_` followed by the incoming name, with
each character outside ASCII letters, digits and underscore replaced by `_`
(`pipeline/otlp.go:300`, `pipeline/convert.go:69-78`). `process.memory` becomes
`probectl_otlp_process_memory`, and the prefix is added even when the incoming
name already starts with `probectl_`. Gauge, sum and explicit-bucket histogram
points are converted; explicit-bucket histograms use `_bucket`, `_sum` and
`_count` suffixes.

OTLP delivery is at-least-once, so a redelivered batch must not become a
duplicate. The span and log tables are ClickHouse `ReplacingMergeTree` tables.
Rows collapse on the full sort key. For spans that key is
`(tenant_id, start, service, trace_id, span_id)`. Logs carry no unique ID, so the
store computes a `dedup_id` hash over the tenant, timestamp, severity, service,
body, trace, span and the canonical attributes
(`store/otelstore/clickhouse.go:127-144`, `:524-548`). Reads use `FINAL`, so a
redelivered row appears once even before a background merge. The schema moved to
these tables as version 2 of the store's migrations; rows that predate it carry
an empty `dedup_id` (`clickhouse.go:84-85`, `:151-166`).

## A worked example: a Collector pushes to probectl

This example follows one tenant, `example-tenant`, whose Collector pushes to
`probectl.example:4318`. Reading the page top to bottom, you do the following.

1. **Turn the receiver on.** Set `PROBECTL_OTLP_HTTP_ADDR=:4318`, plus
   `PROBECTL_OTLP_TLS_CERT_FILE` and `PROBECTL_OTLP_TLS_KEY_FILE`. The receiver
   is off by default. An address without the TLS pair fails config validation
   (`config.go:2229-2231`, `config.go:2584-2587`).
2. **Mint a token** as an operator of that tenant: in **Admin → Fleet**, the
   OpenTelemetry card makes one, shows the settings that an OpenTelemetry SDK
   reads, and lists the newest spans that arrive. The API does the same. Either
   way the plaintext token shows once.

   ```sh
   curl --fail --silent --show-error --cacert "$CA_FILE" \
     -H "Authorization: Bearer $API_TOKEN" -H "Content-Type: application/json" \
     -d '{"name":"collector-1"}' "$CONTROL_URL/v1/otlp-tokens"
   ```

   `CONTROL_URL` is the control plane's HTTPS origin, not the OTLP address.
   `API_TOKEN` is an ordinary API credential with `metrics.write`. This command
   needs a running control plane with a database, so this page shows no output
   for it. The handler is in
   [`otlptokensapi.go`](../internal/control/otlptokensapi.go).
3. **Configure the Collector** with the reference file
   [`deploy/otel-collector/config.yaml`](../deploy/otel-collector/config.yaml). It
   uses the ordinary `otlphttp` exporter, a `Bearer` header from
   `PROBECTL_OTLP_TOKEN`, and your [CA](glossary.md#ca) (certificate authority) file. It sets three pipelines, one per
   signal. No probectl-specific Collector component exists.
4. **Query the data back** with the ordinary API credential, not the ingest token:

   ```sh
   curl --fail --silent --show-error --cacert "$CA_FILE" \
     -H "Authorization: Bearer $API_TOKEN" --get \
     --data-urlencode 'query=probectl_otlp_process_memory' \
     "$CONTROL_URL/v1/grafana/api/v1/query"
   ```

   The query is forced to the authenticated tenant. An instant query shows only
   samples inside the TSDB's lookback window, so an empty result may mean the
   sample is older. Use the `time` parameter, or `/v1/grafana/api/v1/query_range`
   with `start`, `end` and `step`. Traces and logs use `GET /v1/otlp/traces` and
   `GET /v1/otlp/logs`; both accept `trace_id` and `service`.

The repository proves this path without a live stack in these tests. An excerpt
of a real run of the receiver round-trip, the freshness checks and the [Helm](glossary.md#helm) check at this
commit (the `PASS` and `ok` lines only; `go test -v` also prints `=== RUN` lines):

```text
$ go test ./internal/otel/otlp -run 'TestRoundTripGRPC|TestRoundTripHTTP|Freshness' -v
--- PASS: TestRoundTripHTTP (0.00s)
--- PASS: TestRoundTripGRPC (0.00s)
--- PASS: TestFreshnessVerifierHTTPRejectsMissingReplayStaleAndTamperedEnvelopes (0.00s)
--- PASS: TestFreshnessVerifierGRPCUsesMethodBodyAndNonce (0.00s)
--- PASS: TestFreshnessNonceByteBoundHTTPAndGRPC (0.00s)
--- PASS: TestFreshnessOversizedNonceDoesNotEnterReplayCache (0.00s)
ok  	github.com/ctlplne/probectl/internal/otel/otlp

$ go test ./cmd/probectl-control -run 'OTLP' -v
--- PASS: TestTheChartCanExposeTheOTLPReceiver (1.06s)
    --- PASS: TestTheChartCanExposeTheOTLPReceiver/no_TLS (0.09s)
    --- PASS: TestTheChartCanExposeTheOTLPReceiver/no_sources (0.11s)
    --- PASS: TestTheChartCanExposeTheOTLPReceiver/no_ports (0.13s)
--- PASS: TestOTLPSubsystemsWireAllThreeSignals (0.00s)
```

The shipped integration suite goes further. It sends traces and logs over
verified HTTPS and gRPC for two tenants, restarts, and checks both readers and
token revocation
([`shipped_wire_integration_test.go`](../internal/otel/otlp/shipped_wire_integration_test.go)).
A pinned stock Collector sends all three signals through separately
authenticated receiver lanes, and the test reads the metric from [Prometheus](glossary.md#prometheus) and
the span and log from ClickHouse under each tenant's own access
([`stock_collector_integration_test.go`](../internal/otel/otlp/stock_collector_integration_test.go)).
Those tests need the real stack and were not run for this page.

## On Kubernetes

The Helm chart owns the receiver. Do not set the addresses by hand. Enable it
and name the collectors that may reach it:

```sh
helm upgrade probectl deploy/helm/probectl --reuse-values \
  --set control.otlp.enabled=true \
  --set 'control.otlp.ingressFrom[0].podSelector.matchLabels.app=otel-collector'
```

When `control.otlp.enabled` is true, the chart does four things
(`templates/_helpers.tpl:137-147`, `configmap.yaml:217-234`, `service.yaml:58-85`,
`networkpolicy.yaml:76-93`):

- It sets the receiver's addresses and the TLS file paths. The port numbers and
  the `0` that disables one listener are in
  [`values.yaml`](../deploy/helm/probectl/values.yaml) (`control.otlp`). It reuses the control
  listener's certificate, so `control.tls.enabled` is required. Without it the
  chart refuses to render.
- It adds a Service of its own, named `<fullname>-otlp`, with ports named
  `otlp-http` and `otlp-grpc`. The API Service is not widened.
- It adds container ports for the receiver.
- When `networkPolicy.enabled` is true, it adds an ingress rule that allows only
  the sources in `control.otlp.ingressFrom`. If that list is empty, the chart
  refuses to render rather than silently drop traffic. The control pod is
  default-deny, so this rule is the network boundary; the token stays the
  authentication (`networkpolicy.yaml:15`, `:77-81`).

The Helm test `TestTheChartCanExposeTheOTLPReceiver` renders each of these
cases ([`helm_otlp_receiver_test.go`](../cmd/probectl-control/helm_otlp_receiver_test.go)).

One failure is common. The receiver has its own Service name, so its certificate
must carry that name. With the default release name `probectl`, the names are
`probectl-otlp.<namespace>.svc` and `probectl-otlp.<namespace>.svc.cluster.local`.
Add them to the certificate's subject alternative names (SANs), or give the
receiver its own certificate with `control.otlp.tls.existingSecret`. A collector
that dials a certificate without the name fails verification and retries. That
is the correct behaviour, and it looks like a broken endpoint.

## Export

Telemetry can leave in two ways.

| | A tenant's test results | Everything that came in |
| --- | --- | --- |
| Who sets it up | The tenant's admin, in the console, the [API](glossary.md#api) or the command line | The operator, in the server's settings |
| What goes out | Every result of the tenant's own tests and laptops | Each ingested OTLP batch, and each probe result |
| Restart needed | No | Yes |

### Send a tenant's test results

Open **Admin & Settings → Agents & collectors → Send test results to
OpenTelemetry**. Give the `https` address of a collector or of the service you
use for monitoring, and the header it asks for, if any. **Save and try it**
stores the destination, sends one test message and says whether it arrived. You
need the `metrics.write` permission.

```sh
probectl otlp set-export --body '{"endpoint":"https://collector.example.com:4318","header":"Authorization","secret":"Bearer <token>"}'
probectl otlp test-export
probectl otlp export
```

The API is `GET`, `PUT` and `DELETE /v1/otlp-export`, and `POST
/v1/otlp-export/test`.

**What the receiver gets.** OTLP over HTTP as protobuf, at `/v1/metrics` of the
address unless it already ends there. Every measurement is a gauge:

| Metric | Unit | Value |
| --- | --- | --- |
| `probectl.probe.success` | `1` | 1 when the test worked, else 0 |
| `probectl.probe.duration` | `ns` | how long it took |
| `probectl.metric.<name>` | none | everything else that the test measured, such as `probectl.metric.rtt.avg.ms` with dots written as underscores |

Each carries the resource attributes `probectl.tenant.id`, `probectl.test.id`,
`probectl.test.name`, `probectl.agent.id`, `probectl.agent.name`,
`probectl.canary.type` and `server.address`, as far as they apply.

**When.** The control plane reads new results from the metrics store every 30
seconds and sends those that are at least a minute old, because a result takes
a moment to arrive there. One that arrives later than that is not sent. Nothing
from before the destination was set, or from while it was off, is sent.

**When the receiver is away.** The results stay in the metrics store and are
tried again every minute. Afterwards the receiver gets what it missed, up to an
hour back. The card says why they do not arrive. One tenant's receiver never
holds up another's.

**What keeps it safe.** The address must be on a public host, or on an
[internal destination](oncall-itsm.md) that a tenant admin approved; the
connection checks the certificate and follows no redirect. The header's value
is sealed with the tenant's key, never comes back, and stays only while the
address and the header do. Changes are audited as `otlp.export_update`,
`otlp.export_delete` and `otlp.export_test`. The code is
[`otlp_export.go`](../internal/control/otlp_export.go).

### Forward everything, as the operator

OTLP export forwards telemetry to a collector you operate.

**What it does.** When enabled, the control plane re-exports every ingested OTLP batch of
metrics, traces, and logs, and also each probe result as the OTLP metrics
`probectl.probe.success`, `probectl.probe.duration` and `probectl.metric.<name>`
(`builders.go:1226-1277`, `otel/otlp/convert.go:30-45`, `:86`,
`pipeline/resultexport.go:129`). Of probectl's own records, export covers probe
results only.

**Where it can send.** Only to an endpoint you configure. There is no default
destination.

| Mode | Key | Allowed when |
| --- | --- | --- |
| Shared | `PROBECTL_OTLP_EXPORT_ENDPOINT` | `PROBECTL_DEPLOYMENT_PROFILE` is `single` (see [Configuration](configuration.md)) |
| Per tenant | `PROBECTL_OTLP_EXPORT_TENANT_ENDPOINTS` | any profile; it is the only mode allowed under `multi-tenant` and `regulated`, where export stays optional |

The two modes are mutually exclusive, and the shared endpoint is refused outside
the `single` profile because it would send every tenant's data to one collector
(`config.go:2285-2287`). The protocol, token and insecure keys are in
[Configuration](configuration.md#otlp-export).

**Is it on by default?** No. Export runs only when one of those two keys is
set (`internal/config/config.go`). Export consumers start independently of the
inbound OTLP receiver, so probe results and other authenticated bus telemetry
can reach a configured collector without opening an OTLP listener
(`cmd/probectl-control/builders.go`).

**How it is gated.** Config validation refuses a remote endpoint without
encryption: remote export is encrypted by default and fails closed if a remote
collector is configured without TLS. For HTTP, the endpoint must be `https://`.
For gRPC, the insecure flag is refused on remote endpoints. Plaintext HTTP is
allowed only for a loopback collector with `Insecure=true`. The HTTP exporter
rechecks the parsed URL before attaching a bearer and refuses all redirects, so
a collector cannot redirect telemetry onto another origin or plaintext. The
gRPC exporter needs a TLS config unless `Insecure` is set. OTLP export is not license-gated;
`internal/license` has no gate for it.
The outbound connection uses the hardened client policy with certificate checks
always on. It uses system roots by default or a configured PEM trust bundle
(`PROBECTL_OTLP_EXPORT_CA_FILE` for shared export, `ca_file` in each per-tenant
target). A missing or invalid bundle fails startup; it cannot be paired with
insecure mode (`cmd/probectl-control/otlpexport.go`, `internal/crypto/tls.go`). The exporter is
metrics, traces and logs over gRPC or HTTP; for HTTP it derives the trace and log
URLs from the metrics URL by swapping the `/v1/<signal>` suffix
(`exporter.go:151-162`).

**What happens on the way out.**

- The consumer re-checks the tenant against the bus key, as the storage
  consumers do (`pipeline/otlpexport.go:108-113`).
- It applies the same redaction that storage applies
  (`pipeline/otlpexportredact.go`).
- A tenant with no configured endpoint is dropped and counted, never sent to
  another tenant's collector (`pipeline/otlpexport.go:114-119`,
  `pipeline/otlpexportrouter.go:28-35`, `:60`).
- A failed send is returned to the bus, so the batch is redelivered. Export has
  no dead-letter topic (`pipeline/otlpexport.go:123-127`).
- At startup the control plane writes one provider-audit entry,
  `otlp.export.configure`, with the mode, endpoints and TLS posture, and never the
  token (`builders.go:1240`, `:1280-1303`).

You decide when data goes out, where it goes and which collector receives it.

## Token and secret handling

Do not put tokens in `control.extraEnv` in Helm values. That key lands in a plain
ConfigMap, and the chart refuses to render a key whose name looks like a token,
password, secret or key. Inject tokens through `secrets.existingSecret`.

## OBI

[OBI](glossary.md#obi) emits standard OTLP, so the receiver accepts it like any
other OTLP sender *(unverified here: the package comment in
[`doc.go`](../internal/otel/otlp/doc.go) says so, and no test sends real OBI
output)*. The eBPF agent's own signals are on [eBPF agent](ebpf-agent.md).

## Checks that pin this layer

- `TestRoundTripGRPC` and `TestRoundTripHTTP` (`internal/otel/otlp`) send a
  probectl signal through exporter, receiver and sink over both transports, and
  assert that the resource attributes survive and the tenant is enforced.
- `TestOTLPThreeSignalRoundTrip` (`internal/pipeline`) exercises the three-signal
  path.
- `TestOTLPPushIsConsumedAndQueryable` (`internal/pipeline`) covers the metric
  name rule above.
- `TestOTLPIngestCrossTenantInjection` (`internal/otel/otlp`) covers the tenant
  checks, and `TestGRPCServerClosesIdleConnection` and
  `TestOTLPHTTPServerClosesSlowAndIdleClients` cover the connection limits.
- `TestAllSignalMappingsConform` (`internal/otel`) holds the result, flow, layer-7,
  [BGP](glossary.md#bgp) (Border Gateway Protocol), path, device and
  [NetFlow](glossary.md#netflow) mappings to the OpenTelemetry naming rules
  (`internal/otel/conformance_test.go:96-136`); see [OTel mapping](otel-mapping.md).
