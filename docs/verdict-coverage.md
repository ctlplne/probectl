# Verdict coverage: an empty answer must say which kind of empty it is

> - **Kind:** Concept
> - **What it is:** The rule that every [control plane](glossary.md#control-plane) read of what probectl observed also reports what was observing, with the fields that carry it, the web user interface (UI) code that reads them, and the test that holds the rule in place.
> - **Why it exists:** An empty list can mean "nothing is wrong" or "nothing was measuring". Both look the same on screen, and only the first is good news. A product that hands you the reassuring reading for free makes you stop looking.
> - **Use it when:** You see an empty list or a zero and need to know which kind it is, you add an endpoint that returns observations, or you build a screen that shows them.
> - **Read before:** [Architecture](architecture.md), for the control plane, the stores and the [telemetry planes](glossary.md#telemetry-plane) this page refers to.
> - **Read after:** [Flow analytics](flow.md), for the ingest flag in use, and [The AI assistant](features/ai-assistant.md), for silent planes in a root cause answer.

## The problem: two meanings for one empty list

probectl reports what it observed. Every such report has the same quiet failure
mode: an empty answer means two different things, and only one of them is good
news.

- "No threats on your network" and "nothing was watching your network" produce
  the same empty table.
- "Your egress costs nothing" and "no flow data ever arrived" produce the same
  zero.

A surface that reports what was observed must therefore also report what was
observing. It does so as a field in the response, next to the data, so the same
screen shows both.

Think of a rain gauge. An empty gauge means no rain only if the gauge was
outside and upright all week. A gauge that cannot tell you whether it was
outside is not a measurement. It is a container.

## The two declarations

An observation report can mislead you in two ways, so it declares two things.

**Provenance: was anything measuring?** A boolean or a structure that says
whether the producer behind this surface is present and running in this
deployment. The [API](glossary.md#api) (application programming interface) names the booleans `*_running` and `*_configured`, for
example `collector_running`, `ingest_running`, `correlation_running` and
`change_ingest_configured`. The richer forms are `coverage`, `methodology`,
`measurement_fidelity`, `silent_planes` and `freshness`.

A flag's scope differs by route. Four examples:

- `ingest_running` on the flow routes is true when the control plane has the
  flow quality ledger wired, a deployment-wide fact
  ([`flows.go`](../internal/control/flows.go)).
- `change_ingest_configured` is true only when a change webhook credential (a
  secret that authenticates incoming change notifications over [HTTP](glossary.md#http), the Hypertext Transfer Protocol) exists for
  the calling [tenant](glossary.md#tenant)
  ([`change_timeline.go`](../internal/control/change_timeline.go)).
- `ebpf_running` is true when the calling tenant has a registered [eBPF](glossary.md#ebpf) agent, or
  when links are in the answer
  ([`ebpfapi.go`](../internal/control/ebpfapi.go)).
- `bgp_running` is true when something watches routing for the calling tenant: a
  registered [BGP](glossary.md#bgp) or [BMP](glossary.md#bmp) collector, a prefix monitor, or routing signals that
  already arrived, whatever filter the request uses
  ([`bgpapi.go`](../internal/control/bgpapi.go)).

**Completeness: is this all of it?** Every list has a bound. A bound the
response does not mention turns "the newest 500" into "all of them". The
response names the bound with `effective_limit`, `truncated` and `next_cursor`.

A surface must declare provenance. If it applies a bound, it should also declare
completeness.

## Example: the endpoints list, running and not running

`GET /v1/endpoints` lists a tenant's endpoint fleet. It returns an `items` array
and a `collector_running` flag.

- When no endpoint consumer is wired, the handler returns an empty `items` array
  with `collector_running` set to `false`
  ([`endpointview.go`](../internal/control/endpointview.go)).
- When the consumer is wired, it returns the tenant's items with
  `collector_running` set to `true`. An empty `items` array then means the
  fleet reported nothing, which is a real answer.

A test checks the unwired case. It publishes endpoint results for two tenants
through an in-memory [message bus](glossary.md#message-bus) and checks that each tenant sees only its own endpoint.
It then builds a server with no endpoint store and asserts that the response
contains `"collector_running":false`
([`endpointview_test.go`](../internal/control/endpointview_test.go)). To run it:

```sh
cd probectl
go test ./internal/control -run 'TestEndpointViewEndToEnd' -count=1 -v
```

A passing run ends with:

```text
--- PASS: TestEndpointViewEndToEnd (0.03s)
PASS
ok  	github.com/ctlplne/probectl/internal/control	1.018s
```

The other surfaces in the next table follow the same pattern with their own
flag.

## What each surface declares

Routes are under `/v1`. The columns come from the OpenAPI (a standard format for describing HTTP APIs) document the control
plane embeds ([`openapi.json`](../internal/control/openapi.json)).

| Surface | Route | Declares |
| --- | --- | --- |
| Synthetic results | `GET /v1/results/latest`, `/v1/results/history` | `collector_running` |
| Endpoint attribution | `GET /v1/endpoints` | `collector_running` |
| Flow analytics | `GET /v1/flows/top`, `/capacity`, `/anomalies`, `/ingest-quality` | `ingest_running`; `/top` and `/ingest-quality` also `effective_limit`, and `/ingest-quality` also `truncated` |
| Device telemetry | `GET /v1/devices` | `topology_running`, `effective_limit` |
| | `GET /v1/device/neighbors`, `/traps`, `/collection-outcomes` | `collection_running`, `effective_limit`, `truncated` |
| | `GET /v1/device/metrics` | `metrics_running`, `effective_limit` |
| | `GET /v1/device/syslog` | `syslog_running`, `effective_limit` |
| | `GET /v1/device/configs` | `archive_running`, `effective_limit` |
| | `GET /v1/device/identity-conflicts` | `topology_running`, `partial_reasons`, `truncated`, `response_truncated` |
| | `GET /v1/device/physical-inventory` | `methodology`, `next_index` |
| [eBPF](glossary.md#ebpf) (extended Berkeley Packet Filter) service map | `GET /v1/ebpf/service-map` | `ebpf_running`, `source`, `effective_limit` |
| [BGP](glossary.md#bgp) (Border Gateway Protocol) events | `GET /v1/bgp/events` | `bgp_running`, `effective_limit` |
| BGP visibility | `GET /v1/bgp/visibility/{id}`, `/paths`; `GET /v1/bgp/sessions/{router_id}` | `coverage`, `effective_limit`, `next_cursor` |
| Incidents | `GET /v1/incidents`, `/v1/incidents/{id}/changes` | `correlation_running`, `effective_limit`, `truncated` |
| Change timeline | `GET /v1/changes` | `change_ingest_configured`, `config_archive_running`, `effective_limit`, `truncated`, `next_cursor` |
| Agent fleet | `GET /v1/agents` | `agent_transport_running`, `next_cursor` |
| Alerting | `GET /v1/alerts/active`, `/v1/alerts/maintenance` | `evaluator_running` |
| | `GET /v1/alerts/{id}/evaluations` | `evaluator_running`, `persistence_running`, `freshness`, `limit`, `truncated` |
| [SLOs](glossary.md#slo) (service level objectives) | `GET /v1/slos` | `slo_running`, `data_since` |
| Cost | `GET /v1/cost/summary` | `cost_running`; in `summary`: `priced`, `zones_mapped`, `pricing_source`, `pricing_as_of`, `data_since` |
| Carbon | `GET /v1/carbon` | `carbon_running`; in `summary`: `methodology.measured`, always false because the figures are estimates |
| [TLS](glossary.md#tls) (Transport Layer Security) posture | `GET /v1/tls/posture` | `collector_running`; per item `state`, `visibility`, `capture`, `confidence`, `freshness` |
| Threat detections | `GET /v1/threat/detections` | `detections_running` |
| Compliance | `GET /v1/compliance` | `compliance_running`, `coverage` |
| Path | `GET /v1/tests/{id}/path` | `measurement_fidelity`, `destination_reached` |
| | `GET /v1/tests/{id}/path/history` | `measurement_fidelity`, carried on the path each row wraps |
| | `GET /v1/tests/{id}/path/entities` | `coverage`, `truncated` |
| Root cause and assistant | `POST /v1/ai/ask` | `silent_planes`, `degraded`, `root_cause_grounded`, `confidence` |
| Coverage debt | `GET /v1/coverage/debt` | `partial_reasons`, `as_of`, `candidates_truncated`, `entities_truncated` |
| Coverage vantages | `GET /v1/coverage/vantages` | `evidence_running`, `as_of`, `truncated` |
| On-call, [SIEM](glossary.md#siem) (security information and event management) | `GET /v1/oncall/status`, `/v1/siem/status` | `configured` with `dispatcher_running` (on-call) or `siem_running` (SIEM) |

A route that returns rows a caller or an operator **created** declares nothing,
because there is nothing to declare. Alert rules, dashboards, directory users,
API tokens, tests and the audit log are examples. An empty list there means you
have not created any, and that is unambiguous.

## What the web UI does with the fields

[`classifySurfaceTruth.ts`](../web/src/data/classifySurfaceTruth.ts) turns the
fields into one of six states a person sees. It checks them in this order, and
the first match wins:

| Order | Input | State | Meaning |
| --- | --- | --- | --- |
| 1 | the whole product is in the isolated demo workspace | `demo` | Demo data never passes for live data. |
| 2 | the query failed with HTTP status 403 | `permission-denied` | A refusal never passes for "no data". |
| 3 | any other error, or the server reports `degraded` | `degraded` | A failure or partial service shows as degraded. |
| 4 | `producerRunning` is `false` | `blocked` | A producer that is not running never becomes a zero-valued chart. |
| 5 | the server reports `quiet` | `quiet` | The producer is healthy and the window held no events. |
| 6 | none of the above | `ready-no-data` | The default. |

The server has to supply `producerRunning`, because the UI cannot invent it.
When the field is missing, the classifier skips row 4 and an empty surface falls
to `ready-no-data`
([`classifySurfaceTruth.ts`](../web/src/data/classifySurfaceTruth.ts)). A
component test pins the order, for example that `{ producerRunning: false }`
gives `blocked` and `{}` gives `ready-no-data`
([`empty-states.test.tsx`](../web/src/test/empty-states.test.tsx)).

## How the rule is enforced

`TestEveryObservationSurfaceDeclaresItsCoverage`
([`verdict_coverage_test.go`](../internal/control/verdict_coverage_test.go))
runs in four steps:

1. It reads the OpenAPI document and visits every `GET` and `POST` operation
   whose `200` response is JSON.
2. It keeps the operations whose body has an `items` or `summary` property.
   The test keys on the shape of the response, not on a list of interesting
   routes.
3. It looks each one up in the `verdictSurfaceKinds` map. An operation missing
   from the map fails the test until someone classifies it as `verdict` (it
   reports what was observed) or `record` (it returns rows someone created).
4. For a `verdict` operation, it collects field names from the body, from each
   item, from the objects one level inside an item, and from `summary`. It
   requires at least one provenance field, matched by name with the pattern
   `_running$`, `_configured$`, `coverage`, `measurement_fidelity`,
   `methodology`, `silent_planes`, `configured`, `degraded`, `freshness`,
   `partial_reasons`, `state` or `visibility`. A bounded verdict also needs a
   separate completeness declaration such as `truncated` or `next_cursor`;
   `effective_limit` and `limit` alone say how many rows fit, not whether more
   matched. The gate plants that negative case so the completeness check cannot
   pass vacuously.

A row in the map that no longer matches an operation also fails, so a deleted
route cannot keep a classification. You run the test with:

```sh
go test ./internal/control -run TestEveryObservationSurfaceDeclaresItsCoverage -count=1 -v
```

It passes at this commit:

```text
--- PASS: TestEveryObservationSurfaceDeclaresItsCoverage (0.02s)
PASS
ok  	github.com/ctlplne/probectl/internal/control	0.640s
```

### What the gate does not hold

- **Completeness is not enforced yet.** The test fails a bounded surface that
  lacks a completeness field. It counts `effective_limit`, `limit`, `next`,
  `next_cursor`, `next_index` and `truncated` as bounds, and it also counts every
  one of those as a completeness field. A bounded surface therefore always
  passes that check. The rule in this page still applies. Review enforces it.
- **The check reads names, not meanings.** A field called `state` satisfies the
  provenance check, whether or not it says anything about the producer.
- **Other response shapes.** A verdict whose body has no `items` or `summary`
  property is outside the gate. Two are in the table above: the assistant's
  answer and a single path read. Review and each surface's own tests hold them
  to the rule.

## What went wrong before this was a contract

Each case below was a response that showed a bare empty list.

- **Onboarding readiness.** The `flow-analytics`, `otlp` and `device-telemetry`
  readiness verdicts each passed a literal `false` as "has data". They reported
  "engine is running and waiting for tenant data" for a tenant whose exporters
  were delivering. The same payload said `producers[flow].state = ready` in
  another field. The handler now reads one row from each plane's own tenant
  ledger, and returns a store error instead of answering "quiet"
  ([`onboardingapi.go`](../internal/control/onboardingapi.go)). A test seeds one record in each
  ledger and requires all three verdicts to report ready
  ([`onboarding_plane_readiness_test.go`](../internal/control/onboarding_plane_readiness_test.go)).
- **Incidents and changes.** `GET /v1/incidents` returned a bare `items` array
  that stopped at 500 rows
  ([`DefaultIncidentListLimit`](../internal/store/incidents.go)), and the change
  timeline stops at 200 by default, or at the `limit` the caller passes
  ([`change.go`](../internal/control/change.go),
  [`change_timeline.go`](../internal/control/change_timeline.go)). Each presented a bounded page
  as the whole set. Incidents now return `effective_limit` and `truncated`
  ([`incidents.go`](../internal/control/incidents.go)). The change timeline
  returns `effective_limit`, `truncated` and `next_cursor`
  ([`change_timeline.go`](../internal/control/change_timeline.go)).
- **Flow routes.** `/top`, `/capacity` and `/anomalies` returned a bare `items`
  array, so an empty answer meant both "this tenant sends no flow" and "nothing
  in this deployment is receiving flow". They now return `ingest_running`
  ([`flows.go`](../internal/control/flows.go)). The agent fleet and the change
  timeline got the same treatment with `agent_transport_running` and
  `change_ingest_configured`
  ([`v1.go`](../internal/control/v1.go),
  [`change_timeline.go`](../internal/control/change_timeline.go)).

## Add a new observation route

1. Describe the route and its response schema in `openapi.json`, the file the
   test reads.
2. Run the test above. It fails and names the route.
3. Decide whether the route reports what was observed or returns rows someone
   created, and add one row to `verdictSurfaceKinds`.
4. For a `verdict` route, return a provenance field from the handler. If the
   list has a bound, return `effective_limit` and say when it truncated.

## Related

- [`web/src/test/surface-coverage.test.tsx`](../web/src/test/surface-coverage.test.tsx)
  is a separate gate: every capability declares a native, federated or
  none-by-design web surface.
- [The AI assistant](features/ai-assistant.md) explains silent planes in a root
  cause answer.
- [Compliance](compliance.md#coverage-never-claim-beyond-what-was-observed)
  applies the same rule to segmentation evidence.
