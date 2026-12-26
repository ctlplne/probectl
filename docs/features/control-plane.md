# Control plane

> - **Kind:** Index
> - **What it is:** The map of the three ways in and out of the [control plane](../glossary.md#control-plane), the process that stores probectl's results and answers questions about them: the versioned REST (representational state transfer) [API](../glossary.md#api) (application programming interface), the [gRPC](../glossary.md#grpc) (a remote-procedure-call protocol on [HTTP](../glossary.md#http)/2) channel that agents use, and the `probectl` command-line interface (CLI).
> - **Why it exists:** Operations live in scripts, pipelines and infrastructure code. Capabilities the web interface offers are reachable from a shell too, so this page names each surface, says how it is secured, and points to the page that owns the detail.
> - **Use it when:** You automate probectl, you generate a client from the API contract, or you need to know which page owns a control-plane interface.
> - **Read before:** [Architecture](../architecture.md), for where the control plane sits between the [sensors](../glossary.md#sensor), the [message bus](../glossary.md#message-bus) and the stores.
> - **Read after:** [Getting started](../getting-started.md), to reach your first real measurement, then [Identity & access](identity-and-access.md), for who may call what.

The contract lists this area as row F10, status **delivered**
([`product-contract.json`](../contract/product-contract.json)). The
[feature index](../features.md) names it.

## The surfaces

The control plane is a [Go](../../cmd/probectl-control/main.go) program that
keeps no per-request state, so you can run several replicas (identical copies)
behind a load balancer ([High availability](../ha.md) owns that rule). Every
record belongs to one [tenant](../glossary.md#tenant), an isolated customer or
organization.

| Surface | What it is | Credential | Home page |
| --- | --- | --- | --- |
| REST API under `/v1` | The resource API. [`openapi.json`](../../internal/control/openapi.json) describes it in the OpenAPI 3.1 specification, and the server serves the same document at `GET /openapi.json` ([`server.go:713`](../../internal/control/server.go)). | A browser session cookie, or an `Authorization: Bearer` token | [Configuration, CLI environment](../configuration.md#cli-environment) |
| Agent channel | The gRPC service `probectl.agent.v1.AgentService` over [mTLS](../glossary.md#mtls) (mutual [TLS](../glossary.md#tls), Transport Layer Security). Agents stream observations in. It is not a general-purpose API. | A client certificate that names the agent's tenant | [Agent enrollment](../agent/enrollment.md), [Configuration, Agent transport](../configuration.md#agent-transport) |
| `probectl` CLI | A client of the `/v1` API for the operations in its command table. | A bearer token: `--token` or `PROBECTL_API_TOKEN` | [Configuration, CLI environment](../configuration.md#cli-environment) |
| Health probes | `GET /healthz` and `GET /readyz`, for a load balancer. | None | [Health probes](#health-probes) |

The spec changes in the same change as the route it describes
([`CONTRIBUTING.md`](../../CONTRIBUTING.md)), and the `x-probectl-lifecycle`
extension marks deprecations.

The terminal-native product surface is the CLI: a **command-line interface** (`probectl`) that wraps the same API, so you can do from a shell whatever the web interface does.
A terminal user interface (TUI) would need a declaration in the surface catalog and parity tests first.
There is no separate committed TUI mode today.

Four exceptions to "the CLI wraps `/v1`":

- Offline commands call no route: `verify-bundle`, `install plan`, `vantage deploy`, `dnstap submit` and `dnstap listen` (`probectl --help`).
- One operation has no CLI command by design: the [Prometheus](../glossary.md#prometheus) [remote-write](../glossary.md#remote-write) ingest `POST /v1/prometheus/write` ([`cliCoverageExceptions`](../../internal/cli/surfaces.go), line 703).
- The agent channel uses certificates, not tokens.
- The health probes take no credential.

## How a REST call is secured

1. **The credential names the tenant.** A bearer token resolves to one tenant
   and one user. A different `X-Probectl-Tenant` header with a bearer token
   gives `401` ([`auth.go:516-526`](../../internal/control/auth.go)); a test
   expects `401` for no credential, a header alone, and one tenant's token
   asserting another ([`stack_test.go:502`](../../test/e2e/stack_test.go)). With a
   session cookie, a mismatched header gives `403` ("request tenant no longer
   matches the session"), and only on `/v1/agents`, `/v1/rollouts*` and
   `/v1/topology` ([`auth.go:487-503`](../../internal/control/auth.go),
   [`server.go:796`](../../internal/control/server.go)).
2. **Tenant first, then permission.** Each route requires one role
   permission such as `test.read` ([`v1.go`](../../internal/control/v1.go)).
   [Identity & access](identity-and-access.md) owns the order of checks, [SSO](../glossary.md#sso) (single sign-on, through OpenID Connect) and
   [RBAC](../glossary.md#rbac-and-abac) and [ABAC](../glossary.md#rbac-and-abac).
3. **TLS on the API listener.** Without a certificate and key, the API
   listener starts only on a loopback address, or with
   `PROBECTL_ALLOW_PLAINTEXT_HTTP` behind a TLS-terminating ingress. Any
   other bind fails closed: the process refuses to start
   ([`server.go:842`](../../internal/control/server.go)). This exception covers
   only the API listener. probectl-owned listeners use a TLS 1.3 minimum
   ([`tls.go`](../../internal/crypto/tls.go)). [Hardening](../hardening.md)
   owns the posture.
4. **Changes are audited** in the [audit log](../audit.md), which is
   hash-chained and tamper-evident.

Telemetry never leaves the operator's network by default
([G7-2](../guardrails.md#g7-2--no-phone-home-ever)). A development-only mode
that skips sign-in exists, and a release binary refuses to start in it
([Configuration, SSO & RBAC](../configuration.md#sso--rbac)).

## Health probes

`GET /healthz` returns `200` while the process is alive
([`handlers.go:23`](../../internal/control/handlers.go)). `GET /readyz` returns
`200` when the replica can serve, checking the database when one is configured,
and `503` while draining or when that check fails. Authenticated callers get
more detail. [Zero-downtime lifecycle](../lifecycle.md) owns the drain,
[Supportability](../supportability.md) the health report and
[Multi-region](../multi-region.md) the cluster view
([`handlers.go:33-97`](../../internal/control/handlers.go)).

## Example

```sh
curl --cacert ./ca.crt https://probectl.example.com/readyz
probectl --url https://probectl.example.com --ca-file ./ca.crt --json result latest
```

The first call needs no credential. The second reads `PROBECTL_API_TOKEN` and
`PROBECTL_TENANT` from the environment
([`cli.go:69-92`](../../internal/cli/cli.go)); mint a token as
[Getting started, step 2](../getting-started.md#step-2-mint-the-first-api-token)
shows. On a fresh install `/v1/results/latest` returns an empty `items`
list until a sensor reports ([`resultview.go:389`](../../internal/control/resultview.go)).

## When the API refuses

Every refusal has the same body, whatever the route: `code` is for a program and does not
change, `message` is for a person, and `request_id` finds the request in the log.

```json
{"error": {"code": "conflict", "message": "Dana Reyes has this incident since 14:03 UTC on 27 December; to take it over, name them in taken_from", "request_id": "01JG3K7Q8V"}}
```

| Status | `code` | What it means | What a client does |
| --- | --- | --- | --- |
| `400` | `bad_request` | The request cannot be read. The message names the part, such as `id in the address is malformed`. | Correct it. |
| `401` | `unauthorized` | Nobody is signed in, or the token is wrong, revoked or too old. | Get a new token. |
| `403` | `forbidden`, or a more exact one such as `tenant_suspended` | You are signed in and may not do this. The message names the permission that is missing. | Ask for the right. |
| `404` | `not_found` | It does not exist, or it belongs to another tenant: the answer does not tell which. | Stop asking for it. |
| `409` | `conflict` | Something changed meanwhile, or the name is taken. | Read it again, then decide. |
| `422` | `validation` | The request can be read, and a value in it is not acceptable. The message names the value and the limit. | Correct it. |
| `429` | `rate_limited`, `quota_exceeded` | Too many requests, or more than the tenant may have. | Wait as long as `Retry-After` says. |
| `503` | `unavailable`, `writer_unavailable` | A part of the server that this needs is away, or not set up. | Try again later. |

[`openapi.json`](../../internal/control/openapi.json) lists them for each operation, and
`GET /openapi.json` serves it. All codes are in
[`apierror.go`](../../internal/apierror/apierror.go).

## Where it is delivered

[`capabilities.yaml`](../../capabilities.yaml) lists for F10: `cmd/probectl-control`,
`cmd/probectl`, `GET /v1/me`, `probectl me show`, the web page `/docs/api` and
the keys `PROBECTL_HTTP_ADDR` and `PROBECTL_AGENT_GRPC_ADDR`.

## Failure modes

| Symptom | Cause | What to do |
| --- | --- | --- |
| Dashboards are empty, `/readyz` is green | No sensor reports yet. | [Getting started](../getting-started.md) |
| `/readyz` returns `503` | The database check failed, or the replica is draining. | [Zero-downtime lifecycle](../lifecycle.md) |
| `401` on `/v1/me` with a valid bearer token | `X-Probectl-Tenant` names another tenant. | Drop the header or use the token's tenant. |
| `403` "request tenant no longer matches the session" | A session cookie plus a header for another tenant, on `/v1/agents`, `/v1/rollouts*` or `/v1/topology`. | Reload the session or fix the header. |
| The process will not start on a public address | No TLS files and no opt-in. | [Configuration](../configuration.md) |

**Covers:** F10
