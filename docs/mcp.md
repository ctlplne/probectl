# MCP server

> - **Kind:** Reference
> - **What it is:** The reference for probectl's [MCP](glossary.md#mcp) (Model Context Protocol) server: its two transports, its access tokens, the checks that run on every tool call, the per-tenant rate limit, the call audit, and every tool it can advertise with the permission each one needs.
> - **Why it exists:** An AI client that calls probectl tools reads [tenant](glossary.md#tenant) data, and some tools change probectl configuration. A security reviewer or an integrator needs one place that shows what is checked, in what order, and what each tool may do.
> - **Use it when:** You connect an AI client to probectl, mint an MCP token, review what an MCP caller can read or write, or look up the permission, inputs or limits of one tool.
> - **Read before:** [The AI assistant](features/ai-assistant.md), for how the four AI features fit together, and [Using the AI](ai-quickstart.md), for the step-by-step connection to Claude Desktop.
> - **Read after:** [Remote-AI egress](ai-egress.md), for consent, redaction and the egress audit that every tool call passes, and [The unified semantic query layer](ai-query.md), for the engine the read tools use.

## What it is

An MCP server lets an AI client discover and call tools. The client connects,
asks which tools exist (`tools/list`), then calls one with structured arguments
(`tools/call`). The wire format is JSON-RPC
2.0: each message is a JSON document that names a `method` and its `params`, and each
reply carries the matching `id`. The server is in
[`internal/ai/mcp`](../internal/ai/mcp/server.go).

A caller is bound to one tenant, because the token it presents names the tenant
and the user. No tool has a tenant argument, so a call cannot ask for another
tenant's data. The caller sees what the user who minted the token can see, and
no more.

Two transports carry the same server:

| Transport | Where it runs | How it authenticates |
| --- | --- | --- |
| stdio | The client starts `probectl-control mcp-stdio` as a child process and talks over its standard input and output. No port opens. | The `PROBECTL_MCP_TOKEN` environment variable. |
| [HTTP](glossary.md#http) | A [TLS](glossary.md#tls) listener on the [control plane](glossary.md#control-plane). | `Authorization: Bearer` header on every request. |

The catalog has up to 140 tools. 101 are native tools (`Tool.Native` is set). The other 39 are not: the 8
initial tools, 9 tag and NetBox tools, 12 entity tools and 10 NMS import tools, which follow the initial
tools' result and error rules ([Native tools](#native-tools) lists them). A tool
is advertised only when its backend is wired in the deployment (for example the
NetBox tools need `PROBECTL_CMDB_PROVIDER=netbox`), so a given
`tools/list` can return fewer. Every tool needs the permission named in
[the catalog](#the-full-tool-catalog), and `propose_remediation` is the only tool that files a
remediation proposal.

Other pages own these topics, and this page links to them instead of repeating them:

- Consent, redaction and the egress audit: [Remote-AI egress](ai-egress.md#the-three-gates).
- How the query engine checks tenant, role-based access control ([RBAC](glossary.md#rbac-and-abac)) and attribute-based access control (ABAC), and how it caps rows: [The unified semantic query layer](ai-query.md).
- Every `PROBECTL_MCP_*` and `PROBECTL_AI_*` key, with default and range: [Configuration](configuration.md#mcp-server) and [Configuration, AI assistant](configuration.md#ai-assistant).
- Connecting Claude Desktop: [Using the AI, step 5](ai-quickstart.md#step-5-connect-your-own-ai-app-through-mcp).

## How a tool call is checked

Every `tools/call` runs the same steps, in this order, in
[`callTool`](../internal/ai/mcp/server.go). The first step that refuses ends the call.

1. **Tenant.** A principal with no tenant gets error `-32001` and learns nothing else
   ([`server.go:174-194`](../internal/ai/mcp/server.go)).
2. **Tool exists, and a user is named.** Many tools are user-only: a principal with no user ID
   gets `-32001` (`server.go:399-404`).
3. **RBAC.** The caller must hold the tool's permission and every extra
   permission the catalog lists. A missing one gives `-32002` and the name of the missing permission
   (`server.go:405-410`, `676-683`). `tools/list` applies the same RBAC test and then the ABAC deny overrides,
   so a caller never sees a tool it cannot call (`server.go:328-352`).
4. **ABAC.** The server loads the tenant's attribute policies and applies their
   deny overrides to each required permission (`server.go:411-431`, `684-691`). A denial gives
   `-32002`. If the policies cannot be loaded, the call fails closed with `-32004`
   ("authorization policy is temporarily unavailable"); the server never falls back to RBAC alone.
   The loader rules are in [the query-layer page](ai-query.md).
5. **Rate limit.** One token bucket per tenant. An empty bucket gives `-32003` (`server.go:432-440`).
6. **Egress consent.** The tenant must have consented to external AI egress. Without consent the
   call returns an `isError` tool result with the denial text, and the tool never runs
   (`server.go:449-468`). See [Remote-AI egress](ai-egress.md#the-three-gates).
7. **Admission receipt.** The server writes a call-audit row with phase `admission` before the tool runs
   (`server.go:469-471`). If that write fails, the call ends with `-32004`.
8. **Native budget check.** A native tool whose result budgets are invalid ends with the audited denial
   `configuration` and `-32004` ("native result budgets are unavailable"), before any lease is taken
   (`server.go:472-477`).
9. **Fairness admission.** Query tools take a lease from the per-tenant query gate. A fairness refusal gives
   `-32003`; any other admission failure gives `-32004` (`server.go:478-500`).
10. **The tool runs** against tenant-scoped stores and the query engine, which enforce tenant and RBAC again
    (`server.go:502`; [`control/mcp.go`](../internal/control/mcp.go)). A tool marked W first confirms the token, its
    user and their grants inside each transaction it writes in, and holds the token until that transaction ends. So a
    token that is revoked, or whose user loses access, while the tool runs saves nothing more, and a revocation that
    has returned has no write of that token still to come (`mcpWriteFence`).
11. **The result is bounded and redacted in the server process** (`server.go:553-568`), then the credential and
    policies are checked again. A change gives `-32002` "request authorization is no longer valid" (`539-546`). For a
    tool marked W the message adds "the change may already be saved", because it can be.
12. **Framing-size check.** The server measures the whole response envelope, including the caller's ID. An envelope
    over the budget ends with the audited denial `result_encoding` (`server.go:595-611`).
13. **Egress receipt and terminal audit.** The server writes the egress receipt and the terminal call-audit row
    before it returns the response (`577-592`). If either write fails the client gets `-32004` and no result.

The egress gate that steps 6 and 13 use is built once per process and shared by every AI surface. The
masking rules and the audit order on the remote-model path are in
[Remote-AI egress](ai-egress.md#the-three-gates).

### The egress gate is required

`control.NewMCPServer` and `NewMCPServerWithPolicyLoader` panic when the gate is nil
([`control/mcp.go:86-88`](../internal/control/mcp.go)). `mcp.New` takes the gate as an argument
([`server.go:141-148`](../internal/ai/mcp/server.go)); the transports are built only through the control
constructors. The gate is used on every call at `server.go:449` and `577`. With a nil gate every call fails with `-32004`,
because the consent check reports the policy as unavailable and the egress receipt cannot be written
([`egressgate.go:44-50`](../internal/ai/egressgate.go), `128-131`).

### The policy loader needs a database

Without a database pool, `NewMCPServer` installs a loader that returns an error for every tenant
([`control/mcp.go:89-97`](../internal/control/mcp.go)). Every call that reaches step 4 then fails closed with `-32004`.
Without a pool the call-audit hook also refuses (`control/mcp.go:335-339`), so no tool runs.

### Running example

The mechanism above is exercised by unit tests in
[`internal/ai/mcp/mcp_test.go`](../internal/ai/mcp/mcp_test.go). This command runs the ones that cover
tenant-first rejection, RBAC filtering, the policy-load refusal, the proposal-only tool, the rate limit
and the HTTP 401 and 429 paths. The output is from this repository at the commit this page describes:

```sh
go test ./internal/ai/mcp -run 'TestToolsListFilteredByRBAC|TestRateLimit|TestHTTPHandlerRateLimitReturns429|TestProposeRemediationToolIsProposalOnly|TestNoTenantFailsClosed|TestMCPABACPolicyLoadFailureFailsClosed|TestHTTPHandlerRejectsBadToken' -v -count=1
```

```text
=== RUN   TestToolsListFilteredByRBAC
--- PASS: TestToolsListFilteredByRBAC (0.00s)
=== RUN   TestMCPABACPolicyLoadFailureFailsClosed
2026/12/06 02:28:41 WARN mcp authorization policy load failed tenant_id=tenant-a error_class=dependency
2026/12/06 02:28:41 WARN mcp authorization policy load failed tenant_id=tenant-a tool=list_tests error_class=dependency
--- PASS: TestMCPABACPolicyLoadFailureFailsClosed (0.00s)
=== RUN   TestProposeRemediationToolIsProposalOnly
--- PASS: TestProposeRemediationToolIsProposalOnly (0.00s)
=== RUN   TestNoTenantFailsClosed
--- PASS: TestNoTenantFailsClosed (0.00s)
=== RUN   TestRateLimit
--- PASS: TestRateLimit (0.00s)
=== RUN   TestHTTPHandlerRejectsBadToken
2026/12/06 02:28:41 WARN mcp authentication failed error_class=dependency
--- PASS: TestHTTPHandlerRejectsBadToken (0.00s)
=== RUN   TestHTTPHandlerRateLimitReturns429
2026/12/06 02:28:41 WARN mcp tool invocation failed tenant_id=t tool=list_tests error_class=query_concurrency
--- PASS: TestHTTPHandlerRateLimitReturns429 (0.00s)
PASS
ok  	github.com/ctlplne/probectl/internal/ai/mcp	0.264s
```

What to read in it: the `WARN` lines log a bounded `error_class` and the tenant and tool, never the
dependency's error text. The 429 test shows a fairness refusal as an HTTP `429` with a `Retry-After`
header, not as a tool failure.

## Transports and tokens

### Mint a token

A token is a random secret that stands for one user in one tenant. Mint it on a host that has database
access to the control plane:

```sh
probectl-control mcp-token --user USER_UUID --name laptop
```

The command prints the token on standard output once. The table `mcp_tokens` stores only its hash, so a
database read cannot recover it ([`cmd/probectl-control/mcp.go:154-189`](../cmd/probectl-control/mcp.go),
[`migrations/0016_mcp_tokens.sql`](../migrations/0016_mcp_tokens.sql)). The command also writes an
`mcp.token_create` audit entry with the token ID, never the secret (`mcp.go:184`). Because the
command logs to standard output, copy the last line, which is the token.

The flags are `--user` (required), `--tenant`, `--name`, `--expires-days` and `--scope`
(`mcp.go:156-161`). Their defaults are in [Getting started, step 2](getting-started.md#step-2-mint-the-first-api-token).
A scope only narrows: the token never holds more than its user. `--scope read` keeps only permission keys whose
last segment is `read`, `list` or `view` (`apitokensapi.go:45-98`). That drops `ai.query` and `remediation.propose`,
so a `read` token cannot call `explain_degradation`, most flow, report, path and drafting tools that
need `ai.query`, or `propose_remediation`. It can still call tools whose every permission is a read key, such as
`list_tests`, `get_path`, `get_incident` and the entity and tag reads. For a token that must call a specific
tool, pass that tool's permission keys as a comma-separated `--scope` list. The same table is managed over REST at `POST`, `GET` and `DELETE /v1/api-tokens`, which need
the `security.keys` permission (`internal/control/apitokensapi.go:23-24`, `117`, `169`, `187`).

### How a token authenticates

1. The server hashes the presented bearer value and looks up its tenant in a `SECURITY DEFINER`
   function that matches the exact hash against unrevoked, unconsumed credential locators
   ([`credentiallocators.go:29-41`](../internal/store/credentiallocators.go),
   [`0073:186-202`](../migrations/0073_silo_pretenant_credential_locators.sql)).
2. Inside that tenant it selects the row if it is not revoked and has not expired, and stamps
   `last_used_at` ([`store/mcptokens.go:200-276`](../internal/store/mcptokens.go)).
3. A quarantined tenant, a suspended or offboarded tenant, or a deployment that requires
   multi-factor sign-in refuses the token. A token carries no multi-factor proof, so
   `PROBECTL_REQUIRE_MFA` makes every MCP token fail with a forbidden error
   ([`control/mcp.go:647-750`](../internal/control/mcp.go)).
4. The server loads the owning user's current permissions. A user whose status is not `active` is
   refused ([`control/mcp.go:686`](../internal/control/mcp.go)).
5. The token's scopes narrow those permissions. The reserved `mfa` attribute is computed by the
   control plane, so a directory attribute `mfa=true` cannot set it (`control/mcp.go:692`, `internal/control/auth.go:615-622`).

The result is a principal with the tenant, the user and the narrowed permissions. Permissions and attributes
come from the database on each authentication, so a role change takes effect on the next request.

### stdio

The client starts `probectl-control mcp-stdio`. The process reads `PROBECTL_MCP_TOKEN`, opens the
database, and refuses to start if the token is missing or does not authenticate
([`runMCPStdio`](../cmd/probectl-control/mcp.go), `mcp.go:64-77`). Its logs go to standard error so
standard output stays a clean JSON-RPC channel (`cmd/probectl-control/main.go:102-104`).

```sh
PROBECTL_MCP_TOKEN=MCP_TOKEN PROBECTL_DATABASE_URL=DATABASE_URL probectl-control mcp-stdio
```

The [trial](getting-started.md) brings a command of its own that needs no token: `probectl-trial/trial.sh mcp`.

A Claude Desktop entry (Settings, Developer, Edit Config) runs the same command with the token in its environment. Mint
the token with `mcp-token` first and paste its printed value in place of `MCP_TOKEN`
([Using the AI, step 5](ai-quickstart.md#step-5-connect-your-own-ai-app-through-mcp) has the walk-through):

```json
{
  "mcpServers": {
    "probectl": {
      "command": "/usr/local/bin/probectl-control",
      "args": ["mcp-stdio"],
      "env": {
        "PROBECTL_MCP_TOKEN": "MCP_TOKEN",
        "PROBECTL_DATABASE_URL": "DATABASE_URL"
      }
    }
  }
}
```

A request line larger than the native request ceiling, `max(4 MiB, source-byte budget)`, ends the stream with a
scanner error (`stdio.go:55-58`, `server.go:913-918`).

stdio trusts the local process that starts the binary: whoever can set that environment variable is the
principal the token names. After startup the server authenticates the token again before every non-blank
request frame, and the stream stays bound to its first tenant and user
([`stdio.go:25-110`](../internal/ai/mcp/stdio.go)). If the tenant lifecycle source cannot answer, the
frame gets the unavailable error instead of the old grants. The `2025-11-25` and `2026-07-28` revisions
use a bounded worker pool and queue (`stdio_modern.go`; the pool sizes are
`PROBECTL_MCP_STDIO_WORKERS` and `PROBECTL_MCP_STDIO_QUEUED` in [Configuration](configuration.md#mcp-server)).

stdio has no remediation backend: `runMCPStdio` passes `nil`, so `propose_remediation` returns its
generic "tool execution failed" result here: the backend returns "remediation is not enabled" (`control/mcp.go:752-754`), but the server never
forwards that text to the client (`server.go:551`; [`cmd/probectl-control/mcp.go:52-56`, `101-104`](../cmd/probectl-control/mcp.go)).

### HTTP

On one server, `./server.sh mcp on` starts it ([Server install](server-install.md#ai-applications-and-a-model-of-your-own)), and the console
makes the token under **Admin & Settings**, for *An AI application (MCP)*, which is `--scope read,ai.query`.

The HTTP transport runs inside the `serve` process. It starts only when the address and both TLS files are set:
`PROBECTL_MCP_HTTP_ADDR`, `PROBECTL_MCP_TLS_CERT_FILE` and `PROBECTL_MCP_TLS_KEY_FILE`. An address without
the TLS files fails config validation, so the endpoint never comes up as plaintext
([`config.go:2122-2124`](../internal/config/config.go),
[`serve_runtime.go:1088-1103`](../cmd/probectl-control/serve_runtime.go)). Defaults and ranges are in
[Configuration](configuration.md#mcp-server).

Keep the token in an environment variable and let the shell expand it, so it never sits in the command text:

```sh
export PROBECTL_MCP_TOKEN=MCP_TOKEN
curl -sS --cacert ca.crt \
  -H "Authorization: Bearer $PROBECTL_MCP_TOKEN" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
  https://control.example:9444/
```

The handler checks, in order ([`http.go:55-140`](../internal/ai/mcp/http.go)):

| Check | Refusal |
| --- | --- |
| Work budget or origin policy is invalid | `503` |
| Origin header present and not allowed | `403` |
| Method is not `POST` | `405` with `Allow: POST` |
| No bearer token | `401` with `WWW-Authenticate: Bearer` |
| Bad, expired or revoked token | `401` |
| Tenant suspended or offboarded, or [MFA](glossary.md#mfa) required | `403` |
| Authentication dependency or tenant quarantine | `503` |
| Body over the limit (1 MiB for non-native tools) | `413` |

A tool-level rate limit returns `429` with a `Retry-After` header and the JSON-RPC code `-32003`, so one
client rule covers both signals (`http.go:22-36`, `205-212`; `server.go:432-440`). A notification gets `202` and no body.

**Origin policy.** A native client sends no `Origin` header and passes. A browser client must send an
`Origin` listed in `PROBECTL_MCP_ALLOWED_ORIGINS`. The server compares the canonical scheme, host and port
([`origin.go:20-56`](../internal/ai/mcp/origin.go)). The list is `PROBECTL_MCP_ALLOWED_ORIGINS`; its default and
format are in [Configuration](configuration.md#mcp-server). A request with more than one `Origin` header is refused
(`origin.go:46-48`). Request `Host` and forwarded headers never grant trust. Diagnostics report only the number of
configured origins (`config.go:2546`). An invalid entry makes the transport answer `503`
for every request, and the config loader rejects it at start
([`config.go:1520-1526`](../internal/config/config.go)).

### Protocol revisions and methods

The default revision is `2024-11-05` (`server.go:25`, `294-299`). The server also implements `2025-11-25`
(`protocol_legacy.go:14`) and `2026-07-28` (`protocol.go:18`); it advertises all three in
`server/discover`, and a request chooses one (`protocol.go:212`). The modern revision requires
the `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` headers to match the body
(`http_protocol.go:74-109`). The product contract's MCP server entry records the shipped stdio command as proven in both supported
revisions, `2026-07-28` and `2025-11-25`, by `TestInterfaceRoleFRRSameRouterKeepsThreeRolesFlowAndOverride`
([`interface_role_realstack_integration_test.go:700`](../internal/bgp/interface_role_realstack_integration_test.go)),
and the shipped HTTPS listener against two tenants by `TestNativeFlowExplorerRealStack`
([`product-contract.json`](contract/product-contract.json)). The wire tests in the package use `httptest` requests and
in-process pipes ([`protocol_test.go`](../internal/ai/mcp/protocol_test.go),
[`stdio_modern_test.go`](../internal/ai/mcp/stdio_modern_test.go)).

Cancellation. Over `2026-07-28` HTTP the tool runs under the HTTP request's own context, so a client that
disconnects cancels it and no response is written (`http.go:162`, `189-191`). Over `2025-11-25` HTTP a disconnect is
not a cancellation; only the protocol's cancel notice cancels (`http_legacy.go:64-65`). A cancel notice targets the authenticated tenant, user and credential and the exact active request ID (`http_legacy.go:21-26`, `http_legacy_work.go:39-41,84-90`). On versioned stdio, queued work reloads the credential before it executes (`stdio_modern.go:329-336`). On versioned stdio, a
`notifications/cancelled` cancels the active request with that ID, except a legacy `initialize`
(`stdio_modern.go:163-171`), and when the stream ends or the credential stops validating, all active work is
cancelled (`stdio_modern.go:71-73`, `148-151`). A request ID or progress token that is already active is refused
with "request id or progress token is already active" (`stdio_modern.go:278`). On `2025-11-25` stdio only `ping`
and `initialize` run before `initialize` and `notifications/initialized` have completed; a second `initialize` is
refused (`stdio_modern.go:183-199`).

A tool result carries a text rendering and `structuredContent`, both redacted. A tool failure comes back as
an `isError` result so the model can recover. A protocol or authentication failure is a JSON-RPC error.

| Code | Meaning | Where |
| --- | --- | --- |
| `-32700` | the body is not valid JSON | `protocol.go:51`, `stdio.go:78` |
| `-32600` | invalid request: bad envelope, bad or oversize request ID, request over the admission size, a missing or wrong legacy header, `Accept` or `Content-Type` on HTTP, an already-active request ID, or `initialize` out of order on `2025-11-25` stdio | `protocol.go:48-100`, `http_protocol.go:116-132`, `server.go:212`, `stdio_modern.go:183`, `278` |
| `-32601` | unknown method; also an unknown tool, on `2024-11-05` only | `server.go:266`, `278`, `343` |
| `-32602` | invalid `params`, an invalid or unknown native argument, missing request metadata on `2026-07-28`; also an unknown tool, on `2025-11-25` and `2026-07-28` | `server.go:216-224`, `362-371`, `protocol.go:103-124` |
| `-32603` | the tool result could not be encoded, or exceeds the response size limit | `server.go:561`, `jsonrpc.go:88-93` |
| `-32020` | the `2026-07-28` metadata headers do not match the body | `http_protocol.go:76` |
| `-32022` | unsupported protocol version | `protocol.go:118` |
| `-32001` | no tenant, or user identity required | `jsonrpc.go:47` |
| `-32002` | missing permission or denied by an attribute policy; also a result refused at publication with "request authorization is no longer valid", audited as `authorization_changed` | `jsonrpc.go:48`, `server.go:570-574` |
| `-32003` | rate limit or fairness refusal | `jsonrpc.go:49` |
| `-32004` | a dependency is unavailable. The cases are: the request was canceled; request progress is unavailable; native result budgets are unavailable; "query admission unavailable"; the authorization policy cannot load (a `tools/list` and a `tools/call` case); the call audit or egress audit cannot be written | `jsonrpc.go:50`, `server.go:244-248`, `269`, `364`, `387`, `400`, `446`, `457`, `471`, `493` |
| `-33001` to `-33004` | the four auth and limit conditions above (`-32001` to `-32004`) under `2026-07-28` | `protocol.go:25-28`, `226` |

## The per-tenant rate limit

Each tenant has one token bucket. The capacity equals `PROBECTL_MCP_RATE_PER_MIN` and refills evenly across
the minute. A zero or negative rate disables the limiter
([`ratelimit.go:13-61`](../internal/ai/mcp/ratelimit.go); the default and range are in
[Configuration](configuration.md#mcp-server)). The limiter runs after RBAC and ABAC, so an unauthorized caller
cannot spend a tenant's budget. A refused call is audited with denial `rate`
(`server.go:432-438`). The bucket lives in the server process, so each control-plane replica counts
separately.

A tool's admission call that fails for any other reason than a fairness limit gets `-32004` with "query admission unavailable" (`server.go:478-491`).

The query tools also take a lease from the shared per-tenant fairness gate, so one tenant cannot hold all
the query capacity ([`server.go:478-500`](../internal/ai/mcp/server.go)). The test
`TestRateLimit` pins the limiter, and `TestHTTPHandlerRateLimitReturns429` pins the HTTP mapping.

## The call audit

Every tool call writes rows in the tenant's tamper-evident audit stream with the action
`mcp.tool_call`, the tool as the target, and the details `phase`, `allowed` and `denial`
([`control/mcp.go:332-359`](../internal/control/mcp.go)). The actor is the user ID, or `mcp-client` when
there is none.

| Phase | When | Meaning |
| --- | --- | --- |
| `admission` | Before the tool runs, after consent | The call was authorized. |
| `terminal` | Before the response leaves | The final outcome, allowed or denied. |

Denial values: `identity`, `permission`, `policy`, `rate`, `consent`, `egress_audit`, `configuration`,
`fairness_concurrency`, `fairness_budget`, `execution`, `canceled`, `result_encoding`,
`authorization_changed` and `progress_unavailable` (`server.go:399-625`, `635-641`).

The audit is required, not best effort. The hook returns an error when the database pool is missing or the
append fails, and the server then returns `-32004` ("durable audit is temporarily unavailable") with no
tool result (`server.go:376-393`, `control/mcp.go:335-339`). The same hook also logs one `mcp tool call` line.
On a refused consent the egress denial is also recorded in the egress stream; that stream and its actions are
described in [Remote-AI egress](ai-egress.md#the-three-gates). The audit chain itself is described in the audit
page, [`audit.md`](audit.md).

## External-AI egress: consent, redaction, audit

An MCP caller is an external AI client, so a tool result is tenant data leaving the platform. Every
`tools/call` passes the shared egress gate: consent is checked before the tool runs (step 6 above), the result
is redacted in the server process, and the egress receipt is written before the response is returned
(`server.go:612-623`). The gate, its per-tenant consent, its redaction policy and its audit are specified in
[Remote-AI egress](ai-egress.md#the-three-gates), and turned on as described in
[Remote-AI egress, turning it on](ai-egress.md#turning-it-on). Remote model resilience is in
[Remote-AI egress](ai-egress.md#remote-provider-resilience).

A call that the consent check refuses comes back as a JSON-RPC result, not a JSON-RPC error: the
result has `isError: true` and one text item that carries the gate's denial message, which says where a
tenant admin can allow it (`server.go:454-468`, `server.go:867-883`, `ErrEgressDenied` in `ai/egress.go`).
Nothing is sent to the model.

Four facts belong to the MCP surface:

- The egress gate is **consent-gated** per tenant by `tenant_governance.ai_remote_egress`; discovery
  (`initialize`, `tools/list`) is not egress and still works without consent
  (`server.go:449-468`, `471-475`).
- Redaction applies to the text and to `structuredContent`. Native tools keep validated server-created
  identifiers, counter words and receipt IDs exact; arbitrary source text still goes through the tenant's
  full redaction policy (`server.go:653-674`; the per-tool exceptions are named in the catalog notes).
  A measured or model number (a latency, loss ratio, gauge, baseline or score) is written in exponent
  form, the same JSON number. A plain decimal such as `0.4111111111111111` holds a digit run that the
  always-on payment-card rule masks in place, outside any string, which used to fail the whole result
  ([`native_statistic.go`](../internal/ai/mcp/native_statistic.go)).
- A failed audit write fails closed: the client gets `-32004` and no result. This holds for the call audit
  and the egress receipt (`server.go:612-627`).
- MCP dependency failures log a bounded `error_class` with the tenant, tool and phase. Raw backend, policy,
  authentication and audit error text stays out of logs and client errors, because it can hold credentials
  or SQL ([`error_class.go`](../internal/ai/mcp/error_class.go), `server.go:531-551`).

## Tools (initial catalog)

A tool has a name, a description the model reads, a schema (JSON Schema) for its input, and the permission a caller
needs. The first eight tools read data and, for one of them, file a proposal. Their definitions are in
[`tools.go:108-220`](../internal/ai/mcp/tools.go). A malformed argument returns an `isError` result that says the
arguments must match the schema, without repeating them. So does an argument the tool does not have, such as a
misspelled filter (`tools.go:245-253`).

| Tool | Permission | Inputs | Returns and limits |
| --- | --- | --- | --- |
| `list_tests` | `test.read` | none | Up to 200 tenant tests with `limit` and `truncated`. It reads one extra row so `truncated` is exact (`control/mcp.go:395-431`, `store/tests.go:119`). |
| `get_path` | `test.read` | `target` (required; a host, an address, a URL, or the name or ID of a test), `from` (an agent's name, or `control plane`) | The newest path that `from` traced, or that anybody did: hops, per-hop loss and latency, and from which other places there is one. |
| `get_bgp_events` | `events.read` | `prefix`, `limit` 1 to 500 | Recent routing events for a prefix. A `limit` outside 1 to 500 is not clamped: it resets to 100 (`control/mcp.go:531-534`). |
| `query_flows` | `events.read` | `src`, `dst`, `limit` 1 to 500 | Flow and service-map records from the events store. |
| `get_incident` | `incident.read` | `id` (required) | One [incident](glossary.md#incident) with its cross-plane timeline. |
| `correlate_incident` | `incident.read` | `id` (required) | Which planes contributed, plus the signal timeline. |
| `explain_degradation` | `ai.query` | `question` (required), `subject` (strings such as `target`, `prefix`, `node`) | A cited root cause ([RCA](glossary.md#rca)). Every claim is scoped by the same RBAC and ABAC as the query layer ([analysis page](ai-rca.md)). |
| `propose_remediation` | `remediation.propose` | `kind` (required; `reroute_suggestion`, `traffic_shift_suggestion`, `open_ticket`, `trustctl_renewal`), `title` (required), `rationale`, `target`, `incident_id` | A proposal in state `proposed` (`control/mcp.go:752-775`). |

If the events store is not configured, `get_bgp_events` and `query_flows` return an empty list with a `note`
instead of an error (`control/mcp.go:559`). The 8 initial tools, the tag, entity and NMS import tools (everything with `Native` unset) cap a result at 1 MiB after redaction, counting the
text and `structuredContent` together; a larger result is refused rather than cut
(`server.go:32-36`, `653-674`).

### propose_remediation

`propose_remediation` files a suggestion that a human must approve in the authenticated UI. It creates a
`proposed` record and nothing else: the MCP surface has no approve, reject or execute tool, and probectl
never executes a remediation autonomously. See [Remediation](remediation.md) for the review workflow. The test
`TestProposeRemediationToolIsProposalOnly` pins that guarantee for the initial catalog: it checks that a caller
without `remediation.propose` never reaches the backend, and that no initial tool name contains `approve`,
`execute`, `apply`, `remediate_now` or `enact` ([`mcp_test.go:426-578`](../internal/ai/mcp/mcp_test.go)).

The tool is live only on the HTTP transport of a licensed server. `serve` hands the MCP server the
remediation service only when the remediation feature is licensed
([`ee_attach.go:252-266`](../cmd/probectl-control/ee_attach.go),
[`serve_runtime.go:1098-1100`](../cmd/probectl-control/serve_runtime.go)). Unlicensed, or on stdio, the backend has no
remediation service and refuses the call. The service wraps the proposal in the license write gate, so
a deployment whose license write capability is off refuses it with a read-only error before the proposal is created
([`internal/remediation/writegate.go:31-35`](../internal/remediation/writegate.go)). In every one of these cases the
client sees only the generic "tool execution failed" result, never the backend's text (`server.go:551`,
pinned by [`mcp_test.go:702`](../internal/ai/mcp/mcp_test.go)).

It is the only tool that files a remediation proposal. It is not the only tool that writes: the native
catalog below includes tools that save configuration, and each is marked in the catalog tables. None of them
changes a network device or runs a remediation.

## Native tools

Native tools (101 of the 140; `Tool.Native` is set) carry full definitions rather than the initial catalog's small summaries. The 39 non-native tools (8 initial, 9 tag, 12 entity, 10 NMS import) keep the initial tools' rules: a 1 MiB result cap, the generic failure text and a 1 MiB HTTP body. The native tools share these rules
([`native_args.go:23-51`](../internal/ai/mcp/native_args.go), `server.go:209-227`, `910-918`):

- **Arguments** are strict. Unknown fields, duplicate fields, case aliases and trailing JSON are refused. No
  input carries a tenant, SQL, source permissions or a resource budget.
- **Permissions.** A tool needs its permission and every extra permission. Most native tools also need a user
  identity. A write tool needs the write permission on top of its read grants.
- **Budgets.** The server enforces a source-byte, a wire-byte and a node ceiling on each native result, and a
  page budget on CSV pages. They are `PROBECTL_FLOW_MCP_SOURCE_BYTES`, `PROBECTL_FLOW_MCP_WIRE_BYTES`,
  `PROBECTL_FLOW_MCP_RESULT_NODES` and `PROBECTL_FLOW_MCP_CSV_PAGE_BYTES`; defaults and ranges are in
  [Configuration](configuration.md#flow-collector-probectl-flow-agent). A result over a budget is refused whole, never cut. Clients
  cannot change a budget, and stdio and HTTP use the same values
  ([`native_render.go:22-34`](../internal/ai/mcp/native_render.go)).
- **Request size.** A native request may be as large as the larger of 4 MiB and the source-byte budget. A natural-language flow plan grammar is limited to 2 MiB (`flow/query_plan.go:32`).
  A non-native request over 1 MiB gets `413` over HTTP (`http.go:124-127`).
- **Publication check.** Before output leaves, the server checks the live credential and the policy snapshot
  again. A changed or unavailable authority refuses the whole result with an audited reason
  (`server.go:570-581`).
- **Errors** carry a fixed public code and guidance, not dependency text or source values
  (`native_errors.go`).
- **Confirmation.** The tag, alert-clear, interface-role-reset, prospect and `tag_netbox_apply` tools take
  `confirmed: true`. `flow_filter_delete` and `flow_view_delete` take `id` and the exact `version`
  (`control/mcp_native_flow_schema.go:72-74`). `capacity_agreement_delete` takes the exact head `version`
  (`capacity_agreements.go:147-150`). `report_dashboard_import` previews unless `confirm` is true
  (`reports.go:188`).

### The full tool catalog

A tool is advertised when its backend is wired. The permission column lists the permission, then the extra
permissions the caller also needs. **W** marks a tool that writes probectl configuration or records. The
authoritative input schema is the one `tools/list` returns; the schemas for most native tools come from the
OpenAPI components in [`internal/control/openapi.json`](../internal/control/openapi.json).

#### Native flow preview

The native flow tools expose Flow Explorer and saved queries. They need `flow.read` and `ai.query` (`native_tools.go:107-152`). See [Explorer](explorer.md) for the
query model.

| Tool | Extra permission | W | What it does |
| --- | --- | --- | --- |
| `flow_explorer_plan` | none | | Proposes a native query from a question. It reads no telemetry and stores no history. |
| `flow_explorer_schema` | none | | The registry: dimensions, metrics, operators, source and cost limits. |
| `flow_explorer_query` | source grants for joined fields | | Runs a structured plan; returns exact decimal values. |
| `flow_explorer_compare` | source grants | | Compares a plan with an explicit previous period. |
| `flow_explorer_page`, `flow_explorer_comparison_page` | original grants, same creator | | The next frozen page; the only input is the opaque `cursor`. |
| `flow_explorer_csv` | original grants, same creator | | CSV records of a frozen result: `snapshot_id`, `record_offset` (default 0), `page_size` (1 to 5000, default 5000). Follow `next_record` until it is absent. |
| `flow_filter_list`, `flow_filter_get` | referenced field grants | | Reusable filters; `flow_filter_list` takes `after` and `limit` (1 to 1000, default 100). |
| `flow_filter_save`, `flow_filter_delete` | `flow.filters.write` | W | Create or update a filter with its exact observed revision; delete by revision. |
| `flow_view_list`, `flow_view_get`, `flow_view_run` | private owner, or explicit tenant sharing | | Saved queries. `flow_view_run` executes without overrides. |
| `flow_view_field_compare` | view and source grants | | Before and after field rankings in a saved view. |
| `flow_view_ddos_assess` | view and source grants | | Traffic evidence for an explicit prefix in a saved view. |
| `flow_view_save`, `flow_view_delete` | `flow.views.write`, ownership | W | Create, update or delete a saved query. Updates need the exact revision. Sharing never grants writes. |
| `flow_view_favorite` | none | W | A personal favorite; it affects only the caller. |

Dimensions carry `routing_paths` and CSV records carry `routing_cells` where a routing capture field is selected (`native_flow.go:82`, `193`). A result carries `render_cost`, the budget it was rendered against (`native_flow.go:368`). Revision tokens are decimal strings (`mcp_native_flow_schema.go:38`). Results project dimensions and
measurements into ordered entries; a measurement with no source value has `defined: false`, and an observed zero is
the string `"0"`. A CSV page ends between records, and its `source_sha256` and `source_bytes` describe the
original CSV before redaction, not the redacted response. Natural-language planning is stateless, so no
conversation history exists to read.

#### Capacity, peering and routing transfer

| Tool | Permission | W | What it does |
| --- | --- | --- | --- |
| `capacity_forecast` | `flow.read` | | Forecasts an interface or tagged circuit from original counters, with explicit training, horizon, threshold and physical bounds. |
| `capacity_agreements_list`, `capacity_agreement_get`, `capacity_agreement_revisions` | `flow.agreements.read` | | Page or read agreement terms, a revision, or immutable revisions. |
| `capacity_agreement_bill_check` | `flow.agreements.read` | | Compares complete-month 95th-percentile (p95) traffic, commit, overage and the invoice difference against recorded terms. |
| `capacity_agreement_sla`, `capacity_sla_claim` | `flow.agreements.read` | | Service-level agreement (SLA) credit from original probe receipts; grouped draft claim. Human review only, no submission. |
| `capacity_agreement_create`, `capacity_agreement_update`, `capacity_agreement_delete` | `flow.agreements.write` plus `flow.agreements.read` | W | Record, append to or delete an agreement at the observed head revision. |
| `flow_peering_estimate` | `flow.read`; `ai.query`, `entities.read`, `metrics.read`, `events.read` | | A hypothetical peering estimate over an owned exchange-point interface. |
| `flow_routing_transfer_estimate` | `flow.agreements.read`; `topology.read`, `flow.read`, `entities.read`, `metrics.read`, `events.read` | | Charges and headroom for moving one prefix between owned upstream handoffs. A read-only policy preview. |

Definitions: `capacity_agreements.go:39-48`, `peering.go:54`, `routing_transfer.go:22-26`. See
[Flow capacity agreements](flow-capacity-agreements.md) and
[Flow routing and peering](flow-routing-and-peering.md).

#### Alerts

Alert tools need a user. Except `alert_query_create` and `alert_path_health_create`, which create a rule source, they act on a rule the user owns. Reads need `alert.read`; writes need `alert.write`.

| Tool | Permission and extras | W | What it does |
| --- | --- | --- | --- |
| `alert_evaluations` | `alert.read` | | Bounded [alert](glossary.md#alert) transitions: `rule_id`, optional `fingerprint` (up to 2048 bytes) and `limit` (1 to 100) (`alert_evaluations.go:41`). |
| `alert_query_create` | `alert.write`; `ai.query`, `flow.read` | W | A saved-query alert. |
| `alert_query_source_get`, `alert_query_group_get`, `alert_field_receipt_get`, `alert_ddos_receipt_get` | `alert.read`; `ai.query`, `flow.read` | | Read a saved-query source, a group, a field receipt or a traffic-pressure receipt. |
| `alert_query_source_set`, `alert_query_source_clear` | `alert.write` (`set` also `ai.query`, `flow.read`) | W | Bind a saved Explorer revision; clear and disable evaluation (`confirmed: true`). |
| `alert_seasonal_source_get` | `alert.read`; `ai.query` | | The seasonal baseline and holiday calendar, in the `seasonal_source` field (`alert_seasonal_source.go:76`). |
| `alert_seasonal_source_set`, `alert_seasonal_source_clear`, `alert_seasonal_flow_create` | `alert.write`; `ai.query` (`flow_create` also `flow.read`) | W | Set cadence, timezone, holidays and minimum change; clear needs `confirmed: true`. |
| `alert_tag_filter_get`, `alert_tag_filter_set`, `alert_tag_filter_clear` | `alert.read` or `alert.write`; `tags.read`, `test.read`, `metrics.read` (not for `clear`) | W (`set`, `clear`) | Test-tag criteria for a rule. |
| `alert_path_health_create`, `alert_path_health_get`, `alert_path_health_set`, `alert_path_health_clear` | `alert.read` or `alert.write`; `ai.query`, `test.read`, `entities.read`, `metrics.read` (not for `clear`) | W (`create`, `set`, `clear`) | An error-climb alert on an owned test and canonical interface. |
| `alert_dependency_get`, `alert_dependency_set`, `alert_dependency_clear`, `alert_dependency_workflow` | `alert.read` (`get`, `workflow`) or `alert.write` (`set`, `clear`); `topology.read`, `entities.read` for `get`, `set` and `workflow` (`set` adds `test.read`, `metrics.read`; `workflow` adds `test.read`, `metrics.read`, `incident.read`). `alert_dependency_clear` needs only `alert.write` (`alert_dependency.go:50-80`) | W (`set`, `clear`) | Notification dependency configuration; `workflow` takes a `fingerprint` and explains an active series. |

Definitions: `alert_*.go` (`alert_query_source.go:56-110`, `alert_seasonal_source.go:35-38`,
`alert_tag_filter.go:55-75`, `alert_path_health.go:88-129`, `alert_dependency.go:50-80`). `alert_dependency_workflow`
appears only when the backend implements it (`alert_dependency.go:79`). See [Alerting](alerting.md) for the
rule semantics. Setting a tag filter or dependency delegates the named source reads under the calling user. Background
evaluation never inherits a session's MFA assertion.

#### Tags and test tag context

| Tool | Permission | W | What it does |
| --- | --- | --- | --- |
| `tag_definition_list`, `tag_rule_list`, `tag_assignment_list` | `tags.read` | | Page tag keys, rules and assignments. Rules and assignments need an owned [routing context](glossary.md#routing-context). Imported source references are omitted. |
| `tag_definition_write`, `tag_rule_write`, `tag_assignment_write` | `tags.write` | W | `action` is `create`, `update` or `delete`. A delete needs `id` and `confirmed: true`. |
| `tag_subject_resolve` | `tags.read` | | Effective tags for one subject: `context_id`, `target_kind`, and `target_id` or the registered exporter pair. |
| `tag_netbox_preview` | `tags.read`; `cmdb.read` | | A fresh NetBox role or site value for an owned subject; it also requires the caller's current read grant on that subject, and writes nothing (`tag_netbox.go:54-56`). |
| `tag_netbox_apply` | `tags.write`; `tags.read`, `cmdb.read` | W | Applies an unchanged, confirmed preview (`confirmed: true`, `preview`). |
| `test_tag_context` | `tags.read`; `test.read` | | `test_ids` (up to 128 characters each): current tags for exact owned tests. Unknown or denied IDs are omitted. |

Definitions: `tag_tools.go:101-115`, `tag_mutations.go:123-143`, `tag_resolution.go:34`, `tag_netbox.go:54`,
`tag_netbox_apply.go:41`, `tag_test_context.go:27`. The write budget is 384 KiB of JSON per call, with a
24,000-character limit on a tag value ([`internal/tags/value.go:17-21`](../internal/tags/value.go)). The
NetBox tools exist only when `PROBECTL_CMDB_PROVIDER` is `netbox` (`control/mcp.go:286-296`). The semantics
are in [Tenant tags](tenant-tags.md#fresh-netbox-tag-preview) and
[tenant tags and routing contexts](tenant-tags.md#tenant-tags-and-routing-contexts).

To add tag context to an RCA, run `explain_degradation`, resolve its citations to metrics evidence, and
pass the exact `fields.test_id` values to `test_tag_context`. A reference in an old answer is not a grant: the
second call checks current ownership and permissions.

#### Entities, routing contexts and interface roles

Entity tools need a user. Reads need `entities.read`; writes need `agent.write`
(`entity_tools.go:250-271`). See [Entity registry](entity-registry.md).

| Tool | Permission | W | What it does |
| --- | --- | --- | --- |
| `entity_context_list`, `entity_list`, `entity_get`, `entity_evidence_list`, `entity_link_list`, `entity_resolve`, `entity_path_resolve` | `entities.read` | | Page contexts and entities; read evidence, typed links and aliases; resolve responders of a path. Each source also needs its plane's read permission. |
| `entity_context_create`, `entity_create`, `entity_source_assign`, `entity_path_context_assign` | `agent.write` | W | Create a site and [VRF](glossary.md#vrf) context, an operator-managed entity, a source assignment or a test-to-context binding. All are audited. |
| `entity_network_prefix_set` | `agent.write` | W | Sets or clears (an explicit empty string) the network range of an owned prefix. Present only when the backend supports it (`entity_tools.go:224`). |
| `bgp_routing_bindings` | `entities.read` | | Reads the router-local source bindings of a collector. |
| `bgp_routing_bindings_replace` | `agent.write` | W | Atomically replaces them. Needs the exact `expected_epoch` and a complete `bindings` array; an empty array withdraws all selectors. |
| `interface_role_explain` | `entities.read`; `metrics.read`, `events.read` | | Explains an owned interface role and every contributing source. |
| `interface_role_policy`, `interface_role_override` | `entities.read` | | Read owned configuration. |
| `interface_role_policy_set`, `interface_role_override_set`, `interface_role_override_reset` | `agent.write` | W | Replace a complete ordered policy or an override; a reset needs `confirmed: true`. |

`bgp_routing_bindings` and `bgp_routing_bindings_replace` are registered by `bgp_routing_bindings.go:51-76` and wired at
`control/mcp.go:240`; both take `context_id`, `collector_agent_id` and `source_ref`. The binding does not assert a live router or forwarding state.
See [BGP routing bindings](bgp-routing-bindings.md).

##### Interface role configuration

`interface_role_explain` takes `context_id` and `interface_id`. Missing or ambiguous automatic evidence leaves
the role `other`, an owned override wins, and the tool makes no [BGP](glossary.md#bgp) session-health claim
(`interface_roles.go:119-122`). A flow result that uses a role dimension carries `role_tenant_id` and `role_digest`, which name the tenant and the policy digest the roles were computed under (`native_flow.go:137-138`). The five configuration tools take `context_id`; overrides also take
`interface_id`. Sets use the REST mutation fields, including `expected_id` and the decimal-string
`expected_revision`. Complete ordered policies are never cut into a preview. The tools grant no access to source
freshness or telemetry. The role model is in [Interface roles](features/interface-roles.md).

#### BGP and routing evidence

These read tools need `events.read` and `ai.query` (`bgp_visibility.go:32`, `bgp_as_path_history.go:35`).

| Tool | Extra permission | What it does |
| --- | --- | --- |
| `bgp_visibility_history` | none | Measured public-collector coverage and original origin counts for an existing monitor. |
| `bgp_as_path_history` | none | A monitored prefix's retained AS paths and changes, by public collector or [BMP](glossary.md#bmp) view. |
| `bgp_rpki_posture` | `entities.read` | Current and retained [RPKI](glossary.md#rpki) validation for an owned prefix, with [ROA](glossary.md#roa) suggestions for operator review. |
| `bgp_session_history` | `entities.read` | Retained [BMP](glossary.md#bmp) session evidence for one authorized router source. |

All four read stored history. They do not query a collector or a router.

#### Paths, tests and topology

| Tool | Permission | What it does |
| --- | --- | --- |
| `path_history` | `test.read`; `ai.query` | Rounds for an owned `test_id`; `from`, `to`, `limit` (1 to 100) and up to two `round_id` values. Inferred [MPLS](glossary.md#mpls) entries carry the quoted time-to-live ([TTL](glossary.md#ttl)) values. |
| `path_interface_health` | `test.read`; `ai.query`, `entities.read`, `metrics.read` | Original directional interface counters for the latest path's resolved ports. |
| `path_interface_health_explain` | same | The same, plus a required `question` (1 to 2000 characters), explained with citations. Present only when the backend supports it (`path_health.go:97`). |
| `instant_test_status` | `test.read`; `agent.read`, `metrics.read` | `run_id`: the agent outcomes and metrics of one on-demand test run. |
| `topology_kubernetes` | `topology.read`; `entities.read` | [Kubernetes](glossary.md#kubernetes) objects, ownership and Service backends in one owned routing context; optional `at` time. |
| `topology_cloud` | `topology.read`; `ai.query` | The stored AWS, Azure and Google Cloud inventory graph; optional `at` time. |
| `topology_whatif_traffic` | `topology.read`; `ai.query`, `flow.read`, `entities.read`, `metrics.read`, `events.read` | A failed node or link and the resulting directional load, from retained flow, routing and counter observations. |
| `device_metrics` | `metrics.read`; `ai.query` | Latest device, interface and component samples; `device`, `metric`, `limit`. |
| `device_syslog_patterns` | `metrics.read`; `ai.query` | Stored syslog pattern counts in an explicit window. |
| `device_physical_inventory` | `metrics.read`; `ai.query`, `entities.read` | Physical components and advisory flags of an owned device source. |
| `device_config_policy`, `device_config_policy_evaluation` | `metrics.read`; `ai.query`, `entities.read` | Read the active rule revision, or an archive's retained evaluation. |
| `device_config_policy_publish` | `metrics.write`; `ai.query`, `entities.read` (W) | Publish a configuration rule revision for later archives. |

Definitions: `path_health.go:52-119`, `instant_tests.go:16-37`, `kubernetes_topology.go:26-32`,
`cloud_topology.go:26-32`, `topology_failure.go:25-31`, `device_metrics.go:31-67`,
`device_config_policy.go:41-77`. Pages: [Path discovery](path-discovery.md), [Topology](topology.md#traffic-aware-failure-preview),
[Cloud inventory](cloud-inventory.md), [Device telemetry](device-telemetry.md).

##### Original polled path-interface health (preview)

`path_interface_health` takes an owned `test_id` and optional `health_from`, `health_to`, `health_poll_gap`
and `health_max_bps`, with the types of the REST path-entities operation. It also needs the current grants
of every evidence source it returns. No tenant, device, ifIndex or capture identity is accepted
from arguments.

```json
{"name":"path_interface_health","arguments":{"test_id":"TEST_UUID","health_poll_gap":"5m","health_max_bps":"10000000000"}}
```

The response keeps the original counter words, poll clocks, receipt keys and digests, and the rational rates.
A rate is a modular minimum under counter continuity unless an explicit physical bound excludes more wraps. An
unknown, zero, changed or stale input is reported as unavailable, never as a healthy percentage; a stale or
foreign test never falls back to other telemetry. Fixed metric identifiers, validated counter words and
receipt IDs stay exact through redaction; arbitrary source text is redacted. The query lease is held until the
whole response is framed, and a refusal returns no partial payload. `path_interface_health_explain` uses the
consent-gated analyzer over one complete cited path document and stores no answer.

The four `alert_path_health_*` tools (see Alerts) reuse the same reader. They take an owned `test_id` and a
canonical `interface_id`; the optional source fields are `metric`, `lookback_seconds` and `poll_gap_seconds`.
`device_metrics` keeps optical component levels and a physical channel zero distinct, treats a missing level as
missing and not as zero, and returns no partial prefix when the configured resource budget is too small.

#### Changes and incidents

| Tool | Permission | What it does |
| --- | --- | --- |
| `changes_list` | `change.read`; `ai.query` | Pages the authorized change timeline: `cursor`, `limit`, `from`, `to`, as for `GET /v1/changes`. Follow `next_cursor` until empty. |
| `change_effects` | `change.read`; `flow.read`, `entities.read`, `metrics.read`, `events.read`, `test.read`, `ai.query` | Before and after measurements for an exact `change_id` between explicit `from` and `to`; optional `dataseries` (`auto`, `raw`, `rollup`). Observed differences are not causation. |
| `incident_verdict` | `incident.read`; `entities.read`, `metrics.read`, `events.read`, `test.read` | Cited fault-domain hypotheses for an incident window. |
| `incident_impact` | `incident.read`; `flow.read`, `entities.read`, `metrics.read`, `events.read` | Traffic in the window against the same window a week earlier, with citations. |
| `incident_carrier_pack` | `incident.read`; `ai.query`, `entities.read`, `metrics.read`, `events.read`, `test.read`, `change.read` | A signed carrier ticket pack for `incident_id` and a past `from` and `to`, returned as base64. Creates no public link and sends nothing. |
| `incident_draft` | `incident.read`; `ai.query` | A cited draft of kind carrier ticket, postmortem or executive summary, with its signed `evidence_package`. Only the builtin or a co-located model writes it. |

Definitions: `change_timeline.go:32`, `change_effects.go:34`, `incident_verdict.go:34`, `incident_impact.go:37`,
`incident_carrier.go:97`, `incident_draft.go:136`. Decode the base64 package before running the offline incident
verifier. See [Incident evidence](incident-evidence.md#carrier-ticket-pack-preview) and
[signed incident drafts](incident-evidence.md#signed-incident-drafts-preview). Addresses in `path_history`
and `changes_list` follow the tenant's redaction policy.

#### Reports

Report tools need a user, `metrics.read` and `ai.query`. Saving, importing, generating and writing schedules
also need `metrics.write` (`reports.go:178-198`). See [Dashboards and reporting](dashboard-reporting.md).

##### Native report operations

| Tools | W | Behavior |
| --- | --- | --- |
| `report_dashboards`, `report_dashboard` | | Current owned or shared dashboard configuration. |
| `report_dashboard_save`, `report_dashboard_export`, `report_dashboard_import` | W (`save`, `import`) | Audited save, a portable export with redacted source slots, and an import that previews unless `confirm` is true. |
| `report_schedules`, `report_schedule_create`, `report_schedule_update` | W (`create`, `update`) | Owned schedules with local inbox destinations; explicit pause and resume. |
| `report_generate` | W | A complete report under current authority and cost policy. |
| `report_artifacts`, `report_artifact_link` | | Metadata and an authenticated download path; never the bytes. |

Resolve `download_url` against the control-plane REST base URL. It carries no token. The download rechecks
tenant and source permissions. Metadata hashes are the stored digests; the metadata call does not verify the
binary. PDF and CSV bodies travel over that authenticated HTTP route, not in tool results.

#### Incumbent NMS import

NMS means network management system. The import tools use the caller's tenant and a selected routing context,
and have no `tenant_id` input.
FORCE-RLS confine source rows, applied device provenance and agent assignments before any result or write.

| Tool | Permission | W | What it does |
| --- | --- | --- | --- |
| `nms_import_rows`, `nms_import_dry_run` | `nms.import.read` | | Page a redacted plan and its unmapped reasons; page a frozen destination comparison. |
| `nms_import_poll_proposals`, `nms_import_poll_target` | `nms.import.read` | | Inert Zabbix polling proposals; check one against a current device-agent target. |
| `nms_import_alert_target` | `nms.import.read` | | Verifies one disabled LibreNMS port-down candidate against the operator-owned agent target. |
| `nms_import_alert_apply` | `nms.import.write` | W | Creates a disabled, channel-free native alert from an exact reviewed target, plan and snapshot. |
| `nms_import_export_start`, `nms_import_export_page`, `nms_import_export_seal` | `nms.import.write` | W | Capture operator-supplied Orion, PRTG or Zabbix JSON as an inert preview. |
| `nms_import_inventory_sync` | `nms.import.write` | W | Takes `context_id` and `instance_ref`; returns a sealed review plan. Present on the HTTP server when the [provider plane](glossary.md#provider-plane) is licensed and `PROBECTL_RMM_INVENTORY_CONFIG` is set (`ee_attach.go:270-285`, `control/mcp.go:299-301`). |

Definitions: `nms_import_tools.go:261-311`. Reads of a target also need `entities.read` in the context;
`nms_import_alert_apply` also needs `entities.read` and `alert.write` there. Applying never enables an alert,
never imports source SQL or delivery operations, and requires a fresh receipt check from the configured
source. A seal verifies the pages submitted, not the completeness of an unseen live source. The page tool returns
only a redacted receipt hash. See [NMS import](nms-import.md).

#### Prospect engagement

##### Native prospect engagement

The account needs `lifecycle.erase` in the active tenant (`prospect_engagement.go:34-60`). The tools work over
native HTTPS and authenticated stdio.

- `prospect_engagement_get` (read) reads the active tenant's engagement and revision.
- `prospect_engagement_start` (**W**) takes `assessment_view_id`, `assessment_view_revision`, `preparer` and an optional
  `ends_at`. It creates an engagement without scheduled erasure.
- `prospect_engagement_convert` and `prospect_engagement_revoke_consent` (**W**) need the current positive `revision`
  and `confirmed: true`. Both retire existing scheduled-erasure consent; conversion also clears the collection
  deadline.

The tools cannot record deletion consent. Record it in the interactive tenant workflow, described in
[Prospect engagement consent](provider-console.md#prospect-engagement-consent).

### What the write tools can and cannot do

The write tools (marked **W**) change probectl configuration or records inside the caller's tenant: tags,
entities, saved queries, alert sources, agreements, reports, bindings, policies and prospect engagements.
Each runs the same tenant, RBAC, ABAC, consent and audit steps as a read, and the domain
service writes its own audit row in the same transaction. No tool changes a network device, applies a
remediation, or approves a proposal. The initial catalog has one write, `propose_remediation`.

## What it does not do

- It takes no tenant argument anywhere, so tenant isolation does not depend on a caller-set parameter.
- It runs no autonomous network action. Remediation stays proposal-only and human-gated.
- It has no anonymous network exposure: the HTTP transport refuses to start without TLS, and every request
  is bearer-authenticated and consent-gated.
- It does not carry multi-factor proof. With `PROBECTL_REQUIRE_MFA` set, every MCP token is refused.
- It keeps no distributed state for request cancellation: a cancellation reaches only the process that holds
  the request.

## Failure modes

| You see | Cause | What to do |
| --- | --- | --- |
| `-32004` "authorization policy is temporarily unavailable" | The ABAC policies cannot be loaded, or the deployment has no database pool. | Check the control plane's database; clients may retry. |
| `-32004` "durable audit is temporarily unavailable" | The call audit or egress audit could not be written. | Check the database; no result was produced. |
| An `isError` result, "this tenant has not allowed AI outside probectl to receive its data" | Consent is off, as it is on every new install. | A tenant admin allows it under Admin, Data & retention, **AI outside probectl** ([Remote-AI egress](ai-egress.md#turning-it-on)). |
| `-32002` "missing permission: X" | The token's user, or its scope, lacks X. | Grant X to the user, or mint a token with a wider scope. |
| `-32003` and HTTP `429` | Tenant rate limit or fairness refusal. | Back off for the `Retry-After` period. |
| HTTP `403` "origin is not allowed" | A browser sent an `Origin` not in `PROBECTL_MCP_ALLOWED_ORIGINS`. | List the exact origin, or use a native client. |
| HTTP `401` | Token missing, wrong, revoked or expired. | Mint a new token. |
| Native result "refused" with no data | A result exceeded a native budget. | Ask for smaller pages or coarser buckets, or raise the operator budget. |

## See also

- [Remote-AI egress](ai-egress.md): consent, redaction and the egress audit.
- [The unified semantic query layer](ai-query.md): the engine the read tools use.
- [RCA](ai-rca.md): the analysis `explain_degradation` runs.
- [Remediation](remediation.md): the human-gated review that `propose_remediation` files into.
- [Configuration](configuration.md#mcp-server): every `PROBECTL_MCP_*` key.
