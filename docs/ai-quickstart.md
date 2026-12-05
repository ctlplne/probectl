# Using the AI: first question → your own model → your own tools

> - **Kind:** How-to
> - **What it is:** A walkthrough of probectl's AI assistant on one running example. You ask a first question with the built-in engine, read the cited answer, connect a [large language model](glossary.md#llm) that runs on your own hardware, understand the two decisions a remote model needs, and connect your own AI app through [MCP](glossary.md#mcp).
> - **Why it exists:** The assistant works with no setup and contacts no language model until you configure one. Adding a model, and especially a remote model, changes where your [tenant](glossary.md#tenant)'s data goes. This page orders the steps so you add one capability at a time and know what each one changes.
> - **Use it when:** You are trying the AI for the first time, or moving from the built-in engine to a local or remote model.
> - **Read before:** [Getting started from source](getting-started-from-source.md), which starts the development [control plane](glossary.md#control-plane) that the examples call.
> - **Read after:** [AI root cause](ai-rca.md), for the full pipeline and every adapter, and [AI egress](ai-egress.md), for exactly what a remote model receives.

## How the assistant answers

The assistant answers a plain-English question about your network with a
**cited** answer. Every claim in it points at a signal (an *evidence* record)
that the person asking is allowed to read. This is the air-gapped assistant
path: the default engine runs inside the control plane and contacts no
language model
([`buildModel`](../internal/control/ai.go) returns the built-in engine when the
provider is `builtin`, lines 245 to 247). The assistant never acts: it
explains, and through MCP it can at most file a human-gated proposal that a
person approves ([`tools.go`](../internal/ai/mcp/tools.go) lines 160 to 162).

One question takes this path ([`rca.go`](../internal/ai/rca.go) `Analyze`,
lines 183 to 345):

1. **Tenant first.** `Analyze` refuses a caller with no tenant. The tenant
   comes from the authenticated principal, never from the question.
2. **Plan.** Probectl code, not a model, turns the question into typed
   read queries (lines 196 to 197).
3. **Gather, then check permission.** Each read goes through the shared query
   engine, which checks the tenant, then [RBAC](glossary.md#rbac-and-abac)
   (role-based access control), then the tenant's
   [ABAC](glossary.md#rbac-and-abac) (attribute-based access control) deny
   rules ([`engine.go`](../internal/ai/engine.go) lines 93 to 112). A plane the
   caller may not read is skipped and recorded as blocked. A plane with no
   configured source is recorded as skipped (`rca.go` lines 217 to 224).
4. **Check egress.** A loopback or built-in model needs no check. A remote model
   needs the tenant's consent first
   ([`egress.go`](../internal/ai/egress.go) lines 117 to 160).
5. **Synthesize.** The model writes prose over the evidence it was handed. It
   has no tools and cannot act
   ([`model_http.go`](../internal/ai/model_http.go) lines 41 to 46).
6. **Ground.** Probectl drops any finding whose citation does not resolve.
   It replaces a root cause that cites nothing real, or cites evidence that
   does not mention the claim, with a fallback and sets confidence to `low`
   (`rca.go` lines 274 to 310).

[AI root cause](ai-rca.md) explains each step. [AI query](ai-query.md#two-level-scoping-tenant-first-then-rbac)
explains the tenant-then-RBAC check.

## Choose an adapter

An **adapter** is the code that talks to one kind of model. You choose it with
`PROBECTL_AI_MODEL_PROVIDER`, which accepts `builtin`, `ollama`, `openai` or
`anthropic` ([`config.go`](../internal/config/config.go) line 1437). The other
`PROBECTL_AI_*` keys, and every default, are in
[Configuration](configuration.md#ai-assistant).

| Adapter | What it is | Wire path | Authentication header |
| --- | --- | --- | --- |
| `builtin` | A deterministic engine (the same question over the same evidence gives the same answer) inside the control plane. It ranks evidence and cites it. It is not an [LLM](glossary.md#llm). | none | none |
| `ollama` | A local model server (Ollama runs open models on your own hardware) using Ollama's own [API](glossary.md#api). | `/api/chat` | none |
| `openai` | Any OpenAI-compatible endpoint: OpenAI, Azure OpenAI, vLLM (a model server you host) and LM Studio. | `/v1/chat/completions` | `Authorization: Bearer` when `PROBECTL_AI_MODEL_TOKEN` is set |
| `anthropic` | The Anthropic Messages API. | `/v1/messages` | `x-api-key` when `PROBECTL_AI_MODEL_TOKEN` is set |

The wire paths and headers are in
[`model_http.go`](../internal/ai/model_http.go) lines 325, 352 to 355, 368, 411 to 415
and 423, and the adapter kinds in lines 30 to 36. There is no `vllm`
provider: you point the `openai` adapter at your vLLM server.
The adapter builds each request URL by joining the endpoint and the wire path,
so the endpoint is the base URL, for example `http://127.0.0.1:11434`
(`model_http.go` lines 325, 368 and 423).

The built-in engine scores each piece of evidence as ten times a weight for its
plane plus three times a weight for its severity, then breaks ties with the
newest first. A `change` plane scores 6 and `metrics` scores 2, so a change
outranks a latency metric of the same severity
([`model_builtin.go`](../internal/ai/model_builtin.go) lines 36 to 69 and 160
to 173). It names the top-ranked signal as the probable cause and cites the
rest. With no evidence it returns insufficient evidence (lines 76 to 80).

### Local and remote

Probectl treats an endpoint as **loopback**, meaning this same machine, when
its host is `localhost` or a loopback address such as `127.0.0.1` or `::1`
([`config.go`](../internal/config/config.go) lines 2167 to 2175). Every other
host is **remote**. A remote endpoint has two extra requirements, and probectl
checks both when it starts:

- The endpoint must use `https`. Plain `http` is allowed only for loopback
  (`config.go` lines 2015 to 2016).
- You must set `PROBECTL_AI_EGRESS_ACK` to the exact phrase
  `yes-send-tenant-data-to-the-remote-model`
  (`config.go` lines 2019 to 2022 and 2152). Each tenant must then consent
  (step 4).

## Worked example: ask why checkout is slow

The example uses the development control plane from
[Getting started from source](getting-started-from-source.md): it serves [HTTPS](glossary.md#tls)
on `https://127.0.0.1:8443`, and `./certs/ca.crt` is the certificate authority
you pass to `curl`. That rig runs development authentication, which gives every
request an all-permissions principal on the default tenant unless the request sends an `X-Probectl-Tenant` header
([`devauth.go`](../internal/control/devauth.go) lines 33 to 40), so the examples
send no token ([`devauth.go`](../internal/control/devauth.go)). A production
control plane authenticates the same call with a bearer token whose user holds
the `ai.query` permission ([`v1.go`](../internal/control/v1.go) line 214).

### Step 1: ask the first question

What it does: sends one question to the built-in engine. Nothing to install or
enable. In the web console the same feature is **Ask (AI)**, at `/ask`
([`ia.ts`](../web/src/nav/ia.ts) line 56).

```sh
curl -sS --cacert ./certs/ca.crt -H 'Content-Type: application/json' \
  -d '{"question": "why is checkout slow?", "subject": {"target": "checkout"}}' \
  https://127.0.0.1:8443/v1/ai/ask
```

What happens inside ([`ai.go`](../internal/control/ai.go) `handleAIAsk`, lines
383 to 463):

1. The handler decodes the body. The body has `question` (required) and two
   optional fields: `subject`, an object of string pairs that focuses the
   evidence search, and `range`, whose `start` and `end` are
   [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339) timestamps (lines 371 to 378).
2. It refuses a request with no authenticated tenant (`401`), a question that is
   empty or longer than 2,000 bytes (the error text says characters), a `subject` key named `tenant`,
   `tenant_id` or `evidence_id`, and a `range` whose start is after its end
   (each `400`, lines 391 to 414).
3. It runs the pipeline above, then writes an `ai.ask` audit record. A failure
   to write that record is logged and does not block the answer (lines 455 to 463).

You also have a command-line path. `probectl ai ask` posts the same body to the
same route ([`internal/cli/ai.go`](../internal/cli/ai.go) lines 36 to 56).
The command prints this at the commit this page describes:

```sh
go run ./cmd/probectl ai ask -h
```

```text
Usage of ai ask:
  -body string
    	Ask JSON request body
  -handoff
    	render the answer as a local Markdown handoff
  -query value
    	query parameter k=v (repeatable; unavailable with --handoff)
exit status 2
```

What you should see: a JSON document, the `Answer` type
([`rca.go`](../internal/ai/rca.go) lines 32 to 60). On a fresh install with
no producers there is no evidence to cite. The root cause is then
`Insufficient evidence: no signals were found for this question within your scope.`
and `insufficient_evidence` is `true` (`rca.go` lines 403 to 406). Attach a
[sensor](glossary.md#sensor) first ([Getting started](getting-started.md)).

Errors you may see:

| Status | Cause | Source |
| --- | --- | --- |
| `400` | The question or `subject` failed validation. | `ai.go` lines 396 to 414 |
| `401` | The request has no authenticated tenant. | `ai.go` lines 391 to 393 |
| `403` | A remote model is configured and the tenant has not consented. | `ai.go` lines 437 to 439 |
| `429` | The process-wide cap on concurrent questions is full. The response carries `Retry-After: 1`. | `ai.go` lines 442 to 445 |
| `503` | The assistant failed for another reason. | `ai.go` lines 446 to 447 |

### Step 2: read the answer

The fields that matter ([`rca.go`](../internal/ai/rca.go) lines 32 to 60):

| Field | Meaning |
| --- | --- |
| `root_cause` | One line naming the probable cause. |
| `root_cause_citations` | The citations that passed the grounding check for that line. |
| `root_cause_grounded` | `true` only when the headline cites real evidence that mentions its claim. It is `false` when the answer is insufficient (line 322). |
| `confidence` | `low`, `medium` or `high` ([`model.go`](../internal/ai/model.go) lines 13 to 19). |
| `findings` | One entry per claim. Each cites evidence. |
| `evidence` | The signals the answer drew on, with stable IDs. |
| `investigation_plan` | The read-only steps probectl tried. Each is `queried`, `skipped` or `blocked`. |
| `insufficient_evidence` | `true` means the assistant has too little evidence to name a cause. |
| `degraded` | `true` means the configured model failed and the built-in engine answered. |
| `reasoning` | The adapter that answered and whether egress consent applied (lines 62 to 79). |

When `insufficient_evidence` is `true`, the answer lowers confidence to `low`,
discards the model's headline and writes its own (`rca.go` lines 299 to 305). A
rejected headline gets a fallback sentence, and the grounded findings stand
on their own (lines 306 to 310 and 393 to 399).

When `degraded` is `true`, the root cause starts with a partial-result banner
([`model_resilient.go`](../internal/ai/model_resilient.go) lines 139 to 161).
The control plane wraps every configured model, local or remote, in a circuit
breaker (after repeated failures it stops calling the model for a while), a
timeout and a response cache, and falls back to the built-in engine
when the model is slow or down
([`ai.go`](../internal/control/ai.go) lines 268 to 271). [AI egress](ai-egress.md#remote-provider-resilience) lists the limits.

### Step 3: add a model on your own hardware

What it does: lets a local model write fluent prose over the same evidence. It
changes nothing about where data goes, because a loopback endpoint needs no
acknowledgment and no consent (`egress.go` lines 117 to 121).

Run your own model server, then set three keys on the control plane. For
Ollama, `PROBECTL_AI_MODEL_NAME` is the model tag you pulled:

```sh
PROBECTL_AI_MODEL_PROVIDER=ollama \
PROBECTL_AI_MODEL_ENDPOINT=http://127.0.0.1:11434 \
PROBECTL_AI_MODEL_NAME=llama3.1 \
  ./bin/probectl-control-devauth
```

For vLLM, use the `openai` adapter and the address where your server listens:

```sh
PROBECTL_AI_MODEL_PROVIDER=openai \
PROBECTL_AI_MODEL_ENDPOINT=http://127.0.0.1:8000 \
PROBECTL_AI_MODEL_NAME=mistralai/Mistral-7B-Instruct-v0.3 \
  ./bin/probectl-control-devauth
```

Leave `PROBECTL_AI_MODEL_TOKEN` unset unless your server requires one. The
[recipes in AI root cause](ai-rca.md#copy-paste-recipes) cover OpenAI, Anthropic
and Azure OpenAI.

What happens inside: the adapter posts the system prompt and the question with
the gathered evidence to the model's chat endpoint
([`model_http.go`](../internal/ai/model_http.go) lines 302 to 325). The model
returns a structured answer. Step 6 of the pipeline then checks every
citation, so the model proposes prose and probectl enforces the grounding.

What you should see when the configuration is wrong: the control plane refuses
to start and prints the problem. These messages were recorded at the commit this
page describes by loading the configuration with only the AI keys changed:

```text
probectl-control: load config: PROBECTL_AI_MODEL_PROVIDER=ollama requires PROBECTL_AI_MODEL_ENDPOINT (a remote endpoint must be https; loopback may be http for a local model)
```

With provider `ollama`, the endpoint `http://example.com:11434` and the
acknowledgment from step 4 set, the output is:

```text
probectl-control: load config: PROBECTL_AI_MODEL_ENDPOINT must be https:// for a remote AI model endpoint; plaintext http:// is allowed only for loopback local models
```

### Step 4: a remote model is a decision

A non-loopback endpoint sends tenant evidence to another party's server, so
probectl asks for two separate decisions and then records every call:

1. **The operator acknowledges at boot.** Set `PROBECTL_AI_EGRESS_ACK` to the
   phrase above. Without it the control plane refuses to start with a message
   that names the phrase (`config.go` lines 2019 to 2022).
2. **Each tenant consents.** The `tenant_governance.ai_remote_egress` setting
   defaults to `false`
   ([`0037_governance_ai_egress.sql`](../migrations/0037_governance_ai_egress.sql)
   line 12). How to set it in each edition is in
   [AI egress: Turning it on](ai-egress.md#turning-it-on).

Until both are in place, a remote call is refused and nothing is sent. The
answer is a `403` that names `tenant_governance.ai_remote_egress`
(`ai.go` lines 437 to 439). When a call is allowed, the control plane first appends
`ai.remote_egress` to the tenant's [tamper-evident](ai-egress.md#the-three-gates)
audit stream, before it dispatches ([`rca.go`](../internal/ai/rca.go) lines
254 to 260). The row records the endpoint, the model, the evidence count and
the data categories, never the content
([`ai.go`](../internal/control/ai.go) lines 231 to 238). A refused call appends
`ai.remote_egress_denied` (lines 205 to 209). The call then carries the
prompt with sensitive values masked: the adapter redacts on its remote path, and
never on a loopback endpoint ([`model_http.go`](../internal/ai/model_http.go)
lines 66 to 67 and 97 to 99). The other surfaces draw one shared gate that
audits, then redacts, then calls
([`egressgate.go`](../internal/ai/egressgate.go) lines 211 to 219). The masking
keys and their defaults are in [Configuration](configuration.md#ai-assistant).
[AI egress](ai-egress.md) lists
exactly what a remote call carries.

### Step 5: connect your own AI app through MCP

**MCP** (Model Context Protocol) lets an AI app such as Claude Desktop call
tools on a server. Probectl runs an MCP server, so your AI app can query your
network. The app acts as the user whose token you mint. It sees what that user
sees: the server checks the tenant first, then RBAC, then ABAC
([`doc.go`](../internal/ai/mcp/doc.go) lines 11 to 15).

The initial catalog has eight tools: six read tools, `explain_degradation`
(analysis, permission `ai.query`) and `propose_remediation`, which only files
a suggestion that a person approves in the web console
([`tools.go`](../internal/ai/mcp/tools.go) lines 46 to 175). [MCP server](mcp.md#tools-initial-catalog)
lists them and the further tools in its preview sections.

Mint a token on the control host. On the development rig, run it with the
same environment you used to start the control plane:

```sh
./bin/probectl-control-devauth mcp-token -tenant "$TENANT_ID" -user "$USER_ID" -name laptop-claude
```

`mcp-token` takes `-tenant` (default: the default tenant), `-user` (required),
`-name`, `-expires-days` (the lifetime; the flag table is in [Getting started](getting-started.md#step-2-mint-the-first-api-token)) and `-scope` (`read`, or a list of
permission keys; empty means the user's full RBAC)
([`mcp.go`](../cmd/probectl-control/mcp.go) lines 154 to 166). It stores only a
hash of the token, writes an `mcp.token_create` audit event and prints the
token once to standard output (lines 178 to 188). [Getting started from source](getting-started-from-source.md#optional-call-the-api-with-a-bearer-token-session-mode)
shows how to find `TENANT_ID` and `USER_ID`.

Then add probectl to the AI app's MCP configuration. The filled-in
configuration, the network-reachable HTTPS variant and the response to a tool
call from a tenant that has not consented are in [MCP server](mcp.md). Restart
the app and the tools appear.

## What the assistant does not do

- **It does not act.** It explains. The only write path is a proposal that a
  person approves (`tools.go` lines 160 to 162).
- **It does not read across tenants.** The tenant comes from the principal, and
  a `subject` may not name one (`ai.go` lines 399 to 403).
- **It does not send data without both decisions.** Step 4 describes them.
- **It does not store answers unless you opt in.** `PROBECTL_AI_PERSIST_ANSWERS`
  turns persistence on ([Configuration](configuration.md#ai-assistant)) (`config.go` line 1445, `ai.go` lines 493 to 495).
- **It does not show an ungrounded claim.** Step 2 describes the replacement.

## See also

[AI authoring](ai-authoring.md) turns a plain-English description of a test into
a validated configuration proposal. [AI query](ai-query.md) is the semantic
query layer under all of this. [AI egress](ai-egress.md) and [MCP server](mcp.md)
own the facts about remote egress and the tool catalog.
