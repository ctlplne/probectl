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
provider is `builtin`, lines 248 to 250). The assistant never acts: it
explains, and through MCP it can at most file a human-gated proposal that a
person approves ([`tools.go`](../internal/ai/mcp/tools.go) lines 220 to 222).

One question takes this path ([`rca.go`](../internal/ai/rca.go) `Analyze`,
lines 203 to 374):

1. **Tenant first.** `Analyze` refuses a caller with no tenant. The tenant
   comes from the authenticated principal, never from the question.
2. **Plan.** Probectl code, not a model, turns the question into typed
   read queries (lines 216 to 218).
3. **Gather, then check permission.** Each read goes through the shared query
   engine, which checks the tenant, then [RBAC](glossary.md#rbac-and-abac)
   (role-based access control), then the tenant's
   [ABAC](glossary.md#rbac-and-abac) (attribute-based access control) deny
   rules ([`engine.go`](../internal/ai/engine.go) lines 93 to 112). A plane the
   caller may not read is skipped and recorded as blocked. A plane with no
   configured source is recorded as skipped (`rca.go` lines 238 to 245).
4. **Check egress.** A loopback or built-in model needs no check. A remote model
   needs the tenant's consent first
   ([`egress.go`](../internal/ai/egress.go) lines 122 to 165).
5. **Synthesize.** The model writes prose over the evidence it was handed. It
   has no tools and cannot act
   ([`model_http.go`](../internal/ai/model_http.go) lines 42 to 47).
6. **Ground.** Probectl drops any finding whose citation does not resolve.
   It replaces a root cause that cites nothing real, or cites evidence that
   does not mention the claim, with a fallback and sets confidence to `low`
   (`rca.go` lines 304 to 340).

[AI root cause](ai-rca.md) explains each step. [AI query](ai-query.md#two-level-scoping-tenant-first-then-rbac)
explains the tenant-then-RBAC check.

## Choose an adapter

An **adapter** is the code that talks to one kind of model. You choose it with
`PROBECTL_AI_MODEL_PROVIDER`, which accepts `builtin`, `ollama`, `openai` or
`anthropic` ([`config.go`](../internal/config/config.go) line 1494). The other
`PROBECTL_AI_*` keys, and every default, are in
[Configuration](configuration.md#ai-assistant).

| Adapter | What it is | Wire path | Authentication header |
| --- | --- | --- | --- |
| `builtin` | A deterministic engine (the same question over the same evidence gives the same answer) inside the control plane. It ranks evidence and cites it. It is not an [LLM](glossary.md#llm). | none | none |
| `ollama` | A local model server (Ollama runs open models on your own hardware) using Ollama's own [API](glossary.md#api). | `/api/chat` | none |
| `openai` | Any OpenAI-compatible endpoint: OpenAI, Azure OpenAI, vLLM (a model server you host) and LM Studio. | `/v1/chat/completions` | `Authorization: Bearer` when `PROBECTL_AI_MODEL_TOKEN` is set |
| `anthropic` | The Anthropic Messages API. | `/v1/messages` | `x-api-key` when `PROBECTL_AI_MODEL_TOKEN` is set |

The wire paths and headers are in
[`model_http.go`](../internal/ai/model_http.go) lines 350, 377 to 380, 393, 436 to 440
and 448, and the adapter kinds in lines 31 to 37. There is no `vllm`
provider: you point the `openai` adapter at your vLLM server.
The adapter builds each request URL by joining the endpoint and the wire path,
so the endpoint is the base URL, for example `http://127.0.0.1:11434`
(`model_http.go` lines 350, 393 and 448).

The built-in engine ranks the evidence, names the top-ranked signal as the
probable cause and cites the rest. With no evidence it returns insufficient
evidence ([`model_builtin.go`](../internal/ai/model_builtin.go) lines 79 to 83).
The weights and the confidence rules are in
[AI root cause: the builtin engine](ai-rca.md#the-builtin-engine-a-librarian-not-an-author).

### Local and remote

Probectl treats an endpoint as **loopback**, meaning this same machine, when
its host is `localhost` or a loopback address such as `127.0.0.1` or `::1`
([`config.go`](../internal/config/config.go) lines 2256 to 2264). Every other
host is **remote**. A remote endpoint has two extra requirements, and probectl
checks both when it starts:

- The endpoint must use `https`. Plain `http` is allowed only for loopback
  (`config.go` lines 2104 to 2105).
- You must set `PROBECTL_AI_EGRESS_ACK` to the exact phrase
  `yes-send-tenant-data-to-the-remote-model`
  (`config.go` lines 2108 to 2111 and 2241). Each tenant must then consent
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
the `ai.query` permission ([`v1.go`](../internal/control/v1.go) line 210).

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
402 to 529):

1. The handler decodes the body. The body has `question` (required) and two
   optional fields: `subject`, an object of string pairs that focuses the
   evidence search, and `range`, whose `start` and `end` are
   [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339) timestamps (lines 377 to 384).
2. It refuses a request with no authenticated tenant (`401`), a question that is
   empty or longer than 2,000 characters, a `subject` key named `tenant`,
   `tenant_id` or `evidence_id`, and a `range` whose start is after its end
   (each `422`, lines 403 to 426; the status mapping is in
   [`errors.go`](../internal/control/errors.go) lines 49 to 50).
3. It runs the pipeline above, then writes an `ai.ask` audit record. When that
   record cannot be saved, no answer is given (`503`,
   [`ai.go`](../internal/control/ai.go) lines 493 to 498).

You also have a command-line path. `probectl ai ask "What is wrong right now?"` prints
the answer as text: what it says, what that rests on and how sure it is. With `--body` you send the
same JSON as above to the same route ([`internal/cli/ai.go`](../internal/cli/ai.go)), and get the
whole answer as JSON. Options stand before the question:

```sh
go run ./cmd/probectl ai ask -h
```

```text
Usage: probectl ai ask [options] "What is wrong right now?"
  -body string
    	Ask JSON request body
  -handoff
    	render the answer as a local Markdown handoff
  -query value
    	query parameter k=v (repeatable; unavailable with --handoff)
exit status 2
```

What you should see for a request body: a JSON document, the `Answer` type
([`rca.go`](../internal/ai/rca.go) lines 33 to 61). On a fresh install with
no producers there is no evidence to cite. The root cause is then
`Insufficient evidence: no signals were found for this question within your scope.`
and `insufficient_evidence` is `true` (`rca.go` lines 450 to 453). Attach a
[sensor](glossary.md#sensor) first ([Getting started](getting-started.md)).

Every status the endpoint can return, with its cause, is in
[AI root cause: what you see when it fails](ai-rca.md#what-you-see-when-it-fails).

### Step 2: read the answer

Read `root_cause` first, then `confidence`, then the `findings` and the
`evidence` they cite. Every field of the answer is described in
[AI root cause: API](ai-rca.md#api).

When `insufficient_evidence` is `true`, the answer lowers confidence to `low`,
discards the model's headline and writes its own (`rca.go` lines 329 to 335). A
rejected headline gets a fallback sentence, and the grounded findings stand
on their own (lines 336 to 340 and 440 to 446).

When `degraded` is `true`, the root cause starts with a partial-result banner
([`model_resilient.go`](../internal/ai/model_resilient.go) lines 139 to 161).
The control plane wraps every configured model, local or remote, in a circuit
breaker (after repeated failures it stops calling the model for a while), a
timeout and a response cache, and falls back to the built-in engine
when the model is slow or down
([`ai.go`](../internal/control/ai.go) lines 271 to 274). [AI egress](ai-egress.md#remote-provider-resilience) lists the limits.

### Step 3: add a model on your own hardware

What it does: lets a local model write fluent prose over the same evidence. It
changes nothing about where data goes, because a loopback endpoint needs no
acknowledgment and no consent (`egress.go` lines 122 to 126).

On one server, [Server install](server-install.md#ai-applications-and-a-model-of-your-own) has the two files to write.
Elsewhere, run your own model server, then set three keys on the control plane. For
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
([`model_http.go`](../internal/ai/model_http.go) lines 321 to 350). The model
returns a structured answer. The pipeline's
[citation check](ai-rca.md#step-4-citation-integrity) then checks every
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
   that names the phrase (`config.go` lines 2108 to 2111).
2. **Each tenant consents.** The `tenant_governance.ai_remote_egress` setting
   defaults to `false`
   ([`0037_governance_ai_egress.sql`](../migrations/0037_governance_ai_egress.sql)
   line 12). A tenant admin turns it on under Admin, Data & retention, **AI
   outside probectl**, in every edition
   ([AI egress: Turning it on](ai-egress.md#turning-it-on)).

Until both are in place, a remote call is refused and nothing is sent. The
answer is a `403` that says where to allow it. When a call is allowed, the control plane first appends
`ai.remote_egress` to the tenant's [tamper-evident](ai-egress.md#the-three-gates)
audit stream, before it dispatches ([`rca.go`](../internal/ai/rca.go) lines
284 to 290). The row records the endpoint, the model, the evidence count and
the data categories, never the content
([`ai.go`](../internal/control/ai.go) lines 234 to 241). A refused call appends
`ai.remote_egress_denied` (lines 208 to 212). The call then carries the
prompt with sensitive values masked: the adapter redacts on its remote path, and
never on a loopback endpoint ([`model_http.go`](../internal/ai/model_http.go)
lines 67 to 68 and 98 to 100). The other surfaces draw one shared gate that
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

Your app then sees up to 140 tools. Most of them read. Some change probectl's own
settings, such as a tag, and need the same permission as in the web console. None
changes your network: `propose_remediation` only files a suggestion that a person
approves in the web console
([`tools.go`](../internal/ai/mcp/tools.go) lines 110 to 220). [MCP server](mcp.md#tools-initial-catalog)
lists every tool with what it needs.

**On the [trial](getting-started.md)** there is nothing to mint. Add this to your AI app's
MCP configuration, with the path of your own download, and allow outside AI as described
below:

```json
{
  "mcpServers": {
    "probectl-trial": {
      "command": "/path/to/probectl-trial/trial.sh",
      "args": ["mcp"]
    }
  }
}
```

**On one server,** run `./server.sh mcp on`, make a token under **Admin & Settings, API tokens, An AI application (MCP)**, and
paste what it shows into your application ([Server install](server-install.md#ai-applications-and-a-model-of-your-own)).

**Everywhere else,** mint a token on the control host. On the development rig, run it with the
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

An AI app is outside probectl, so its tool calls are refused until a tenant admin
allows them: open Admin, Data & retention, **AI outside probectl** and choose
**Allow outside AI**.

Then add probectl to the AI app's MCP configuration. The filled-in
configuration, the network-reachable HTTPS variant and the response to a tool
call from a tenant that has not consented are in [MCP server](mcp.md). Restart
the app and the tools appear.

## What the assistant does not do

- **It does not act.** It explains. The only write path is a proposal that a
  person approves (`tools.go` lines 220 to 222).
- **It does not read across tenants.** The tenant comes from the principal, and
  a `subject` may not name one (`ai.go` lines 409 to 413).
- **It does not send data without both decisions.** Step 4 describes them.
- **It does not store answers unless you opt in.** `PROBECTL_AI_PERSIST_ANSWERS`
  turns persistence on ([Configuration](configuration.md#ai-assistant)) (`config.go` line 1502, `ai.go` lines 512 to 514).
- **It does not show an ungrounded claim.** Step 2 describes the replacement.

## See also

[AI authoring](ai-authoring.md) turns a plain-English description of a test into
a validated configuration proposal. [AI query](ai-query.md) is the semantic
query layer under all of this. [AI egress](ai-egress.md) and [MCP server](mcp.md)
own the facts about remote egress and the tool catalog.
