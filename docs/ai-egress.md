# Remote-AI egress: what leaves the network, and the three gates

> - **Kind:** Concept
> - **What it is:** The disclosure of what [tenant](glossary.md#tenant) data leaves your network when you connect probectl to a remote AI model, and of the three controls in front of it: operator acknowledgment, per-tenant consent and a per-call audit record.
> - **Why it exists:** A privacy or legal reviewer needs one page that says exactly which bytes go to a model provider, who must say yes first, and what record remains. The page is written so you can attach it to a Data Processing Agreement (DPA).
> - **Use it when:** You are about to configure a model that is not on your own hardware, you are reviewing a deployment that did, or you are debugging a refused AI call.
> - **Read before:** [AI assistant](features/ai-assistant.md), for what the assistant does, and [AI quickstart](ai-quickstart.md), for the default that sends nothing out.
> - **Read after:** [AI root cause](ai-rca.md), for the pipeline a remote model plugs into, and [MCP server](mcp.md), for the tool surface that rides the same gate.

## What egress is, and what probectl's default does

**Egress** is data leaving your network: any byte that travels from
infrastructure you control to a machine you do not. By default no tenant data
leaves the network. The default AI is the deterministic builtin synthesizer, an
air-gapped component inside the [control plane](glossary.md#control-plane)
process ([`model_builtin.go`](../internal/ai/model_builtin.go)). A **loopback**
model server (Ollama or vLLM reached at `localhost` or a loopback address, so
the call never crosses a network interface) also keeps everything on your own
hardware.

A **remote model** changes that. A model is remote when the endpoint host is
anything other than `localhost` or a loopback address
([`config.go`](../internal/config/config.go) lines 2154 to 2175). Once you
configure one, answering a question sends some tenant data to a computer
someone else operates.

The rest of this page has four parts: what is sent, how the one gate in front
of every remote call works, what you must set to turn a remote model on, and
what happens when the provider is slow or down.

## Exactly what is sent, per remote call

One [HTTPS](glossary.md#tls) POST to the endpoint you configured. For [RCA](glossary.md#rca)
(root-cause analysis) the body holds
([`model_http.go`](../internal/ai/model_http.go) lines 259 to 281 and 340 to 350):

- the user's **question text**;
- for each **evidence item**, one of the signals the query engine already
  judged relevant (a test result, a [BGP](glossary.md#bgp) (Border Gateway Protocol) event, an [incident](glossary.md#incident),
  and so on): its ID, its **plane** (the telemetry family it came from), its
  severity, its title, its summary and its timestamp. Evidence that carries a
  complete path-health document sends that whole document as well. The number of
  items is capped by `PROBECTL_AI_MAX_EVIDENCE`
  ([Configuration: AI assistant](configuration.md#ai-assistant));
- the **system prompt** (static probectl text that tells the model to use only
  the evidence and cite it) and the **model name**.

**Never sent:** the model [API](glossary.md#api) (application programming interface) token (it travels in a request header, as
`Authorization` or `x-api-key`, and is supplied as a secret reference, see
[Secrets](secrets.md); it is not part of any payload), raw telemetry rows,
packet payloads, database contents, and anything outside the caller's
tenant and [RBAC](glossary.md#rbac-and-abac) (role-based access control) scope. The
evidence is gathered tenant-first through the query engine
([AI query](ai-query.md)) before a model sees it, so off-scope data is never in
the prompt.

The other surfaces send their own prompt: test authoring sends the author's
request text ([AI authoring](ai-authoring.md)); an [MCP](glossary.md#mcp) (Model Context Protocol) tool
call returns its tool result to the client ([MCP server](mcp.md)); a native
flow question sends the question and the context the planner builds
([Explorer](explorer.md#stateless-flow-questions)). All of them pass the same
redaction.

### What redaction masks

**Redaction** masks sensitive values inside text before it leaves. The
question, every evidence title and summary, and the path-health document are
masked ([`redact.go`](../internal/ai/redact.go) lines 217 to 230,
[`structured_prompt.go`](../internal/ai/structured_prompt.go) lines 18 to 40).
The ID, plane, severity and timestamp are not. Masking has three tiers
([`redact.go`](../internal/ai/redact.go) lines 111 to 160):

| Tier | What it masks | Setting |
| --- | --- | --- |
| Always | Secrets (bearer and authorization values, `key=value` credentials, provider tokens, JSON Web Tokens, AWS access key IDs, PEM (Privacy-Enhanced Mail) text-encoded key blocks, passwords inside URLs), US Social Security numbers, and payment-card numbers (recognized by brand prefix, length and Luhn checksum, a digit-sum test that most random numbers fail) | None. No setting turns this off. |
| On unless you turn it off | [IP](glossary.md#ip) (Internet Protocol) addresses, hostnames, and free-text personal data (email addresses, phone numbers, media access control (MAC) addresses) | `PROBECTL_AI_REDACT_IPS`, `PROBECTL_AI_REDACT_HOSTNAMES`, `PROBECTL_AI_REDACT_PII`; defaults in [Configuration](configuration.md#ai-assistant) |
| Per policy | Any pattern you supply, separated by `;;` because regular expressions contain commas | `PROBECTL_AI_REDACT_PATTERNS` |

Every key is in [Configuration: AI assistant](configuration.md#ai-assistant).
A bad custom pattern refuses the whole configuration, and a configuration
that cannot load fails closed.

Masking is deterministic per tenant and value. The same IP address becomes the
same token every time inside one tenant, the way a court transcript calls every
appearance of one person "Witness A": the story stays followable and the
identity never appears. Each token is `[class:` followed by 32 hexadecimal
characters of a keyed [HMAC](glossary.md#hmac) (hash-based message authentication code: a hash
that needs a secret key) label, computed through `internal/crypto` with a tenant-scoped key
([`redact.go`](../internal/ai/redact.go) lines 186 to 201). A remote model
therefore cannot guess low-entropy values such as private IP addresses by
dictionary. When `PROBECTL_SESSION_HMAC_KEY` is a 32-byte key, labels stay the
same across restarts; otherwise the process picks a random key and labels change
on every restart. Masking is idempotent: text that already holds a token, such
as a prompt the gate masked before the adapter's own second pass, keeps that
token instead of getting a new one (`isMaskToken` in [`redact.go`](../internal/ai/redact.go)).

Test authoring is the one door whose answer must name what was masked: a
proposal is useless if its target is a token. In the reply to one authoring
request, the host and address tokens that request's own prompt produced are
mapped back to what the author typed. Nothing more leaves, and every other
token stays masked ([AI authoring](ai-authoring.md#authoring-plain-english-to-a-configuration)).

### Why hostnames are masked by default

The default was chosen deliberately, not inherited. probectl's central promise
is that **telemetry never leaves the operator's network**, and the remote-model
path is the one place that promise is actually tested. An internal fully qualified domain name (FQDN) is not
incidental context: `payments-db-3.prod.acme.internal` discloses a service
inventory, an environment layout, a customer or tenant name, and often the
topology around it, verbatim, to a third party, in a form that needs no
analysis to read.

The counter-argument used to win here: "the hostname is usually the very thing
you are asking about". It does not require the *real* hostname. Masking is
deterministic per tenant, so the model still sees that the same `[host:…]`
token appears in the BGP signal and in the flow signal, and it reasons about
the correlation exactly as before. Only the human reading the cited answer needs
the real name, and the citation is resolved locally after the model returns,
because the local pipeline keeps the raw values
([`redact.go`](../internal/ai/redact.go) lines 214 to 216). Analysis quality is
preserved; the identifier stays inside.

An operator who weighs that tradeoff differently sets
`PROBECTL_AI_REDACT_HOSTNAMES=false`. That is a deliberate, auditable opt-out,
which is a materially different thing from a default that quietly ships open.
The test `TestRedactionFieldClassesCrossingTheBoundary`
([`redact_boundary_test.go`](../internal/ai/redact_boundary_test.go)) pins which
classes of value cross under the default policy, and
`TestDefaultRedactionMasksHostnames` names this section, so a future change to
the decision has to be made on purpose.

## One gate, four doors

Every remote call passes one checkpoint on its way out. The `EgressGate`
([`egressgate.go`](../internal/ai/egressgate.go)) is one object that bundles
consent, redaction and audit. Think of an airport with four departure doors and
one customs desk: whichever door you used, the same desk applies the same checks
and writes the same manifest, and the manifest lists *categories* of goods,
never their contents. The doors, with the `surface` value each writes to the
audit record ([`egress.go`](../internal/ai/egress.go) lines 42 to 46):

| Door | `surface` | What goes out | Where it is documented |
| --- | --- | --- | --- |
| The remote RCA model | `rca` | the question and the evidence | [AI root cause](ai-rca.md) |
| MCP tool results | `mcp` | the tool's result. An MCP caller *is* an external AI client, so what a tool returns is egress as surely as a prompt is. | [MCP server](mcp.md#external-ai-egress-consent-redaction-audit) |
| The test-authoring model | `author` | the author's request | [AI authoring](ai-authoring.md) |
| Native flow plan proposals | `flow_question` | the question and the planner's redacted context | [Explorer](explorer.md#stateless-flow-questions) |

One constructor in the control plane builds the gate
([`ai.go`](../internal/control/ai.go) lines 123 to 129), so every door draws
the same consent source (`tenant_governance.ai_remote_egress`), the same
redaction policy and the same audit sink. No door carries its own copy that
could drift. Two checks keep a new door from routing around the gate:

- The MCP server takes the gate as a required constructor argument
  ([`server.go`](../internal/ai/mcp/server.go) lines 131 to 136), and a call
  to the gate happens for every tool call (line 419). A nil gate denies every
  call.
- `TestNoAIClientOutsideGate`
  ([`egressgate_test.go`](../internal/ai/egressgate_test.go) lines 335 to 380)
  walks the AI package's source files and fails the build if any file other than
  the one model adapter gains an [HTTP](glossary.md#http) client. The inbound MCP HTTP transport is
  allowed to import `net/http` only for server types, and the test checks that
  too.

### Flow questions

A native flow question asks the model to turn a sentence into a plan you can
review. [Explorer](explorer.md#stateless-flow-questions) owns the request,
permissions and error mapping. These facts decide what leaves the network:

- The model receives the question, the parent proposal when you refine one, the
  server clock, and the user's or tenant's locale and time zone
  ([`flow_question_context.go`](../internal/ai/flow_question_context.go) lines
  31 to 38 and 57 to 72). Quoted values and words that the redaction policy
  would change are replaced by private references before dispatch and resolved
  locally after the reply (lines 86 to 131;
  [`flow_question_model.go`](../internal/ai/flow_question_model.go) line 135).
- If redaction would alter the finished context, for example a custom pattern
  that spans words, the planner does not dispatch. It returns an offline native
  proposal when native parsing produced a complete one, and otherwise asks for
  clarification (`flow_question_model.go` lines 116 to 123 and
  `flow_question_context.go` lines 71 to 79).
- A remote adapter that cannot report a redaction profile is refused with a
  model-unavailable error
  ([`flow_question_redaction.go`](../internal/ai/flow_question_redaction.go)
  lines 31 to 40 and 54 to 57).
- The planner proposes registry grammar and has no store or tool access
  ([`flow_question.go`](../internal/ai/flow_question.go) lines 85 to 88). The
  calling service enforces permissions, tenant scope, retention and cost
  before it executes a plan ([Explorer](explorer.md#stateless-flow-questions)).
- Native Ollama requests disable input truncation and context shifting
  ([`model_http.go`](../internal/ai/model_http.go) line 314).
- Only complete assistant text becomes a plan. A reply cut off by length
  (lines 329, 378 and 430), a refusal, a tool call or an unknown completion
  state is refused, and thinking blocks never enter the plan text (line 444).
- The server sets `needs_confirmation`. A model cannot supply or clear it
  ([`flow_question.go`](../internal/ai/flow_question.go) lines 80 to 82 and 105;
  [`flow_question_model.go`](../internal/ai/flow_question_model.go) line 149).
  The flag grants no authority.
- `PROBECTL_FLOW_QUESTION_*` keys bound the syntax, context and response size;
  their defaults are in [Configuration](configuration.md#flow-collector-probectl-flow-agent).

**Who governs the data once it leaves:** your agreement with the model provider.
probectl sets no retention terms on the remote side and does not guarantee what
the provider does with the bytes after they arrive. DPA inputs you can copy:
processor is the model provider; data categories are the lists above; the
transfer trigger is one call to one of the four doors by a consenting tenant;
safeguards are TLS ([Transport Layer Security](glossary.md#tls)) with a
certificate-validating client ([`tls.go`](../internal/crypto/tls.go) lines 148
to 154), the redaction pass, per-tenant consent and a per-call audit record.

### The endpoint you configure

The endpoint must be an `http(s)` URL with a host and no embedded credentials:
`https://user:password@model.example` is refused at configuration time and again
when the adapter is built, and the error does not echo the URL
([`config.go`](../internal/config/config.go) lines 2011 to 2017,
[`model_http.go`](../internal/ai/model_http.go) lines 84 to 92). The token
belongs in `PROBECTL_AI_MODEL_TOKEN`. Plain `http` is accepted only for a
loopback host. The adapter does not follow HTTP redirects: a redirect arrives as
a non-2xx status and counts as a provider failure
([`model_http.go`](../internal/ai/model_http.go) lines 109 to 113 and 509 to 520).
So configure the provider's final URL. The endpoint written to logs and to the
audit record has its user information, query string and fragment removed
([`egress.go`](../internal/ai/egress.go) lines 83 to 100).

## The three gates

The doors are where a request comes from. The **gates** are what every request
must pass, and all three must pass. Each one fails closed: on an error, a doubt
or a missing piece the result is deny.

### Gate 1: operator acknowledgment (boot time)

The **operator** is whoever runs the deployment. A remote endpoint refuses to
start until the operator sets, exactly:

```text
PROBECTL_AI_EGRESS_ACK=yes-send-tenant-data-to-the-remote-model
```

Configuration validation rejects a remote `PROBECTL_AI_MODEL_ENDPOINT` without
this phrase, so the control plane does not boot
([`config.go`](../internal/config/config.go) lines 2019 to 2022; the phrase is
defined at line 2152). The ack is a full sentence on purpose. A `=true` flag
gets flipped by a copied template or a default nobody read; nobody types
*yes-send-tenant-data-to-the-remote-model* without understanding what it
authorizes. Sending data off-network is a decision, never a side effect of
filling in an endpoint.

### Gate 2: per-tenant consent (call time, default deny)

**Consent** is a recorded opt-in, stored per tenant. The operator runs the
platform, but the telemetry belongs to the tenant, so a platform-wide switch
cannot speak for it. The bit is `tenant_governance.ai_remote_egress`. The
migration adds it as `boolean NOT NULL DEFAULT false`
([`0037_governance_ai_egress.sql`](../migrations/0037_governance_ai_egress.sql)).

The gate reads the bit for the calling tenant, and three situations all deny:
no policy is wired, the read fails, or the bit is false
([`egress.go`](../internal/ai/egress.go) lines 147 to 158;
[`egressgate.go`](../internal/ai/egressgate.go) lines 41 to 56). A missing
row counts as no consent
([`ai.go`](../internal/control/ai.go) lines 178 to 196). A database outage can
therefore never turn into a data export.

The builtin and loopback paths are exempt on the RCA, authoring and flow doors:
a loopback call never leaves the machine, so there is nothing to consent to
([`egressgate.go`](../internal/ai/egressgate.go) lines 196 to 200). The MCP door
has no such exemption. Its caller is always an external client, so every tool
call needs consent.

### Gate 3: audit (every attempt)

An **audit log** is an append-only record that is
tamper-evident: entries can be added, and an alteration or removal is
detectable. Each allowed remote call appends
`ai.remote_egress` to the tenant's tamper-evident audit stream. The row holds
the endpoint (as the target), the model, the surface, the evidence count and
the **planes** that left, plus `allowed` and `denial_reason`. It never holds the
content ([`ai.go`](../internal/control/ai.go) lines 231 to 238). An audit trail
that copied the payload would be a second copy of the sensitive data: the
customs manifest lists the crates, not their contents.

A refused call appends `ai.remote_egress_denied` with `allowed` false and one
bounded reason: `policy_unavailable`, `policy_error` or `consent_missing`
([`ai.go`](../internal/control/ai.go) lines 205 to 209;
[`egressgate.go`](../internal/ai/egressgate.go) lines 41 to 56). The record
never copies the policy error, the prompt or telemetry. An attempt with no
authenticated tenant is refused with no row, because there is no tenant stream
to write to.

The append is part of the gate, not best-effort bookkeeping. If the audit store
is missing or rejects the write, the call returns an unavailable error and
probectl does **not** dispatch to the model or release the MCP result
([`egress.go`](../internal/ai/egress.go) lines 58 to 61 and 103 to 112). A log
warning makes the fault diagnosable, and it never replaces the tenant's durable
record.

MCP also writes `mcp.tool_call` rows, each with a `phase` field
([`mcp.go`](../internal/control/mcp.go) lines 332 to 350). An allowed call
writes two: an `admission` row before the tool runs and a `terminal` row after
the result is ready. A call refused for lack of consent writes one `terminal`
row with denial `consent`. Earlier refusals (identity, permission, policy, rate)
also write a single `terminal` row
([`server.go`](../internal/ai/mcp/server.go) lines 370 to 436 and 439 to 589).

### The order of events

The order differs by door, and a reviewer should know it. Redaction and the
audit row do not occur in the same order everywhere.

**RCA.**

1. `checkEgress` reads consent. A refusal writes `ai.remote_egress_denied` and
   stops ([`egress.go`](../internal/ai/egress.go) lines 117 to 159).
2. The analyzer writes `ai.remote_egress` before dispatch
   ([`rca.go`](../internal/ai/rca.go) lines 254 to 260).
3. `Synthesize` runs. Inside the model adapter, a remote endpoint masks the
   input; a loopback endpoint does not
   ([`model_http.go`](../internal/ai/model_http.go) lines 180 to 188).

**Test authoring.** `GatedCompleter` runs `AuthorizeAttempt`, then `Emit`, then
`RedactForTenant`, then the model call, and the adapter masks the prompt again
on its remote path ([`egressgate.go`](../internal/ai/egressgate.go) lines 211
to 219; [`flow_question_redaction.go`](../internal/ai/flow_question_redaction.go)
lines 21 to 28).

**Native flow question.** The planner builds its context before the call
reaches `GatedCompleter`. While building it, the planner previews the gate's
policy and then the adapter's policy on each candidate value and on the
finished context
([`flow_question_context.go`](../internal/ai/flow_question_context.go) lines 57
to 72; [`flow_question_redaction.go`](../internal/ai/flow_question_redaction.go)
lines 42 to 59). Then `completeWithBudget` takes the same four steps as test
authoring
([`flow_question_model.go`](../internal/ai/flow_question_model.go) line 127).

**MCP.** The sequence is:

1. `AuthorizeAttempt` checks consent
   ([`server.go`](../internal/ai/mcp/server.go) line 419). It writes a row only
   on a denial.
2. The `admission` `mcp.tool_call` row is written (line 439).
3. The tool runs.
4. `redactedToolResult` masks the result (lines 522 and 618 to 631).
5. A size check runs on the whole response (lines 552 to 568).
6. `Emit` writes `ai.remote_egress` (line 577).
7. The `terminal` `mcp.tool_call` row is written (line 589), and the result
   returns.

Masking is stable, so applying it twice cannot churn the tokens. On RCA the
audit row is written before the wrapper decides whether a cached or fallback
answer serves the request, so a cache hit or a fallback still leaves a row even
though no bytes went to the provider.

## Turning it on

Gate 1 is operator configuration. The worked example below uses one tenant,
named `example`, and one provider, Anthropic. These variables go in the control
plane's environment; the full list and defaults are in
[Configuration: AI assistant](configuration.md#ai-assistant):

```sh
PROBECTL_AI_MODEL_PROVIDER=anthropic
PROBECTL_AI_MODEL_ENDPOINT=https://api.anthropic.com
PROBECTL_AI_MODEL_NAME=example-model
PROBECTL_AI_MODEL_TOKEN=env:EXAMPLE_MODEL_TOKEN   # a secret reference, see secrets.md
PROBECTL_AI_EGRESS_ACK=yes-send-tenant-data-to-the-remote-model
# Optional: an in-house gateway behind a private certificate authority (CA).
# Validation stays on; the bundle replaces the system roots for this endpoint only.
PROBECTL_AI_MODEL_CA_FILE=/etc/probectl/trust/llm-gateway-ca.pem
```

Per-provider recipes, including the loopback recipes that need none of this,
are in [AI root cause](ai-rca.md).

### What you see without the acknowledgment

This output comes from building `./cmd/probectl-control` at this commit and
running it with only the three `PROBECTL_AI_MODEL_*` keys above (provider,
endpoint, name) set:

```text
probectl-control: load config: PROBECTL_SESSION_HMAC_KEY is required and must be exactly 32 bytes (64 hex chars) for production session-cookie deployments (PROBECTL_AUTH_MODE=session under the single deployment profile)
PROBECTL_AI_MODEL_ENDPOINT is a REMOTE endpoint: tenant telemetry would leave the network. Acknowledge explicitly with PROBECTL_AI_EGRESS_ACK="yes-send-tenant-data-to-the-remote-model" (see docs/ai-egress.md), or use a loopback local model / the builtin
PROBECTL_DATABASE_URL is required (postgres:// or postgresql:// URL); no default credential ships
exit=1
```

The first and third lines are unrelated: a bare run has no session key and no
database. The middle line is the gate; the block is trimmed to the lines this
page discusses. Add
`PROBECTL_AI_EGRESS_ACK` and the middle line disappears, and the other two
remain. With the acknowledgment set, point the endpoint at
`http://model.example:8080` instead and the middle line becomes:

```text
PROBECTL_AI_MODEL_ENDPOINT must be https:// for a remote AI model endpoint; plaintext http:// is allowed only for loopback local models
```

A loopback endpoint such as `http://127.0.0.1:11434` with no acknowledgment
produces neither line, because it is not remote.

### Consent each tenant that may use it

Gate 2 is closed until the tenant opts in. How you set the bit depends on your
edition. The consent API, the license read-only rule and the provider-plane
rule have one home, [Governance](governance.md#tenant-self-service-management).

- **Enterprise (the `governance` feature).** A tenant admin sets the tenant's own
  consent through the core tenant API with the `governance.write` permission. The
  change is written to the tenant's own tamper-evident audit chain as
  `governance.policy_set`. `PUT /v1/governance/policy` replaces the whole
  policy, so read it first with `GET /v1/governance/policy` and send back every
  field you want to keep
  ([`governanceapi.go`](../internal/control/governanceapi.go) lines 106 to 160):

  ```sh
  curl -sS --cacert ca.crt -X PUT \
    -H "Authorization: Bearer $TENANT_TOKEN" -H 'Content-Type: application/json' \
    https://probectl.example.com/v1/governance/policy \
    -d '{"ai_remote_egress": true}'
  ```

  The CLI equivalents are `probectl governance policy` (GET) and
  `probectl governance set-policy --body-file <file>` (PUT), which take the same
  JSON ([`surfaces.go`](../internal/cli/surfaces.go) lines 396 to 398).

  A provider operator can see a hosted tenant's consent but cannot change it:
  the provider route refuses any `ai_remote_egress` change with `403`
  ([`governance.go`](../ee/provider/governance.go) lines 126 to 160).
- **Core.** The governance API is part of the commercial feature and answers
  `404` in a core deployment. The operator writes the row directly, with a
  database role that may write `tenant_governance`; the tenant's own application
  role cannot ([`0111_tenant_app_role_provider_write_fence.sql`](../migrations/0111_tenant_app_role_provider_write_fence.sql)).
  A direct write appends no `governance.policy_set` row.

  ```sql
  INSERT INTO tenant_governance (tenant_id, ai_remote_egress, updated_at, updated_by)
  VALUES ('<tenant-uuid>', true, now(), 'dba')
  ON CONFLICT (tenant_id) DO UPDATE SET ai_remote_egress = true, updated_at = now();
  ```

In a single-tenant deployment that is one tenant. In a multi-tenant deployment,
each tenant consents on its own.

### What a refusal looks like, per door

A refusal is a normal outcome, and each door reports it in its own way:

| Door | What the caller sees | Evidence |
| --- | --- | --- |
| RCA (`POST /v1/ai/ask`) | `403`: "remote AI model egress is disabled for this tenant; enable tenant_governance.ai_remote_egress or use the air-gapped builtin/local model" | [`ai.go`](../internal/control/ai.go) lines 437 to 439 |
| MCP | the tool result is an error whose text is the message quoted below, and the tool never runs | [`server.go`](../internal/ai/mcp/server.go) lines 419 to 436 |
| Native flow question | `403`: "external AI consent is required for the configured model" | [`ai_flow_question.go`](../internal/control/ai_flow_question.go) lines 84 to 85 |
| Test authoring (`POST /v1/ai/author`) | `503`: "the authoring model is temporarily unavailable". The author wraps every model error, an egress refusal included, as "model unavailable", so the reason is in the control-plane log and the audit row. | [`author.go`](../internal/ai/author/author.go) lines 213 to 216, [`authoring.go`](../internal/control/authoring.go) lines 66 to 69 |

The MCP message is the text of `ErrEgressDenied`
([`egress.go`](../internal/ai/egress.go) lines 75 to 77):

> `ai: this tenant has not consented to sending data to a remote model
> (tenant_governance.ai_remote_egress; ask an operator) — the air-gapped builtin
> and loopback local models need no consent`

If the audit store is down, RCA answers `503` "the AI assistant is temporarily
unavailable" ([`ai.go`](../internal/control/ai.go) lines 446 to 447), and an MCP
call returns an audit-unavailable error.

### Watching the redaction

The test table below is the checked record of what crosses under the default
policy. Run it with
`go test ./internal/ai -run 'TestRedactionFieldClassesCrossingTheBoundary|TestDefaultRedactionMasksHostnames' -v`.
Every subtest passes; the `false` rows in the source table are the classes that
do not cross:

```text
--- PASS: TestRedactionFieldClassesCrossingTheBoundary (0.00s)
    --- PASS: TestRedactionFieldClassesCrossingTheBoundary/pem_block (0.00s)
    --- PASS: TestRedactionFieldClassesCrossingTheBoundary/bearer_token (0.00s)
    --- PASS: TestRedactionFieldClassesCrossingTheBoundary/kv_credential (0.00s)
    --- PASS: TestRedactionFieldClassesCrossingTheBoundary/aws_access_key_id (0.00s)
    --- PASS: TestRedactionFieldClassesCrossingTheBoundary/ipv4 (0.00s)
    --- PASS: TestRedactionFieldClassesCrossingTheBoundary/ipv4_prefix (0.00s)
    --- PASS: TestRedactionFieldClassesCrossingTheBoundary/ipv6 (0.00s)
    --- PASS: TestRedactionFieldClassesCrossingTheBoundary/hostname (0.00s)
    --- PASS: TestRedactionFieldClassesCrossingTheBoundary/email (0.00s)
    --- PASS: TestRedactionFieldClassesCrossingTheBoundary/mac (0.00s)
    --- PASS: TestRedactionFieldClassesCrossingTheBoundary/phone (0.00s)
    --- PASS: TestRedactionFieldClassesCrossingTheBoundary/free_prose (0.00s)
    --- PASS: TestRedactionFieldClassesCrossingTheBoundary/metric_names_and_numbers (0.00s)
    --- PASS: TestRedactionFieldClassesCrossingTheBoundary/as_number (0.00s)
--- PASS: TestDefaultRedactionMasksHostnames (0.00s)
```

Free prose, metric names and AS numbers (autonomous system numbers, such as
`AS64496`, which are public routing identifiers) are the three classes that
cross verbatim; the others in the table are masked.

The block below is **illustrative output of the mask format**
(`[class:` plus 32 hexadecimal characters, built in
[`mask`](../internal/ai/redact.go) at lines 190 to 201). It shows what
masking tenant `example`'s question
`why is payments-db-3.prod.example.com at 192.0.2.17 slow? contact oncall@example.com`
produces. No test in the repository prints it. The lines keep the first eight
hexadecimal characters of each token, and without a configured key the
characters change on every run:

```text
tenant-a default: why is [host:ebda3bd8…] at [ip:6e849c68…] slow? contact [email:acee5a3c…]
tenant-a again  : [host:ebda3bd8…]
tenant-b default: [host:a89b999b…]
hostnames off   : why is payments-db-3.prod.example.com at [ip:6e849c68…] slow? contact [email:acee5a3c…]
```

The same host in the same tenant gets the same token. The same host in another
tenant gets a different one. With hostnames off, only the host is left in the
clear.

## Remote-provider resilience

A remote model adds a dependency probectl cannot fix: someone else's server.
When a model is configured, probectl wraps it so a slow or failing provider
degrades the answer instead of stopping it. The wrapper is `ResilientModel`
([`model_resilient.go`](../internal/ai/model_resilient.go)). It wraps **every**
configured model, a loopback Ollama included; only the builtin is left unwrapped
([`ai.go`](../internal/control/ai.go) lines 268 to 271). It does five things:

The breaker thresholds, the cache size and age, and the 1 MiB body limit are
compile-time constants, not configuration keys. `PROBECTL_AI_MODEL_TIMEOUT`
is the one knob here ([Configuration: AI assistant](configuration.md#ai-assistant));
a value of zero or less disables the wrapper's deadline and leaves only the HTTP
client's own timeout ([`model_resilient.go`](../internal/ai/model_resilient.go)
lines 64 to 66).

- **A circuit breaker** ([`internal/breaker`](../internal/breaker/breaker.go)),
  named for the electrical part: after repeated faults it cuts the circuit so
  the fault stops consuming everything behind it, then re-probes after a
  cool-down. Here, **3** consecutive failures open the circuit for **30
  seconds** ([`model_resilient.go`](../internal/ai/model_resilient.go) lines 57
  to 62), and calls fail fast instead of stacking timeouts against a dead
  provider. While the circuit is half-open, one probe is admitted.
- **A timeout.** The wrapper enforces `PROBECTL_AI_MODEL_TIMEOUT` with a context
  deadline, whatever the HTTP client's own settings are (lines 120 to 126).
- **A response cache.** An identical question and evidence for the same tenant
  within **10 minutes** is answered without a provider call, up to **256**
  entries. Evidence IDs are random per session, so the key is the content, and
  cached citations are remapped onto the current run's IDs, so citation
  checking still applies (lines 256 to 330).
- **Bounded provider errors.** A non-2xx response body is untrusted: it may echo
  prompts or credentials. The adapter reads at most 1 MiB of it and discards it.
  The error keeps only the provider category (`openai`, `anthropic` or
  `ollama`) and the numeric HTTP status
  ([`model_http.go`](../internal/ai/model_http.go) lines 476 and 509 to 520).
  API callers get the generic unavailable response.
- **A builtin fallback.** On an open circuit, a timeout or a provider error, the
  builtin answers instead, marked `degraded: true`, with the root cause prefixed
  `PARTIAL RESULT — remote model unavailable (…)` and the builtin's own cited
  evidence (lines 139 to 162).

The fallback has limits, and you should plan for them:

- If the fallback also fails, the wrapper returns the original provider error,
  and the API answers `503` "the AI assistant is temporarily unavailable"
  (lines 140 to 143; [`ai.go`](../internal/control/ai.go) lines 446 to 447).
  The wrapper makes a failed provider much less likely to take RCA down; it does
  not make that impossible.
- A caller that cancels, or whose own deadline passes, gets that error back with
  no cached answer and no fallback, and the breaker's health is left as it was
  (lines 107 to 117, 131 to 133 and 218 to 229). The wrapper's own timeout still
  counts as a provider failure.
- A model refusal or an output-size limit marks the provider healthy, because a
  server answered, but the answer is not cached and the builtin serves the
  request, labelled with its reason (lines 151 to 154 and 225 to 227).
- The authoring and flow doors share the breaker but have no cache and no
  builtin fallback, so a provider outage there is an error (lines 165 to 216).

**Consent applies to cached and fallback answers.** The wrapper reports the
inner adapter's remote status, so a remote-configured deployment needs the
tenant's consent before any synthesis, cache hits and fallback answers included
([`model_resilient.go`](../internal/ai/model_resilient.go) lines 81 to 89). The
configuration, not the individual packet, is the consent subject: a cached
answer is remote-derived content, and a degraded answer exists only because a
remote model is configured. Neither becomes a side door for a tenant that has
not consented.

## What it does not do

- It does not turn egress on for you. Operator acknowledgment, per-tenant
  consent and the audit record all stand between "endpoint configured" and
  "data leaves".
- It does not send raw telemetry, secrets or off-scope data. Evidence is scoped
  to the caller, reduced to a few display fields and redacted before egress.
- It does not assume the cloud. The default and the recommended sovereign path
  are local, and everything here applies only once you opt into a remote model.

## See also

- [AI root cause](ai-rca.md): the pipeline a remote model plugs into.
- [MCP server](mcp.md): the tool surface that rides this gate.
- [AI authoring](ai-authoring.md): the authoring model, also gated here.
- [Governance](governance.md): the consent API and its license rules.
- [Secrets](secrets.md): secret references for the model token.
- [Configuration](configuration.md#ai-assistant): every `PROBECTL_AI_*` key and its default.
