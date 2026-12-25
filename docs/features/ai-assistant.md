# The AI assistant: how the four AI features fit together

> - **Kind:** Concept
> - **What it is:** The overview of probectl's AI features: cited [RCA](../glossary.md#rca) (root-cause analysis), a natural-language query layer, an [MCP](../glossary.md#mcp) (Model Context Protocol) server, and AI test authoring. It explains the one rule they share and points to the page that owns each detail.
> - **Why it exists:** An AI that reads network data must not read another [tenant](../glossary.md#tenant)'s data and must not invent an answer. This page shows the structure that enforces both, so you can judge the AI features before you read the detail pages.
> - **Use it when:** You are evaluating the AI features, reviewing their security posture, or choosing which AI page to read next.
> - **Read before:** [Architecture](../architecture.md), for the [control plane](../glossary.md#control-plane) and the stores the AI reads.
> - **Read after:** [Using the AI: first question to your own tools](../ai-quickstart.md), to ask a question and connect a model.

## What the AI features are

Four features share one design. Each has a detail page that owns its facts.

| Feature | What it does | Detail page |
| --- | --- | --- |
| Root-cause analysis | You ask a plain-English question. You get a probable cause, a confidence level, and findings that each cite a signal you may read. | [AI root-cause analysis](../ai-rca.md) |
| Natural-language query | One shared read layer turns a meaning-level request into a scoped read of the metric, event, entity and topology stores. | [The unified semantic query layer](../ai-query.md) |
| MCP server | An outside AI client (for example Claude Desktop) calls probectl as a catalog of tenant-scoped and role-scoped tools. | [MCP server](../mcp.md) |
| AI authoring and discovery | You describe a check, or probectl mines what it observed, and it proposes a test configuration for you to approve. | [AI test authoring and auto-discovery](../ai-authoring.md) |

## Why they exist

The symptoms of one network problem scatter across routing events, flow data,
change records, paths and topology. Collecting and ranking them by hand during
an [incident](../glossary.md#incident) is slow. The assistant gathers the evidence and ranks it for you.

Two questions decide whether an AI near network data is safe: what stops it
reading another tenant's data, and what stops it inventing an answer? probectl
answers both in the code around the model, not in the model. Swapping the model
therefore does not weaken either guarantee: the pipeline checks every finding
whichever adapter wrote it ([`model.go:44`](../../internal/ai/model.go)).

## How they fit together

The features share three mechanisms.

**One read layer, tenant first, then role.** The RCA analyzer and the MCP
backend each get a query engine from the same constructor
([`ai.go:161`](../../internal/control/ai.go),
[`mcp.go:102`](../../internal/control/mcp.go)). The engine's `Query` type has no
tenant field ([`query.go:31`](../../internal/ai/query.go)), so a request cannot
name a tenant, even one a model helped to write. The engine takes the tenant
from the authenticated principal, then checks the role permission for the
domain, then the attribute policy
([`engine.go:95`](../../internal/ai/engine.go)). The guardrails require AI and
MCP paths to resolve the tenant before
[RBAC](../glossary.md#rbac-and-abac) (role-based access control), and require
isolation to be enforced at the storage layer ([RLS](../glossary.md#rls),
partitioning or a per-tenant silo), never in handler code alone
([G7-1 and G7-5](../guardrails.md)). The detail pages show the order in each
feature: [query layer](../ai-query.md), [MCP security model](../mcp.md).

**A model that only writes prose.** The model receives the question and the
evidence already gathered. It has no tools and cannot query or act
([`model.go:38`](../../internal/ai/model.go)). The pipeline keeps a finding only
if it cites real gathered evidence ([`rca.go:303`](../../internal/ai/rca.go)).
[AI root-cause analysis](../ai-rca.md) walks through the steps.

**Proposals, never actions.** Authoring and discovery produce a proposal that
waits for human confirmation and is never applied automatically
([`author.go:22`](../../internal/ai/author/author.go)). In the MCP
tool catalog, `propose_remediation` is the only tool that proposes a network
change, and it only files a suggestion that a human must approve in the
authenticated UI ([`tools.go:218`](../../internal/ai/mcp/tools.go)). Other MCP
tools that write change probectl's own records, such as tags or a disabled
[alert](../glossary.md#alert), and none touches a device or approves a proposal ([MCP server](../mcp.md)).
Remediation stays a separate, human-gated path.

## Which model answers

A model adapter is the backend that writes the answer prose.
[`PROBECTL_AI_MODEL_PROVIDER`](../configuration.md#ai-assistant) selects it.
The values are `builtin`, `ollama`, `openai` and `anthropic`
([`config.go:1489`](../../internal/config/config.go)). The `openai` adapter
accepts any OpenAI-compatible chat endpoint, such as Azure OpenAI or vLLM
([`model_http.go:32`](../../internal/ai/model_http.go)).

The `builtin` adapter, which the configuration selects unless you change it, is deterministic code that runs in the control
plane. It makes no network call, so it works with no internet path and keeps the
AI usable in an [air gap](../glossary.md#air-gap) ([`model.go:84`](../../internal/ai/model.go),
[`ai.go:248`](../../internal/control/ai.go)). Its wording is plainer than a
[LLM](../glossary.md#llm) (large language model) that you add.

A remote model sends tenant evidence out of your network, so probectl gates it:

1. **Operator acknowledgment.** A non-loopback model endpoint fails
   configuration validation unless `PROBECTL_AI_EGRESS_ACK` carries the
   acknowledgment phrase ([`config.go:2103`](../../internal/config/config.go)).
   A loopback endpoint, and the builtin adapter, need no acknowledgment
   ([`config.go:2240`](../../internal/config/config.go)) and skip the runtime
   egress checks ([`egress.go:123`](../../internal/ai/egress.go)).
2. **Tenant consent.** The tenant's `ai_remote_egress` setting decides, and a
   missing setting means denied
   ([`egressgate.go:27`](../../internal/ai/egressgate.go)). A tenant admin sets
   it under Admin, Data & retention, **AI outside probectl**.
3. **Redaction.** Secrets are always masked. Addresses, hostnames and personal
   data are masked by default
   ([`redact.go:29`](../../internal/ai/redact.go),
   [`redact.go:65`](../../internal/ai/redact.go)).
4. **Audit.** The MCP server calls the same gate for every tool call
   ([`server.go:431`](../../internal/ai/mcp/server.go)). The control plane
   appends each egress decision to the tenant's
   [tamper-evident audit log](../audit.md)
   ([`ai.go:221`](../../internal/control/ai.go)).

One egress gate serves the RCA model, the authoring model and the MCP server, so
no feature carries its own copy of the policy
([`egressgate.go:17`](../../internal/ai/egressgate.go)). The MCP server cannot
be built without it ([`server.go:143`](../../internal/ai/mcp/server.go)).
[Remote-AI egress](../ai-egress.md) describes what is sent per call and how to
turn it on.

## Silent planes

A root cause can come from the change, routing, path, threat and event planes.
After citation grounding, the analyzer derives `silent_planes` from the
authorized evidence for every adapter, including remote models. It names
those layers in the headline as unverified rather than clean and lowers high
confidence to medium when only one distinct plane spoke. Routing/[BGP](../glossary.md#bgp) and
network/path names count as one plane each
([`rca.go`](../../internal/ai/rca.go),
[`model_builtin.go`](../../internal/ai/model_builtin.go)). A silent plane may
be healthy, unavailable to this caller, or undeployed for that tenant. The
verdict cannot tell which, and says so. [Every verdict names what it could not see](../verdict-coverage.md)
lists the surfaces that follow this rule.

## Limits on one answer

[`PROBECTL_AI_MAX_EVIDENCE`](../configuration.md#ai-assistant) caps how much
evidence one answer gathers. The control plane passes the cap to the query
engine ([`ai.go:73`](../../internal/control/ai.go)). The engine's own 1000-row
default applies only when no cap is set
([`engine.go:68`](../../internal/ai/engine.go),
[`engine.go:86`](../../internal/ai/engine.go)).
Each investigation step records `truncated` when more evidence rows were
available than its return limit. The incident source reads one extra
tenant-scoped row, so reaching the limit does not falsely say its incident
evidence is complete.
[`PROBECTL_AI_MAX_CONCURRENT`](../configuration.md#ai-assistant) bounds how many
analyses run at once across the process; extra requests fail fast
([`ai.go:163`](../../internal/control/ai.go),
[`config.go:1496`](../../internal/config/config.go)).

Prompt injection is bounded, not neutralized. The model has no tools, but
injected text in evidence can still steer what it writes. The defense is
downstream: a claim survives only if it cites real evidence and shares content
with it ([`model.go:38`](../../internal/ai/model.go)).

## Where to go next

| You want to | Read |
| --- | --- |
| Ask a first question and add a local model | [Using the AI: first question to your own tools](../ai-quickstart.md) |
| Understand the RCA steps and the `/v1/ai/ask` [API](../glossary.md#api) | [AI root-cause analysis](../ai-rca.md) |
| See how the query layer enforces scope | [The unified semantic query layer](../ai-query.md) |
| Propose tests from plain English, or from what probectl observed: incidents, flows, the service map and the names your resolvers answered | [AI test authoring and auto-discovery](../ai-authoring.md) |
| Control what leaves the network | [Remote-AI egress](../ai-egress.md) |
| Connect an outside AI client | [MCP server](../mcp.md) |

**Covers:** F13, F14, F45
