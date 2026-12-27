# AI root-cause analysis and natural-language query

> - **Kind:** Concept
> - **What it is:** How the AI assistant turns a plain-English question into a cited, permission-scoped root-cause answer: the four steps every question takes, the evidence it reads, the model adapters it can use, the two [API](glossary.md#api) (application programming interface) routes, and what the answer looks like.
> - **Why it exists:** A model that writes fluent prose can also invent facts and read data it should not see. The pipeline keeps the reading, the permissions and the fact-checking in probectl code, and leaves the model only the prose.
> - **Use it when:** You ask the assistant a question and want to know how it got the answer, you decide which model to connect, or you call `POST /v1/ai/ask` from your own code.
> - **Read before:** [AI assistant](features/ai-assistant.md), for the overview of the AI features and the order in which the assistant applies [tenant](glossary.md#tenant) and permission checks.
> - **Read after:** [AI egress](ai-egress.md), for what leaves your network when you connect a remote model, and [AI query](ai-query.md), for the read layer this pipeline sits on.

## What it is

**Root-cause analysis ([RCA](glossary.md#rca))** means taking a pile of symptoms ([alerts](glossary.md#alert) firing,
graphs sagging, users complaining) and naming the one event that explains
them. The AI (artificial intelligence) assistant does this on demand. You ask a question such as "Why is
checkout slow?" and you get back a probable cause, a confidence level
(`low`, `medium` or `high`), a list of findings and the evidence behind them.

Every claim carries a **citation**. A citation works like a footnote: it names
the one evidence record that supports the claim, so you can check it. The
evidence is built only from data your account is allowed to read, which is what
"permission-scoped" means.

The goal is operational: one tenant-scoped answer that holds the probable cause,
the citations and the evidence. Reducing MTTI (mean time to identify) or MTTR
(mean time to resolve) is a design intent, not a measured outcome.

The assistant is a page in the web interface, **Ask (AI)**, and an API. The
same pipeline also runs behind the **Explain this view** button on several
pages ([Surfaces](#the-surfaces-ask-ai-and-explain-this-view)).

Two properties make it unusual:

- **The default engine is not an [LLM](glossary.md#llm).** An **LLM** (large language model) is
  the kind of AI that reads and writes text, and using one usually means
  sending your data to somebody's API. Out of the box, probectl instead runs a
  deterministic synthesizer called `builtin`. *Deterministic* means the same
  question over the same evidence always gives the same answer. The synthesizer
  is ordinary probectl code inside the [control plane](glossary.md#control-plane).
  It runs with no network call, no phone-home (no traffic back to any vendor), and it
  works air-gapped, on a machine with no internet path at all ([`model_builtin.go`](../internal/ai/model_builtin.go),
  [`buildModel`](../internal/control/ai.go) lines 248-250). Nothing requires data to
  leave infrastructure you control.
- **Connecting a real model is an explicit opt-in.** You can point the
  assistant at a model server on your own hardware (Ollama and vLLM are programs that serve open language models on your own hardware) or at a cloud
  provider with `PROBECTL_AI_MODEL_PROVIDER`
  ([Configuration](configuration.md#ai-assistant)). Sending data off the host is
  gated by [AI egress](ai-egress.md).

One stance runs through everything below: the model is the *least* trusted part
of the pipeline. It writes prose. It is never relied on for truth or for
isolation.

## How it works

Every question takes the same four steps, whichever model is configured. The
control plane runs them in `Analyze` ([`rca.go`](../internal/ai/rca.go) line 203).

```mermaid
flowchart LR
  Q["Question<br/>(+ optional subject)"] --> P["1. Plan<br/>(probectl code)"]
  P -->|"typed queries"| E["2. Gather<br/>tenant first, then permissions"]
  E -->|"scoped rows"| G["Evidence<br/>(each row has an ID)"]
  G --> M["3. Synthesize<br/>(model, no tools)"]
  M -->|"findings + citations"| C["4. Citation integrity<br/>(drop what does not resolve)"]
  C --> A["Answer<br/>root cause, confidence, findings, evidence"]

  subgraph sources["Evidence sources (per tenant)"]
    INC["entities: incidents"]
    EVT["events: changes, routing, flow"]
    MET["metrics"]
    TOP["topology"]
  end
  E --- sources
```

The running example on this page is one question, "Why is checkout slow?",
asked from the command line. [The worked example](#worked-example-why-is-checkout-slow)
shows the answer.

### Before the plan: what kind of question is it?

The analysis below names the likeliest cause of a trouble, and only that. So a question is understood before it is
answered ([`ai_question_routing.go`](../internal/control/ai_question_routing.go), [`question_scope.go`](../internal/ai/question_scope.go)). These kinds never reach the analysis:

- **Something to do** ("delete the test", "restart the router") gets "I can't do that", and where people do it. The assistant changes nothing.
- **What changed** ("what changed since 9?") lists the changes that were reported to probectl and the routes and paths that it saw change in that time, and names none of them as a cause ([`ai_changes.go`](../internal/control/ai_changes.go)). It needs `incident.read`.
- **Something that probectl does not measure** ("how much does Dana earn?") gets "I can't know that", with questions that it does answer.
- **Something with a name that nobody gave here** ("why is payroll slow?" without a test, an agent or a place of that name) gets "I don't know payroll", and the names that it knows. A name that it knows is answered from that thing: how it is now, what was wrong with it in the time that you named, and why ([`ai_subject.go`](../internal/control/ai_subject.go)).
- **A traffic question** ("which hosts send the most traffic?", "top talkers") is not a failure to explain. It is answered from the tenant's flow records for the last hour, with each top talker cited as evidence. With no flow records, the answer says so instead of naming an unrelated root cause. It needs `flow.read`; without it the question goes to analysis.
- **A question about how things are now** is not one about a cause ([`state_question.go`](../internal/ai/state_question.go)). "What is wrong right now?", "Which tests fail?", "Are all agents online?" and "Which [incidents](glossary.md#incident) are open?" are answered from the tests, agents and open incidents themselves, as the console's own pages show them. So are questions about something that has a test: "Is Checkout up?", "How fast is example.com?", "Is the path between hq and branch healthy?" The answer gives the newest times and losses of each agent. A result that three runs should have followed says nothing about now, and the answer says how old it is. A question about speed, such as "Which tests are slow?" or "What is the fastest site?", gets the tests in the order of their times. Tests need `test.read`, agents `agent.read` and incidents `incident.read`; the answer leaves out what the caller may not read. "Which tests fail, and why?" adds the likeliest cause when exactly one test fails. Such an answer names no cause, so the console calls it **Answer**, without a confidence badge.
- **A question that compares two agents** ("why is the CRM slower from the Pune agent than from the Delhi agent?") names no failure either ([`compare_question.go`](../internal/ai/compare_question.go)). When it names two agents and one test that both run, the answer sets their newest results side by side: how long each takes, how much of that is the way there and back, and whether that is as usual. With a [path](path-discovery.md) for the slower one, it names the link that adds the most time. It needs `test.read`. An agent goes by its name or hostname, not by the city it stands in.
- **A question that names a test** ("why is legacy-tcp failing?") is scoped to that test's host before planning, when the caller has `test.read`.

The builtin model then answers only from evidence that mentions a name the question asks about (a word joined by a hyphen or underscore, such as `legacy-tcp` or `edge_01`). When no signal mentions it, the answer is insufficient evidence rather than the tenant's loudest unrelated signal ([`question_subject.go`](../internal/ai/question_subject.go)). An incident raised by a test alert carries the test's name and its newest error in its title, so that error is what the answer quotes.

### Step 1: plan

**What it does.** Decides which data could answer the question. No model takes
part in this decision.

**What happens inside.** A **planner** turns free text into **typed queries**:
values with fixed fields (which data family, which subject, which time window),
not strings an AI wrote.

A question about an incident is first turned into one about what the incident
concerns ([`incident_question.go`](../internal/ai/incident_question.go),
`aboutIncident`). It is about an incident when it carries an `incident_id`, says
"latest incident" or "most recent incident", or repeats a part of an incident's
title: "Why is the shop checkout failing?". probectl reads that incident with the
caller's permissions, then plans with its target and prefix and the time that it
lasted. Without such an incident the question stays as it was asked. A question that
names an address, or the name of a test, which stands for its address, keeps it: only
an incident about that address fits.

The planner is `HeuristicPlanner`
([`planner.go`](../internal/ai/planner.go) line 71). It does four things in
order:

1. It picks the subject. An explicit `subject` in the request wins. Otherwise
   it takes the first URL (web address), then the first [CIDR](glossary.md#prefix)
   (Classless Inter-Domain Routing) prefix,
   then the first [IP](glossary.md#ip) (Internet Protocol) address, then the first host name in the
   question text. A URL or `host:port` is reduced to its host
   ([`planner.go`](../internal/ai/planner.go) lines 196-235).
2. It picks the time window. With no `range` in the request the window is the
   last hour, and the last 24 hours for change events, because a change made this
   morning can break a service this afternoon
   ([`planner.go`](../internal/ai/planner.go), `planRange`). A question about an
   incident looks at the time that the incident lasted, and also at what changed
   before it, as far back as `PROBECTL_CHANGE_CORRELATION_WINDOW` (24 hours by default)
   ([`incident_question.go`](../internal/ai/incident_question.go)).
3. It picks the [planes](glossary.md#telemetry-plane) to read from the words in the question. A plane
   here is one family of evidence, such as metrics, routing events or change
   records. The match is a plain substring test on the lower-cased question, so
   "down" also matches "download" ([`planner.go`](../internal/ai/planner.go)
   lines 257-291).
4. It emits one query per plane, each capped at 50 rows
   ([`planner.go`](../internal/ai/planner.go) line 119).

| The question contains | Planes read (plus [incidents](glossary.md#incident), always) |
| --- | --- |
| `slow`, `latency`, `loss`, `jitter`, `throughput`, `degrad`, `timeout`, `down`, `unreachable`, `perf`, `packet` | metrics, topology; events too when the question names a host, address or prefix |
| `route`, `routing`, `bgp`, `hijack`, `withdraw`, `origin`, `peer`, `announce`, `prefix` | events, topology |
| `change`, `deploy`, `release`, `rollout`, `config`, `commit`, `push` | events |
| `threat`, `tls`, `cert`, `security`, `anomal`, `scan`, `exfil`, `malware` | events |
| `topolog`, `path`, `depend`, `upstream`, `downstream`, `neighbor`, `reach` | topology |
| none of the above | metrics, events, topology |

In the table, `bgp` is [BGP](glossary.md#bgp) (Border Gateway Protocol), the
protocol networks use to exchange routes.

The planner is probectl code, never the model, so untrusted question text
cannot widen the query scope. Think of a switchboard with a fixed set of lines,
not an operator who can be talked into dialing anywhere
([`planner.go`](../internal/ai/planner.go) lines 17-21).

Four rules narrow the plan further:

- A topology query needs an anchor. With no node, target or prefix the planner
  skips it rather than read the whole graph
  ([`planner.go`](../internal/ai/planner.go) lines 120-131; test
  `TestPlannerTopologySkippedWithoutSubject`).
- The phrases "latest incident" and "most recent incident" select only the
  caller's most recently active incident. An explicit `incident_id`, `target`,
  `prefix` or `node` takes precedence
  ([`planner.go`](../internal/ai/planner.go) lines 94-100; test
  `TestAnalyzeLatestIncidentDoesNotFallbackToUnrelatedEvidence`). With no
  authorized incident the answer is "insufficient evidence".
- An incident that names no address or host, such as one about the traffic of a
  router, is read alone, and the answer says that nothing else was looked at. So
  is an `incident_id` that no incident of the caller has: a stale or foreign ID
  cannot pull in unrelated evidence
  ([`planner.go`](../internal/ai/planner.go) lines 101-107).
- A `path_test_id` subject reads only the path-health metrics source
  ([`planner.go`](../internal/ai/planner.go) lines 109-112).

**What you should see.** The answer carries an `investigation_plan`: up to five
read-only steps, one per typed query, each with a `status`
([`planner.go`](../internal/ai/planner.go) lines 26-33, 140-162). A step starts
as `planned` and ends as one of three outcomes:

| Status | Meaning | Reason text |
| --- | --- | --- |
| `queried` | The read ran. `evidence_count` says how many rows it added. | none |
| `skipped` | The read did not run or failed: the source is not attached, or it could not be read. | `source is not configured in this deployment`, or `this source could not be read, so the answer leaves it out` |
| `blocked` | The caller's permission policy denied the read. | `permission policy denied this read` |

The strings come from [`rca.go`](../internal/ai/rca.go) lines 240-244. This is
the bounded "agentic" layer: probectl sequences reads and explains the gaps,
but the model cannot fetch more data, change configuration or call tools.

### Step 2: gather

**What it does.** Runs each typed query through the semantic query engine and
turns every returned row into a piece of **evidence** with a stable ID and a
plane label.

**What happens inside.** The engine ([`engine.go`](../internal/ai/engine.go)
line 96) takes the tenant from the authenticated caller, never from the query,
then checks the permission for that plane: `metrics.read`, `events.read`,
`entities.read` or `topology.read`
([`permissions.go`](../internal/ai/permissions.go) lines 13-31). Where the
deployment has an attribute-based policy store, a deny rule can also remove a
plane from this caller (`WithPermissionAuthorizer`,
[`ai.go`](../internal/control/ai.go) lines 74-86). The order is tenant first,
then permissions; [AI assistant](features/ai-assistant.md) owns that rule.

A plane the caller cannot read (`ErrForbidden`) or that is not configured
(`ErrNoSource`) is not an error. The analyzer marks its plan step `blocked` or
`skipped` and goes on, so the answer rests only on what this caller may see
([`rca.go`](../internal/ai/rca.go) lines 236-255).

Each row becomes evidence with an ID of the form `E<8 hex digits>-<n>`. The
8 digits come from 4 random bytes drawn once per request. If the random source
fails, the prefix is the clock reading in hex, about 15 digits
([`rca.go`](../internal/ai/rca.go) lines 599-604;
[`evidence.go`](../internal/ai/evidence.go) line 125). Because the prefix is
random per request, text planted in a log line cannot pre-write a citation to an
ID that will exist later. It is a raffle ticket numbered at the draw: nobody
can print the winning ticket yesterday. The test is `TestEvidenceIDsAreSessionRandom`.

[`PROBECTL_AI_MAX_EVIDENCE`](configuration.md#ai-assistant) caps the work, and
the control plane hands it to the analyzer
([`ai.go`](../internal/control/ai.go) line 163). Every plane is read, and the
room is divided among them: each gets the same number of rows, and what one does
not need goes to the others (`evidenceShares` in
[`rca.go`](../internal/ai/rca.go)). A plan step whose rows were cut says
`truncated`. So a host with hundreds of measurements cannot push the incident out
of an answer about that incident. How the
cap reaches the query engine, and the engine's own default, are in
[AI assistant: limits on one answer](features/ai-assistant.md#limits-on-one-answer).

### Step 3: synthesize

**What it does.** Hands the question and the gathered evidence to a model
adapter, which writes the findings.

**What happens inside.** The adapter is a `ModelAdapter`
([`model.go`](../internal/ai/model.go) line 90). *Synthesis* means composing
prose from supplied material, and that is the model's only job. It is never
given tools (in LLM systems, a tool is a function the model may call to fetch
data or act). It cannot issue queries or take actions. Picture a writer locked
in a room with a stack of photocopies: it can describe what is on the desk, but
it cannot leave to fetch another file.

The model returns a structured answer, not free text: findings, each citing
evidence IDs ([`model.go`](../internal/ai/model.go) lines 46-82).

Before a remote adapter runs, the analyzer checks the tenant's egress consent
and writes the egress audit row, and only then dispatches the call
([`rca.go`](../internal/ai/rca.go) lines 268-295). The adapter masks sensitive
values in the prompt as it sends it
([`model_http.go`](../internal/ai/model_http.go) lines 62-67 and 181-186).
[AI egress](ai-egress.md#the-order-of-events) owns consent, masking and the audit
row. A loopback model (one on the same machine) skips consent and the audit row
([`egress.go`](../internal/ai/egress.go) lines 122-126) and masking
([`model_http.go`](../internal/ai/model_http.go) lines 62-67 and 181-186). The
builtin makes no model call at all.

The model is not immune to hostile evidence. Text an attacker planted in a log
line can steer what the model writes. The model having no tools bounds the
damage, and step 4 catches the result. [AI assistant](features/ai-assistant.md#limits-on-one-answer)
states the limit in full.

### Step 4: citation integrity

**What it does.** Checks the model's output against the evidence the analyzer
gathered, and removes whatever does not hold up.

**What happens inside.** Language models sometimes *hallucinate*: they state
things that were never in their input. A steered model can also point a made-up
claim at a *real* piece of evidence. This step makes both survivable. It works
like a fact-checking editor who walks every footnote back to its source before
publication ([`rca.go`](../internal/ai/rca.go) lines 304-340):

1. **Findings.** A finding keeps only the citations whose IDs resolve to
   gathered evidence. A finding left with none is dropped
   ([`rca.go`](../internal/ai/rca.go) lines 565-587).
2. **Root cause.** The headline needs its own citations to resolve. A headline
   with none, or with only fake ones, is replaced by a fallback that makes no
   new claim, and confidence drops to `low`
   ([`rca.go`](../internal/ai/rca.go) lines 327-340 and 440-448).
3. **Content support.** A resolving ID is necessary but not enough. The
   headline must also share at least one salient term with the title or summary
   of the evidence it cites. A salient term is a run of letters or digits at
   least 3 characters long that is not a pure number or a stopword. The check is
   a deterministic term overlap, so it runs in the builtin too. A claim that
   shares nothing with the signal it points at is treated as unverified, not
   grounded ([`rca.go`](../internal/ai/rca.go) lines 472-499).
4. **Insufficient evidence.** The answer says so, with `insufficient_evidence:
   true` and `confidence: low`, when the planner found no evidence, when nothing
   that survives grounding names a fault, or when the model abstained. The
   validated citations stay with their findings, and the headline carries no
   causal claim and no citations. Evidence that is only topology, alert clears
   (`alert.resolved`) or passing probe readings is context, not a fault, so it
   gets this answer too, plus cited findings that describe what was seen
   ([`rca.go`](../internal/ai/rca.go) lines 306-340 and 448-459;
   [`model_builtin.go`](../internal/ai/model_builtin.go) lines 496-530).

The check proves that a claim points at real evidence and shares words with it.
It does not guarantee that the root cause is true: it "cannot prove semantic
entailment" ([`rca.go`](../internal/ai/rca.go) lines 469-471).

## Worked example: why is checkout slow?

This example asks one question from the command line and reads the handoff file
it produces. Every block of output below is an excerpt of a committed test
fixture, not of a live deployment.

Set the control plane address and an API token that holds `ai.query`, then ask:

```sh
export PROBECTL_API_URL=https://probectl.example.com
printf 'Paste the API token, then press Enter: ' >&2
read -rs PROBECTL_API_TOKEN; printf '\n'; export PROBECTL_API_TOKEN
probectl ai ask --handoff --body '{"question":"Why is checkout slow?"}' > checkout-handoff.md
```

`--handoff` makes exactly one `POST /v1/ai/ask` call and renders the answer as a
Markdown file. The test `TestCLIAIAskHandoffUsesOneAskAndMatchesSharedContract`
([`ai_handoff_test.go`](../internal/cli/ai_handoff_test.go) line 21) runs this
command with the same question against a stand-in server. The server returns
[`answer.json`](../test/fixtures/ai-handoff/answer.json) whatever it is asked, and
the test checks the output byte for byte against
[`handoff.en.md`](../test/fixtures/ai-handoff/handoff.en.md). The test passes at
this commit. The fixture was written to exercise escaping, so its question text
differs from the request. Excerpt of the file's receipt:

```text
## Receipt

- **Contract:** ` probectl-ai-handoff/v1 `
- **Answer ID:** ` ans/incident #42 `
- **Tenant:** ` tenant-acme `
- **Question:** Why did checkout \*slow\* after \[change\]?
- **Confidence:** ` high `
- **Insufficient evidence:** no
- **Degraded fallback:** yes
- **Model:** ` builtin `
- **Reasoning adapter:** ` builtin `
- **Reasoning execution:** ` builtin_fallback `
- **Egress consent:** ` granted `
- **Attempted adapter:** ` openai:operator-model `
- **Suppressed causal claims:** 1
```

Read it from the top:

- **`builtin_fallback`** with an attempted `openai:operator-model` is the receipt
  of an answer where a remote model was configured, was unavailable, and the
  builtin answered instead ([`rca.go`](../internal/ai/rca.go) lines 366-378).
- **Suppressed causal claims: 1** is citation integrity at the export boundary.
  The fixture's third finding cites `E404`, which is not in its evidence list, so
  the handoff leaves it out and counts it
  ([`answer.json`](../test/fixtures/ai-handoff/answer.json) lines 70-77). A live
  server's step 4 would already have dropped such a finding; the handoff repeats
  the check.

The same file records the plan. This excerpt shows steps 2 and 3, which end `blocked` and `skipped` (step 1 and the other bullets of each step are omitted):

```text
2. Check change and routing events near the selected window\.
   - **Domain:** ` events `
   - **Status:** ` blocked `
   - **Reason:** RBAC denied this read\.
3. Check bounded service metrics\.
   - **Domain:** ` metrics `
   - **Status:** ` skipped `
   - **Reason:** The source is not configured\.
```

What the planner does with the question as typed follows from the code. "Why is
checkout slow?" contains `slow`, so the planner reads incidents, metrics and
topology. It finds no dotted host name, so there is no target. The metrics source
returns nothing without an anchor, and the planner skips the topology query
([`planner.go`](../internal/ai/planner.go) lines 120-131;
[`ai_sources.go`](../internal/control/ai_sources.go) line 45). Only incidents can
answer. To read metrics and topology for the checkout service, pin the subject:

```sh
probectl ai ask --body '{"question":"Why is checkout slow?","subject":{"target":"checkout.example"}}'
```

The metrics source then matches the `server_address` label that every synthetic
probe series carries for the tested host
([`ai_sources.go`](../internal/control/ai_sources.go) lines 172-187).

## The tenant boundary is inherited

The assistant has no isolation logic of its own to get wrong. The tenant comes
from the authenticated caller, and the query type has no tenant field, so a
question cannot ask for another tenant. [AI query](ai-query.md#the-core-idea-the-query-has-no-tenant-field)
owns that design, and [AI assistant](features/ai-assistant.md) owns the
tenant-then-permissions order.

The end-to-end test `TestAIAskGroundedCitedAndTenantScoped`
([`ai_integration_test.go`](../internal/control/ai_integration_test.go) line 195)
shows it: tenant A's [incident](glossary.md#incident) becomes cited evidence in
tenant A's answer, and tenant B asks the same question and gets "insufficient
evidence", never tenant A's signals. This test needs a [Postgres](glossary.md#postgres)
database and the `integration` build tag; run it with
`go test -tags integration ./internal/control -run TestAIAskGroundedCitedAndTenantScoped`
against the test stack.

## Evidence sources

The control plane plugs one source per plane into the query engine at startup
(`buildEngineWithPolicyLoader`, [`ai.go`](../internal/control/ai.go) line 66).
[AI query: sources](ai-query.md#sources-the-four-seams-to-the-stores) owns what
each source returns, how metrics and topology anchor, and which store backs each
one. A store that is not attached contributes no evidence, and the plan step says
`skipped`.

Four facts are specific to RCA:

- **Incidents are always read**, because the correlator already joined their
  signals across planes. An incident matches when its target or prefix relates to
  the question's target or prefix, or when its title or target contains the
  target text. A question about a host therefore finds an incident opened on the
  prefix that holds it. With no subject, recent incidents all match
  ([`ai.go`](../internal/control/ai.go) lines 357-369).
- **Events use the plan's time window.** With no `range` in the request, the
  planner's last-hour window applies, so the change timeline covers the last
  hour ([`planner.go`](../internal/ai/planner.go) lines 242-252;
  [`change.go`](../internal/control/change.go)). The incident evidence export
  alone extends the change source back by the configured correlation window;
  its other evidence planes keep the incident's own range.
- **An unanchored metrics question returns no rows**
  ([`ai_sources.go`](../internal/control/ai_sources.go) lines 45 and 150-157).
- **Topology is context, never a cause by itself.** When it is the only evidence,
  the answer is "insufficient evidence" with the topology listed as cited findings
  ([`model_builtin.go`](../internal/ai/model_builtin.go) lines 496-530).

## Model adapters

A **model adapter** is the glue that speaks one provider's wire protocol. Every
adapter receives the same input (question plus evidence) and must return the same
structured, citing answer. Only the [HTTP](glossary.md#http) (Hypertext Transfer Protocol) shape differs, so swapping an adapter
never changes the trust model.

`PROBECTL_AI_MODEL_PROVIDER` selects the adapter; the providers, and why there
is no `vllm` provider, are in
[AI assistant: which model answers](features/ai-assistant.md#which-model-answers).
The wire path and authentication header of each adapter are in
[AI quickstart: choose an adapter](ai-quickstart.md#choose-an-adapter).

A non-loopback endpoint that is not `https` is refused when the control plane
starts ([`config.go`](../internal/config/config.go) lines 2100-2107). The
adapter does not follow redirects
([`model_http.go`](../internal/ai/model_http.go) lines 101-112). Both rules, and
the loopback exception, are in [AI egress](ai-egress.md#the-endpoint-you-configure).
If the adapter cannot be built at startup, the control plane logs a warning and
uses the builtin instead ([`ai.go`](../internal/control/ai.go) lines 267-270). A
configured remote model that is slow or down degrades to the builtin and the
answer says so (`degraded: true`); [AI egress](ai-egress.md#remote-provider-resilience)
describes the breaker and cache.

### The builtin engine: a librarian, not an author

The builtin synthesizer is the default and the safety net. It is a librarian: it
can sort the books it was handed and put the most relevant one in your hands, but
it cannot write a new book. Every finding it emits cites real evidence by
construction, so it cannot hallucinate. What you give up against an LLM is prose
fluency. What you keep is determinism, grounding and zero egress.

How it ranks ([`model_builtin.go`](../internal/ai/model_builtin.go) lines 34-71
and 174-201):

1. Each piece of evidence scores **10 × plane weight + 3 × severity weight**.
2. Ties break by newest first, then by evidence ID.
3. The top-scoring *fault candidate* becomes the root cause. A topology row, an
   `alert.resolved` clear, a passing probe reading and a plain measurement are not
   fault candidates (`faultCandidate` in
   [`model_builtin.go`](../internal/ai/model_builtin.go)). A measurement is a
   number that nobody judged, such as the time a connection took or how much an
   address sent. It counts as a fault only when it says so itself: a failed test, a
   device that does not answer, lost packets.
4. The answer lists up to six findings: the top signal first, then corroborating
   signals. A clear is listed as "Recovery context" and does not raise
   confidence. A passing probe series is left out of corroboration
   ([`model_builtin.go`](../internal/ai/model_builtin.go) lines 115-145).

**A question about one incident** is answered from the incident first
(`incidentSynthesis` in [`model_builtin.go`](../internal/ai/model_builtin.go)).
*What happened* is the incident's own signal that people notice: the worst on its
shallowest plane. The *most likely root cause* is a signal on a deeper plane: another
signal of the same incident, or something recorded before that, such
as a deployment. A release that came after a first slow answer and before the
failure is a suspect for the failure. When there is none, the answer says that nothing recorded before
it explains it, instead of calling the incident its own cause.

| Plane label | Plane weight |
| --- | --- |
| `change` | 6 |
| `bgp`, `routing` | 5 |
| `path`, `network` | 4 |
| `threat`, `events` | 3 |
| `metrics`, `entities`, any other label | 2 |
| `topology` | 1 |

Severity weight: `critical` 3, `warning` or `warn` 2, `info` or anything else 1.

The weights encode one piece of operator judgment: a change or a routing event
outranks a latency metric, because a metric is usually a *symptom* and a change
is usually a *cause*.

Confidence follows two facts: whether the top signal is **strong** (plane weight
of at least 5 and severity weight of at least 2) and how many distinct planes
corroborate it ([`model_builtin.go`](../internal/ai/model_builtin.go) lines
572-589):

| Top signal | Distinct planes | Confidence |
| --- | --- | --- |
| strong | 2 or more | `high` |
| strong | 1 | `medium` |
| not strong | 2 or more | `medium` |
| not strong | 1 | `low` |

The analyzer also names the cause-bearing planes that contributed no authorized
evidence, and caps confidence when the verdict rests on one plane while others
were silent, regardless of the model adapter.
[AI assistant](features/ai-assistant.md#silent-planes) owns that behavior.

The builtin is also the baseline for the RCA quality harness in
[`internal/ai/eval`](../internal/ai/eval/eval.go): a fixed set of labeled
scenarios run through the real pipeline, scored for accuracy, citation precision
and honesty. The `rca-eval` job in
[`ci.yml`](../.github/workflows/ci.yml) lines 459-462 runs it.

### Copy-paste recipes

`PROBECTL_AI_MODEL_ENDPOINT` is always the **base URL**. The adapter appends its
own wire path ([`model_http.go`](../internal/ai/model_http.go) lines 341, 384
and 439). A loopback endpoint (`127.0.0.1`, `localhost` or `::1`) counts as
**local**: it needs no egress acknowledgment and no tenant consent. Anything else
is **remote** and needs the two-gate chain in [AI egress](ai-egress.md#turning-it-on).

**Air-gapped default: set nothing.** With no `PROBECTL_AI_*` keys, Ask runs the
builtin synthesizer. This is the shipped posture.

**Ollama or vLLM on the same host.** The recipes are in
[AI quickstart, step 3](ai-quickstart.md#step-3-add-a-model-on-your-own-hardware).

**OpenAI (remote).** Take the token from your provider's console and pass it as
a secret *reference*, never as a literal value in a unit file
([Secrets](secrets.md)):

```sh
PROBECTL_AI_MODEL_PROVIDER=openai \
PROBECTL_AI_MODEL_ENDPOINT=https://api.openai.com \
PROBECTL_AI_MODEL_NAME=gpt-4o-mini \
PROBECTL_AI_MODEL_TOKEN=vault:ai/openai#key \
PROBECTL_AI_EGRESS_ACK=yes-send-tenant-data-to-the-remote-model \
  ./bin/probectl-control
```

Then each tenant must consent. Follow "Turning it on" in
[AI egress](ai-egress.md#turning-it-on). Until a tenant consents, a remote call
is refused ([What you see when it fails](#what-you-see-when-it-fails)).

**Anthropic (remote).** Same shape. The adapter sends the `x-api-key` and
`anthropic-version` headers for you ([`model_http.go`](../internal/ai/model_http.go)
lines 427-430). It adds `x-api-key` only when `PROBECTL_AI_MODEL_TOKEN` is set;
nothing at startup checks that the token is present
([`config.go`](../internal/config/config.go) lines 2096-2119).

```sh
PROBECTL_AI_MODEL_PROVIDER=anthropic \
PROBECTL_AI_MODEL_ENDPOINT=https://api.anthropic.com \
PROBECTL_AI_MODEL_NAME=<model-id-from-your-provider> \
PROBECTL_AI_MODEL_TOKEN=vault:ai/anthropic#key \
PROBECTL_AI_EGRESS_ACK=yes-send-tenant-data-to-the-remote-model \
  ./bin/probectl-control
```

**Azure OpenAI.** The code names Azure OpenAI as an OpenAI-compatible target
([`model_http.go`](../internal/ai/model_http.go) lines 32-33), so use the `openai`
recipe with your deployment's base URL. No test or fixture in the repository
exercises Azure *(unverified: the adapter appends only `/v1/chat/completions`, and
Azure's own path layout is outside this repository)*.

## The surfaces: Ask (AI) and Explain this view

The **Ask (AI)** page is an ask box and an answer built so you can judge how much
to believe it at a glance. It shows the root cause with a **confidence** badge, a
**provenance** line (which model answered, whether it was a degraded fallback,
whether the root cause was grounded, and how many signals it used), **findings**
whose citation chips jump to the underlying **evidence**, and a thumbs-up or
thumbs-down **feedback** control
([`AskPage.tsx`](../web/src/routes/AskPage.tsx) lines 468-486 and 628-662). When
the evidence does not support a conclusion, it says so plainly.

**The reasoning receipt.** Every answer contains a `reasoning` object written by
the server. Its `execution` is one of `builtin_local`, `local_adapter`,
`external_adapter` or `builtin_fallback`. It names the adapter and says whether
egress consent was `not_required` or `granted`
([`rca.go`](../internal/ai/rca.go) lines 63-80 and 366-416). The page draws its
sovereignty badge from this structured receipt only. It never guesses that a
model is local by parsing a model name
([`ExplainView.tsx`](../web/src/routes/ExplainView.tsx) lines 52-72).

**The investigation handoff.** The answer card can download a versioned Markdown
file, `probectl-ai-handoff/v1`. The download is a browser-local operation over the
answer already in memory: it makes no new API call and writes no browser storage
([`handoff.ts`](../web/src/ai/handoff.ts) lines 389-400). The file carries only a
root cause and findings whose citations resolve to evidence in that exact answer,
the answer ID, question, confidence, degraded state, the reasoning receipt, the
read-only plan, and all evidence grouped by plane with "cited by" backlinks.

The command-line tool (CLI) produces the same file with one `POST /v1/ai/ask`
call. Its flags are in
[AI quickstart: step 1](ai-quickstart.md#step-1-ask-the-first-question).

Set `PROBECTL_LOCALE` to `en`, `es` or `ar` to choose the handoff's static
headings and limitation text ([`handoff.go`](../internal/ai/handoff.go) lines
212-221 and 361-372). Every file is marked point-in-time and non-authoritative.
It is evidence for a handoff, not live state, remediation approval or permission
to act, so re-open probectl and re-authorize the cited sources before you decide.
The Go renderer and the TypeScript renderer both check themselves against the
shared fixtures in [`test/fixtures/ai-handoff/`](../test/fixtures/ai-handoff/)
(`TestRenderHandoffMatchesSharedGoldenContract`).

**Explain this view.** The button (**Explain this incident** in the incident room) appears in the incident room, Explorer, Path,
Topology and each tab of the Planes page
([`IncidentRoom.tsx`](../web/src/routes/IncidentRoom.tsx) line 620,
[`ExplorerPage.tsx`](../web/src/routes/ExplorerPage.tsx) line 1220,
[`PathPage.tsx`](../web/src/routes/PathPage.tsx) line 1361,
[`TopologyPage.tsx`](../web/src/routes/TopologyPage.tsx) line 486,
[`PlanesPage.tsx`](../web/src/routes/PlanesPage.tsx) line 372). It needs the
`ai.query` permission. Clicking it sends the view's pivot context (the time
range, the filters and the selected entity) as the request's `subject` and
`range`, and draws the answer in an inline inspector without leaving the page
([`ExplainView.tsx`](../web/src/routes/ExplainView.tsx) lines 35-50 and 92-111).
The inspector checks citations again before it draws them: a headline or finding
shows only when all its citations resolve to evidence in that exact response,
and anything else is replaced by an insufficient-evidence explanation
([`explanationGrounding`](../web/src/routes/explanationGrounding.ts), used at
[`ExplainView.tsx`](../web/src/routes/ExplainView.tsx) line 20). The server is
the authority. The second check keeps the browser safe if it gets a stale cached
response or a malformed payload from a proxy.

Two neighbors live on other pages. The **current identity pivot** on an IP in a
cited signal is documented in [Explorer](explorer.md); it does not edit the cited
signal or the answer. The **investigation journal**, where a human saves a note
or an evidence checkpoint in the incident room, is documented in
[Incident evidence](incident-evidence.md#the-investigation-journal).

## API

Two routes carry the feature. Both require the `ai.query` permission
([`v1.go`](../internal/control/v1.go) lines 210 and 230). The caller's read
permissions then scope the evidence further, per plane, so two users with
different roles can ask the same question and correctly get differently grounded
answers.

### `POST /v1/ai/ask`

The body is `{question, subject?, range?}`.

| Field | Rule |
| --- | --- |
| `question` | Required. The length limit and its error are in [AI quickstart](ai-quickstart.md#step-1-ask-the-first-question). |
| `subject` | A JSON (JavaScript Object Notation) object whose values are strings. It can pin `target`, `prefix`, `node`, `incident_id`, `path_test_id` or view filters. It may not carry `tenant`, `tenant_id` or `evidence_id` (the check lower-cases the key and treats `-` as `_`): the request is rejected, because tenant scope comes only from the authenticated principal and evidence IDs come only from authorized queries. |
| `range` | Optional. `start` and `end` must both be present, as RFC 3339 (the internet date-time standard) timestamps, with `start` not after `end`. |

The answer is an `Answer` ([`rca.go`](../internal/ai/rca.go) lines 30-61):

| Field | Meaning |
| --- | --- |
| `id`, `tenant`, `question`, `model` | The answer's ID, the caller's tenant, the question and the adapter name. |
| `root_cause`, `root_cause_citations`, `root_cause_grounded` | The headline, its validated citations, and whether it passed step 4. |
| `confidence` | `low`, `medium` or `high`. |
| `findings` | Statements, each with `citations` of `evidence_id`. |
| `evidence` | The gathered signals: `id`, `domain`, `plane`, `severity`, `title`, `summary`, `ref`, `occurred_at` and an allow-listed `fields` object. A collection with no rows is `[]`, never `null`. |
| `investigation_plan` | The bounded read-only receipt from step 1. |
| `reasoning` | The execution receipt described in [Surfaces](#the-surfaces-ask-ai-and-explain-this-view). |
| `degraded`, `insufficient_evidence` | A fallback answered; nothing grounded survived. |
| `silent_planes` | Planes that said nothing. See [AI assistant](features/ai-assistant.md#silent-planes). |

### `POST /v1/ai/feedback`

The body is `{answer_id, rating, comment?, question?}` and the success response is
`204`. `rating` is `up` or `down`. The comment may be at most 2,000 characters
([`feedback.go`](../internal/ai/feedback.go) lines 44-51;
[`ai.go`](../internal/control/ai.go) lines 568-592). The question is stored
redacted, and only while answers are kept; feedback ages out with the answers.
Feedback is stored for the
tenant under row-level security ([RLS](glossary.md#rls)): the database itself
filters every row by tenant, with `FORCE ROW LEVEL SECURITY` on the table
([`0015_ai_feedback.sql`](../migrations/0015_ai_feedback.sql) lines 20-25).

When answer persistence is on, an `answer_id` that this tenant was not issued
returns `404` ([`ai.go`](../internal/control/ai.go) lines 610-617). With
persistence off there is no ledger of issued IDs, so that check does not run.

### Audit, limits and persistence

- **Audit.** The two routes write the audit events `ai.ask` and `ai.feedback` to
  the tenant's tamper-evident audit log ([`audit_policy.go`](../internal/control/audit_policy.go)
  lines 605-606; [Audit](audit.md)). The `ai.ask` record is written before the
  answer leaves: if it cannot be saved, the request gets `503` and no answer. The
  row stores the question after redaction and the flag
  `question_redacted` ([`ai.go`](../internal/control/ai.go) `aiAskAuditData`). The `ai.feedback` write happens in the
  same transaction as the feedback row, so a failed audit write fails the request
  ([`ai.go`](../internal/control/ai.go) lines 621-626).
- **Repeats.** Send an `Idempotency-Key` header with a question to make it safe to
  send again after a lost response. For ten minutes a repeat of the same request by
  the same person with the same key returns the first answer, with the header
  `Idempotent-Replayed: true`, and counts as one question. It is audited again. A
  repeat while the first is being answered gets `409`, and the key with another
  question gets `422`. Someone who has lost a right in between is answered anew, as
  are questions about a path. The answer waits sealed with the tenant's key
  ([`ai_replay.go`](../internal/control/ai_replay.go)). The console does this for you.
- **Concurrency.** The process-wide backstop
  [`PROBECTL_AI_MAX_CONCURRENT`](configuration.md#ai-assistant) refuses a request
  beyond its limit with `429`; [AI assistant](features/ai-assistant.md#limits-on-one-answer)
  owns the behavior. The per-tenant fairness budget wraps the whole analysis when
  a fairness gate is configured ([Fairness](fairness.md);
  [`ai.go`](../internal/control/ai.go) line 444;
  [`fairnessapi.go`](../internal/control/fairnessapi.go) lines 55-87).
- **Persistence.** [`PROBECTL_AI_PERSIST_ANSWERS`](configuration.md#ai-assistant)
  stores a privacy-minimized copy of each answer for the tenant, with the model
  name and a hash of the AI configuration that produced it, so you can answer
  "what did the AI tell us that day?". The hash covers the provider, endpoint,
  model, evidence cap and redaction settings, never the token
  ([`ai.go`](../internal/control/ai.go) lines 558-566). The live response is
  unchanged. The stored copy, like the `ai.ask` audit row, has prompts, IP
  addresses, emails, secrets and your custom patterns replaced by tokens before it
  enters Postgres ([`redact.go`](../internal/ai/redact.go) lines 232-265).
  [`PROBECTL_AI_ANSWER_RETENTION`](configuration.md#ai-assistant) prunes old
  copies, and it runs only when a new answer is written
  ([`ai.go`](../internal/control/ai.go) lines 512-532). It prunes only the
  tenant that wrote the answer, in the same transaction as the save, with a
  cutoff taken at statement time
  ([`aianswers.go`](../internal/store/aianswers.go) lines 66-79). The values, including
  `0` and negative, are in [Configuration](configuration.md#ai-assistant).
  Persistence is
  best-effort and never blocks or alters the answer. Answers that read path-health or
  current configuration evidence are not persisted
  ([`ai.go`](../internal/control/ai.go) line 470).

### What you see when it fails

| You see | Cause | Evidence |
| --- | --- | --- |
| `422` validation error | Empty or over-long question, a forbidden `subject` key, or a bad `range` | [`ai.go`](../internal/control/ai.go) lines 406-423; [`errors.go`](../internal/control/errors.go) line 50 |
| `400` | The body is not valid JSON, has an unknown field, or has trailing JSON after the object (the decode is strict) | [`v1.go`](../internal/control/v1.go) lines 990-995; [`body.go`](../internal/httpbody/body.go) lines 111-137 |
| `413` | The request body is over the size cap | [`v1.go`](../internal/control/v1.go) lines 992-994; [`body.go`](../internal/httpbody/body.go) lines 111-137 |
| `401` | No authenticated principal or no tenant | [`ai.go`](../internal/control/ai.go) lines 399-403 |
| `403`, "remote AI model egress is disabled for this tenant" | A remote model is configured and the tenant has not consented | [`ai.go`](../internal/control/ai.go) lines 454-457 |
| `429` with `Retry-After: 1` | The process-wide concurrency cap, or the tenant fairness gate | [`ai.go`](../internal/control/ai.go) lines 458-463 |
| An investigation step with status `skipped` and "this source could not be read, so the answer leaves it out" | One store failed. The answer uses the others, and the control plane log names the store's error and the tenant | [`rca.go`](../internal/ai/rca.go), `Analyze` |
| `503`, "the AI assistant is temporarily unavailable" | Any other analysis error, including when no source could be read | [`ai.go`](../internal/control/ai.go) lines 464-465; [`rca.go`](../internal/ai/rca.go), `Analyze` |
| `404` on feedback | Unknown or foreign `answer_id` while persistence is on | [`ai.go`](../internal/control/ai.go) lines 610-617 |
| An answer with `insufficient_evidence: true` | Step 4 found nothing grounded, or the tenant has no matching evidence | [`rca.go`](../internal/ai/rca.go) lines 329-335 |
| An answer with `degraded: true` | The configured model was unavailable and the builtin answered | [`rca.go`](../internal/ai/rca.go) lines 331-333 |

## What it deliberately does not do

- **It does not let the model touch the network or take actions.** There are no
  model tools, no autonomous remediation and no unbounded agent loop. The
  investigation plan sequences only read-only, typed queries through the
  tenant-and-permission query layer. Remediation is a separate, human-gated,
  proposal-only path ([Remediation](remediation.md)).
- **The investigation journal is not model memory.** A person chooses and writes
  each note. Reading or writing the journal never invokes a model, tool, runbook
  or remediation action ([Incident evidence](incident-evidence.md#the-investigation-journal)).
- **It does not trust the model for isolation or truth.** Tenant and permission
  checks run before the model sees anything, and citation integrity runs after.
  Swapping models cannot weaken either.
- **It does not phone home by default.** The default engine is local, and a remote
  model is an opt-in that [AI egress](ai-egress.md) gates.
- **The downloaded handoff is not a live share or an authority token.** It holds
  no credential and grants no access. It is a point-in-time copy whose cited
  records can age, be deleted by retention or become inaccessible after a role
  change.

## See also

- [AI assistant](features/ai-assistant.md): the overview, the silent-plane rule and the limits on one answer.
- [AI quickstart](ai-quickstart.md): the step-by-step setup, from the first question to a remote model.
- [AI query](ai-query.md): the semantic query engine this pipeline is built on.
- [AI egress](ai-egress.md): what leaves the network when you connect a remote model.
- [AI authoring](ai-authoring.md): turning natural language into test configurations (propose-only).
- [MCP](mcp.md) (Model Context Protocol): exposing RCA and queries to external AI clients as tools.
