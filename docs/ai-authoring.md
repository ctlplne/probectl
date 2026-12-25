# AI test authoring and auto-discovery

> - **Kind:** Reference
> - **What it is:** The reference for the two routes that propose a synthetic test for you to approve: `POST /v1/ai/author` turns a plain-English request into a test configuration, and `POST /v1/ai/discover` finds targets in your own telemetry that no test covers yet.
> - **Why it exists:** Writing a test configuration by hand means knowing the test type, the target form, the interval and the timeout. These two routes fill the form in, check it, and hand you a proposal. A person still creates the test.
> - **Use it when:** You are using or integrating `/v1/ai/author` or `/v1/ai/discover`, checking what the permissions and limits are, or reviewing why a proposal can never create a test on its own.
> - **Read before:** [The AI assistant](features/ai-assistant.md), for how the four AI features fit together, and [Using the AI](ai-quickstart.md), to connect a model.
> - **Read after:** [AI egress](ai-egress.md), for the consent, redaction and audit that guard a remote model, and [Configuration](configuration.md#ai-assistant), for the `PROBECTL_AI_*` keys.

## AI test authoring

A synthetic test (a [canary](glossary.md#canary) running on a schedule) sends real probe traffic at a target and records whether it worked. This page covers two ways to get one without writing its configuration by hand:

- **Authoring** reads a request such as "ping 9.9.9.9 from every site" and proposes a configuration.
- **Discovery** reads what probectl already observed ([incidents](glossary.md#incident), traffic, the service map and the names your resolvers answered) and proposes tests for targets that have none.

Both are **propose-only**. They return a proposal and never create a test. [The AI overview](features/ai-assistant.md#how-they-fit-together) states this rule for all AI features; the code that returns the proposals is [`author.go:55-65`](../internal/ai/author/author.go) and the handlers are in [`authoring.go`](../internal/control/authoring.go). You review the proposal, then create the test yourself through `POST /v1/tests`, the command-line interface (CLI) or the Targets page. Creation is human-gated, so a wrong guess from a model, a heuristic or a prompt injection (instructions hidden in text the system reads) costs you one proposal to decline.

### How a proposal is made

Every proposal passes the same steps, in this order.

| Step | What happens inside | Where |
| --- | --- | --- |
| 1. Check the caller | The route requires the `test.write` permission, after the [tenant](glossary.md#tenant) boundary. | [`v1.go:228-229`](../internal/control/v1.go) |
| 2. Propose | An **author** turns the prompt into a candidate configuration. Discovery turns observations into candidates. | [`author.go:55-65`](../internal/ai/author/author.go), [`discovery.go:59-98`](../internal/ai/author/discovery.go) |
| 3. Clean | `testspec.Clean` normalizes the candidate, then validates it. | [`spec.go:158-164`](../internal/testspec/spec.go) |
| 4. Return | Only a candidate that passed step 3 is returned. | [`author.go:60-64`](../internal/ai/author/author.go), [`discovery.go:80-83`](../internal/ai/author/discovery.go) |

An invalid or malformed configuration never reaches you. If step 3 fails, authoring returns an error and discovery drops that candidate silently. A model that answers with broken JSON, or with a configuration that breaks a rule, is rejected the same way.

`testspec.Clean` is the one schema every producer of a test uses: the REST (representational state transfer) [API](glossary.md#api), the web user interface (UI), authoring and discovery ([`spec.go:7-13`](../internal/testspec/spec.go)). A configuration valid in one place is valid in all of them.

| Field | Normalize does | Validate requires |
| --- | --- | --- |
| `name` | trims whitespace | 1 to 200 characters ([`spec.go:99-101`](../internal/testspec/spec.go)) |
| `type` | trims and lowercases | one of `browser`, `dns`, `http`, `icmp`, `noop`, `sip`, `tcp`, `udp`, `voice` ([`spec.go:37-40`](../internal/testspec/spec.go)); A2A uses brokered sessions instead |
| `target` | trims whitespace | non-empty for every type except `noop` ([`spec.go:105-115`](../internal/testspec/spec.go)) |
| `interval_seconds` | `0` becomes 60 | 1 to 86400 ([`spec.go:116-118`](../internal/testspec/spec.go)) |
| `timeout_seconds` | `0` becomes 3 | 1 to 300 ([`spec.go:119-121`](../internal/testspec/spec.go)) |
| `params` | unchanged | the path-change and routing-probe rules ([`spec.go:122-136`](../internal/testspec/spec.go)) |

The defaults are the constants in [`spec.go:47-48`](../internal/testspec/spec.go). Both authors set `enabled` to `true` ([`author.go:142`](../internal/ai/author/author.go), [`author.go:264`](../internal/ai/author/author.go)).

### Authoring: plain English to a configuration

`POST /v1/ai/author` takes `{"prompt": "..."}`. Which author answers depends on the model setting.

| Author | When it runs | What it does |
| --- | --- | --- |
| `heuristic` | The model provider is the default built-in one ([Configuration](configuration.md#ai-assistant)), or the model adapter could not be built | A fixed set of rules, no model and no network call ([`authoring.go:28-41`](../internal/control/authoring.go), [`model_builtin.go:32`](../internal/ai/model_builtin.go)) |
| the model's name | `PROBECTL_AI_MODEL_PROVIDER` selects a model | Asks the [LLM](glossary.md#llm) (large language model) for strict JSON (JavaScript Object Notation) ([`author.go:235-267`](../internal/ai/author/author.go)) |

The `source` field of the proposal names the author. The provider keys are in [Configuration](configuration.md#ai-assistant). If the adapter cannot be built, the [control plane](glossary.md#control-plane) logs a warning and falls back to the heuristic ([`ai.go:267-270`](../internal/control/ai.go)).

**The heuristic author** is deterministic and works with no network, so it is air-gapped by construction. It tries four rules in a fixed order and uses the first that matches ([`author.go:106-139`](../internal/ai/author/author.go)):

1. A URL (uniform resource locator, starting `http://` or `https://`) becomes an `http` test on that URL.
2. An [IP](glossary.md#ip) address becomes an `icmp` test. A port in the prompt (`port 5432` or `:5432`) makes it `tcp`, or `udp` if the prompt says "udp". Without a port, "http", "https", "web", "login" or "site" makes it `http` unless a reachability word ("ping", "icmp", "reachab", "alive") appears, which wins.
3. A hostname becomes an `http` test on `https://<host>`, unless the prompt carries a port (`tcp` or `udp`), a [DNS](glossary.md#dns) word ("dns", "resolve", "lookup", "nameserver", giving `dns`) or a reachability word (`icmp`) ([`author.go:167-178`](../internal/ai/author/author.go)).
4. A well-known service name maps to a fixed host over `https`. The nine names are in [`author.go:94-104`](../internal/ai/author/author.go).

Words such as "every 2 minutes" or "each half hour" set how often the test runs.

If none of the four matches, the route returns [HTTP](glossary.md#http) 422 with "no hostname, IP, or URL found" and a hint to include one or to configure a model ([`author.go:137`](../internal/ai/author/author.go)).

**The model-backed author** sends one system prompt and your request, strips any code fence from the reply, and parses the JSON. The system prompt names five types: `icmp`, `tcp`, `udp`, `dns` and `http` ([`author.go:235-238`](../internal/ai/author/author.go)). The prompt only asks. `testspec.Clean` is what decides, and it accepts all nine types in the table above. The model's reply is data, never an instruction. A remote model the tenant has not consented to returns HTTP 403 with the consent message the root-cause assistant uses. A transport failure or an unreachable provider returns HTTP 503 (`Propose` in [`author.go`](../internal/ai/author/author.go), `handleAIAuthor` in [`authoring.go`](../internal/control/authoring.go)). Unparseable JSON returns 422 ([`author.go:255-257`](../internal/ai/author/author.go)).

A remote model receives your prompt, so authoring rides the same egress gate as the other AI features: per-tenant consent, redaction and an egress audit row. A loopback model needs no consent ([`egressgate.go:153-181`](../internal/ai/egressgate.go)). [AI egress](ai-egress.md) owns that behaviour, including the order of audit and masking. The heuristic needs none of it.

Redaction hides your target from a remote model: `https://payroll.example.com/login` reaches it as `https://[host:…]/login`, so the model can only name the target by that token. In the reply to that one request, the host and address tokens your own prompt produced are mapped back to what you typed, so the proposal names your target (`restoreTargets` in [`egressgate.go`](../internal/ai/egressgate.go)). Nothing more leaves: the model still sees only tokens. Every other masked value (a secret, an email address, a card number) stays masked in the proposal, and a token your prompt did not produce stays as it is.

The proof is [`TestShippedModelAuthoringThroughAStandInModel`](../internal/ai/model_authoring_shipped_integration_test.go). It runs the shipped control plane against an OpenAI-compatible stand-in model: a test server that answers the way a model following the system prompt would, not a real model. With the stand-in on loopback, the proposal is the model's answer, schema-checked and named by its source, through the API, the CLI and the Targets page in both themes. Nothing is created until a person confirms. A reply that opts its own test into private targets is not consent, and a reply that breaks the schema or is not JSON is refused. A failed provider is a 503, and the audit records each proposal's target, never the prompt. With the stand-in remote, reached over verified [TLS](glossary.md#tls) through the deployment's egress proxy, a tenant without consent is refused and nothing is sent. Once the tenant consents, only the masked prompt leaves. The proposal names the typed target, the page address in the model's rationale stays masked, and each step is in the tenant's audit chain.

### Discovery: targets nobody tests yet

`POST /v1/ai/discover` takes no body and returns `{"proposals": [...]}`. It reads four sources for the caller's [tenant](glossary.md#tenant), each behind its own permission.

| Source | Permission needed besides `test.write` | What is read |
| --- | --- | --- |
| [Incident](glossary.md#incident) targets | `incident.read` | The 500 most recent incidents, minus outage-scope incidents ([`authoring.go:115-119`](../internal/control/authoring.go), [`incidents.go:130`](../internal/store/incidents.go), [`incidents.go:191-208`](../internal/store/incidents.go)) |
| Flow destinations | `flow.read` | The top 20 destination addresses of the last hour ([`authoring.go:85-89`](../internal/control/authoring.go), [`authoring.go:160-171`](../internal/control/authoring.go)) |
| Service map | `topology.read` | The busiest [eBPF](glossary.md#ebpf) service-map destinations of the last hour (`discoverServiceObservations` in [`authoring.go`](../internal/control/authoring.go)) |
| Resolver names | `threat.read` | The 20 registered domains your bound resolvers answered most over the kept days, each with at least 2 lookups (`discoverDNSObservations` in [`resolver_dns_names.go`](../internal/control/resolver_dns_names.go)); see [Resolver names](#resolver-names) |

For each source, [RBAC and ABAC](glossary.md#rbac-and-abac) both apply: an attribute-based deny overrides the role grant, and a caller who lacks one source still gets proposals from the others ([`authoring.go:110-119`](../internal/control/authoring.go), `discoverPermittedSources` in [`authoring.go`](../internal/control/authoring.go)). A caller with none of the extra permissions gets an empty list. The tenant comes from the authenticated principal, never from the request, and the flow-store query carries it again ([`authoring.go:106-109`](../internal/control/authoring.go), [`authoring.go:164-169`](../internal/control/authoring.go)).

Discovery then runs these rules ([`discovery.go:59-98`](../internal/ai/author/discovery.go)):

| Rule | Behaviour |
| --- | --- |
| Threshold | The library defaults are a minimum count of 2 and a cap of 20 ([`discovery.go:46-51`](../internal/ai/author/discovery.go)); the route overrides the minimum to 1 for incidents ([`authoring.go:197`](../internal/control/authoring.go)). An incident target counts from one sighting. A flow destination needs at least 2 stored flow records in the window, and a resolver name at least 2 lookups over the kept days ([`authoring.go:88`](../internal/control/authoring.go), [`authoring.go:174-176`](../internal/control/authoring.go), [`resolver_dns_names.go`](../internal/control/resolver_dns_names.go)). |
| Skip prefixes | A bare [CIDR](glossary.md#prefix) range such as `192.0.2.0/24` is never proposed: a prefix is watched by routing monitoring, not probed. Discovery proposes hosts only ([`discovery.go:103-106`](../internal/ai/author/discovery.go)). |
| Skip labels | An incident is also raised about a pair of hosts, a device policy or a service level. Its target is then a label, not an address, so it is never proposed. An incident target must be an IP address, a dotted name, a name with a port, or a web address (`Addressable` in [`target.go`](../internal/testspec/target.go)). |
| Choose a type | A target that starts with `http` stays `http`. Otherwise the observation's port decides: 443 gives `http` on `https://<host>`, 80 gives `http`, 53 gives `dns`, any other port gives `tcp`, or `udp` when the traffic was [UDP](glossary.md#tcp-and-udp). With no port, a bare IP gives `icmp` and anything else gives an `https://<host>` check. An incident target such as `host:443` has its port stripped and becomes `https://host` ([`discovery.go:107`](../internal/ai/author/discovery.go), [`discovery.go:113-132`](../internal/ai/author/discovery.go)). |
| Dedup | Every target is cut to its lowercase host. A proposal is dropped if an existing test, or an earlier proposal, has the same host. A resolver name is also dropped when a test covers any name under it: a test of `https://status.example.com` covers `example.com` ([`discovery.go`](../internal/ai/author/discovery.go), `Discover`). |
| Rank | The score is the sighting count, plus 2 for ports 443, 80 and 53. Higher scores come first, and ties sort by target ([`discovery.go:88-93`](../internal/ai/author/discovery.go), [`discovery.go:139-146`](../internal/ai/author/discovery.go)). |
| Cap | At most 20 proposals are returned. When more pass, each source gives its best remaining proposal in turn until 20 are kept, so resolver lookups or flow records, whose counts run in thousands, cannot crowd out incidents seen once; the kept list stays in score order (`fairShare` in [`discovery.go`](../internal/ai/author/discovery.go)). |

A flow destination carries the service its traffic used. For the destinations that pass the threshold, the route reads which destination port and transport carried the most flows in the same hour ([`authoring.go`](../internal/control/authoring.go), `discoverFlowServices`). That service counts only when it is TCP or UDP, carries at least half of the destination's flows and sits below port 32768, where ephemeral ports start. A destination with mostly TCP 443 traffic becomes an [HTTPS](glossary.md#tls) check of the address, and one with mostly UDP 123 becomes a UDP check of port 123. A client that only receives replies, a host with no dominant service, and ICMP-only traffic keep no port and become `icmp` proposals. If the store cannot answer that read, the route logs it and proposes the addresses alone. Each proposal carries a `source` (`incident`, `flow`, `service` or `dns`), a `score` and a rationale such as "Observed 9× on the flow plane with no monitoring test; suggest icmp." A resolver name reads "Looked up 30× through your resolvers with no test covering it; suggest dns." (`suggest` in [`discovery.go`](../internal/ai/author/discovery.go)).

The thresholds, the one-hour window and the caps of 20 are constants in the code. They have no configuration key, so this page is their only home. How long resolver names are kept is the one exception: `PROBECTL_DNSTAP_NAME_DAYS`.

Two failures behave on purpose. If the flow store fails, the route returns HTTP 503 "flow-derived discovery is temporarily unavailable" rather than an empty list that looks like "nothing to suggest"; a failed resolver-name read returns 503 "resolver-name discovery is temporarily unavailable" the same way ([`authoring.go:170-172`](../internal/control/authoring.go), [`authoring_test.go:285-297`](../internal/control/authoring_test.go)). Incident targets that are aggregate outage scopes (an [ASN](glossary.md#asn), a country or a region code) are filtered out, but an outage that names a real test endpoint stays eligible ([`incidents.go:191-208`](../internal/store/incidents.go)).

The [eBPF](glossary.md#ebpf) service map feeds discovery too, for a caller with
`topology.read` (`discoverServiceObservations` in [`authoring.go`](../internal/control/authoring.go)).
The busiest destination workloads of the last hour, each with its port and
connection count, become `service` observations; at least 2 connections, at
most 20. An HTTP edge on a port other than 80 or 443 is proposed as an
`http://<workload>:<port>` check; HTTPS on 443 as `https://<workload>`; any
other port as a TCP check of `<workload>:<port>`. If the service-map store
cannot answer, the route returns 503. Prefixes are never proposed, as above.

### Resolver names

The names your users look up are a list of what they depend on. A resolver
you bind to probectl, with `probectl dnstap listen --lookups` beside it
([Resolver DNS evidence](resolver-dnstap.md)), sends each minute of client
lookups to the control plane, already reduced on the resolver host to the
registered domain (`portal.example.com` becomes `example.com`). The
[NDR](glossary.md#ndr) detectors ([NDR-lite detection engine](ndr.md)) judge the minute first. Then the control plane counts
the minute's names for discovery ([`resolver_dns_names.go`](../internal/control/resolver_dns_names.go),
[`store/resolver_dns_names.go`](../internal/store/resolver_dns_names.go)):

| What | Behaviour |
| --- | --- |
| What is kept | Per tenant and UTC day: each registered domain, how many lookups it had and when it was last seen. No client address, query type, answer or resolver name is kept. |
| What is never kept | Names in the reverse-lookup tree (`.arpa`, including `home.arpa`), `.local`, `.localhost`, `.invalid` and `.onion` names, single-label names, and names whose label was replaced by the `{id}` placeholder. None of them is a test target. |
| How long | `PROBECTL_DNSTAP_NAME_DAYS` days, 7 by default, 0 to 30 ([Configuration](configuration.md#ndr-lite-detection)). `0` keeps none. Each row carries the expiry it was written with: a write prunes the tenant's expired rows, and the daily tenant retention sweep removes the rest even when no resolver writes again. Discovery never reads an expired row. |
| Counted once | A resolver minute counts once. A minute the listener sends again, to another control-plane replica or after a restart, adds nothing: the control plane remembers each counted minute for four hours, keyed by a digest of the resolver's source reference. |
| Bound | At most 10,000 distinct names per tenant per day. Once a day is full, names it already holds keep counting, and the busiest new names fill whatever room is left; the rest are counted in `probectl_resolver_dns_names_left_total`. |
| Who reads them | Discovery reads them only for a caller with `threat.read`, because they come from the security plane's lookup feed. They are tenant data: row-level security bounds both tables, and tenant export and deletion include them. A per-person erasure has nothing to match, because no person-identifying field is kept. |
| When a write fails | The minute still reaches the detectors and its receipt. The failure is logged with a bounded class (never a name) and counted as `failed` in `probectl_resolver_dns_name_minutes_total`, whose other outcomes are `counted` and `repeated`. |
| Turned off | Lookups reach the control plane only while the NDR plane is on (`PROBECTL_NDR_ENABLED`, the default). With it off, or with `PROBECTL_DNSTAP_NAME_DAYS=0`, discovery has no resolver names. |

A name becomes a `dns` test of the registered domain, unless a test already
covers that domain or a name under it. Adding the suggestion creates exactly
that test; nothing is created until you press "Add".

The proofs: [`TestResolverNamesCountOncePerTenantAndProposeDNSTests`](../internal/control/resolver_dns_names_integration_test.go)
and [`TestResolverNamesKeepTheBusiestNewNamesWhenADayIsFull`](../internal/control/resolver_dns_names_integration_test.go)
run on [PostgreSQL](glossary.md#postgres), and [`TestShippedResolverNamesSuggestDNSTestsInTheirTenant`](../internal/threat/resolver_names_discovery_shipped_integration_test.go)
runs the shipped stack. In it, two tenants each run the shipped listener
beside their resolver. Each tenant is offered DNS tests for its own busy names
through the API, the CLI (only with `threat.read`) and the Targets page in
both themes. Adding one creates that DNS test, and the names survive a
control-plane restart.

## Reference

### Routes

| Route | Permission | Body | Success | Errors |
| --- | --- | --- | --- | --- |
| `POST /v1/ai/author` | `test.write` | `{"prompt": "..."}`, 1 to 2000 characters after trimming | 200 with `spec`, `rationale`, `source` | 422 empty or oversized prompt, or no valid configuration; 503 model unavailable ([`authoring.go:52-83`](../internal/control/authoring.go)) |
| `POST /v1/ai/discover` | `test.write`, plus `incident.read`, `flow.read`, `topology.read` and `threat.read` for their sources | none | 200 with `proposals` | 503 flow, service-map or resolver-name store unavailable; 401 no tenant ([`authoring.go`](../internal/control/authoring.go)) |

The route table is [`v1.go:228-229`](../internal/control/v1.go), and the contract is `/v1/ai/author` and `/v1/ai/discover` in [`openapi.json`](../internal/control/openapi.json).

### Audit

Each successful authoring call writes an `ai.author` audit event holding the proposed type and target, not the prompt ([`authoring.go:74-80`](../internal/control/authoring.go)). The event goes into the tenant's tamper-evident audit stream, and the route audit policy marks it a sensitive read ([`audit_policy.go:208`](../internal/control/audit_policy.go), [`audit_policy.go:575`](../internal/control/audit_policy.go)). Discovery is recorded as an operational route ([`audit_policy.go:220`](../internal/control/audit_policy.go), [`audit_policy.go:576`](../internal/control/audit_policy.go)). The write happens only when the control plane has a database pool ([`authoring.go:74`](../internal/control/authoring.go)). If the write fails, the control plane logs a warning and still returns the proposal ([`authoring.go:77-79`](../internal/control/authoring.go)).

### Surfaces

| Surface | How it works |
| --- | --- |
| Targets page | An "Author with AI" box (describe, then "Propose a test", then "Create test") and a "Suggested to monitor" list (each with an "Add" button named after its target, such as "Add example.com"). An authored proposal also offers "View as YAML" (YAML Ain't Markup Language) to review the exact configuration before you create it ([`AuthoringPanel.tsx:138`](../web/src/routes/AuthoringPanel.tsx)). Creation sends the proposal's name, type, target, interval, timeout, enabled state and parameters unchanged, apart from the private-target opt-in below ([`authoring.ts:60-70`](../web/src/api/authoring.ts)). Without `test.write` the panel shows a read-only message ([`AuthoringPanel.tsx:158-258`](../web/src/routes/AuthoringPanel.tsx)). |
| CLI | `probectl ai author` and `probectl ai discover` call the two routes ([`surfaces.go:138-141`](../internal/cli/surfaces.go)). Neither creates a test. |

### Private and loopback targets

A proposal can name a private or loopback address. Creating a test against one needs three things, and generated output counts as none of them.

1. The operator holds `test.allow_private`. Without it the page says that only an administrator may allow it, and the button stays off ([`AuthoringPanel.tsx:73`](../web/src/routes/AuthoringPanel.tsx), [`auth.go:42`](../internal/control/auth.go)).
2. The operator ticks the checkbox for that one proposal, which the page shows when the target looks like an address inside a network. It starts unticked, the button stays off until then, and the page deletes any `allow_private_targets` the proposal carried ([`AuthoringPanel.tsx:76-80`](../web/src/routes/AuthoringPanel.tsx)).
3. The receiving agent sets `test_sync.allow_private_targets: true` ([`config.go:98-101`](../internal/agent/config.go)).

The control plane enforces the permission again when the test is created (`guardAllowPrivate`, [`v1.go:689`](../internal/control/v1.go), called at [`v1.go:597`](../internal/control/v1.go) and [`v1.go:653`](../internal/control/v1.go)).

## Worked example

This example follows one tenant through both routes with reserved example values. The inputs and outputs are the assertions of tests in the repository, run at this commit. The CLI help text and the test results below are recorded output.

**Step 1: find the commands.** `probectl ai` with no subcommand prints the list and exits with status 2. Each subcommand takes `--body`:

```sh
go run ./cmd/probectl ai
```

```text
ai — AI/RCA and authoring

Subcommands:
  ask                POST /v1/ai/ask
  author             POST /v1/ai/author
  discover           POST /v1/ai/discover
  feedback           POST /v1/ai/feedback

Flags: --query k=v (repeatable), --body JSON, global --json
```

```sh
go run ./cmd/probectl ai discover -h
```

```text
usage: POST /v1/ai/discover [--query k=v] [--body JSON | --body-file <0600-file|->]
propose tests for uncovered incident targets and the flow, service-map and resolver-name sources you may read; never creates tests
```

**Step 2: author a test.** With a control plane running and the heuristic author active, you send a request like this. The help text above shows the flags, and the proposal shape is the `Proposal` type ([`author.go:25-29`](../internal/ai/author/author.go)):

```sh
probectl ai author --body '{"prompt": "monitor https://api.example.com/health"}'
```

This example runs the help text and the tests, not a live control plane. The test [`TestHandleAIAuthor`](../internal/control/authoring_test.go) sends the same prompt to the real handler and asserts HTTP 200, `spec.type` of `http` and a non-empty `source`. Its other two cases assert HTTP 422 for a blank prompt and for "make everything good", which has no target. [`TestHeuristicAuthoring`](../internal/ai/author/author_test.go) pins what the heuristic proposes:

| Prompt | `type` | `target` contains |
| --- | --- | --- |
| `monitor https://api.example.com/health` | `http` | `api.example.com` |
| `ping 8.8.8.8 every minute` | `icmp` | `8.8.8.8` |
| `ping 9.9.9.9 from every site` | `icmp` | `9.9.9.9` |
| `check DNS resolution for example.com` | `dns` | `example.com` |
| `tcp connect to db.internal port 5432` | `tcp` | `db.internal:5432` |
| `is shop.example.com up?` | `http` | `shop.example.com` |
| `check Salesforce login from every branch` | `http` | `salesforce.com` |

**Step 3: discover.** [`TestHandleAIDiscoverFlowQueryIsBoundedAndProposeOnly`](../internal/control/authoring_test.go) gives the flow store two destinations: `203.0.113.10` with 9 flow records and `203.0.113.11` with 1. It asserts that the flow query used the caller's tenant, grouped by destination, over one hour, with a limit of 20, and that exactly one proposal comes back: `203.0.113.10`, type `icmp`, source `flow`, score 9, and the rationale "Observed 9× on the flow plane". The destination with one record falls under the flow threshold.

**Step 4: run the tests.** This is the recorded result:

```sh
go test ./internal/ai/author -run 'TestHeuristicAuthoring|TestHeuristicCannotAuthor|TestEngineSchemaValidatesProposals|TestModelAuthorParsesJSON|TestDiscover' -v
go test ./internal/control -count=1 -run 'TestHandleAIAuthor$|TestHandleAIAuthorProviderFailure|TestHandleAIDiscoverFlowQueryIsBoundedAndProposeOnly|TestHandleAIDiscoverNoData' -v
```

```text
--- PASS: TestHeuristicAuthoring (0.00s)
--- PASS: TestHeuristicCannotAuthor (0.00s)
--- PASS: TestEngineSchemaValidatesProposals (0.00s)
--- PASS: TestModelAuthorParsesJSON (0.00s)
--- PASS: TestDiscoverFromServiceMap (0.00s)
--- PASS: TestDiscoverThresholdAndCap (0.00s)
ok  	github.com/ctlplne/probectl/internal/ai/author
--- PASS: TestHandleAIAuthor (0.01s)
--- PASS: TestHandleAIAuthorProviderFailureDoesNotDiscloseResponseBody (0.01s)
--- PASS: TestHandleAIDiscoverNoData (0.00s)
--- PASS: TestHandleAIDiscoverFlowQueryIsBoundedAndProposeOnly (0.00s)
ok  	github.com/ctlplne/probectl/internal/control
```

**Step 5: create the test yourself.** The proposal is the body for `probectl test create` or `POST /v1/tests`. No AI route does this for you.

## What it does not do

- **It never creates a test.** Both routes stop at a proposal. The discovery handler holds no call that creates or schedules a test ([`authoring_test.go:181-182`](../internal/control/authoring_test.go)).
- **It never sends a probe.** Reading a stored destination sends no packet. A packet leaves only after you create the test.
- **It never returns an invalid configuration.** Step 3 above applies on every path.
- **It never remediates.** Creating monitoring does not change the network. Remediation is a separate human-gated path in [Remediation](remediation.md).

## Failure modes

| You see | Cause | What to do |
| --- | --- | --- |
| 422 "prompt is required (1–2000 characters)" | Empty prompt, or more than 2000 characters after trimming ([`authoring.go:57-60`](../internal/control/authoring.go)). | Shorten the prompt. |
| 422 "could not derive a test from the request" | The heuristic found no URL, IP, hostname or known service ([`author.go:137`](../internal/ai/author/author.go)). | Name a target, or configure a model. |
| 422 "the authored config was invalid" | A model answered with a configuration that fails the schema, with the rule it broke ([`author.go:60-63`](../internal/ai/author/author.go)). | Rephrase the request. |
| 403 "remote AI model egress is disabled for this tenant" | The configured model is remote and your tenant has not consented to sending it data. Nothing was sent, and the refusal is in your audit chain (`handleAIAuthor` in [`authoring.go`](../internal/control/authoring.go)). | Record consent ([AI egress](ai-egress.md#turning-it-on)), or use the built-in heuristic or a loopback model. |
| 503 "the authoring model is temporarily unavailable" | The model call failed: the provider is down, unreachable or timed out (`Propose` in [`author.go`](../internal/ai/author/author.go)). | Check the provider and the control-plane log. |
| 503 "flow-derived discovery is temporarily unavailable" | The flow store query failed. | Fix the flow store, then retry. |
| Empty `proposals` | Every candidate is covered, below the threshold, or you lack `incident.read` and `flow.read`. | Check the caller's permissions first. |
| A proposal with the wrong host | The hostname pattern matches any dotted word and runs before the service-name rule, so "e.g." in a prompt is read as the host "e.g" ([`author.go:87`](../internal/ai/author/author.go), [`author.go:129`](../internal/ai/author/author.go), [`author.go:134`](../internal/ai/author/author.go)); no test pins this. | Leave out abbreviations with dots. |

## See also

- [AI overview](features/ai-assistant.md) and [Using the AI](ai-quickstart.md), for how this fits with root-cause analysis and queries.
- [AI root-cause analysis](ai-rca.md), for the [RCA](glossary.md#rca) assistant and the shared model setup.
- [AI egress](ai-egress.md), for the consent, redaction and audit gate a model-backed author uses.
- [Configuration](configuration.md#ai-assistant), for the `PROBECTL_AI_*` keys.
