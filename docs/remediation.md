# Guarded agentic remediation (Enterprise: `remediation`)

> - **Kind:** Concept
> - **What it is:** The workflow, licensed in the Enterprise and [MSP](glossary.md#msp) tiers, in which probectl's assistant or an operator proposes a corrective network change, a different human reviews it, and probectl records the decision without ever carrying the change out.
> - **Why it exists:** A tool that can both detect a fault and act on it can also act on a forged signal. This workflow lets probectl suggest a fix with measured impact while a person keeps the only decision and the only hands on the network.
> - **Use it when:** You review or approve a proposal, you audit what the assistant can and cannot do, you integrate with the `/v1/remediation` routes, or you need to know what probectl sends to your devices (nothing).
> - **Read before:** [Topology](topology.md) — the what-if simulation that sizes the blast radius.
> - **Read after:** [DDoS mitigation evidence](ddos-mitigation.md) — the routing-mitigation and transfer reviews that use this workflow.

> **The contract in one line:** probectl proposes; a human decides; nothing in
> probectl ever executes a network change. Remediation is observe-only and human-gated. This rule has the same standing as
> the project's [Non-negotiables](../CONTRIBUTING.md#non-negotiables) and is
> enforced structurally below.

## What this is

probectl's assistant can already do cross-plane [root-cause analysis (RCA)](glossary.md#rca) and simulate the impact of a topology change (the "what-if"). This feature lets it take one more step: **propose** a remediation grounded in that analysis, and then **stop**.

A **remediation** is a corrective network change, such as a reroute, a traffic shift or a certificate renewal. probectl never executes one. A person reviews each proposal and, if approvals are enabled, records an **approval**: a sign-off that the [tenant](glossary.md#tenant)'s audit stream keeps. The operator then carries the change out in their *own* change process.

Think of a building-permit office. The assistant drafts the permit application and attaches an impact study (the dry-run). An inspector with the right stamp approves or refuses it. The construction crew, which is your own change process, works entirely outside the building. Approving a permit never swings a hammer.

The code evidence for "no executor" is structural, not a promise:

- The service has no `Apply`, `Execute`, `Run`, `Perform`, `Act`, `Remediate`, `Dispatch` or `Enact` method. The unit test `TestNoExecutor` fails if one appears ([`remediation_test.go`](../ee/remediation/remediation_test.go) lines 502-523).
- The proposal states are `proposed`, `approved`, `rejected` and `applied`. There is no `executed` state ([`remediation.go`](../internal/remediation/remediation.go) lines 76-85, and the same test).
- The non-test source files of `ee/remediation` and `internal/remediation` import none of `net/http`, `net`, `os/exec`, a Secure Shell ([SSH](glossary.md#ssh)) library or [gRPC](glossary.md#grpc) (checked by search; no file opens a connection to a device).
- Approving a proposal changes one database row and appends one audit entry in the same transaction ([`store.go`](../ee/remediation/store.go) lines 263-283).

The core model and the `Service` seam live in `internal/remediation`. The workflow lives in `ee/remediation`, a feature of the Enterprise and MSP tiers ([`license.go`](../internal/license/license.go) lines 112-123) that the [control plane](glossary.md#control-plane) attaches at startup. Core never imports `ee/`.

## How it works

### The life of one proposal

1. **File.** A caller with `remediation.propose` sends `POST /v1/remediation/proposals` ([`v1.go`](../internal/control/v1.go) line 399), or the assistant calls the `propose_remediation` tool of the Model Context Protocol ([MCP](glossary.md#mcp)) (see [MCP tool](#mcp-tool)). `Propose` checks the kind and title, resolves the caller's account, runs the dry-run, and stores the row with state `proposed` ([`remediation.go`](../ee/remediation/remediation.go) lines 106-157). The state is `proposed` for every caller and every setting (line 142).
2. **Review.** The proposal waits in the Admin card **AI remediation proposals** ([`messages.ts`](../web/src/i18n/messages.ts) line 2185).
3. **Decide.** A different human approves or rejects it. Approval passes the checks in [Approval checks](#approval-checks). Rejection records a decline.
4. **Stop.** The proposal is now `approved` or `rejected`. probectl does nothing further. The operator acts, or does not, in their own tooling.

The diagram shows the same flow.

```mermaid
%%{init: {'theme':'base','themeVariables':{'background':'#0d1117','primaryColor':'#161b22','primaryTextColor':'#e6edf3','primaryBorderColor':'#3b82f6','lineColor':'#8b949e','secondaryColor':'#21262d','tertiaryColor':'#0d1117','clusterBkg':'#161b22','clusterBorder':'#30363d','fontFamily':'ui-monospace, SFMono-Regular, Menlo, monospace'},'flowchart':{'curve':'basis','nodeSpacing':55,'rankSpacing':55,'padding':12}}}%%
flowchart TD
    RCA["RCA"] --> PROP
    WHATIF["topology what-if<br/>read-only dry-run — EXECUTES NOTHING,<br/>sizes the blast radius"] --> PROP
    PROP["propose<br/>(AI via the MCP tool, or a human)"] --> STORE[("remediation_proposals<br/>state = proposed · tenant-RLS")]
    STORE --> QUEUE["human review queue (Admin)"]
    QUEUE -->|"reject<br/>requires remediation.approve"| REJECTED["state = rejected"]
    QUEUE -->|"approve<br/>requires remediation.approve"| GATE{"interactive session?<br/>approvals ON?<br/>different human?<br/>blast radius known & ≤ limit?"}
    GATE -->|no| BLOCKED["403 / 409 — refused<br/>(fail closed)"]
    GATE -->|yes| DECIDED["state = approved"]
    PROP -.-> AUDIT[["audit stream<br/>propose / approve / reject / approve_blocked<br/>(every authorized request also has a route-audit entry)"]]
    BLOCKED -.->|"4 reasons only: approve_blocked"| AUDIT
    DECIDED -.-> AUDIT
    REJECTED -.-> AUDIT
    DECIDED --> STOP["probectl STOPS HERE.<br/>An operator carries the change out in their own tooling —<br/>probectl never touches the network."]

    classDef stop fill:#3a1414,stroke:#a33,color:#fff;
    class STOP stop;
```

Only four refusal reasons write an `approve_blocked` entry, but every request that reaches the handler also has a route-audit entry. [Audit events](#audit-events) has the detail.

### Architecture

| Piece | Location | Edition |
|---|---|---|
| Proposal model, `Service` and `Estimator` interfaces, typed errors | `internal/remediation` | core |
| Propose, approve, reject workflow, advisory-only switch, blast-radius guards, audit | `ee/remediation` (`remediation.go`) | `remediation` (Enterprise) |
| [Postgres](glossary.md#postgres) store, tenant-scoped | `ee/remediation` (`store.go`) | `remediation` |
| Dry-run estimator (topology what-if) | `ee/remediation` (`estimator.go`) | `remediation` |
| `propose_remediation` MCP tool (proposal-only) | `internal/ai/mcp` | core seam, backed by the Enterprise service |
| `/v1/remediation/*` routes and the Admin card | `internal/control`, `web/` | core seam (404 when unlicensed) |

## The ratified policy

The project records these parameters as signed off by a person *(unverified: the repository holds no record of the sign-off itself)*. They are not defaults to tune away in code. Changing them is a product decision.

### 1. Proposal-only: there is no executor

The lifecycle is `proposed` then `approved` or `rejected`. "Approve" is a recorded human authorization. The fourth state, `applied`, exists only as an **operator's note** that they carried a suggestion out elsewhere. It changes nothing in probectl, and no probectl code transitions a proposal into it: the only mentions of `StateApplied` outside tests are its definition ([`remediation.go`](../internal/remediation/remediation.go) line 84), and migration `0035` allows the value ([`0035_remediation.sql`](../migrations/0035_remediation.sql) line 32).

### 2. Ingested data can never trigger or approve an action

- The `propose_remediation` tool can only create a `proposed` proposal. The base MCP tool catalog has no tool whose name contains `approve`, `execute`, `apply`, `remediate_now` or `enact`; the test `TestProposeRemediationToolIsProposalOnly` asserts it ([`mcp_test.go`](../internal/ai/mcp/mcp_test.go) lines 426-578).
- The only path to `approved` is `POST /v1/remediation/proposals/{id}/approve`, which needs `remediation.approve` ([`v1.go`](../internal/control/v1.go) line 427).
- The handler refuses an [API](glossary.md#api) or MCP bearer token with `403` before it calls the service ([`remediationapi.go`](../internal/control/remediationapi.go) lines 147-149). An approval needs an interactive session.
- The service refuses an approval whose caller is a bearer-token principal ([`remediation.go`](../ee/remediation/remediation.go) lines 87-95 and 187-190).

A prompt injection (malicious instructions hidden in data the assistant reads) can at worst cause a proposal to appear in the review queue. It cannot approve one, and it cannot act.

The proposing **account** is retained for the independence check, including for proposals filed through MCP ([`remediation.go`](../ee/remediation/remediation.go) lines 114-146, migration [`0227`](../migrations/0227_remediation_proposal_actor.sql)). A contact email can change independently of the account. Proposals filed before that column existed have no account binding. Approval refuses them with `409 proposer_identity_unavailable` and audits the attempt ([`remediation.go`](../ee/remediation/remediation.go) lines 193-200). Reject and recreate such a proposal.

### 3. Advisory-only by default

Approvals are **off** until an operator sets `PROBECTL_REMEDIATION_APPROVALS_ENABLED=true` ([`config.go`](../internal/config/config.go) line 1599; the key and its default live in [Configuration](configuration.md#guarded-agentic-remediation-remediation-ee)). Until then the assistant still proposes and humans still review, but Approve is unavailable:

- The service returns `409 approvals_disabled` before it loads the proposal ([`remediation.go`](../ee/remediation/remediation.go) lines 174-176).
- The Admin card shows an **advisory-only** badge and the message that names the key ([`AdminCards.tsx`](../web/src/routes/admin/AdminCards.tsx) lines 184-190), and the Approve button is disabled ([`AdminCards.tsx`](../web/src/routes/admin/AdminCards.tsx) lines 236-239).
- Reject stays available: `Reject` never reads the switch ([`remediation.go`](../ee/remediation/remediation.go) lines 229-238).

### 4. Independent human approval (four-eyes)

The approver must hold `remediation.approve`, must sign in through an interactive session, and must be a different account from the recorded proposer. The check runs twice: in the service ([`remediation.go`](../ee/remediation/remediation.go) lines 201-208) and again inside the database update, whose `WHERE` clause requires `proposed_user_id <> approver` and an active approver user ([`store.go`](../ee/remediation/store.go) lines 297-304). Self-approval returns `403 self_approval`, and the blocked attempt is audited. One independent approver is enough. A future additional-approver or change-window gate can sit on top without changing this model.

Rejection has no independence check, so the proposer can reject their own proposal ([`remediation.go`](../ee/remediation/remediation.go) lines 229-238). A bearer token with `remediation.approve` can also reject (`TestRemediationApproveRejectsBearerToken`, [`remediationapi_test.go`](../internal/control/remediationapi_test.go) lines 182-217).

### 5. Blast-radius limited

Every proposal carries a **dry-run**: a read-only what-if that sizes what the change could take down. That size is the **blast radius**. A proposal whose blast radius exceeds `PROBECTL_REMEDIATION_MAX_BLAST_RADIUS` cannot be approved. An *unknown* blast radius is also blocked, so the guard fails closed. See [Dry-run and blast radius](#dry-run-and-blast-radius) for how the number is computed.

### 6. Fully audited

Propose, approve, reject and blocked approvals each write an entry to the tenant's audit stream. See [Audit events](#audit-events).

## What probectl sends to devices and external systems

Nothing. The workflow reads probectl's own topology graph, writes one Postgres row and one audit entry, and returns JSON to the caller.

- The estimator is documented as read-only and executing nothing: it fails an element in a copy of the graph and counts the affected entities ([`estimator.go`](../ee/remediation/estimator.go) lines 17-21). Its `Estimate` function reads the topology store and returns counts (lines 34-49).
- The FRRouting (FRR, the routing software in the repository's real-stack lab: [BGP deployment](bgp-deploy.md)) policy drafting code states that it generates "a read-only handoff" and "cannot change the router or approve a proposal" ([`routing_transfer_frr.go`](../ee/remediation/routing_transfer_frr.go) lines 51-52). The operator applies any output in their own router process.
- The FlowSpec ([BGP](glossary.md#bgp) (Border Gateway Protocol) Flow Specification) transport type, which matches [TCP](glossary.md#tcp-and-udp) or UDP traffic and optional exact ports, is described as the portion "of an inert FlowSpec proposal" ([`flowspec_transport.go`](../internal/remediation/flowspec_transport.go) lines 9-11).
- The local diversion connector "receives only an already approved, scoped action and records its acknowledgement". The attached stand-in "does not accept any provider address or credential" ([`diversion_store.go`](../ee/remediation/diversion_store.go) lines 97-100).
- The Docker-based FRR tests that install and withdraw a route run only under the `integration` build tag, against a router container the test creates ([`routing_transfer_frr_integration_test.go`](../ee/remediation/routing_transfer_frr_integration_test.go) lines 6 and 28-52). They are lab proofs, not product code paths.

The outputs are the response, the audit entry and the stored proposal. Routing-review approvals also run a **publication callback** ([`RTBHImpactPublication`](../internal/remediation/rtbh_proposals.go) lines 33-40). It is not a stored record and not a message to anyone: inside the same tenant transaction it locks the approver's live session, re-reads the user's current authority, re-checks the permission, and only then runs the database mutation ([`remediation_diversion.go`](../internal/control/remediation_diversion.go) lines 117-137; [`rtbh_store.go`](../ee/remediation/rtbh_store.go) lines 101-113). The `withRTBHExpiry` wrapper adds an expiry check ([`rtbh_proposals.go`](../ee/remediation/rtbh_proposals.go) lines 194-205). None of it opens a network connection. If you want the change made, you make it.

## Dry-run and blast radius

### Generic proposals (reroute, traffic shift)

The estimator runs `topology.Simulate` against the tenant's graph snapshot, fails the proposal's `target` element in a copy, and counts the result ([`estimator.go`](../ee/remediation/estimator.go) lines 38-48; the copy is built in [`whatif.go`](../internal/topology/whatif.go) lines 373-382). The same what-if powers the Topology page's impact preview ([Topology](topology.md)).

> Blast radius = impacted services + impacted prefixes + newly disconnected hosts.

For a generic proposal the count is computed when the proposal is filed and stored with it. Approval runs a fresh simulation for reroute and traffic-shift suggestions; it refuses a partial, over-limit or changed result. An operator must reject a stale proposal and file a new one. Routing reviews use their own evidence checks; see [Routing reviews](#routing-reviews).

The radius is **unknown** (`BlastRadius: -1`) when:

- the target names no node or edge in the graph, no topology store is attached, or the simulation exhausts its budget before finishing ([`estimator.go`](../ee/remediation/estimator.go));
- the proposal is a `reroute_suggestion` or `traffic_shift_suggestion` with no `target`, because those kinds change the data path and cannot be simulated without one ([`remediation.go`](../internal/remediation/remediation.go) lines 67-74; [`remediation.go`](../ee/remediation/remediation.go) lines 125-133).

An `open_ticket` or `trustctl_renewal` proposal with no target carries radius 0 and the note "no target to simulate" (same function, line 119). Those kinds do not change the network.

### Routing reviews

Three kinds are routing reviews. An RTBH (remotely triggered black hole) review proposes an address family, prefix and community for the operator to announce. A FlowSpec review proposes a TCP or UDP match against a protected prefix. A diversion review proposes a local scrubbing simulation. For these kinds the blast radius is not a topology count. It is the number of addresses the prefix covers (`2^host bits`), compared with the same limit ([`rtbh_policy.go`](../ee/remediation/rtbh_policy.go) lines 23-38). A prefix whose address count exceeds the limit is refused when the proposal is filed. The review also enforces a separate declared limit on known-benign packets ([`rtbh_policy.go`](../ee/remediation/rtbh_policy.go) lines 40-57). The `routing_transfer_review` kind uses its own movement limit instead (`max_moved_bps`, [`routing_transfer_review.go`](../internal/remediation/routing_transfer_review.go) line 25).

Unlike generic proposals, routing reviews **re-check at approval time**. What each approval re-checks:

| Kind | Re-checked at approval | Evidence |
|---|---|---|
| RTBH | review fingerprint, expiry, a fresh preview, and the whole current review (including recomputed blast radius and collateral) | [`rtbh_proposals.go`](../ee/remediation/rtbh_proposals.go) lines 166-176 |
| FlowSpec | review fingerprint, expiry, preview fingerprint and source scope, recomputed limits, and the review digest | [`flowspec_proposals.go`](../ee/remediation/flowspec_proposals.go) lines 147, 161-166, 168-190 |
| Diversion | review fingerprint, expiry, preview fingerprint and scope, and the recomputed blast radius for a start | [`diversion_proposals.go`](../ee/remediation/diversion_proposals.go) lines 161-192 |
| Routing transfer | review fingerprint, expiry, preview fingerprint and scope, the recomputed movement bound against the stored radius and target | [`routing_transfer_review.go`](../ee/remediation/routing_transfer_review.go) lines 158-175 |

Any difference returns `409 review_changed` ([`rtbh_proposals.go`](../ee/remediation/rtbh_proposals.go) lines 220-222). The evidence and review steps are on [DDoS mitigation evidence](ddos-mitigation.md).

## Approval checks

`Approve` runs these checks in order and stops at the first that fails ([`remediation.go`](../ee/remediation/remediation.go)). The route handler adds the first check before the service runs.

| # | Check | Refusal | Audited as `approve_blocked` |
|---|---|---|---|
| 0 | Caller is not a bearer-token principal ([`remediationapi.go`](../internal/control/remediationapi.go) lines 147-149) | `403` | no |
| 1 | The approvals switch is on (line 174) | `409 approvals_disabled` | no |
| 2 | The proposal exists in this tenant (line 177) | `404` | no |
| 3 | State is `proposed` (line 181) | `409 not_proposed` | no |
| 4 | Kind is not a routing review; those approve from their own review route (line 184) | `422 validation` | no |
| 5 | Caller is a current interactive named account (line 187; `remediationActor`, lines 87-101) | `403 actor_unavailable` | no |
| 6 | The proposal has a recorded proposing account (line 193) | `409 proposer_identity_unavailable` | yes |
| 7 | Approver differs from proposer (line 201) | `403 self_approval` | yes |
| 8 | Blast radius is known (line 211) | `409 blast_radius_unknown` | yes |
| 9 | Blast radius is at or under the limit (line 217) | `409 blast_radius_exceeded` | yes |
| 10 | A fresh simulation for a reroute or traffic shift is complete, within the limit, and matches the stored impact | `409 blast_radius_unknown`, `409 blast_radius_exceeded`, or `409 blast_radius_stale` | yes |
| 11 | The database update still sees state `proposed` ([`store.go`](../ee/remediation/store.go)) | `409 not_proposed` | no |

If the audit write for a blocked attempt itself fails, the caller gets that error instead of the refusal, and the decision stays unmade ([`remediation.go`](../ee/remediation/remediation.go) lines 194-198 and 252-257).

[HTTP](glossary.md#http) statuses come from [`mapRemediationErr`](../internal/control/remediationapi.go) (lines 192-215). `validation` maps to `422` ([`errors.go`](../internal/control/errors.go) line 49).

## Permissions

Two permissions, kept apart on purpose:

| Permission | Lets the holder | Evidence |
|---|---|---|
| `remediation.propose` | file proposals; read proposals and reviews; run previews | [`v1.go`](../internal/control/v1.go) lines 394-428 |
| `remediation.approve` | approve or reject; approve and withdraw routing reviews | [`v1.go`](../internal/control/v1.go) lines 409, 411, 416, 423, 426-428 |

Migration `0035` defines both permissions and grants them to the `admin` role of the default tenant ([`0035_remediation.sql`](../migrations/0035_remediation.sql) lines 51-62). A tenant created later gets an `admin` role that holds every catalog permission except `ir.investigate`, so it holds both ([`rbac.go`](../internal/store/rbac.go) lines 450-475 and 500). The `viewer` and `editor` system roles hold neither permission, because their seeds take only `.read` keys and a fixed list of write keys ([`rbac.go`](../internal/store/rbac.go) lines 476-485).

Every `/v1/remediation` route is also route-audited, with one of two facets: operational for most, and sensitive-read for five routes: `GET .../diversion-review`, `GET .../flowspec-handoff`, `POST /routing-transfer-dry-run`, `GET /routing-transfer-reviews/{id}` and `GET .../rollback`. The sensitive-read map is checked before the `/v1/remediation` prefix rule ([`audit_policy.go`](../internal/control/audit_policy.go) lines 102-108, 202-205, 228-230 and 581-590).

## Tenant scoping

The tenant comes from the authenticated principal, never from the request body or path ([`remediationapi.go`](../internal/control/remediationapi.go) line 49; [`auth.go`](../internal/control/auth.go) lines 639-645). Below the handler:

- Every store method in `ee/remediation` first checks the tenant against the request scope, either directly or through the shared insert and decide helpers (`remediationTenantContext` is called in `store.go`, `rtbh_store.go`, `diversion_store.go`, `flowspec_handoff_store.go`, `routing_transfer_review_store.go` and `routing_transfer_rollback.go`), and refuses a mismatch or an empty tenant ([`store.go`](../ee/remediation/store.go) lines 86-94). The test `TestTenantBoundaryFailsClosedBeforePersistence` proves this runs before any database call ([`remediation_test.go`](../ee/remediation/remediation_test.go) lines 536-588).
- Reads and writes run inside `tenancy.InTenant` ([`store.go`](../ee/remediation/store.go) lines 127, 202, 226 and 243).
- The table `remediation_proposals` has a non-null `tenant_id`, a tenant index, and a [tenant policy](glossary.md#rls) that compares `tenant_id` with the session's tenant for reads and writes. The policy is both enabled and forced ([`0035_remediation.sql`](../migrations/0035_remediation.sql) lines 16-44).
- The update that records a decision also carries `tenant_id=$6` in its `WHERE` clause ([`store.go`](../ee/remediation/store.go) line 297).

## Audit events

Entries go to the tenant's tamper-evident audit stream ([`store.go`](../ee/remediation/store.go) lines 81-84; chain design in [Audit log](audit.md)). The audit entry and the proposal change share one transaction for propose, approve and reject ([`store.go`](../ee/remediation/store.go) lines 163-175 and 274-283). If the audit write fails, the mutation does not publish (`TestMandatoryAuditFailureRollsBackMutation`, [`remediation_test.go`](../ee/remediation/remediation_test.go) line 402).

| Action | Written when | Evidence |
|---|---|---|
| `remediation.propose` | a proposal is filed; data holds `kind`, `target`, `blast_radius`, `proposer_user_id` | [`remediation.go`](../ee/remediation/remediation.go) lines 147-152 |
| `remediation.approve` | an approval commits; data holds `state`, `note` and the stored `blast_radius` | [`remediation.go`](../ee/remediation/remediation.go) lines 240-249; [`store.go`](../ee/remediation/store.go) lines 312-319 |
| `remediation.reject` | a rejection commits, same data | [`remediation.go`](../ee/remediation/remediation.go) line 237 |
| `remediation.approve_blocked` | an approval is refused for a missing proposer binding, self-approval, unknown, exceeded or stale blast radius; data holds the `reason` | [`remediation.go`](../ee/remediation/remediation.go) |
| `remediation.flowspec_withdraw` | a FlowSpec handoff withdrawal is recorded | [`flowspec_handoff_store.go`](../ee/remediation/flowspec_handoff_store.go) line 93 |
| `remediation.routing_transfer_withdraw` | a routing-transfer withdrawal is recorded | [`routing_transfer_rollback.go`](../ee/remediation/routing_transfer_rollback.go) line 167 |

The route audit is written before the handler runs, after authentication and the permission check, so it records every request that reached the handler, including approvals the service then refuses ([`audit_policy.go`](../internal/control/audit_policy.go) lines 120-174; [`server.go`](../internal/control/server.go) lines 787-797). A refusal for a disabled switch, a non-proposed state, a missing interactive session or a bearer token therefore leaves a route-audit event but no `approve_blocked` entry. A request refused earlier because the role lacks the permission produces neither ([`auth.go`](../internal/control/auth.go) lines 662-693; [`abac.go`](../internal/control/abac.go) lines 286-287). A denial by an attribute policy is audited separately as an attribute-policy denial ([`abac.go`](../internal/control/abac.go) lines 288-291).

## Edition and licence gating

- The feature is the `remediation` entry of the single feature table. Both the `enterprise` and `msp` tiers include it ([`license.go`](../internal/license/license.go) lines 100 and 114-123; tier list in [Editions](editions.md)).
- Entitlement is checked at one place: the control plane attaches the service only when `lic.Has(license.FeatureRemediation)` ([`ee_attach.go`](../cmd/probectl-control/ee_attach.go) lines 258-267). A core-only build compiles a no-op twin ([`ee_attach_core.go`](../cmd/probectl-control/ee_attach_core.go) lines 34-38).
- Without the attach, every route answers `404` ([`remediationapi.go`](../internal/control/remediationapi.go) lines 37-42; `TestRemediationHiddenUnlicensed`, [`remediationapi_test.go`](../internal/control/remediationapi_test.go) lines 77-95). The surface is hidden, not locked.
- After a license ages past its grace period, reads continue and writes stop. The attached service is wrapped so `Propose`, `Approve`, `Reject` and the routing write calls return `license.ErrReadOnly` before the workflow runs, while `List` and `Get` pass through ([`writegate.go`](../internal/remediation/writegate.go) lines 31-44, 92-104). The API maps that to `403` with code `license_read_only` ([`remediationapi.go`](../internal/control/remediationapi.go) lines 196-198). The check reads the license clock on every call, so no restart is needed ([`license.go`](../internal/license/license.go) lines 222-229).
- The HTTP MCP listener receives the same wrapped service, so the `propose_remediation` tool is read-only after expiry too ([`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go) lines 1099-1100; [`ee_attach.go`](../cmd/probectl-control/ee_attach.go) line 265).

## API

All routes are tenant-scoped and answer `404` when the feature is unlicensed. Each route's permission is in [`v1.go`](../internal/control/v1.go) lines 393-429 and is explained in [Permissions](#permissions).

### Proposal workflow

| Method and route | Permission | Notes |
|---|---|---|
| `GET /v1/remediation/proposals` | `remediation.propose` | list, newest first, plus `approvals_enabled` ([`remediationapi.go`](../internal/control/remediationapi.go) line 60; [`store.go`](../ee/remediation/store.go) line 202) |
| `POST /v1/remediation/proposals` | `remediation.propose` | files a proposal; the result is always `proposed` |
| `GET /v1/remediation/proposals/{id}` | `remediation.propose` | one proposal |
| `POST /v1/remediation/proposals/{id}/approve` | `remediation.approve` | interactive session and an independent approver; see [Approval checks](#approval-checks) |
| `POST /v1/remediation/proposals/{id}/reject` | `remediation.approve` | records a decline |

### Routing evidence

These routes serve responders to a distributed denial of service (DDoS) attack. They belong to the reviews described on [DDoS mitigation evidence](ddos-mitigation.md). They share this page's gates.

| Method and route | Permission | Notes |
|---|---|---|
| `GET /v1/remediation/rtbh-templates` | `remediation.propose` | documented transit RTBH policy templates |
| `POST /v1/remediation/rtbh-preview` | `remediation.propose` | measures an owned destination prefix and its configured benign population |
| `POST /v1/remediation/rtbh-proposals` | `remediation.propose` | files a candidate from the exact preview, clock and declared collateral limit |
| `GET /v1/remediation/proposals/{id}/routing-review` | `remediation.propose` | current scoped routing evidence and review fingerprint |
| `POST /v1/remediation/flowspec-preview` | `remediation.propose` | compares the typed match with the whole protected prefix |
| `POST /v1/remediation/flowspec-proposals` | `remediation.propose` | files the exact FlowSpec preview and benign packet limit |
| `GET /v1/remediation/proposals/{id}/flowspec-review` | `remediation.propose` | current matching and whole-prefix evidence |
| `POST /v1/remediation/proposals/{id}/flowspec-qualification` | `remediation.propose` | documented profile check against the current review and declared router capacity |
| `POST /v1/remediation/proposals/{id}/flowspec-approve` | `remediation.approve` | requires the exact review fingerprint and an independent interactive session |
| `GET /v1/remediation/proposals/{id}/flowspec-handoff` | `remediation.propose` | exact approved qualification and current expiry or withdrawal state |
| `POST /v1/remediation/proposals/{id}/flowspec-withdraw` | `remediation.approve` | records withdrawal intent for the same approved handoff |
| `POST /v1/remediation/diversion-preview` | `remediation.propose` | compares a local diversion proposal with the protected scope |
| `POST /v1/remediation/diversion-proposals` | `remediation.propose` | files the exact local diversion preview |
| `GET /v1/remediation/proposals/{id}/diversion-review` | `remediation.propose` | scoped diversion proposal and recorded receipt |
| `POST /v1/remediation/proposals/{id}/diversion-approve` | `remediation.approve` | approves the exact preview in an interactive session |
| `POST /v1/remediation/routing-transfer-dry-run` | `remediation.propose` | renders FRRouting policy and rollback text from an owned archive |
| `POST /v1/remediation/routing-transfer-reviews` | `remediation.propose` | files the exact routing transfer |
| `GET /v1/remediation/routing-transfer-reviews/{id}` | `remediation.propose` | reads the current review |
| `POST /v1/remediation/routing-transfer-reviews/{id}/approve` | `remediation.approve` | records the approval |
| `GET /v1/remediation/routing-transfer-reviews/{id}/rollback` | `remediation.propose` | approved rollback and expiry state |
| `POST /v1/remediation/routing-transfer-reviews/{id}/withdraw` | `remediation.approve` | records an audited withdrawal request |

The generic `POST .../approve` route accepts a `review_fingerprint` in its body; when present it takes the routing-review approval path instead ([`remediationapi.go`](../internal/control/remediationapi.go) lines 150-176).

### Request bodies

The bodies are in the OpenAPI spec, so the generated Go and TypeScript SDKs carry typed `ProposeRemediation`, `ApproveRemediationProposal` and `RejectRemediationProposal` calls and a typed `RemediationProposal` response ([`sdk.gen.ts`](../web/src/api/sdk.gen.ts) lines 8150-8168 and 8215).

| Operation | Body |
|---|---|
| propose | `{"kind": "reroute_suggestion" \| "traffic_shift_suggestion" \| "open_ticket" \| "trustctl_renewal", "title": "…", "rationale": "…", "target": "hop:10.0.0.1", "incident_id": "…"}`. `kind` and `title` are required. `target` names the topology element the dry-run sizes ([`remediationapi.go`](../internal/control/remediationapi.go) lines 97-103; [`remediation.go`](../ee/remediation/remediation.go) lines 108-113) |
| approve, reject | `{"note": "…"}`, optional. The note goes to the audit trail ([`remediation.go`](../ee/remediation/remediation.go) lines 240-245) |

The routing-review kinds (`rtbh_review`, `flowspec_review`, `diversion_preview`, `routing_transfer_review`) are not accepted by the generic propose route: `ValidKind` lists only the four kinds above ([`remediation.go`](../internal/remediation/remediation.go) lines 52-59; the kind constants are at lines 39-47).

### Error codes

| Status and code | Meaning | Evidence |
|---|---|---|
| `409 approvals_disabled` | the advisory-only switch is off | [`remediationapi.go`](../internal/control/remediationapi.go) line 206 |
| `409 blast_radius_exceeded` | radius is over the limit | same |
| `409 blast_radius_unknown` | radius could not be completely simulated | same |
| `409 blast_radius_stale` | topology impact changed since proposal | same |
| `409 not_proposed` | only a `proposed` proposal can be decided | same |
| `409 proposer_identity_unavailable` | the proposal has no recorded account | same |
| `409 review_changed` | the routing evidence changed since the preview | same |
| `403 self_approval` | the approver is the proposer | [`remediationapi.go`](../internal/control/remediationapi.go) lines 208-210 |
| `403 actor_unavailable` | no current named interactive account | same |
| `403` (no code) | a bearer token tried to approve | [`remediationapi.go`](../internal/control/remediationapi.go) line 148 |
| `403 license_read_only` | the license is past grace | [`remediationapi.go`](../internal/control/remediationapi.go) line 197 |

The switch is checked before the service loads a proposal. An interactive approval attempt while approvals are off returns `409 approvals_disabled` without reaching the self-approval or blast-radius checks. A bearer-token approval attempt returns `403` first, even when approvals are off, because the handler checks the token before the service runs.

### From the command line

`probectl remediation` mirrors the routes (`probectl remediation -h` lists the subcommands). Two details:

- `probectl remediation approve ID --session-cookie-file SESSION --body '{"review_fingerprint":"..."}'` records an independent human approval from an owner-only interactive session file. The command refuses an API token alone before sending a request ([`surfaces.go`](../internal/cli/surfaces.go) line 628; [`generic.go`](../internal/cli/generic.go) lines 283-292). For a proposal without a routing review, supply the decision note in `--body` instead of a fingerprint.
- `diversion-propose`, `diversion-approve`, `flowspec-approve` and `flowspec-withdraw` also require `--session-cookie-file` ([`surfaces.go`](../internal/cli/surfaces.go) lines 620-626).

## MCP tool

`propose_remediation` (permission `remediation.propose`) lets the assistant file a proposal ([`tools.go`](../internal/ai/mcp/tools.go) lines 219-241). It calls the same `Propose` path as the API ([`mcp.go`](../internal/control/mcp.go) lines 752-762) and can only produce a `proposed` proposal. The assistant is recorded as `ai:propose_remediation`, which is separate from the `user:<email>` of the human who later decides. Its result omits the tenant ID and shows the state so the model can see that nothing was executed ([`results.go`](../internal/ai/mcp/results.go) lines 152-163).

The tool is inert on the lightweight stdio transport, which carries no remediation service: the full workflow rides the HTTP transport wired through the attach seam. A core file can never import `ee/` ([`mcp.go`](../cmd/probectl-control/mcp.go) lines 101-103). Over HTTP, an unlicensed deployment answers "remediation is not enabled in this deployment" ([`mcp.go`](../internal/control/mcp.go) lines 753-755).

A different optional tool, `tag_netbox_apply`, exists in the native catalog. It writes a NetBox-sourced tag inside probectl after explicit confirmation and does not touch the network ([`tag_netbox_apply.go`](../internal/ai/mcp/tag_netbox_apply.go) lines 41-61).

## Configuration

| Key | What it controls |
|---|---|
| `PROBECTL_REMEDIATION_APPROVALS_ENABLED` | the advisory-only master switch |
| `PROBECTL_REMEDIATION_MAX_BLAST_RADIUS` | the highest approvable blast radius; the accepted range is in [Configuration](configuration.md#guarded-agentic-remediation-remediation-ee) |

The defaults and full descriptions live in [Configuration](configuration.md#guarded-agentic-remediation-remediation-ee). The service falls back to its own ceiling when given a value of zero or less ([`remediation.go`](../ee/remediation/remediation.go) lines 71-73).

## Failure modes

| You see | Why | What to do |
|---|---|---|
| `404` on every `/v1/remediation` route | the license does not include `remediation`, or the build is core-only | check [Editions](editions.md) |
| Approve button disabled, "advisory-only" badge | the approvals switch is off | set `PROBECTL_REMEDIATION_APPROVALS_ENABLED=true` and restart |
| `409 blast_radius_unknown` | no topology, an unknown target, a partial simulation, or no target on a reroute or traffic shift | reject it and file a new one after confirming the target and topology coverage |
| `409 blast_radius_exceeded` | the stored or current radius is over the limit | reject the proposal and review the current topology before filing a new one |
| `409 blast_radius_stale` | the current topology impact differs from the proposal | reject it and file a new proposal with a fresh dry run |
| `403 self_approval` | you filed the proposal | ask a different administrator |
| `403` on approve with a token | bearer tokens cannot approve | sign in to the Admin UI |
| `409 proposer_identity_unavailable` | the proposal predates account binding | reject it and recreate it |
| `403 license_read_only` | the license is past its grace period | renew the license; reads keep working |

## What this is NOT

By design, probectl does **not** ship un-gated autonomous remediation. There is no auto-apply, no "remediate now", no inline enforcement, and no background actor that acts on a proposal. Approve is a human record, not a trigger. If a future change ever adds an execution integration, it must remain human-gated, dry-run-first, blast-radius-limited, tenant-scoped, scoped by role-based access control ([RBAC](glossary.md#rbac-and-abac)), and fully audited. It would also need a fresh human sign-off, because it changes this contract.

## Destination RTBH evidence preview

Moved to [Destination RTBH evidence preview](ddos-mitigation.md#destination-rtbh-evidence-preview).

### Preview scrubbing diversion

A scrubbing diversion would move traffic for a prefix through a cleaning service. probectl records only a **local simulation** of the start and the stop: the receipt is a row in probectl, and no provider is contacted ([`diversion_store.go`](../ee/remediation/diversion_store.go) lines 97-100 and 131-175).

1. **Select.** From the traffic pressure receipt in an [incident](glossary.md#incident), choose **Diversion (local preview)** ([`IncidentRoutingProposal.tsx`](../web/src/routes/IncidentRoutingProposal.tsx) line 192; the receipt card is titled "Traffic pressure receipt" in [`IncidentDDoSReceipt.tsx`](../web/src/routes/IncidentDDoSReceipt.tsx) line 103). Review the whole protected prefix, the observed known-benign packets and the unclassified packets.
2. **File.** File the exact preview with a known-benign packet limit. The service refuses a prefix whose address count exceeds the blast-radius limit and refuses a preview whose known-benign packets exceed your limit ([`diversion_proposals.go`](../ee/remediation/diversion_proposals.go) lines 76-85). The filed review expires ten minutes after the observation window ends ([`diversion_proposals.go`](../ee/remediation/diversion_proposals.go) line 53; the constant is `rtbhReviewLifetime`, which [DDoS mitigation evidence](ddos-mitigation.md#file-and-approve-a-routing-review) states as ten minutes).
3. **Review.** A different person uses **Review local preview** in Admin ([`AdminCards.tsx`](../web/src/routes/admin/AdminCards.tsx) lines 150-153) and approves that evidence in a current interactive session. Approval needs the approvals switch, a different account from the proposer, the exact review fingerprint, and an unchanged preview ([`diversion_proposals.go`](../ee/remediation/diversion_proposals.go) lines 127-192).
4. **Receipt.** The approved decision stores a `local_preview` receipt. It carries the connector name, action, fixed prefix, a stable start preview ID and the time the acknowledgement was committed ([`diversion_preview.go`](../internal/remediation/diversion_preview.go) lines 15 and 63-71). A repeat approval returns the original receipt ([`diversion_proposals.go`](../ee/remediation/diversion_proposals.go) lines 164-166). A prefix that already has an active local start is refused with `review_changed` ([`diversion_store.go`](../ee/remediation/diversion_store.go) lines 168-172).
5. **Stop.** From the approved start receipt, choose **Preview stop** and file it for independent review ([`DiversionReviewDialog.tsx`](../web/src/components/DiversionReviewDialog.tsx) lines 113-124). The stop review names the exact `start_preview_id`, and approving it marks that start as stopped ([`diversion_store.go`](../ee/remediation/diversion_store.go) lines 143-150).

Both approved decisions appear in the tenant's DDoS incident report ([`ddos_report_decisions.go`](../internal/store/ddos_report_decisions.go) lines 14-30). The separate steps of qualifying a scrubbing provider's account and network are not part of the local simulation: the connector accepts neither a provider address nor a credential.

The command-line equivalents are `probectl remediation diversion-preview`, `diversion-propose`, `diversion-review` and `diversion-approve`. Filing and approval need `--session-cookie-file` ([`surfaces.go`](../internal/cli/surfaces.go) lines 621-624; `probectl remediation diversion-approve -h` prints `--session-cookie-file <0600-file>`). The start preview uses a current protected observation. The stop preview uses the recorded `start_preview_id` ([`diversion_preview.go`](../internal/remediation/diversion_preview.go) lines 26-30).

## Review an exact routing transfer

Moved to [Review an exact routing transfer](ddos-mitigation.md#review-an-exact-routing-transfer).
