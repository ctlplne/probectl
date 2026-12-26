# DDoS mitigation evidence: RTBH and routing transfers

> - **Kind:** How-to
> - **What it is:** The procedure that turns a scheduled distributed denial of service (DDoS) traffic receipt into a measured routing proposal that a second person approves: a remotely triggered blackhole (RTBH), a FlowSpec rule on the Border Gateway Protocol ([BGP](glossary.md#bgp)), or a routing transfer of one prefix to another upstream.
> - **Why it exists:** Before anyone asks a router to drop traffic, the responder must know how much traffic the change would hit and how much of it is known good. probectl measures that, pins the numbers to a fingerprint, and makes an independent reviewer approve the same numbers. probectl sends nothing to a router: the operator carries out the change.
> - **Use it when:** You have an ingress DDoS receipt on an [incident](glossary.md#incident) and need to size, file, review, hand off or withdraw a routing proposal, or you audit what an approval means.
> - **Read before:** [DDoS response runbook](ddos-response-runbook.md), which explains how the receipt is produced and confirmed, and [Remediation](remediation.md), which owns the approval rules every review below follows.
> - **Read after:** [DDoS response runbook](ddos-response-runbook.md#close-and-retain-evidence), to confirm removal and keep the evidence, and [Flow routing and peering](flow-routing-and-peering.md#routing-transfer-estimates-preview), for the estimate that a routing transfer starts from.

## How a mitigation review works

A DDoS attack sends more traffic at a destination than it can handle. Three routing changes can relieve it. All three are made on your routers or at your provider, not by probectl:

| Change | What it asks the network to do | What probectl records |
| --- | --- | --- |
| **RTBH** (remotely triggered blackhole) | Discard all traffic to one destination prefix. The announcement is a prefix plus a BGP community that your routing policy agreed ([`rtbh_review.go`](../internal/remediation/rtbh_review.go) lines 49-53). | A candidate announcement: address family, prefix and community, with the measured traffic. |
| **FlowSpec** | Discard only the traffic that matches a protocol and optional exact ports towards the prefix. A FlowSpec rule is a BGP route that carries a packet match and an action instead of a destination to reach ([`flowspec_profile.go`](../ee/remediation/flowspec_profile.go) lines 111-130) ([`flowspec_preview.go`](../ee/remediation/flowspec_preview.go) line 88). | A candidate rule, the matching and whole-prefix traffic, and optionally a time-limited handoff. |
| **Routing transfer** | Prefer another upstream for one exact prefix, using FRRouting policy commands ([`routing_transfer_frr.go`](../ee/remediation/routing_transfer_frr.go) lines 51-52). | The policy commands, the rollback commands and the peak traffic that would move. |

To drop one attacked address on your own router at once, in any edition and without a review, see [Stop it on your own router](ddos-response-runbook.md#stop-it-on-your-own-router).

A scrubbing diversion is a fourth kind of review. It is covered in [Preview scrubbing diversion](remediation.md#preview-scrubbing-diversion).

Every review follows the same six steps. The service that does the work is `ee/remediation`, an Enterprise feature (see [Edition, audit and tenant scope](#edition-audit-and-tenant-scope)). Its core types are in [`internal/remediation`](../internal/remediation/).

| Step | What happens inside | What you should see |
| --- | --- | --- |
| 1. Preview | The [control plane](glossary.md#control-plane) reads stored flow records for the receipt's [routing context](glossary.md#routing-context) and measures the whole protected prefix. A preview writes no proposal ([`rtbh_review_test.go`](../ee/remediation/rtbh_review_test.go) lines 69-71). | The announcement or rule, the measured totals and a `preview_fingerprint`. |
| 2. File | `ProposeRTBH`, `ProposeFlowSpec` or `ProposeRoutingTransfer` re-measures, compares the fingerprint with the one you saw, checks both limits, and stores the review with its expiry and an audit entry in one step. | A proposal in state `proposed` and a `review_fingerprint`. |
| 3. Review | A different person opens the proposal and sees the same evidence, re-measured now. | The exact prefix, community or rule, matching traffic, known-benign and unclassified portions, and the expiry. |
| 4. Approve | The reviewer's interactive session approves the displayed `review_fingerprint`. For a routing transfer the approval body names it `fingerprint` ([`routing_transfer_reviews.go`](../internal/control/routing_transfer_reviews.go) lines 24-27). The service re-measures once more before it records the decision. | State `approved`, with the approver and an audit entry. |
| 5. Carry out | You apply the change through your router or provider process. probectl sends nothing ([Remediation](remediation.md#what-probectl-sends-to-devices-and-external-systems)). | The change on your device, observed by you. |
| 6. Expire or withdraw | The review lapses at its deadline, or an authorized person records a withdrawal. | An RTBH review only lapses (it has no withdrawal). A FlowSpec handoff is `authorized`, `withdrawal_requested` or `expired` ([`flowspec_handoff.go`](../internal/remediation/flowspec_handoff.go) lines 25-29). A routing transfer is `approval_active`, `approval_expired` or `withdrawal_requested` ([`routing_transfer_rollback.go`](../internal/remediation/routing_transfer_rollback.go) lines 19-23). |

Two measurements appear in every preview, and they mean different things.

- **Known benign** traffic is traffic whose source address lies in the benign source prefix you chose. Everything else to the protected prefix is **unclassified**, which is not the same as malicious: unclassified is the matched total minus the known-benign total ([`remediationrtbh.go`](../internal/control/remediationrtbh.go) lines 491-492, and 508-511 for the source test).
- The **address count** of the prefix is a different quantity. It is `2` to the power of the host bits, for example 16 for a `/28`. The blast-radius limit applies to it ([`rtbh_policy.go`](../ee/remediation/rtbh_policy.go) lines 23-37). The count of destination addresses seen in the sample is shown next to it, but it is not limited ([`remediationrtbh.go`](../internal/control/remediationrtbh.go) line 514).

The limit key is `PROBECTL_REMEDIATION_MAX_BLAST_RADIUS`; its default and range are in [Configuration](configuration.md#guarded-agentic-remediation-remediation-ee). Check it before you plan. A `/24` holds 256 addresses, and an IPv6 (Internet Protocol version 6) prefix with 63 or more host bits is always over the limit ([`rtbh_policy.go`](../ee/remediation/rtbh_policy.go) lines 29-36). A second, per-review limit caps the known-benign packets: you enter it when you file ([`rtbh_policy.go`](../ee/remediation/rtbh_policy.go) lines 44-57). The generic blast-radius model is in [Remediation](remediation.md#routing-reviews).

The running example on this page uses the values of the unit-test fixture that the linked tests run: the protected prefix `192.0.2.0/28` (it contains the runbook's host `192.0.2.10`), a community, 100 matching packets of which 3 are known benign, and a benign packet limit of 3 ([`rtbh_review_test.go`](../ee/remediation/rtbh_review_test.go) lines 174-179, 191 and 217). Run the tests yourself:

```sh
go test -count=1 ./ee/remediation -run 'TestRTBHPreviewRequires|TestRTBHReviewBindsExactEvidence|TestFlowSpec|TestRoutingTransfer' -v
```

At this commit the run ends with `PASS` and `ok  github.com/ctlplne/probectl/ee/remediation`. Other tests in the package cover the rest of the page.

## Destination RTBH evidence preview

The preview measures what an RTBH would hit. It answers one question: in the latest completed window, how much traffic went to the whole protected prefix, and how much of it came from sources you know are good?

Route: `POST /v1/remediation/rtbh-preview`, the generated software development kit (SDK) method, or `probectl remediation rtbh-preview --body-file request.json`. The route needs `remediation.propose` ([`v1.go`](../internal/control/v1.go) line 401). The request body may not exceed 4,096 bytes ([`remediationrtbh.go`](../internal/control/remediationrtbh.go) line 68).

### What you supply

Start from an original scheduled DDoS receipt and the protected network prefix configured in its routing context. Then choose:

| Field | Meaning | Checked at |
| --- | --- | --- |
| `rule_id`, `receipt_fingerprint` | The [alert](glossary.md#alert) rule and the 64-hex fingerprint of the original receipt. | [`remediationrtbh.go`](../internal/control/remediationrtbh.go) lines 208-214 |
| `context_id` | The routing context that owns the prefixes and the flow exporters. | same, lines 208-212 |
| `protected_entity_id` | The configured protected prefix. It must equal the prefix of the cited receipt, and the receipt must be an ingress finding. | same, lines 248-251 |
| `benign_entity_id` | A configured known-benign source prefix in the same context, different from the protected one, in the same address family. | same, lines 213 and 252-255 |
| `whole_view_id`, `whole_view_version` | A saved flow view with no filter and a moving lookback that matches the original detector window. | same, lines 132-135 |
| `community` | The community your routing policy agreed: two numbers from 0 to 65535, no leading zeros, joined by a colon. | [`rtbh_review.go`](../ee/remediation/rtbh_review.go) lines 72-80 |
| `routing_policy_agreed` | Must be `true`: you confirm the routing policy. | same, lines 59-62 |
| `upstream_template_id` | Optional. A published transit template; see [Use a published transit RTBH template](ddos-response-runbook.md#use-a-published-transit-rtbh-template). | same, lines 63-68 |

A request skeleton, with placeholders in upper case that you replace from the incident:

```json
{
  "rule_id": "RULE_ID",
  "receipt_fingerprint": "RECEIPT_FINGERPRINT",
  "context_id": "CONTEXT_ID",
  "protected_entity_id": "PROTECTED_PREFIX_ENTITY_ID",
  "benign_entity_id": "BENIGN_PREFIX_ENTITY_ID",
  "whole_view_id": "VIEW_ID",
  "whole_view_version": "VIEW_VERSION",
  "community": "64496:666",
  "routing_policy_agreed": true
}
```

The field names come from the request types ([`rtbh_review.go`](../internal/remediation/rtbh_review.go) lines 14-47). No recorded output exists for a live preview, because producing one needs a stored receipt, saved view and exporter bindings that only the real-stack test builds ([`rtbh_review_realstack_integration_test.go`](../internal/flow/rtbh_review_realstack_integration_test.go), `TestRTBHReviewFromShippedReceiptsKeepsIndependentTenantReview`, line 30).

### What happens inside

1. **Identity.** The control plane requires a named [tenant](glossary.md#tenant) account (a user, not an anonymous token) whose tenant matches the request ([`remediationrtbh.go`](../internal/control/remediationrtbh.go) lines 199-204). The tenant comes from that account, never from the body.
2. **Receipt.** It re-reads the original receipt with your current credential and requires the receipt window to be 1, 2 or 5 minutes wide (lines 225-232). A receipt with another width gets `409` "the original traffic clock is unavailable". See [Limits](#limits-and-failure-modes). The receipt, the two prefix entities and the routing context are read under your current rights ([`remediationrtbh.go`](../internal/control/remediationrtbh.go) lines 397-409). When you file or approve, the receipt, the saved view and the prefixes are checked again with your current rights inside the audited step (lines 324-358).
3. **Window.** The preview reads the latest completed raw window of that width. A requested window may be at most ten minutes older than the latest completed one (lines 233-243).
4. **Exporters.** The preview reads only the flow exporters that are assigned to the routing context. The assignments must have been in place since the start of the earliest reference window and still be current ([`prefix_impact_sources.go`](../internal/store/prefix_impact_sources.go) lines 44-72). If the context has none, the preview returns `409` (lines 130-132 of `remediationrtbh.go`).
5. **Query.** The saved view must have no filter, a moving lookback equal to the window, and no cursor. The service adds the destination filter for the protected prefix and the assigned exporters, and groups the raw records by agent, exporter, destination, source prefix and sampling rate, plus transport and the chosen ports for FlowSpec (lines 132-159).
6. **Totals.** Bytes and packets are summed after sampling correction ([`explorer_plan_sql.go`](../internal/store/flowstore/explorer_plan_sql.go) lines 369-374). An attack has many sources, so sources are grouped at the width of your known-benign prefix, which still says exactly which traffic is benign, and one preview reads up to 100,000 groups (`preparePlan` in `remediationrtbh.go`). The preview refuses incomplete input: the source must be raw records with complete coverage, with no truncated detail and no overflow row, and every row must come from an assigned exporter (lines 442-444 and 459-462). A window with more groups than that, counting each combination of agent, exporter, destination address, source prefix and sampling rate (plus transport and any chosen ports for FlowSpec), counts as truncated detail ([`explorer_plan_clickhouse.go`](../internal/store/flowstore/explorer_plan_clickhouse.go) lines 534-537), so the preview then returns the `409` coverage error below.
7. **Detector check.** The same current sender bindings must cover both original detector windows and their reference windows from one week earlier ([the runbook](ddos-response-runbook.md#how-a-response-works) describes the comparison). The preview re-measures the receipt's counts within those bindings and compares them with the receipt. A mismatch returns `409` "the original traffic receipt does not fit the selected routing context" ([`remediation_ddos_scope.go`](../internal/control/remediation_ddos_scope.go) lines 25-78, with the four window ends at lines 46-51 and 60-67).
8. **Stability.** The preview re-reads the prefixes, bindings and receipt, and refuses if any changed while it ran ([`remediationrtbh.go`](../internal/control/remediationrtbh.go) lines 274-298).
9. **Announcement.** The service builds the candidate announcement from the measured prefix and your community. With a template, the community must equal the template's and the template must cover the prefix ([`rtbh_review.go`](../ee/remediation/rtbh_review.go) lines 39-56). It hashes the input, preview and source scope with the Secure Hash Algorithm 256-bit ([SHA-256](glossary.md#sha-256)) digest into the `preview_fingerprint` ([`rtbh_proposals.go`](../ee/remediation/rtbh_proposals.go) lines 43-53).

### What you should see

The response holds the candidate `announcement` (family, prefix, community) and the `impact`: the window `from` and `to`, whether any record was `sampled`, the count of `observed_records` and `observed_addresses`, and `matched`, `known_benign` and `unclassified` totals ([`rtbh_review.go`](../internal/remediation/rtbh_review.go) lines 24-60). The totals are decimal strings, so large counts stay exact. The fixture values for the example:

| Quantity | Fixture value | How it arises |
| --- | --- | --- |
| Prefix | `192.0.2.0/28` | The configured protected prefix. |
| Address count | 16 | `2^(32-28)`; the fixture's limit is also 16 ([`rtbh_review_test.go`](../ee/remediation/rtbh_review_test.go) lines 175 and 179). |
| Matched | 9007199254740995 bytes, 100 packets | Whole-prefix traffic. |
| Known benign | 300 bytes, 3 packets | Traffic from the benign source prefix. |
| Unclassified | 9007199254740695 bytes, 97 packets | Matched minus known benign (derived). |

Missing or incomplete inputs keep the preview unavailable: you get an error, not a partial estimate.

### File and approve a routing review

Open the traffic pressure receipt in the incident room and select **Prepare routing proposal** ([`IncidentDDoSReceipt.tsx`](../web/src/routes/IncidentDDoSReceipt.tsx) line 182). The button appears on an ingress receipt for a user who holds `remediation.propose` ([`IncidentDDoSReceipt.tsx`](../web/src/routes/IncidentDDoSReceipt.tsx) line 163; [`IncidentRoom.tsx`](../web/src/routes/IncidentRoom.tsx) line 829). Choose the routing context, the protected and benign prefixes, the whole-prefix view and the community, then **Preview scoped collateral**. Enter **Maximum known benign packets** and select **File exact routing proposal** ([`IncidentRoutingProposal.tsx`](../web/src/routes/IncidentRoutingProposal.tsx) lines 374-428). The command-line interface (CLI) form is `probectl remediation rtbh-propose --body-file request.json`.

**The filing request.** `rtbh-propose` and `flowspec-propose` take this body, limited to 4,096 bytes ([`remediation_routing_review.go`](../internal/control/remediation_routing_review.go) line 57; [`remediation_flowspec_review.go`](../internal/control/remediation_flowspec_review.go) line 23). The fields come from [`rtbh_proposals.go`](../internal/remediation/rtbh_proposals.go) lines 18-23 and 74-79:

| Field | Meaning |
| --- | --- |
| `preview` | The exact request you sent to the preview, nested. |
| `observed_to` | The `impact.to` time of the preview (FlowSpec: `matching.to`). |
| `preview_fingerprint` | The `preview_fingerprint` the preview returned. |
| `max_known_benign_packets` | Your limit, as a decimal string. |

```json
{
  "preview": { "...": "the preview request body" },
  "observed_to": "IMPACT_TO_TIME",
  "preview_fingerprint": "PREVIEW_FINGERPRINT",
  "max_known_benign_packets": "3"
}
```

**What filing does** ([`rtbh_proposals.go`](../ee/remediation/rtbh_proposals.go) lines 57-103):

1. It needs a fingerprint of 64 lowercase hex digits and an `observed_to` time. The window must not be in the future and must not be more than ten minutes old (lines 67-73).
2. It re-measures and compares the fingerprint with the one you pasted; any difference returns `review_changed` (lines 74-80).
3. It checks the blast-radius limit against the prefix address count, then your known-benign packet limit against the measured benign packets (lines 81-87; [`rtbh_policy.go`](../ee/remediation/rtbh_policy.go) lines 19-57). A packet limit that is not a decimal number is a validation error.
4. It stores the review with its expiry set to the window end plus ten minutes (lines 19 and 90), a new `review_fingerprint` over the whole review (lines 91 and 182-192) and the audit event `remediation.propose` in one transaction (lines 99-102).

Filing needs `remediation.propose`. The service asks only for a named account on filing, and asks for an interactive one on approval ([`rtbh_proposals.go`](../ee/remediation/rtbh_proposals.go) lines 63 and 141; `remediationActor` at [`remediation.go`](../ee/remediation/remediation.go) lines 88-101).

**What approval does.** An independent authorized account opens the proposal under **Admin → AI remediation proposals** ([`messages.ts`](../web/src/i18n/messages.ts) line 2185). The review shows the exact prefix, community, matching traffic, known-benign and unclassified portions, your benign packet limit and the expiry ([`AdminCards.tsx`](../web/src/routes/admin/AdminCards.tsx) lines 301 and 370). The CLI read is `probectl remediation rtbh-review <id>`; the route is `GET /v1/remediation/proposals/{id}/routing-review`, which needs `remediation.propose` ([`v1.go`](../internal/control/v1.go) line 406).

The approval request is `POST /v1/remediation/proposals/{id}/approve` with the current `review_fingerprint` in the body. A body with a fingerprint takes the routing-review path ([`remediationapi.go`](../internal/control/remediationapi.go) lines 162-176). An independent reviewer can approve from the Admin card or use `probectl remediation approve ID --session-cookie-file SESSION --body '{"review_fingerprint":"..."}'` with an owner-only interactive session file ([`surfaces.go`](../internal/cli/surfaces.go) line 628; [Remediation](remediation.md#from-the-command-line)). The service then runs, in order ([`rtbh_proposals.go`](../ee/remediation/rtbh_proposals.go) lines 132-179):

1. The approvals switch must be on (`PROBECTL_REMEDIATION_APPROVALS_ENABLED`; lines 134-136).
2. The caller must be an interactive named account, not a bearer token (lines 141-144; [`remediationapi.go`](../internal/control/remediationapi.go) lines 147-149).
3. The proposal must still be `proposed` (lines 149-151).
4. The approver must differ from the proposer. A refusal for self-approval or a missing proposer record writes `remediation.approve_blocked` first (lines 152-161).
5. The fingerprint must match the stored review and the review must not have expired (lines 166-168).
6. The service re-measures with the original rule, saved view, exporter bindings and prefixes, and requires the same announcement, window, address count and totals as the stored review. It requires your declared benign packet limit to still hold ([`rtbh_record.go`](../ee/remediation/rtbh_record.go) lines 46-61).
7. Inside the audited transaction it takes the reviewer's session lock and checks `alert.read` and `remediation.approve` once more with current rights, and checks the prefixes and bindings again ([`remediationrtbh.go`](../internal/control/remediationrtbh.go) lines 324-358). It records the decision with the audit event `remediation.approve` (lines 188-190 of `rtbh_proposals.go`).

Approval records an operator's decision for use in their change process. It announces nothing. The checks above, the permission table and the error codes are described once in [Remediation](remediation.md#approval-checks).

## Preview and review FlowSpec

FlowSpec narrows an RTBH: instead of discarding everything to the prefix, the rule matches a protocol and optional exact ports. The preview compares the matching traffic with the whole prefix, so you can see what a narrower rule saves.

From **Prepare routing mitigation proposal** on a sustained traffic receipt, choose **FlowSpec** as the **Proposal method** ([`IncidentRoutingProposal.tsx`](../web/src/routes/IncidentRoutingProposal.tsx) lines 183-191). Select **Transport protocol** (Transmission Control Protocol, [TCP](glossary.md#tcp-and-udp), or User Datagram Protocol, UDP) and optionally an exact source port and an exact destination port (lines 277-300). The protected destination comes from the receipt and its configured routing context. The proposed action is always `discard` ([`flowspec_preview.go`](../ee/remediation/flowspec_preview.go) line 88).

Route: `POST /v1/remediation/flowspec-preview`, needing `remediation.propose` ([`v1.go`](../internal/control/v1.go) line 403). The request has the RTBH fields without `community`, plus `transport` (`protocol`, optional `source_port`, optional `destination_port`) and `routing_policy_agreed` ([`rtbh_proposals.go`](../internal/remediation/rtbh_proposals.go) lines 50-54).

### What the preview checks

- The protocol must be `tcp` or `udp`. A port of zero is refused with "port zero does not have measurable retained coverage", because the control plane treats a retained port of zero as a missing port ([`flowspec_transport.go`](../internal/remediation/flowspec_transport.go) lines 28-37; [`remediation_flowspec_transport.go`](../internal/control/remediation_flowspec_transport.go) lines 35-40).
- The measurement is the same as for an RTBH, with the transport and the chosen ports added to the grouping ([`remediationrtbh.go`](../internal/control/remediationrtbh.go) lines 148-156). Each retained row is decided as inside the match, outside it, or unknown. A row that cannot be decided because the protocol or a needed port is missing makes the whole preview return `409` ("the pinned source cannot prove comparable original flow observations", [`remediationrtbh.go`](../internal/control/remediationrtbh.go) lines 469-477; [`flowspec_transport.go`](../internal/remediation/flowspec_transport.go) lines 39-57; [`flow_ddos_assessment.go`](../internal/control/flow_ddos_assessment.go) lines 267-268).
- The preview shows two sets of totals: the whole protected prefix (`whole_scope`) and the traffic matching the chosen protocol and ports (`matching`). Each has known-benign and unclassified portions. Matching totals can never exceed whole-prefix totals ([`flowspec_preview.go`](../ee/remediation/flowspec_preview.go) lines 69-100).
- Sampled exports give sampling-adjusted counts, as for an RTBH.
- The preview must be fresh, as for an RTBH: the window may not be in the future or older than ten minutes ([`flowspec_preview.go`](../ee/remediation/flowspec_preview.go) lines 45-50).

### File and approve

File the exact preview with a benign packet limit, then have an independent reviewer open it under **Admin → AI remediation proposals**. The CLI forms are `probectl remediation flowspec-preview`, `flowspec-propose`, `flowspec-review` and `flowspec-approve` ([`surfaces.go`](../internal/cli/surfaces.go) lines 616-620).

Filing follows the RTBH rules, including the ten-minute review lifetime ([`rtbh_proposals.go`](../ee/remediation/rtbh_proposals.go) line 19) and the destination address count as the blast radius, with two differences ([`flowspec_proposals.go`](../ee/remediation/flowspec_proposals.go) lines 33-83 and 193-202):

- Your known-benign packet limit compares with the known-benign packets of the **matching** traffic, not of the whole prefix.
- A preview whose matching traffic has no observed records is refused as an unknown blast radius.

Approval is `POST /v1/remediation/proposals/{id}/flowspec-approve`, which needs `remediation.approve` and an interactive session ([`v1.go`](../internal/control/v1.go) line 409; [`remediation_flowspec_review.go`](../internal/control/remediation_flowspec_review.go) lines 69-72). The body carries `review_fingerprint`, an optional `note` and an optional `handoff` ([`flowspec_handoff.go`](../internal/remediation/flowspec_handoff.go) lines 11-21). From the CLI, `flowspec-approve` takes the shown fingerprint in `--body-file` and an interactive session held in an owner-only file through `--session-cookie-file`:

```text
usage: POST /v1/remediation/proposals/{id}/flowspec-approve [--query k=v] [--body JSON | --body-file <0600-file|->] --session-cookie-file <0600-file>
```

That line is the real output of `probectl remediation flowspec-approve -h` at this commit. The service applies the same switch, interactive, state, four-eyes and audit rules as for an RTBH ([`flowspec_proposals.go`](../ee/remediation/flowspec_proposals.go) lines 108-166). It then re-measures the preview and requires the same source scope and fingerprint and the same limits (lines 168-191), and records `remediation.approve` (line 165).

### Attach a time-limited handoff

A handoff is a record that says: this exact rule, qualified against this router profile, is authorized to be announced until this time. A reviewer attaches it while approving. It needs a check of the router profile first ([Check a router profile](#check-a-router-profile)).

1. In the router profile check, set **Handoff duration in seconds** and select **Attach time-limited handoff** before approving ([`FlowSpecRouterQualification.tsx`](../web/src/components/FlowSpecRouterQualification.tsx) lines 111-131).
2. The duration must be 1 to 600 seconds (the review lifetime) and must end inside the current review window ([`flowspec_handoff.go`](../ee/remediation/flowspec_handoff.go) lines 40-47).
3. The profile check must admit the rule and your declared free entries must fit it, so a handoff needs `available_entries` (lines 52-55). The qualification fingerprint you send must equal the one recomputed now (lines 60-62).
4. Approval stores the handoff with the exact qualification and its expiry. The audit entry carries `handoff_expires_at` and `qualification_fingerprint` ([`flowspec_proposals.go`](../ee/remediation/flowspec_proposals.go) lines 152-165).

Open the handoff from the approved row (**Open handoff**, [`AdminCards.tsx`](../web/src/routes/admin/AdminCards.tsx) line 165). Its state is `authorized`, `withdrawal_requested` or `expired` ([`flowspec_handoff.go`](../internal/remediation/flowspec_handoff.go) lines 23-51). The dialog shows **Authorization expired** at the original expiry ([`FlowSpecHandoffDialog.tsx`](../web/src/components/FlowSpecHandoffDialog.tsx) line 64). The read is `probectl remediation flowspec-handoff ID` and needs `remediation.propose` ([`v1.go`](../internal/control/v1.go) line 410).

**Withdraw handoff** (or `probectl remediation flowspec-withdraw ID --session-cookie-file SESSION`) records a withdrawal request against the same authorization. It needs `remediation.approve` and an interactive session ([`v1.go`](../internal/control/v1.go) line 411; [`remediation_flowspec_review.go`](../internal/control/remediation_flowspec_review.go) lines 111-118). It records the request only while the handoff is `authorized`. After expiry or an earlier withdrawal it writes nothing and returns the current state ([`flowspec_handoff_store.go`](../ee/remediation/flowspec_handoff_store.go) lines 78-80). A recorded withdrawal writes the audit event `remediation.flowspec_withdraw` (line 93).

A withdrawal request is not proof that the rule is gone. The handoff type says that a separate receiver observation is required before the workflow can report removal ([`flowspec_handoff.go`](../internal/remediation/flowspec_handoff.go) lines 40-41). Confirm removal through your authorized change process or the local validation fixture below.

## Check a router profile

The profile check asks whether the exact reviewed FlowSpec rule is expressible on a documented router profile, and whether a free-entry count you supply is at least the profile's documented minimum. It is a documented-match check. It does not install anything, and it does not read your router.

Open an unexpired FlowSpec review in **Admin → AI remediation proposals** and choose **Router profile** ([`FlowSpecRouterQualification.tsx`](../web/src/components/FlowSpecRouterQualification.tsx) lines 16-22 and 65-73). From the CLI, run `probectl remediation flowspec-qualify <id> --body-file profile.json`. The route is `POST /v1/remediation/proposals/{id}/flowspec-qualification` and needs `remediation.propose` ([`v1.go`](../internal/control/v1.go) line 408).

The request selects `profile`, a `routing_table` of `default` or `vrf` (a virtual routing and forwarding instance, [VRF](glossary.md#vrf)), and optionally `available_entries`, the count you read from the device ([`flowspec_profile.go`](../internal/remediation/flowspec_profile.go) lines 18-22; [`flowspec_profile.go`](../ee/remediation/flowspec_profile.go) lines 59-65).

The check reads the same tenant-owned review, which must be unexpired and re-measured, then compares the review's address family, exact transport match and your routing table with the profile ([`flowspec_profile.go`](../ee/remediation/flowspec_profile.go) lines 43-56 and 58-109). The result shows `syntax_compatible`, `findings`, the vendor `documentation` link, a `capacity` block and, when compatible, the ordered FlowSpec components in `template`, with the review fingerprint.

| Profile (`profile` value) | Label in the web interface | Address-family keyword (Internet Protocol version 4, IPv4, and version 6, IPv6) | Documented minimum free entries (IPv4, IPv6) | Table and port limits |
| --- | --- | --- | --- | --- |
| `junos_standard` | Junos standard flow | `inet flow`, `inet6 flow` | 1, 1 | none |
| `ios_xr_asr9000_7_11` | Cisco ASR 9000 IOS XR 7.11 | `ipv4 flowspec`, `ipv6 flowspec` | 1, 1 | none |
| `eos_4_36_2f` | Arista EOS 4.36.2F | `flow-spec ipv4`, `flow-spec ipv6` | 1, 2 | none |
| `frr_10_7_1` | FRRouting 10.7.1 | `ipv4 flowspec`, `ipv6 flowspec` | 1, 1 | default table only; not both a source and a destination port |

Evidence: [`flowspec_profile.go`](../ee/remediation/flowspec_profile.go) lines 23-41 and 72-94; labels in [`FlowSpecRouterQualification.tsx`](../web/src/components/FlowSpecRouterQualification.tsx) lines 16-22.

How the capacity check works: when you send `available_entries`, `fits_declared` is true if the profile's minimum is at most your count (lines 96-103). If you omit it, no capacity verdict is returned. The IPv4 minimum is 1 for every profile and the IPv6 minimum is 1 except on the Arista profile, which needs 2 (lines 74-78). The documented match and lower bound are separate from a router's installation and forwarding evidence.

The profile checks in the unit test show the cases ([`flowspec_profile_test.go`](../ee/remediation/flowspec_profile_test.go) lines 34-40):

| Case | Result |
| --- | --- |
| Junos, IPv4 `192.0.2.0/24` | compatible, template components 1, 3, 5, 6 |
| IOS XR, IPv6 `2001:db8::/64`, `vrf` table | compatible |
| Arista, IPv6, 1 free entry | compatible, but does not fit (minimum 2) |
| Arista, IPv6, 3 free entries | compatible, fits |
| FRRouting, one port | compatible, components 1, 3, 5 |
| FRRouting, source and destination port | not compatible, no template |
| FRRouting, `vrf` table | not compatible, no template |

### The receiver proof

One integration test takes a qualified FlowSpec rule through an isolated receiving router. It is a lab proof, not a product path. The test uses the pinned FRRouting 10.7.1 container image on an internal Docker network, qualifies a `192.0.2.0/24` TCP port rule, and has a script announce it over a BGP session ([`flowspec_receiver_integration_test.go`](../ee/remediation/flowspec_receiver_integration_test.go) lines 25-61; [`receiver.py`](../test/flowspec/receiver.py) lines 177 and 203-219). The script then checks that the receiver's FlowSpec table shows the destination, protocol 6, the exact port and a traffic rate of `0.000000` (lines 179-190). It withdraws the entry and checks that it is absent while the BGP session stays established (lines 195-198). A second subtest holds the handoff until its recorded expiry before it withdraws (test lines 62-90). The proof reads only the receiver's BGP FlowSpec table and session state; it does not check forwarding. It needs Docker and runs under the `integration` build tag.

## Review an exact routing transfer

A routing transfer proposes to make your router prefer another upstream for one exact prefix, and shows the exact commands to do it and to undo it. It starts from a feasible estimate; see [Routing transfer estimates](flow-routing-and-peering.md#routing-transfer-estimates-preview). The estimate and the dry run need the tenant's financial read permission, `flow.agreements.read` ([`routing_transfer_reviews.go`](../internal/control/routing_transfer_reviews.go) lines 53-54; [`auth.go`](../internal/control/auth.go) line 61).

Select a current, owned FRRouting configuration archive for that router. The dry run requires an estimate whose status is `estimated`, finds the archive in the same routing context, and refuses if the archive changed while it ran ([`routing_transfer_dryrun.go`](../internal/control/routing_transfer_dryrun.go) lines 85-100 and 135-144).

```sh
probectl --json routing-transfer dry-run --body-file transfer-dry-run.json
probectl --json routing-transfer propose --session-cookie-file SESSION --body-file transfer-proposal.json
probectl --json routing-transfer review REVIEW_ID
probectl --json routing-transfer approve REVIEW_ID --session-cookie-file REVIEWER_SESSION --body-file transfer-approval.json
```

`--session-cookie-file` belongs after the subcommand, or you can set `PROBECTL_SESSION_COOKIE_FILE`. Before the subcommand the CLI answers `flag provided but not defined: -session-cookie-file` (real output at this commit). `propose`, `approve` and `withdraw` need it; `dry-run`, `review` and `rollback` do not ([`surfaces.go`](../internal/cli/surfaces.go) lines 100-107).

### What you send

| Step | Body fields | Source |
| --- | --- | --- |
| Dry run | `archive_id` and `estimate` (the original estimate request) | [`routing_transfer_dryrun.go`](../internal/control/routing_transfer_dryrun.go) lines 29-32 |
| Propose | `selection` (the dry-run input), `preview_fingerprint`, `max_moved_bps` (your limit on the peak traffic that moves) | [`routing_transfer_reviews.go`](../internal/control/routing_transfer_reviews.go) lines 18-22 |
| Approve | `fingerprint` (the review fingerprint), optional `note` | same, lines 24-27 |
| Withdraw | `review_fingerprint` | [`routing_transfer_rollback.go`](../internal/control/routing_transfer_rollback.go) lines 25-27 |

The approve and withdraw bodies use different field names for the same fingerprint (`fingerprint` and `review_fingerprint`). Use the name in the table.

### What the dry run shows

The dry run returns the candidate peer and its autonomous system number ([ASN](glossary.md#asn)), the exact prefix, the current and proposed inbound policy, the `configure` commands, the `withdraw` commands, the observed peak traffic that moves, the candidate peak and limit, the archive identity, and a `preview_fingerprint` ([`routing_transfer_dryrun.go`](../internal/remediation/routing_transfer_dryrun.go) lines 33-58). The commands are text that you apply through your router change process; the generator cannot change the router ([`routing_transfer_frr.go`](../ee/remediation/routing_transfer_frr.go) lines 51-52). The dry run refuses when the projected peak is below the moved peak or above the candidate's capacity limit ([`routing_transfer_dryrun.go`](../ee/remediation/routing_transfer_dryrun.go) lines 72-83). It also shows the prefix address count and the configured address limit (lines 46-58).

It checks current financial, routing and archive access. The archive needs the remediation permission for the step plus `metrics.read` on the router's device source ([`routing_transfer_publication.go`](../internal/control/routing_transfer_publication.go) lines 114-138).

### Propose and approve

In Admin, a distinct signed-in operator reviews the proposal (**Review routing transfer**, [`AdminCards.tsx`](../web/src/routes/admin/AdminCards.tsx) lines 154-161) and approves it with the displayed review fingerprint.

| Step | Permission | Session |
| --- | --- | --- |
| Dry run, review read | `remediation.propose` plus `flow.agreements.read` ([`v1.go`](../internal/control/v1.go) lines 413 and 415) | not required |
| Propose | `remediation.propose` plus `flow.agreements.read` (line 414) | interactive |
| Approve | `remediation.approve` plus `flow.agreements.read` (line 416) | interactive |
| Rollback read | `remediation.propose` (line 417), plus `entities.read` and `metrics.read` on the approval's router and source | not required |
| Withdraw | `remediation.approve` (line 423), plus `entities.read` and `metrics.read` on the approval's router and source | interactive |

- **Interactive session.** Proposal and approval both require one ([`routing_transfer_reviews.go`](../internal/control/routing_transfer_reviews.go) lines 46-52; [`routing_transfer_review.go`](../ee/remediation/routing_transfer_review.go) lines 38 and 142).
- **Approvals switch.** Approval, not proposal, also requires `PROBECTL_REMEDIATION_APPROVALS_ENABLED` (line 135).
- **Expiry.** A filed review lives ten minutes or until its source evidence expires, whichever is earlier (lines 50 and 271-276).
- **Limits.** `max_moved_bps` must be a positive integer or an exact fraction in lowest terms (`numerator/denominator`; `2/4` is refused), and the measured peak that moves must not exceed it. The prefix address count must be within the blast-radius limit (lines 202-216).
- **Independence.** The approver must differ from the proposer. A refusal for self-approval or a missing proposer record writes `remediation.approve_blocked` (lines 184-199).

At approval the service rechecks the review fingerprint, the review expiry and the current ownership and source evidence by re-running the dry run, then checks the movement limit again (lines 158-176). It refuses approval while the current policy needs observed best-path verification (lines 177-179). When the estimate includes an upstream probe comparison, the recheck reads the probe observations again and requires the same probe bindings, test definitions and assignment epochs ([`routing_transfer_publication.go`](../internal/control/routing_transfer_publication.go) lines 55-68; [`routing_transfer_performance.go`](../internal/control/routing_transfer_performance.go) lines 186-199). A change to that evidence requires a fresh preview. The service records `remediation.propose` when filed (line 77 of `routing_transfer_review.go`) and `remediation.approve` when approved ([`routing_transfer_review_store.go`](../ee/remediation/routing_transfer_review_store.go) line 102).

The review shows its current validity deadline (`valid_until`) and, once approved, the approver and approval time ([`routing_transfer_review.go`](../internal/remediation/routing_transfer_review.go) lines 23-39). The operator applies the approved commands, and any rollback, through their router change process.

### Roll back or withdraw

```sh
probectl --json routing-transfer rollback REVIEW_ID
probectl --json routing-transfer withdraw REVIEW_ID --session-cookie-file REVIEWER_SESSION --body-file transfer-withdrawal.json
```

The rollback read returns the saved commands, the router, the prefix, the expected policy attachment (`restore_policy` and `remove_policy`), the approval time and the approval deadline, with a state of `approval_active`, `approval_expired` or `withdrawal_requested` ([`routing_transfer_rollback.go`](../internal/remediation/routing_transfer_rollback.go) lines 17-52). The approval is `approval_active` before the deadline and `approval_expired` at the deadline and after (lines 47-51).

Authorized operators can read the rollback after applying the change or after the approval expires. The read needs `remediation.propose` ([`v1.go`](../internal/control/v1.go) line 417). Access checks use the approval's original router and archive source with the operator's current remediation, `entities.read` and `metrics.read` permissions ([`routing_transfer_rollback.go`](../internal/control/routing_transfer_rollback.go) lines 98-140). When the deployment requires multi-factor authentication, the credential must satisfy it (line 105).

The withdrawal needs `remediation.approve` and an interactive session ([`v1.go`](../internal/control/v1.go) line 423). It runs the same access checks as the rollback read, with `remediation.approve` in place of `remediation.propose` ([`routing_transfer_rollback.go`](../internal/control/routing_transfer_rollback.go) lines 63 and 73-74). It takes the displayed `review_fingerprint`, records the withdrawal intent once, and ends access to the apply-ready review: reading the review afterwards returns `review_changed` ([`routing_transfer_rollback.go`](../ee/remediation/routing_transfer_rollback.go) lines 131-180; [`routing_transfer_review.go`](../ee/remediation/routing_transfer_review.go) lines 99-101). A repeat withdrawal returns the first one (lines 157-159 of the rollback file). It writes the audit event `remediation.routing_transfer_withdraw` (line 167).

Use the saved commands through the router's change process at expiry or on withdrawal. Check that the candidate still has the approved policy attachment before you restore the previous one.

## Limits and failure modes

| You see | Why | What to do |
| --- | --- | --- |
| `409` "the original traffic clock is unavailable" | The preview accepts a receipt whose current window is 1, 2 or 5 minutes wide ([`remediationrtbh.go`](../internal/control/remediationrtbh.go) lines 229-232). The detector also accepts 5 and 10 second windows ([`ddos.go`](../internal/anomaly/ddos.go) lines 39-46). | A receipt from a 5 or 10 second rule cannot be previewed, and the console says so instead of offering the button. Use a 60, 120 or 300 second rule for routing proposals. |
| `409` "the routing context has no complete current flow exporter bindings" | No flow exporter is assigned to the routing context ([`remediationrtbh.go`](../internal/control/remediationrtbh.go) lines 136-138). | Assign the exporters, then run a fresh preview. |
| `409` "complete current exporter bindings are required for the entire routing scope" | The context has too many exporters for one bounded query, a duplicate, or a binding newer than the earliest reference window ([`prefix_impact_sources.go`](../internal/store/prefix_impact_sources.go) lines 44-79; [`remediationrtbh.go`](../internal/control/remediationrtbh.go) lines 387-389). | Fix the assignments; bindings must predate the reference window. |
| `409` "the pinned source cannot prove comparable original flow observations" | Coverage is incomplete, the window holds more than 100,000 groups, or a FlowSpec match is undecidable on the retained records ([`flow_ddos_assessment.go`](../internal/control/flow_ddos_assessment.go) lines 267-268; [`remediationrtbh.go`](../internal/control/remediationrtbh.go) lines 442-444). | Narrow the match, or accept that the evidence is missing. |
| `409 review_changed` | The fingerprint differs, the review expired, or the evidence changed since you looked ([`rtbh_proposals.go`](../ee/remediation/rtbh_proposals.go) lines 223-225). | Re-preview, file again, and review the new fingerprint. |
| `409 blast_radius_exceeded` | The prefix address count is over the limit, or the known-benign packets are over your limit ([`rtbh_policy.go`](../ee/remediation/rtbh_policy.go) lines 33-36 and 53-55). | Choose a longer prefix, or raise the limit through configuration. |
| `409 blast_radius_unknown` | A measurement or the prefix could not be parsed, or a FlowSpec match saw no records ([`rtbh_policy.go`](../ee/remediation/rtbh_policy.go) lines 25-28; [`flowspec_proposals.go`](../ee/remediation/flowspec_proposals.go) lines 193-196). | Re-preview with complete inputs. |
| `409 approvals_disabled` | Approvals are off until an operator turns on `PROBECTL_REMEDIATION_APPROVALS_ENABLED` (see [Configuration](configuration.md#guarded-agentic-remediation-remediation-ee)). The code is `approvals_disabled` ([`remediation.go`](../internal/remediation/remediation.go) line 164) and each approval path checks it first ([`rtbh_proposals.go`](../ee/remediation/rtbh_proposals.go) lines 134-136). | Turn the key on, or have the change approved outside probectl. |
| `409 not_proposed` | The proposal is no longer in state `proposed`, for example already approved ([`remediation.go`](../internal/remediation/remediation.go) line 166; [`rtbh_proposals.go`](../ee/remediation/rtbh_proposals.go) lines 149-151). | Open the current state of the proposal. |

The generic refusals (`self_approval`, bearer token, `license_read_only`) are in [Remediation](remediation.md#error-codes).

### Edition, audit and tenant scope

These routes need the `remediation` feature and are hidden without it: see [Edition and licence gating](remediation.md#edition-and-licence-gating), which also covers the read-only grace period. The audit events for filing, approval and blocked approvals are in [Audit events](remediation.md#audit-events). Two events are specific to this page: `remediation.flowspec_withdraw` when a FlowSpec handoff withdrawal is recorded ([`flowspec_handoff_store.go`](../ee/remediation/flowspec_handoff_store.go) line 93) and `remediation.routing_transfer_withdraw` when a transfer withdrawal is recorded ([`routing_transfer_rollback.go`](../ee/remediation/routing_transfer_rollback.go) line 167). A FlowSpec approval with a handoff adds `handoff_expires_at` and `qualification_fingerprint` to its audit data ([`flowspec_proposals.go`](../ee/remediation/flowspec_proposals.go) lines 157-165).

The tenant is the signed-in account's tenant ([`remediation_flowspec_review.go`](../internal/control/remediation_flowspec_review.go) lines 140-143; [`remediationrtbh.go`](../internal/control/remediationrtbh.go) lines 199-204). A sibling tenant cannot read or approve another tenant's review: the lookup answers `not_found` ([`rtbh_review_test.go`](../ee/remediation/rtbh_review_test.go) lines 220-224). The table, its audit stream and the tenant-scoping layers are explained in [Remediation](remediation.md#tenant-scoping) and [Audit events](remediation.md#audit-events).
