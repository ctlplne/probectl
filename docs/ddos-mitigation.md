# DDoS mitigation evidence: RTBH and routing transfers

## Destination RTBH evidence preview

Use an original scheduled DDoS receipt and the exact protected network prefix
configured in its routing context. Choose a known benign source prefix in the
same context. Bind an unfiltered saved flow view with a moving lookback that
matches the original detector window. The preview reads the latest completed
raw window for the operator-assigned exporters in the same routing context.
The same current sender bindings must cover both original detector windows
and their UTC weekly references. The preview confirms the original counts
within those bindings before returning the whole-prefix estimate. The
estimate includes exact sampling-corrected bytes and packets, the number of
observed records and addresses, and the known benign portion. The rest of the
observed traffic remains unclassified.

Choose the community agreed for that routing policy. The response shows the
candidate address family, prefix and community for operator review. The
original receipt, saved view, prefix entities and originating credential all
require current access. Missing complete inputs keep the preview unavailable.

Use `POST /v1/remediation/rtbh-preview`, the generated SDK method or
`probectl remediation rtbh-preview --body-file request.json`.

### File and approve a routing review

Open the traffic pressure receipt in the incident room and select **Prepare
routing proposal**. Choose the owned routing scope, preview the traffic and
set the maximum allowed known-benign packet count. Filing records the exact
preview fingerprint, completed observation window and collateral limit. The
CLI exposes the same operation as `probectl remediation rtbh-propose --body-file request.json`.

An independent authorized account reviews the candidate under **Admin → AI
remediation proposals**. The review shows the exact prefix, community,
matching traffic, known benign and unclassified portions, and expiry.
`probectl remediation rtbh-review <id>` reads the same current evidence.
The approval request carries the current `review_fingerprint`. The server
rechecks the active interactive session, current source permissions, original
rule receipt, saved view, exporter bindings and declared collateral inside the
audited decision. Reviews expire ten minutes after the observation window ends.

For routing proposals, the configured blast-radius limit applies to the total
address count of the candidate prefix. The review also shows the count of
observed destinations in the selected sample. Approval records an operator's
decision for use in their existing change process.

### Preview and review FlowSpec

From **Prepare routing mitigation proposal** on a sustained traffic receipt,
choose **FlowSpec**. Select TCP or UDP and optionally enter exact source and
destination ports. The protected destination comes from the receipt and its
configured routing context. The preview records a proposed discard action and
the original observation window.

The preview shows the whole protected prefix and a second set of totals for
traffic matching the selected protocol and ports. Each set includes the known
benign and unclassified portions. Sampled exports produce sampling-adjusted
counts. If the retained records leave the proposed match undecidable, the
preview returns an evidence conflict. Port zero cannot be measured reliably
with the current retained schema. The review supports destination prefixes,
TCP or UDP, and exact ports.

File the exact preview with a benign packet limit and have an independent
reviewer open it under **Admin → AI remediation proposals**. The same
destination blast-radius limit and review expiry as RTBH apply. Approval
revalidates the review fingerprint, evidence and current interactive
reviewer session, then records the decision in the tenant audit.

The CLI exposes these operations as `probectl remediation flowspec-preview`,
`flowspec-propose`, `flowspec-review` and `flowspec-approve`. Approval takes the
shown fingerprint and an interactive session held in an owner-only file.

A reviewer can attach a time-limited handoff after checking the router and
its declared capacity. Set the duration inside the current review window
and select **Attach time-limited handoff** before approving. The handoff
contains the exact qualification and its expiry. Open it from the approved
row. **Withdraw handoff** records a request against the same authorization.
The handoff shows **Authorization expired** at its original expiry. For
the receiver, confirm rule removal through the authorized change process
or the local validation fixture.

`probectl remediation flowspec-handoff ID` reads the same state.
`probectl remediation flowspec-withdraw ID --session-cookie-file SESSION`
records withdrawal from an interactive session.

### Check a router profile

Open an unexpired FlowSpec review in **Admin → AI remediation proposals**
and choose a router profile. The check reads the same tenant-owned review
and compares its address family, exact transport match and chosen routing
table with the documented profile. The display provides the ordered
FlowSpec components and the reviewed fingerprint. Include the device's
reported free entries to compare with the profile's documented minimum.
The resulting capacity check uses that declared count.

The available profiles are Junos standard flow, Cisco ASR 9000 IOS XR
7.11, Arista EOS 4.36.2F and FRRouting 10.7.1. The FRRouting profile uses the
default routing table and accepts at most one exact port field.
For the simple Arista profile the IPv6 rule needs at least two TCAM
entries. The documented match and lower bound are separate from a
router's installation and forwarding evidence.

Use `probectl remediation flowspec-qualify <id> --body-file profile.json`.
The request selects the profile and `routing_table` of `default` or `vrf`.
Include `available_entries` when you have the count for that device.

The pinned FRRouting 10.7.1 integration test takes one qualified
documentation-prefix template through an isolated receiving router. The
router's RIB shows the exact TCP port and discard action. The same live
session withdraws that entry and confirms it is absent. The test records
the router's installation status separately.

## Review an exact routing transfer

Start with a feasible Capacity routing transfer estimate. Select a current,
owned FRRouting configuration archive for that router. The dry run shows the
exact candidate peer, prefix, policy commands, rollback commands, and the
observed peak traffic. It checks current financial, routing and archive access.

```sh
probectl --json routing-transfer dry-run --body-file transfer-dry-run.json
probectl --json --session-cookie-file SESSION routing-transfer propose --body-file transfer-proposal.json
probectl --json routing-transfer review REVIEW_ID
probectl --json --session-cookie-file REVIEWER_SESSION routing-transfer approve REVIEW_ID --body-file transfer-approval.json
```

The dry-run request contains `archive_id` and the original `estimate`
request. The proposal contains that `selection`, its `preview_fingerprint`,
and the operator's `max_moved_bps`. In Admin, a distinct signed-in operator
reviews the resulting proposal and approves it using the displayed review
fingerprint. Proposal and approval use an interactive session. Approval also
requires the deployment's remediation approval switch.

The review shows its current validity deadline and records the approver. The
operator applies the approved commands and any rollback through their router
change process. The service rechecks current ownership, source expiration,
the movement limit and the review fingerprint before recording approval.
When the estimate includes an upstream probe comparison, review also
rechecks the exact observed pairs, thresholds, test assignments and live
handoffs. A change to that evidence requires a fresh preview.

```sh
probectl --json routing-transfer rollback REVIEW_ID
probectl --json --session-cookie-file REVIEWER_SESSION routing-transfer withdraw REVIEW_ID --body-file transfer-withdrawal.json
```

The rollback read returns the saved commands, router, prefix, expected policy
attachment, and exclusive approval deadline. Authorized operators can read it
after applying the change or after the approval expires. Access checks use
the approval's original router and archive source with the operator's current
remediation, entity, and device telemetry permissions. The withdrawal request
takes the displayed `review_fingerprint`, records withdrawal intent once, and
ends access to the apply-ready review. Use the saved commands through the
router's change process at expiry or on withdrawal. Check that the candidate
still has the approved policy attachment before restoring the previous one.
