# Limitations and deliberate non-goals

> - **Kind:** Reference
> - **What it is:** The one list of what probectl does not do on purpose, what exists in the code but is not served by a running product, and which proofs are parked or provisional.
> - **Why it exists:** An evaluator or operator must see the edges before relying on a capability. Every limit below names the code, test or contract entry that proves it, so you can check it instead of trusting this page.
> - **Use it when:** You are about to depend on a capability, plan a rollout, or answer a buyer's question about what probectl does not cover.
> - **Read before:** [Features](features.md), the index of what probectl does.
> - **Read after:** [Buyer memo](buyer-memo.md), which turns these limits into a pilot checklist.

## How it works

probectl puts every capability in one of four states. This page is the home of the last three.

| State | Meaning | Where it is recorded |
|---|---|---|
| Served | A running [control plane](glossary.md#control-plane) or agent exposes it. | Its feature page and [the OpenAPI spec](../internal/control/openapi.json). |
| Built, not yet served | Code exists, but no running product surface reaches it. | [The table below](#built-not-yet-served-edges). |
| Deliberate non-goal | Out of scope by decision. | [Standing non-goals](#standing-non-goals). |
| Parked or provisional | The proof needs hardware or review this project does not have. | [Parked and provisional proofs](#parked-and-provisional-proofs). |

Two machine-readable records keep the page honest. The
[product contract](contract/product-contract.json) lists the parked proofs, each named by an id such as `E2`, and gives
every feature a number. It marks feature F49, the plugin/detection marketplace, as `future`. [`capabilities.yaml`](../capabilities.yaml) marks every F49
surface `none_by_design`. The docs gate `scripts/check_docs_claims.sh` fails the build
when this page loses the table below (`DOCS-S15`) or any of the non-goals named in
[Standing non-goals](#standing-non-goals) (`DOCS-S08`).

When this page and a feature page disagree, trust the running server and the code, and
report the drift.

## Built, not yet served edges

These rows are the state-two edges. They concern the chaos injector's [API](glossary.md#api), [eBPF](glossary.md#ebpf) capture, [TLS](glossary.md#tls) posture and the Zabbix import path. Feature pages may state a local caveat, but they
link here, so this table is the one list to check before a rollout.

| Edge | What exists | What is not served yet | Live-safe behavior |
|---|---|---|---|
| Chaos injector API/control-plane surface | `internal/chaos.UDPProxy` and the dependency-chaos drill (`cmd/probectl-chaos-dependency-drill`, `make chaos-dependency-drill`) exercise controlled local faults. | No REST, UI, [MCP](glossary.md#mcp), or agent control-plane action can trigger chaos against a live network. Nothing outside the drill command imports `internal/chaos`. | Chaos stays an explicit local/test harness; production control-plane surfaces cannot mutate the network. See [Network chaos](chaos.md). |
| Go `crypto/tls` eBPF handshake metadata | The eBPF TLS posture lane is wired, tenant-verified, and accepts privacy-minimized metadata; C-library sources without metadata remain explicit `encrypted_unknown`. | Go's in-runtime TLS implementation is not captured as a supported observed-metadata source. The uprobes (kernel hooks placed on a function in a user-space library) attach to libssl, and Go does not use it (`internal/ebpf/bpf/sslsniff.bpf.c`, [eBPF agent](ebpf-agent.md)). | HTTPS synthetics remain available; unknown/sidecar/unsupported states stay visible and are never guessed. |
| Live C-library uprobe entries in the TLS posture inventory | The uprobe lane proves plaintext was encrypted and emits `encrypted_unknown`, tenant-verified, with no certificate conclusion guessed. | Those records carry **no destination**: the uprobe sees an `SSL_write` buffer, not the socket's peer, and 5-tuple correlation (matching the source and destination address and port plus the protocol) is not built yet (`internal/ebpf/l7chunk.go`). The posture inventory is keyed on target, so a live uprobe record has no row to occupy and does not appear in `GET /v1/tls/posture`. | The records are counted under `no_destination` and summarized in the log at most every ten minutes (`internal/control/ebpftls.go`), saying explicitly that the agent is not at fault; a batch is no longer discarded because one such record is in it. Observed eBPF postures still land from any source that supplies a destination; the recorded fixture path is the deterministic example. |
| Raw eBPF call/flow history | The eBPF agent publishes tenant-tagged records. Durable derived service-edge aggregates (`internal/store/ebpfstore`) feed topology, segmentation, TLS posture, and [NDR](glossary.md#ndr). | Raw call-by-call/queryable history is deliberately not retained. The store interface has aggregate `Insert`, `TopEdges` and `DeleteTenant` only. | Product surfaces state the absence; [the approved architecture decision record](adr/ebpf-raw-history.md) requires validated user evidence and separately estimated privacy/tenancy/storage work before reversal. |
| Zabbix live capture and polling proposals | The Zabbix parser, the review rules and the poll routes (`poll-proposals`, `poll-target-preview`, `config-export`) are built ([`internal/nmsimport`](../internal/nmsimport/capture.go), [Incumbent NMS import](nms-import.md#zabbix-polling-proposals)). | No shipped route, CLI command or [MCP](glossary.md#mcp) tool starts a Zabbix plan. `StartPlan` has only test callers (`internal/nmsimport/capture.go` line 72), and the shipped plan starters exclude Zabbix (`capture.go` lines 82 and 103). | The other import families stay available, and the poll routes find nothing to list until a Zabbix plan exists. |

## Standing non-goals

probectl is a network-observability platform. It is none of the following, and no
setting turns it into one. An [IPS](glossary.md#ips) (intrusion prevention system) blocks traffic inline; a [SIEM](glossary.md#siem) is a security event store.

- **An inline IPS/firewall.** A detection is a confidence-scored signal you tune and
  export. probectl never sits in the traffic path or blocks packets. See
  [NDR-lite](ndr.md) and [BGP](bgp.md).
- **A SIEM or log-analytics platform.** It exports to your SIEM instead of replacing
  it. See [SIEM export](siem.md).
- **No autonomous remediation.** The action layer is observe-only and human-gated. See
  [Guarded remediation](remediation.md).
- **A vendor-hosted public SaaS.** probectl is self-hosted. Multi-tenancy exists so
  partners and [MSPs](glossary.md#msp) can run it for their customers. See
  [Provider plane](provider-plane.md).
- **A plugin/detection marketplace (F49).** There is no hosted catalog where third
  parties publish or sell detections and plugins. The contract keeps F49 at status
  `future`, and `TestF49MarketplaceStaysOutsideGA` in
  [`contract_test.go`](contract_test.go) fails if it is promoted. `capabilities.yaml`
  declares every F49 surface `none_by_design`, and `DOCS-S08` fails if a
  `/v1/marketplace` or `/v1/plugins` route appears in `internal/control`. You author
  detections in-tree instead. See [Detection-as-code](ndr.md#detection-as-code).

"Non-goal" does not mean "coming soon". F49 is the one declared future bet. Do not
plan a rollout around it or around an IPS mode.

## Parked and provisional proofs

A parked proof is one this project cannot run with the hardware or review it has. A
provisional number is a target that no recorded run has validated yet.

| Item | State | Where it is declared |
|---|---|---|
| Proofs E2, E3 and E4 | Parked. The contract reason for each: "needs hardware this project does not have; results are developer-machine smoke, not a regression gate". | `parked_external_proofs` in [the product contract](contract/product-contract.json), asserted by `TestParkedExternalProofsStayDeclared`. |
| Proof `L4` | Parked. The contract reason: "needs external legal review; a draft commercial paper is not legal approval". [`ee/LICENSE`](../ee/LICENSE) is marked `DRAFT-FOR-COUNSEL — NOT FINAL COMMERCIAL TERMS`. | The same contract entry, and line 3 of `ee/LICENSE`. |
| L, XL and XXL scale [SLOs](glossary.md#slo) | Provisional. They are targets until a run on `PERF-REF-CLUSTER-L`, `-XL` or `-XXL` is recorded. | [Scale gate](scale-gate.md#the-numeric-slos-are-provisional--not-yet-validated-at-full-scale). |
| Regional disaster recovery | Locally rehearsed only. A regional claim needs a two-region receipt that measures WAN, [DNS](glossary.md#dns)/proxy re-pointing, fence release and a non-author run. | [Multi-region](multi-region.md#the-rporto-targets-locally-rehearsed-regional-proof-still-required). |
| Live-kernel eBPF overhead | The reference-host row is `_pending_`. | [Agent overhead](agent-overhead.md). |

The contract states why each of E2, E3 and E4 is parked, not what each one measures.
This page does not guess.

## Check a capability before you rely on it

The editions endpoint reports what your license enables, not whether a capability is
served. Use it to answer "is this licensed here?":

```sh
curl --cacert ./ca.crt -H "Authorization: Bearer $TOKEN" \
  https://probectl.example.com/v1/editions
```

The call needs the `diagnostics.read` permission
([`openapi.json`](../internal/control/openapi.json), operation `getEditions`). Admin →
Editions shows the same data in the web UI. For "is it served?", check the
[table above](#built-not-yet-served-edges) and the feature page.

There is no marketplace command and no registry endpoint. A community detection bundle
cannot be loaded, and that is by design, not a misconfiguration.

## Restated elsewhere

[The buyer memo](buyer-memo.md) restates several limits for a pilot decision. This
page is the home for the built-not-yet-served table and the non-goals, because
`check_docs_claims.sh` and `buyer_memo_test.go` both require the memo to link here. The
home of each other limit is the page named in the table above (scale, regional
recovery, eBPF overhead) or the contract (parked proofs).
