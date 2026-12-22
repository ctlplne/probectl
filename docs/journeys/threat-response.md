# Catch a routing or security threat

> - **Kind:** How-to
> - **What it is:** Journey J3: the route from a threat signal (a behavioral detection, a threat-intel match, a certificate finding or a routing event) to a triaged detection, a tuned rule, a [SIEM](../glossary.md#siem) export and a remediation proposal that waits for a human decision, with the page, route or command that owns each step.
> - **Why it exists:** Five pages each own one piece of threat handling: the detection engine, the intel feeds, the certificate analyzer, the SIEM forwarder and the remediation workflow. None of them says what you do first, what you can safely turn down, or why a proposal filed from a detection may refuse to be approved. This page puts the pieces in order.
> - **Use it when:** You hold the `threat.read` permission, a detection or a certificate finding has appeared, and you need to triage it, quiet it, forward it to your security team and record a decision.
> - **Read before:** [Onboarding: from zero to first data](onboarding.md), which gives you a [tenant](../glossary.md#tenant) and a [sensor](../glossary.md#sensor), and [Glossary](../glossary.md), for any term below you do not know.
> - **Read after:** [Stand up and isolate a tenant](tenant-setup.md), for the [MSP](../glossary.md#msp) (managed service provider) path that gives each customer its own isolated view.

## How it works

probectl detects and reports. It does not block, drop or rewrite traffic, and
every fix is a human-gated proposal: a person approves it, then carries it out in
their own change process. An [IPS](../glossary.md#ips) (intrusion prevention system) sits
in the traffic path and drops packets it dislikes. probectl has no code path that
does that. A detection is a confidence-scored signal for you and your SIEM to
judge ([NDR-lite](../ndr.md#the-one-rule-that-shapes-everything-signals-never-blocks),
[threat intel](../threat-intel.md#the-one-rule-that-shapes-everything-a-signal-not-an-ips)).

Four producers raise signals. Each signal goes to the same places in the same
tenant: the [incident](../glossary.md#incident) correlator, the detection list (for the signals it
recognizes), and the SIEM forwarder.

| Producer | Signal `kind` | Appears in the detection list | Forwarded to the SIEM | Switch (owned by [Configuration](../configuration.md)) |
| --- | --- | --- | --- | --- |
| Behavioral rules ([NDR](../glossary.md#ndr) (Network Detection and Response) lite: [DNS](../glossary.md#dns) (Domain Name System) lookups, flows, [eBPF](../glossary.md#ebpf) (extended Berkeley Packet Filter) events) | `ndr.<rule kind>`, for example `ndr.beaconing` | Yes | Yes | `PROBECTL_NDR_ENABLED` |
| Threat-intel match on a result's peer address | `ioc.<category>`, `ioc.blocklist` when the feed gives no category | Yes | Yes | `PROBECTL_THREATINTEL_ENABLED` |
| [TLS](../glossary.md#tls) (Transport Layer Security) certificate finding on an HTTPS ([HTTP](../glossary.md#http) over TLS) test (the [canary](../glossary.md#canary) captures the handshake, [`http.go`](../../internal/canary/http.go)) | `tls.<finding>`, for example `tls.cert_expiring_soon` | Only `tls.malicious_cert` and `tls.malicious_ja3`, the findings with feed provenance | Yes | A test of type `http` against an HTTPS target (the eBPF [L7](../glossary.md#l4-and-l7) lane also feeds the inventory) |
| [BGP](../glossary.md#bgp) (Border Gateway Protocol) routing event | plane `bgp`, for example `bgp.possible_hijack` | No | Yes | BGP monitoring, see [BGP and routing](../bgp.md) |

Sources: [`DetectionFromSignal`](../../internal/threat/detections.go) decides what
enters the list: a threat-plane signal that carries `detector.rule` (NDR) or
`intel.source` (feed provenance). A plain certificate finding carries neither, so
it shows in the certificate inventory and the SIEM but not in the detection list.
The NDR, threat-intel (IOC, indicator of compromise) and TLS consumers call `signalToSIEM` for each signal
([`ndr.go`](../../internal/control/ndr.go),
[`threatintel.go`](../../internal/control/threatintel.go),
[`tls.go`](../../internal/control/tls.go)). A BGP routing signal reaches the SIEM
too, and the incident, but its plane is `bgp`, so it is not a detection
([`bgp_siem_test.go`](../../internal/control/bgp_siem_test.go)).

The incident correlator joins signals into one incident only when they are close
in time and share a target or address prefix
([`correlate.go`](../../internal/incident/correlate.go)). A hijacked prefix and a
detection on a host inside it join. Unrelated signals open separate incidents.

## What you need

- A running [control plane](../glossary.md#control-plane) and a token, with `PROBECTL_API_URL`, `PROBECTL_API_TOKEN`,
  `PROBECTL_TENANT` and `PROBECTL_CA_FILE` set for the command-line interface (CLI)
  ([Configuration](../configuration.md#cli-environment)). Journey
  [J1](onboarding.md) sets this up.
- A role that holds the permissions below. Each route's permission comes from
  [`openapi.json`](../../internal/control/openapi.json) and `v1.go`.

| You do | Route | Permission |
| --- | --- | --- |
| List detections, read certificate posture | `GET /v1/threat/detections`, `GET /v1/tls/posture` | `threat.read` |
| Read the live detection rules, read SIEM posture | `GET /v1/threat/rules`, `GET /v1/siem/status` | `diagnostics.read` |
| Mute a detection you already know about | `POST /v1/threat/mutes`, `DELETE /v1/threat/mutes/{id}` | `alert.write` |
| Open an incident | `GET /v1/incidents/{id}` | `incident.read` |
| Read the segmentation evidence | `GET /v1/compliance/evidence` | `audit.read` |
| List, file, reject proposals | `GET`/`POST /v1/remediation/proposals`, `.../{id}/reject` | `remediation.propose`, `remediation.approve` (reject) |
| Approve a proposal | `POST /v1/remediation/proposals/{id}/approve` | `remediation.approve`, in an interactive session |

Remediation is an Enterprise feature. Without the license the routes answer 404
([`remediation.md`](../remediation.md#api)).

The example uses tenant `00000000-0000-0000-0000-000000000001`, the [API](../glossary.md#api) (application programming interface) at
`https://control.example:8443` and one flagged address, `203.0.113.7`.

## Step 1: read the detection

The Security page is the triage surface. Choose **Security** in the left
navigation (group **Secure**, route `/security`). Its **Threat detections** card
lists the tenant's detections newest first, with columns Severity, Detection
(what was detected, such as "DGA-like DNS lookups"), Confidence, Entity,
Indicator, Source, Observed and Incident
([`SecurityPage.tsx`](../../web/src/routes/SecurityPage.tsx)). You can filter by
severity, by source and by free text on the entity, indicator, kind and
detection. The severity filter, "Min severity", keeps detections at or above the
chosen severity. **Details** opens that row's detection: its kind, provenance,
summary and observed time.

The CLI reads the same route. The server takes no filter, so the answer is the
whole bounded list (at most 1000 per tenant, newest first):

```sh
probectl --json threat detections
```

The command's own help lists its three subcommands. Running `probectl threat -h` prints this at this commit and exits 2, because `-h` is not a subcommand:

```text
threat: unknown subcommand "-h"
threat — threat detections and intel status

Subcommands:
  detections         GET /v1/threat/detections
  intel-status       GET /v1/threat/intel/status
  mute               POST /v1/threat/mutes
  mutes              GET /v1/threat/mutes
  rules              GET /v1/threat/rules
  unmute <id>        DELETE /v1/threat/mutes/{id}

Flags: --query k=v (repeatable), --body JSON, global --json
```

The answer is `{"items": [...], "detections_running": true|false}`. When
`detections_running` is `false`, the server has no reader attached, so an empty list
means nobody was watching, not that nothing happened
([`tlsposture.go`](../../internal/control/tlsposture.go)). Each item has these
fields ([`Detection`](../../internal/threat/detections.go)):

| Field | Meaning |
| --- | --- |
| `id` | The store's ID for the row. The web page uses it to open the detail view. |
| `kind` | `ndr.<rule kind>`, `ioc.<category>` or `tls.<finding>`. |
| `severity` | `info`, `warning` or `critical`. |
| `confidence` | 0 to 100. Omitted when the source supplied none. |
| `source` | The NDR rule ID, or the feed name for an intel match. |
| `category`, `type`, `license`, `indicator` | Feed provenance: category, indicator type, the feed's licence tag and the matched value. Present for intel-backed detections. |
| `entity` | The flagged address, host or target. |
| `title`, `summary` | One-line and longer description. |
| `incident_id` | The correlated incident, the pivot into its timeline. |
| `observed_at` | When the signal occurred. |

Read confidence and severity by source, because they come from different places:

- An **NDR** detection carries `detector.confidence`, the rule's base confidence
  plus evidence strength plus a feed boost (and, for beaconing to a private
  address, an internal penalty), clamped to 0 to 100
  ([`signal`](../../internal/threat/ndr.go); the formula is in
  [NDR-lite](../ndr.md#false-positive-management-is-the-product)). Its severity is the rule's severity.
  The evidence that fired it rides in the SIEM attributes (for example
  `beacon.jitter`, `dns.generated_ratio`, `egress.ratio`). The detectors and their
  tunables are in [NDR-lite](../ndr.md#the-detectors).
- An **intel** match carries the feed's confidence, and the severity is derived
  from it: 80 or more is `critical`, 60 to 79 is `warning`, below 60 is `info`
  ([`severityForConfidence`](../../internal/control/threatintel.go)). Feeds can
  list benign infrastructure, so verify before you act. The feed matrix is in
  [Threat-intel](../threat-intel.md#feeds-and-acceptable-use-matrix).

To see the incident, choose **Details** on a row, then **Open incident timeline**,
or choose **timeline** in the Incident column. From the CLI, pass the
`incident_id` to `probectl incident get <id>` (`GET /v1/incidents/{id}`).

For a certificate finding, read the inventory instead:

```sh
probectl --json tls posture
```

It returns `{"items": [...], "collector_running": true|false}`: the latest posture
per target, clean certificates included, with `findings`, `severity`, `state`,
`freshness` and a [trustctl](../glossary.md#trustctl) handoff payload. `collector_running: false` means no
TLS collector is wired, which is different from a clean fleet
([`handleTLSPosture`](../../internal/control/tlsposture.go)). The finding kinds
and what feeds the inventory are in [TLS observability](../tls-observability.md#what-it-flags).
The **Security** page shows the same inventory below the detections, with a flag
filter.

To see a routing event, list the tenant's incidents with `probectl incident list`
(`GET /v1/incidents`) and open one with `probectl incident get <id>`. Its timeline
carries the `bgp` signals next to any detection on the same target or prefix.

If you suspect the whole internet is degraded rather than your route,
`probectl outage list` (`GET /v1/outages`, permission `metrics.read`) shows the
collective outage view. [Outage view](../outage.md) owns its semantics.

## Step 2: tune or quiet it

You have three levers. They act at different points, so pick by what is wrong.

| Problem | Lever | Where it takes effect |
| --- | --- | --- |
| One behavioral rule is too loud or too quiet | Override the rule by `id` in your overlay directory: change `suppress`, `base_confidence`, `severity` or a threshold, or set `enabled: false` | At the detector. A suppressed repeat raises no signal. |
| A feed lists infrastructure you trust | Narrow `PROBECTL_THREATINTEL_FEEDS` to the feeds you want | At the matcher. |
| A signal is real but is not yours to chase | Reject the proposal, or resolve the incident | After the signal exists. See [Step 4](#step-4-record-a-human-decision) and `PATCH /v1/incidents/{id}` with `status` `resolved`. |

**What suppression does.** A rule's `suppress` is a per-(rule, tenant, entity)
re-fire window. The first firing for an entity arms the window. While it is open
the detector raises nothing for that entity, so the repeat is absent from the
incident, the detection list and the SIEM
([`suppressed`](../../internal/threat/ndr.go)). Only NDR rules have this window:
the intel and TLS consumers have no equivalent. The window is held in process
memory, so a control-plane restart clears it. The shipped defaults are in
[`ndr-default.yaml`](../../internal/threat/rules/ndr-default.yaml).
Cold-start guards (a minimum number of samples or names before a rule may judge)
are in [NDR-lite](../ndr.md#false-positive-management-is-the-product).

**Tune a rule.** Put a YAML file in the directory named by `PROBECTL_NDR_RULES_DIR`.
A rule with the same `id` as a default changes the keys it names, and a new `id`
adds a rule.
The control plane reads the directory once at startup
([`BuildNDR`](../../internal/control/ndr.go)), so restart it after a change. A
malformed directory stops startup instead of silently dropping your tuning. The
file format, the validation rules and a full example are in
[NDR-lite](../ndr.md#detection-as-code).

**Prove the tuning is live.** Read the merged rule set back from the API, the CLI
or the **Detection rules** card on the Security page:

```sh
probectl --json threat rules
```

The answer lists `rules_running`, `overlay_dir` and one entry per rule with its
`version`, `kind`, `enabled`, `severity`, `base_confidence`, `suppress` and
`thresholds` ([`threatrules.go`](../../internal/control/threatrules.go)). Look for
your rule's new `version`. The route needs `diagnostics.read`, not `threat.read`.

## Step 3: export to your SIEM

The SIEM forwarder pushes two streams to an HTTPS endpoint you operate: the audit
log and the threat signals from Step 1. It is off until you enable it. The keys,
defaults and the OpenSearch combination are in
[Configuration](../configuration.md#siem-export). For Splunk [HTTP](../glossary.md#http) Event Collector
(HEC, Splunk's token-authenticated ingest endpoint):

```sh
PROBECTL_SIEM_ENABLED=true
PROBECTL_SIEM_PRESET=splunk
PROBECTL_SIEM_ENDPOINT=https://splunk.example:8088/services/collector/raw
PROBECTL_SIEM_TOKEN=<hec-token>   # inject from your secret manager
```

Inside, each signal becomes one canonical event (`signalToSIEM` in
[`siem.go`](../../internal/control/siem.go)): time, tenant, category `threat`
(`change` for change-plane signals), action (the signal `kind`), severity, target,
message (the title) and the signal's attributes plus `plane`, `prefix` and
`summary`. A formatter then renders it. The preset picks the format and the
`Authorization` scheme: Splunk and the generic preset send `cef`, Elastic sends
`ecs`, Chronicle sends `otlp` ([OTLP](../glossary.md#otlp), the [OpenTelemetry](../glossary.md#opentelemetry) Protocol). `PROBECTL_SIEM_FORMAT` overrides it with `syslog`,
`cef`, `ecs` or `otlp`. The tenant rides in Common Event Format ([CEF](../glossary.md#cef-and-ecs)) field `cs1` and in Elastic Common Schema (ECS)
`organization.id`. The unit test that pins the CEF shape uses this sample event
(`203.0.113.7`, confidence 90):

```text
CEF:0|probectl|probectl|1.0|ioc.botnet_c2|C2 beacon to known botnet|9|
```

Every CEF line starts with `CEF:0|probectl|probectl|1.0|`. The event name
(`ioc.botnet_c2`), the message and the severity number come from the sample event in
[`TestCEFFormat`](../../internal/siem/siem_test.go). The test also asserts
`cs1=t1`, `cs1Label=tenant`, `dst=203.0.113.7`, `cat=threat` and `confidence=90`
in the extension. Delivery, retry, redaction and the full format table are in
[SIEM export](../siem.md).

**Check that it is configured.** Read the posture, never the endpoint or token:

```sh
probectl --json siem status
```

`GET /v1/siem/status` needs `diagnostics.read` and returns whether the exporter
is configured, the resolved preset and format, the destination host (with a port
only when your URL has one), and a `reason`: `configured`, or `disabled`,
`missing_endpoint`, `insecure_endpoint` or `invalid_format`. The status comes from
configuration alone and does not prove delivery
([`siemapi.go`](../../internal/control/siemapi.go)).
In the web UI the same card is under **Admin & Settings**. Confirm delivery in your
SIEM: check that an event with your detection's `kind` as its action arrived for the
tenant.

## Step 4: record a human decision

A proposal is a request for a person to decide. It never starts a change. Filing
and approving are separate people, and the control plane enforces that.

**File a proposal from a detection.** In the **Threat detections** card choose
**Propose response** on a row, or in the detail view. The button appears only when
the remediation feature is licensed. It files a proposal of kind `open_ticket`
whose target is `host:<ip>` for an [IP](../glossary.md#ip) detection (or the original `entity` for
other detection values), whose incident is the detection's
`incident_id`, and whose rationale quotes the detection's ID, kind, severity,
confidence, indicator and source
([`proposalFromDetection`](../../web/src/routes/SecurityPage.tsx)). From the CLI,
file one with a body:

```sh
probectl remediation create --body '{"kind":"open_ticket","title":"Investigate 203.0.113.7","rationale":"ioc.botnet_c2 detection","target":"host:203.0.113.7"}'
```

The control plane stores the proposal in state `proposed` and runs a dry run: a
read-only topology what-if that counts the services, prefixes and hosts the
target's failure would touch. That count is the **blast radius**
([`Estimator.Estimate`](../../ee/remediation/estimator.go)). The what-if looks the
target up as a node or edge ID of the tenant's topology graph, and the builder's
node IDs are prefixed (`hop:<ip>`, `host:<ip>`,
[`builder.go`](../../internal/topology/builder.go)). The Security button maps an
IP detection to its `host:<ip>` node ID. The CLI/API caller must supply a node
ID directly. If that host is absent from the tenant graph, or a non-IP entity
is not already a node ID, the dry run reports an unknown blast radius and
approval remains blocked. Check the Topology page and file a new proposal with
an observed node ID after confirming the entity match.

**List and read.** `probectl --json remediation list` returns `items` and
`approvals_enabled`. Each proposal has `state`, `proposed_by`, `incident_id` and
`dry_run` (`blast_radius`, `impacted_services`, `impacted_prefixes`,
`disconnected`, `note`).

**Decide.** The queue is **Admin & Settings**, card **AI remediation proposals**.
Choose **Review** on a row. The review dialog shows the dry run and the reminder
that approving records a sign-off and does not act. **Approve** and **Reject**
fire only from that dialog ([`AdminCards.tsx`](../../web/src/routes/admin/AdminCards.tsx)).
Approve is refused when any of these holds. The control plane writes an audit
event (`remediation.approve_blocked`) for the self-approval and blast-radius
refusals ([`ee/remediation/remediation.go`](../../ee/remediation/remediation.go)):

| Refusal | Code | Cause |
| --- | --- | --- |
| Approvals are off | `409 approvals_disabled` | `PROBECTL_REMEDIATION_APPROVALS_ENABLED` is not `true` ([Configuration](../configuration.md)). The card shows an advisory-only badge. |
| Bearer token | `403` | Approval needs an interactive session. The CLI refuses `probectl remediation approve` without `--session-cookie-file` before sending the request. |
| Same person | `403 self_approval` | The approver is the account that filed the proposal. |
| Unknown blast radius | `409 blast_radius_unknown` | The dry run could not size the target. |
| Over the ceiling | `409 blast_radius_exceeded` | The stored or current radius exceeds `PROBECTL_REMEDIATION_MAX_BLAST_RADIUS`. |
| Changed topology | `409 blast_radius_stale` | The current impact differs from the proposal; reject it and file a new one. |
| Already decided | `409 not_proposed` | The state is not `proposed`. |
| Old proposal | `409 proposer_identity_unavailable` | The proposal has no recorded proposer account, so four-eyes cannot be checked. File a new one. |
| No actor | `403 actor_unavailable` | The control plane could not resolve your account for the four-eyes check. |

Reject has none of the first five gates: an API token may reject
([`decideRemediation`](../../internal/control/remediationapi.go)). Approving
changes one database row and writes an audit event (`remediation.approve`). The
person then carries the change out elsewhere. The full policy, the routing
reviews and the DDoS flows are in [Guarded remediation](../remediation.md).

## Optional: segmentation evidence

If the incident involves traffic between zones that policy says must not talk,
export the evidence document:

```sh
probectl compliance evidence
```

`GET /v1/compliance/evidence` needs `audit.read`. It returns 200 with
`compliance_running: false` when the engine is absent, and answers 409 until the
deployment has an evidence signing key (`PROBECTL_EVIDENCE_SIGNING_KEY` or
`_FILE`, [Configuration](../configuration.md)), because an unsigned hash-chained
document could be edited and re-chained
([`handleComplianceEvidence`](../../internal/control/complianceapi.go)). Each rule
reads `violation`, `observed_clean` or `not_observed`, and `not_observed` means no
traffic between the zones was seen, not that the path is blocked
([`validator.go`](../../internal/compliance/validator.go)). Policy and coverage
are in [Compliance](../compliance.md).

## Failure modes

| You see | Why | What to do |
| --- | --- | --- |
| `detections_running: false` | The server has no detection reader attached, for example no database and no in-memory store. | Treat an empty list as unknown. See [Threat-intel](../threat-intel.md#the-triage-surface). |
| No `ioc.*` detections ever | `PROBECTL_THREATINTEL_ENABLED` is not `true`. | Enable it knowing it makes outbound feed fetches; see [Threat-intel](../threat-intel.md#status-off-by-default). |
| Certificate finding missing from the detection list | Only findings with feed provenance enter the list. | Read `probectl tls posture`. |
| Tuned rule not firing as expected | The directory is read once at startup, or a file there has a duplicate rule ID and startup failed. | Restart, then read `probectl threat rules` for the new `version`. |
| A detection stops repeating | The rule's suppression window is open for that entity, or someone muted it. | Read `suppress` in `probectl threat rules`, and `probectl threat mutes`. |
| `siem status` shows `reason: disabled` | `PROBECTL_SIEM_ENABLED` is not `true`. | Set it with an HTTPS endpoint. |
| The remediation routes answer 404 | The Enterprise `remediation` feature is not licensed. | See [Editions](../editions.md). |
| Approve answers `403` | A bearer token, or you filed the proposal. | Approve from the web UI as a different administrator. |
| Approve answers `409 blast_radius_unknown` | The target is not a node or edge ID in the topology graph. | Reject, then file a new proposal with a node ID as `target`. |
| `compliance evidence` answers 409 | No evidence signing key. | Set `PROBECTL_EVIDENCE_SIGNING_KEY` or `_FILE`. |

## You are done when

- The detection is triaged: you know its source, confidence and incident, and you
  have either left it, tuned the rule (and read the new `version` back) or
  rejected the proposal.
- The SIEM shows an event for the tenant whose action is the detection's `kind`,
  and `probectl siem status` reports the exporter configured.
- A proposal sits in `proposed` or is `approved` or `rejected` with a named
  decider and a note in the audit stream. Nothing on the network changed, because
  probectl has no step that changes it.

## Next

Standing up isolated tenants for many customers? See
[Stand up and isolate a tenant](./tenant-setup.md).

**Journey:** J3 · **Visits:** F6, F36, F37, F38, F43, F44, F26
