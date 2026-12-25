# Security and threat

> - **Kind:** Concept
> - **What it is:** The overview of probectl's threat-detection layer: [TLS](../glossary.md#tls) (Transport Layer Security) and certificate observability, [NDR](../glossary.md#ndr) (network detection and response) lite behavioral detection, threat-intelligence matching, segmentation validation and guarded remediation. It explains the one rule they share and points to the page that owns each detail.
> - **Why it exists:** Network observability and network security read the same traffic. probectl reuses what it already observed and turns it into confidence-scored signals for people, so you get security leads without a second capture system and without a device that can drop your traffic.
> - **Use it when:** You are evaluating what probectl does and does not do about threats, reviewing it with a security team, or choosing which detail page to read next.
> - **Read before:** [Architecture](../architecture.md), for the [control plane](../glossary.md#control-plane), the bus and the stores that these signals travel through.
> - **Read after:** [NDR-lite detection engine](../ndr.md), for the behavioral detectors and how you tune them, and [Threat-intel enrichment](../threat-intel.md), for the feeds.

## What the layer is

A security camera is not a security guard who tackles intruders. It watches,
it records and it flags what looks wrong, so a person can decide what to do.
probectl's threat layer works the same way. It produces **signals**: findings
with a confidence score and the evidence behind them. It sends them to your
[incident](../glossary.md#incident) timeline and to your security team's
[SIEM](../glossary.md#siem) (security information and event management system).
It is not an [IPS](../glossary.md#ips) (intrusion prevention system), which sits
in the traffic path and blocks what it dislikes. probectl never blocks, drops or
rewrites traffic.

Five capabilities make up the layer. Each has a detail page that owns its facts.

| Capability | What it does | Detail page |
| --- | --- | --- |
| TLS and certificate observability | Reads the handshake that an HTTPS synthetic test already made and flags expired, expiring, weak, self-signed or unverified certificates and deprecated protocols. It can also check a certificate serial against [CT](../glossary.md#ct) (Certificate Transparency) logs. | [TLS / certificate observability](../tls-observability.md) |
| NDR-lite behavioral detection | Runs detectors over telemetry probectl already holds: generated domain names, data hidden in [DNS](../glossary.md#dns) (Domain Name System) queries, regular callbacks, egress volume spikes, traffic to hostile infrastructure and east-west fan-out. | [NDR-lite detection engine](../ndr.md) |
| Threat-intelligence enrichment | Matches what probectl saw against public feeds of known-bad addresses, hostnames, certificates and [JA3](../glossary.md#ja3) client fingerprints. | [Threat-intel enrichment](../threat-intel.md) |
| Segmentation validation | Checks the zone pairs you declared must not talk against observed traffic, and exports evidence for an auditor. | [Compliance / segmentation validation](../compliance.md) |
| Guarded remediation (licensed) | Lets the assistant or an operator propose a fix. A different person reviews it. probectl never carries it out. | [Guarded agentic remediation](../remediation.md) |

Every signal belongs to one [tenant](../glossary.md#tenant). The tenant is the
outermost boundary on each of them.

## Why it exists

A flow record, an [eBPF](../glossary.md#ebpf) connection record and a TLS
handshake that tell you a service is slow also tell you that a certificate is
about to expire, that a host calls a command server on a timer, or that traffic
crosses a wall it should not. A separate security product would capture the same
data a second time and add load to the services you watch.

probectl therefore reuses what it observed and limits itself to signals. The
limit is deliberate. A device that blocks on a noisy public feed or a behavioral
hunch will sooner or later drop legitimate traffic. probectl tells a person why
to look, and the person decides what to do in their own change process.

## The rule: a signal, never an IPS

The guardrail is [G7-9](../guardrails.md): detection is a signal, never an IPS.
Detections are confidence-scored, tunable, suppressible and exportable to a SIEM,
and probectl never blocks traffic inline. The code states the rule where each
detector lives:

- The NDR engine emits incident signals and nothing else. Its source comment
  records "SIGNALS, NEVER BLOCKS" as the first design constraint
  ([`ndr.go:17`](../../internal/threat/ndr.go)), and its imports include no [HTTP](../glossary.md#http) (Hypertext Transfer Protocol) client and no process package
  ([`ndr.go:28-43`](../../internal/threat/ndr.go)).
- A threat-intel match on a certificate or a client fingerprint is a scored signal
  with source attribution, "never an inline block"
  ([`analyze.go:22-24`](../../internal/threat/analyze.go)).
- The synthetic test that captures TLS facts records a signal and never blocks
  ([`http.go:238-239`](../../internal/canary/http.go)).
- Remediation has no executor at all. The unit test `TestNoExecutor` fails if the
  service gains a method that applies a change
  ([`remediation_test.go:505`](../../ee/remediation/remediation_test.go)).

Detection quality depends on tuning, because a behavioral detector on a public
network will sometimes be wrong. That is the reason probectl flags instead of
blocking. Weigh the confidence score and the evidence, tune or suppress a noisy
rule, and remember that suppression is a snooze, not a dismissal: the behavior is
still watched ([`ndr.go:279-284`](../../internal/threat/ndr.go)).

## How the pieces fit

Each capability follows one shape: reuse an observation, score it, attach the
evidence and the source, and raise a tenant-scoped signal. Nothing re-probes a
target. The consumer for each capability hands every signal to the incident
correlator and, when a SIEM is configured, to the SIEM forwarder
([`tls.go:111-123`](../../internal/control/tls.go),
[`serve_runtime.go:1000-1127`](../../cmd/probectl-control/serve_runtime.go)).

| Input probectl already has | Capability that reads it | Where the signal goes |
| --- | --- | --- |
| HTTPS synthetic test results | TLS and certificate observability | Incident timeline, detections list, SIEM |
| DNS lookups, flow records, eBPF flows, TLS posture, the service map | NDR-lite detection | Incident timeline, detections list, SIEM |
| Peer addresses, hostnames, certificates and JA3 fingerprints in results | Threat-intel matching | Incident timeline, detections list, SIEM |
| Flow and eBPF records | Segmentation validation | Incident timeline and SIEM, on a violation |
| An analysis or a detection | Guarded remediation | A review queue and the audit stream |

NDR-lite detection runs over local data and makes no outbound call. Threat-intel
matching and CT correlation fetch from third parties, so each has its own switch
([`config.go:1516-1526`](../../internal/config/config.go)). Each switch and its
default are in Configuration: [TLS and CT](../configuration.md#tls--certificate-observability),
[threat intelligence](../configuration.md#threat-intel-enrichment) and
[NDR](../configuration.md#ndr-lite-detection).

### TLS and certificate observability

Every HTTPS synthetic test already performs a TLS handshake, and the handshake
shows the certificate, the protocol version and the cipher. probectl analyzes
those facts. The analyzer opens no connection: it reads the handshake the test
already captured, in the way a doctor reads the X-ray already taken instead of
ordering another scan ([`observation.go:21-30`](../../internal/threat/observation.go)).
The one exception sits in the synthetic test, not the analyzer. When an HTTPS
probe fails with nothing captured and did not time out, the test makes one
record-only handshake that accepts legacy TLS, so deprecated protocols and weak
ciphers still show up ([`http.go:227-246`](../../internal/canary/http.go),
[the legacy-TLS peek](../tls-observability.md#one-extra-handshake-the-legacy-tls-peek)). The inventory
therefore covers exactly the targets your HTTPS tests reach. The finding kinds
and the expiry window setting (`PROBECTL_TLS_EXPIRY_WARNING`) are in
[TLS / certificate observability](../tls-observability.md#what-it-flags).

### The handoff to trustctl

[trustctl](../glossary.md#trustctl) is probectl's sibling product for certificate
lifecycle. When a finding can be fixed by renewing or replacing a certificate,
the analyzer builds a handoff with the subject, issuer, hostnames, serial, expiry
and a reason, and a link when `PROBECTL_TRUSTCTL_URL` is set
([`analyze.go:122-124`](../../internal/threat/analyze.go)). The handoff is data
for a person. probectl sends nothing to trustctl, and no code under `internal/`
or `cmd/` calls a trustctl endpoint; an operator follows the link in a browser.
[TLS / certificate observability](../tls-observability.md#trustctl-handoff) has
the payload and the proof.

### Segmentation validation

You declare the zone pairs that must not talk. probectl compares the declaration
with observed traffic and returns one verdict per rule: `violation`,
`observed_clean` or `not_observed`
([`validator.go:36-38`](../../internal/compliance/validator.go)). The last verdict
means probectl had no visibility, not that the path is blocked. The validator
never emits the word "compliant"; the strongest claim is "no violations observed,
with the stated coverage" ([`validator.go:18`](../../internal/compliance/validator.go)).
The evidence export is a signed, hash-chained document whose coverage caveats sit
inside it. The signature is what makes tampering detectable, because a chain
alone can be recomputed by an editor. An export without a configured signing key
is refused with a conflict error
([`complianceapi.go:130`](../../internal/control/complianceapi.go)).
[Compliance / segmentation validation](../compliance.md#audit-grade-evidence)
explains the evidence and its limits.

**One incident per violation, across replicas.** Every control-plane replica
consumes the flow and eBPF lanes in its own view group, so every replica holds
the full verdict state. A violation's side effects, the incident signal and the
SIEM event, pass through a cluster-wide once-only gate: the replica that inserts
the claim row exports them, and the others stay quiet. The insert uses
`ON CONFLICT DO NOTHING`, and only a call that adds one row wins
([`compliancealerted.go:34-42`](../../internal/store/compliancealerted.go)). Each
replica reads the lanes under its own view group
([`complianceapi.go:246-250`](../../internal/control/complianceapi.go)). With no
database the gate is nil and every replica exports its violations locally
([`complianceapi.go:189-192`](../../internal/control/complianceapi.go),
[`complianceapi.go:358`](../../internal/control/complianceapi.go)). The
`compliance_alerted` table that holds the claims uses
[RLS](../glossary.md#rls) (row-level security), forced on the table's owner too
([`0096_compliance_alerted.sql:17-18`](../../migrations/0096_compliance_alerted.sql)).
Each claim is keyed by a time window, so the gate collapses duplicates and replays
but does not mute a violation that persists or returns
([`0100_compliance_alerted_period.sql:12-21`](../../migrations/0100_compliance_alerted_period.sql)).
The window length is the `PROBECTL_COMPLIANCE_REALERT` key in
[Configuration](../configuration.md#compliance--segmentation-validation).

### Guarded remediation

Remediation is observe-only and human-gated. Both the Enterprise and [MSP](../glossary.md#msp) license
tiers open it ([`license.go:113-122`](../../internal/license/license.go)). The assistant can run a
cross-plane [RCA](../glossary.md#rca) (root-cause analysis) and simulate a
topology change. This feature lets it take one more step: propose a fix, then
stop. A proposal is `proposed`, then `approved` or `rejected`. A fourth state,
`applied`, is a note an operator records after carrying the suggestion out
elsewhere; it changes nothing in probectl
([`remediation.go:78-84`](../../internal/remediation/remediation.go)).
Approving records a human authorization and writes an audit entry in the same
transaction ([`store.go:263-283`](../../ee/remediation/store.go)); it changes
nothing on the network. The operator then makes the change in their own process.
The rules that make this structural, not a promise:

- Approval needs the `remediation.approve` permission and an interactive session.
  The handler refuses an [API](../glossary.md#api) (application programming interface) or [MCP](../glossary.md#mcp) (Model Context Protocol) bearer token before it calls the service
  ([`remediationapi.go:145-149`](../../internal/control/remediationapi.go)).
- Approval is off until an operator turns it on. Until then the assistant still
  proposes and people still review, but Approve is unavailable
  ([`remediation.go:173-176`](../../ee/remediation/remediation.go),
  [`config.go:1581`](../../internal/config/config.go)).
- Every proposal carries a read-only dry-run that sizes its blast radius. A
  proposal over the configured ceiling, or with an unknown blast radius, cannot be
  approved, so the guard fails closed, and each blocked attempt is audited
  ([`remediation.go:209-224`](../../ee/remediation/remediation.go),
  [`config.go:1582`](../../internal/config/config.go)).

[Guarded agentic remediation](../remediation.md) covers the full policy, the audit
events and the edition gate.

### SIEM export

The SIEM forwarder is the common exit for the layer. It carries NDR detections,
threat-intel matches, TLS findings and segmentation violations. It also carries
the routing signals `bgp.possible_hijack`, `bgp.possible_leak`,
`bgp.rpki_invalid` and `bgp.origin_change`, which the
[BGP](../glossary.md#bgp) analyzer and the router feed raise. A hijack of your
prefix reaches your SIEM, not only the incident timeline
([`incidents.go:537-541`](../../internal/control/incidents.go),
[`incidents.go:587-592`](../../internal/control/incidents.go)). A plain route
announcement with an unchanged origin is an observation and is not forwarded
([`incidents.go:578-584`](../../internal/control/incidents.go)).
The forwarder is off until you enable it ([`config.go:1593`](../../internal/config/config.go)). [SIEM export](../siem.md) lists the
formats, presets and delivery behavior.

## Where to read the signals

All routes are tenant-scoped and versioned under `/v1`
([`v1.go:154-169`](../../internal/control/v1.go),
[`v1.go:393-422`](../../internal/control/v1.go)).

| What you read | Route | Permission |
| --- | --- | --- |
| Certificate posture per target | `GET /v1/tls/posture` | `threat.read` |
| NDR and threat-intel detections | `GET /v1/threat/detections` | `threat.read` |
| The live NDR rule set | `GET /v1/threat/rules` | `diagnostics.read` |
| What the tenant has muted | `GET /v1/threat/mutes` | `threat.read` |
| Mute a detection, end a mute | `POST /v1/threat/mutes`, `DELETE /v1/threat/mutes/{id}` | `alert.write` |
| Segmentation verdicts | `GET /v1/compliance` | `threat.read` |
| Signed segmentation evidence | `GET /v1/compliance/evidence` | `audit.read` |
| Remediation proposals | `GET /v1/remediation/proposals` | `remediation.propose` |
| Approve a proposal | `POST /v1/remediation/proposals/{id}/approve` | `remediation.approve` |

The `probectl threat` and `probectl compliance` commands wrap the same routes
([`surfaces.go:327-328`](../../internal/cli/surfaces.go),
[`surfaces.go:665-673`](../../internal/cli/surfaces.go)). In the web interface the
**Security** page at `/security` shows what was found first, then what finds it:
the detections, the certificates that expire soon, the certificate inventory, the
state of the threat-intel lists and the detection rules
([`SecurityPage.tsx:820-850`](../../web/src/routes/SecurityPage.tsx)). A
detection can open a remediation proposal from there
([`SecurityPage.tsx:465-470`](../../web/src/routes/SecurityPage.tsx)). The
segmentation verdicts and evidence are on the separate **Compliance** page at
`/compliance` ([`AppRoutes.tsx:180`](../../web/src/routes/AppRoutes.tsx)).

## Limits to know

- **Signals are leads, not verdicts.** A threat-intel match can come from a stale
  or shared-infrastructure entry, and a behavioral detector can misread a benign
  pattern. Triage with the score and the evidence.
- **"Observed" is not "intended".** A quiet zone pair is not proven isolated.
  probectl produces evidence for an assessor and cannot certify you against a
  framework.
- **Coverage follows your tests.** The certificate inventory holds only targets
  your HTTPS tests reached. probectl does not discover certificates you never
  test.
- **Optional feeds degrade quietly.** When threat-intel or CT correlation is on
  and a source is down, the last good data stays in place and core analysis
  continues. Each detail page describes the behavior.

## Where to go next

| You want to | Read |
| --- | --- |
| See every TLS finding, the CT lookup and the trustctl handoff | [TLS / certificate observability](../tls-observability.md) |
| Tune detectors with rule files and read back the live rule set | [NDR-lite detection engine](../ndr.md) |
| Choose feeds and read their reliability notes | [Threat-intel enrichment](../threat-intel.md) |
| Forward signals and audit events to your SOC | [SIEM export](../siem.md) |
| Declare zone pairs and export evidence | [Compliance / segmentation validation](../compliance.md) |
| Review or approve a proposal | [Guarded agentic remediation](../remediation.md) |
| Follow a signal from signal to response | [Threat response journey](../journeys/threat-response.md) |
| See how signals become one incident | [Alerting and incidents](alerting-and-incidents.md) |

**Covers:** F36, F37, F38, F43, F44
