# DDoS response runbook

> - **Kind:** Operations
> - **What it is:** The procedure for handling a distributed denial of service (DDoS) [incident](glossary.md#incident) that a probectl query [alert](glossary.md#alert) raised: how the detector decides, how you confirm the [incident](glossary.md#incident), how a person approves a routing proposal, and how you retain the evidence.
> - **Why it exists:** The responder needs to know what the detector measured, when it refuses to decide, what a person must approve, and that probectl itself blocks nothing and announces nothing.
> - **Use it when:** You configure a DDoS query alert, answer one, review a routing proposal, or queue DDoS report packs for [tenants](glossary.md#tenant).
> - **Read before:** [Alerting](alerting.md#scheduled-ddos-pressure), for the rule fields and the evaluation loop that this page builds on.
> - **Read after:** [DDoS mitigation evidence](ddos-mitigation.md), for the RTBH (remotely triggered black hole), FlowSpec ([BGP](glossary.md#bgp) (Border Gateway Protocol) Flow Specification) and routing-transfer reviews in detail.

## How a response works

A DDoS is traffic from many sources that overwhelms a target. probectl does not
stop it. The detector reads stored flow records (from
[NetFlow, IPFIX or sFlow](glossary.md#netflow) (IPFIX is [IP](glossary.md#ip) Flow Information Export; sFlow is sampled flow) exporters), raises a signal, and
opens an incident. A person then decides what to ask the network to do, and
carries it out in their own change process. The remediation service only
records proposals and approvals: it has no method that applies a change, and
it opens no connection to a device
([Remediation](remediation.md#what-probectl-sends-to-devices-and-external-systems)).
The remediation service is an Enterprise feature and answers `404` when it is
not licensed ([Remediation](remediation.md#edition-and-licence-gating)).

| Stage | What happens | Who acts | Home |
| --- | --- | --- | --- |
| 1. Detect | A rule reads two adjacent completed windows. Either both are above a limit you set, or both grew against the same two windows one week earlier. Two qualifying windows open one incident. | The alert evaluator | [Attack detection](alerting.md#scheduled-ddos-pressure) for a fixed limit, [Configure short-window detection](#configure-short-window-detection) for the weekly comparison |
| 2. Confirm | You read the original traffic evidence and the DDoS incident report. | You | [Confirm the incident](#confirm-the-incident) |
| 3. Review | You file a routing proposal. A different person approves it from an interactive session. | Two people | [Review a response](#review-a-response) |
| 4. Carry out | You apply the change through your router or your provider. probectl sends nothing. | You | Your change process |
| 5. Close | You confirm removal and keep the report and approvals. | You | [Close and retain evidence](#close-and-retain-evidence) |

The running example on this page follows one customer. The
tenant is "Example Hosting". It protects one host, `192.0.2.10`, which
serves web traffic on [TCP](glossary.md#tcp-and-udp) (Transmission Control
Protocol) port 443 as the telemetry service `shop-frontend`. The rule uses 5-second windows.

## Configure short-window detection

### What the rule evaluates

Create the rule as [Alerting](alerting.md#scheduled-ddos-pressure) describes:
pick a flow view, choose **Sustained DDoS pressure**, and set the observation
window (5 or 10 seconds for fast rules), the byte and packet floors and the
observed-record floor. The rule fields, the accepted window widths, the floors,
the 2-second lane for 5 and 10 second rules and its due-rule index are in
[Alerting](alerting.md#scheduled-ddos-pressure) and
[the evaluation loop](alerting.md#evaluation-loop); the assessment inputs are
in [Explorer](explorer.md#passive-ddos-assessment). A new rule defaults to a
5-second window and a read interval equal to the window
([`AlertQuerySourceDialog.tsx`](../web/src/routes/AlertQuerySourceDialog.tsx)
lines 40, 321 and 423). An episode needs two adjacent completed windows to
qualify, so configure flow export and collection often enough to fill both
([`ddos_episodes.go`](../internal/alert/ddos_episodes.go) lines 33-48 and
69-71).

A short-window pair that an evaluation missed stays eligible through the
following completed window. When the last committed evaluation is one pair
behind (its recorded time equals the start of the previous window), the next
evaluation runs the skipped pair first. The durable state chooses the clock, so
a second worker or a restart cannot evaluate the same pair twice
([`alert_ddos_source.go`](../internal/control/alert_ddos_source.go) lines
66-74). The episode is stamped with the clocks of the pair it evaluated
([`alert_ddos_source.go`](../internal/control/alert_ddos_source.go) lines
163-168). A longer export delay can still delay or prevent an alert.

An evaluation commits the episode state and the next evaluation time in one
transaction ([`alert_query_source.go`](../internal/store/alert_query_source.go)
lines 259-300). When an evaluation ends in an error instead, nothing is
committed and the rule keeps its previous state and clock. A firing group is
not resolved by an unavailable source ([Alerting](alerting.md#saved-explorer-query-alerts-preview)).

For `192.0.2.10`, a rule with 5-second windows and a 5-second read interval
evaluates every completed pair of 5-second windows. Both windows must carry at
least your observed-record floor, or the read ends with the coverage message
listed in [When coverage is unknown](#when-coverage-is-unknown).

### Choose the reference week

The reference windows are the same clock one week earlier. The default is
**Same time last week** ([`FlowDDoSAssessmentCard.tsx`](../web/src/routes/FlowDDoSAssessmentCard.tsx)
line 169; [`ddos_assessment.go`](../internal/flow/ddos_assessment.go) lines 65-80). Select **Representative week from the last four** when
one unusual week could distort the comparison. That mode reads the same
windows from each of the four earlier weeks. It needs at least three of the
four to be complete and comparable, then selects the original week whose bytes
and packets are closest to the median of the weeks
([`ddos_weekly_reference.go`](../internal/anomaly/ddos_weekly_reference.go)
lines 35-65 and 77-100; [`flow_ddos_reference.go`](../internal/control/flow_ddos_reference.go)
lines 46-152). A scheduled episode uses both of its adjacent windows from that
same week. The receipt keeps the chosen clocks, so the incident report and
routing review measure the same windows later
([`flow_ddos_reference.go`](../internal/control/flow_ddos_reference.go) lines
190-212).

In that mode a short-window finding of plain volume growth or destination
spread is refused when the current window and the four earlier weekly windows
all grew week over week in both bytes and packets, and the latest growth ratio
lies within the range of the earlier ratios. Every one of the five windows must
be complete and meet the minimum record count. The check applies only when no
application context is bound. It is off when any of the windows is sampled and
the rule lists no required exporters. The refusal reads
"volume growth follows the original weekly trend and needs independent
corroboration"
([`flow_ddos_projection.go`](../internal/control/flow_ddos_projection.go) lines
65-76; [`flow_ddos_reference.go`](../internal/control/flow_ddos_reference.go)
lines 120-122 and 144-190).

### What counts as pressure

Name the routers at the edge of your network in the rule (`required_exporters`).
A rule without them adds up what every router reports. Traffic that passes two
of your routers then counts twice against the floors below, unlike in the other
totals of probectl ([Flow analytics](flow.md)). The growth is not affected, as
the reference window counts the same way.

The detector first tests volume. Bytes or packets qualify when the current
window reaches the floor and grows past the reference window by the configured
growth ([`ddos.go`](../internal/anomaly/ddos.go) lines 198-200 and 440-455). It
then classifies what it found:

| Class | Requires | Confidence |
| --- | --- | --- |
| `tcp_syn_pressure` | SYN-only (synchronize flag) packets (TCP flag bit `0x02` set and bits `0x15` clear, [`flow_ddos_projection.go`](../internal/control/flow_ddos_projection.go) line 458) reach the configured share of current packets and grow against the historical upper bound | corroborated |
| `udp_reflection_suspected` | One [UDP](glossary.md#tcp-and-udp) (User Datagram Protocol) source port in the set 53 (`dns`), 123 (`ntp`), 389 (`cldap`), 1900 (`ssdp`) or 11211 (`memcached`) reaches the share and grows | tentative |
| `mixed_network_vector_pressure` | Short windows only: two or more independent vectors each grow, together reach the share and account for more of the packets than their historical upper bound | tentative |
| `distributed_destination_pressure` | Ingress to a prefix shorter than a host, with more observed addresses than the reference and at least the configured minimum | corroborated |
| `volumetric_pressure` | Volume growth alone | tentative |

([`ddos.go`](../internal/anomaly/ddos.go) lines 55-77, 192-250 and 370-411;
the short-window rule for mixed vectors is
[`flow_ddos_assessment.go`](../internal/control/flow_ddos_assessment.go)
lines 104-108.) A single qualifying vector takes precedence over mixed pressure.
A UDP service association is evidence about the observed traffic. Flow records
alone cannot show that a request was spoofed ([`ddos.go`](../internal/anomaly/ddos.go)
lines 65-68).

Several rules protect the decision from missing data:

- If aggregate volume does not qualify, a vector must also reach the packet
  floor by itself ([`ddos.go`](../internal/anomaly/ddos.go) lines 198-206).
- Older collector records can use zero for missing TCP flags or a missing UDP
  source port. Those packets may belong to the vector, and a record with no
  transport may belong to either vector. The current vector must exceed that
  historical upper bound by the growth threshold ([`ddos.go`](../internal/anomaly/ddos.go)
  lines 268-345).
- A window that otherwise looks quiet is inconclusive when the measured history
  would support pressure but the upper bound prevents it, or when unclassified
  current packets could meet the growth, packet and share thresholds
  ([`ddos.go`](../internal/anomaly/ddos.go) lines 227-243;
  [`ddos_vector_coverage.go`](../internal/anomaly/ddos_vector_coverage.go)
  lines 15-96).
- In a sampled short window, a vector must still qualify after the detector
  removes the packet estimates of exporter and sampling-rate groups that have
  fewer original records than the configured minimum. The share uses the
  complete packet total ([`flow_ddos_projection.go`](../internal/control/flow_ddos_projection.go)
  lines 166-220 and 499-514).

An open short-window episode stays bound to the protected prefix, and both
windows must still qualify for it to stay active. Two different specific
vectors in adjacent windows also open an episode
([`ddos_episodes.go`](../internal/alert/ddos_episodes.go) lines 74-99).

### Corroborate with application evidence

For generic ingress pressure on one host, bind an [HTTP](glossary.md#http) (Hypertext Transfer Protocol) telemetry service name
and a TCP port. The binding requires an exact ingress host, a service name and
a positive port ([`ddos_assessment.go`](../internal/flow/ddos_assessment.go)
lines 113-118). Reading the application evidence needs current `metrics.read`
access, checked again when the episode is committed
([`flow_ddos_application.go`](../internal/control/flow_ddos_application.go)
lines 59-87; [`alert_ddos_source.go`](../internal/control/alert_ddos_source.go)
line 142).

The detector counts HTTP server spans with `network.local.address` equal to
the protected [IP](glossary.md#ip) (Internet Protocol) address, `network.local.port` equal to the bound port and
`network.transport` equal to `tcp`. It assigns a request to a window by its
start time, and counts it once its span has completed, even when it crosses a
window boundary ([`flow_ddos_application.go`](../internal/control/flow_ddos_application.go)
lines 116-129; [`http_observations.go`](../internal/store/otelstore/http_observations.go)
lines 62-78). `server.address` and `server.port` can describe the authority in
the request headers, so they identify no socket
([`http_observations.go`](../internal/store/otelstore/http_observations.go)
lines 23-25). A span matches only when its `network.local.address` equals the protected IP
address; the detector skips every other span
([`flow_ddos_application.go`](../internal/control/flow_ddos_application.go)
lines 103 and 119). The conventions are in
the [OpenTelemetry HTTP span specification](https://opentelemetry.io/docs/specs/semconv/http/http-spans/#http-server-span).

The comparison applies to volume-growth findings only. A SYN, UDP or mixed
finding keeps its own admission rules
([`ddos_application.go`](../internal/anomaly/ddos_application.go) line 76;
[`ddos_episodes.go`](../internal/alert/ddos_episodes.go) lines 51-59).

| Check | Value | Evidence |
| --- | --- | --- |
| Completed requests needed per window | at least 20, and fewer than 16,384 spans read | [`ddos_application.go`](../internal/anomaly/ddos_application.go) line 198; [`http_observations.go`](../internal/store/otelstore/http_observations.go) lines 19-21 and 47 |
| Successful request | status 200-399 and the span not marked error | [`flow_ddos_application.go`](../internal/control/flow_ddos_application.go) line 132 |
| Healthy service | at most 1% unsuccessful requests and 95th-percentile (p95) duration at most 1.5 times the reference | [`ddos_application.go`](../internal/anomaly/ddos_application.go) lines 80 and 202-205 |
| Demand explains growth | request growth within 25% of both byte and packet growth | [`ddos_application.go`](../internal/anomaly/ddos_application.go) lines 214-229 |

The detector suppresses a volume finding only when healthy demand explains both
the byte and the packet growth on the bound port. If traffic elsewhere on the
host also rose, the same comparison applies to the host-wide counters. Traffic
outside the listener that qualifies on its own volume and growth keeps the
finding (state `traffic_outside_bound_application_exceeds_threshold`,
[`ddos_application.go`](../internal/anomaly/ddos_application.go) lines 92-93 and
108-117).

During degraded service, the detector compares the increase in all completed
requests, errors included, with the increase in listener bytes and packets, and
applies the 25% tolerance to the increases. When demand grew in proportion to
both counters, an overloaded flash crowd and HTTP attack pressure both remain
possible. The state is `application_overload_inconclusive`. Degradation
corroborates pressure only when the listener independently meets the volume and
growth thresholds and demand does not explain the increase. When neither the
listener nor the outside traffic reaches those thresholds, degraded responses
leave the host-wide increase ambiguous ([`ddos_application.go`](../internal/anomaly/ddos_application.go)
lines 80-117).

The state decides what the rule does with a volume finding
([`ddos_application.go`](../internal/anomaly/ddos_application.go) lines 43-49
and 91-117; [`ddos_episodes.go`](../internal/alert/ddos_episodes.go) lines
51-59; console text from
[`FlowDDoSAssessmentCard.tsx`](../web/src/routes/FlowDDoSAssessmentCard.tsx)
lines 27-39):

| State | Console text | Effect on the volume finding |
| --- | --- | --- |
| `observed_application_demand` | Successful requests did not increase with the flow pressure | Kept |
| `application_health_degraded` | HTTP response health degraded during flow pressure | Kept |
| `traffic_outside_bound_application_exceeds_threshold` | Traffic outside the selected TCP service exceeded the configured floors | Kept |
| `traffic_growth_explained_by_healthy_application_demand` | Healthy application demand explains the spike | Dropped: no pressure is reported |
| `application_demand_does_not_explain_all_traffic` | Application demand leaves some flow growth unexplained | Not evaluated for episode admission |
| `application_overload_inconclusive` | Completed requests rose with traffic during degraded service. Attack evidence is inconclusive. | Not evaluated for episode admission |
| `application_trace_sampling_incomparable` | Trace sampling differed or was incomplete across the observation windows | Not evaluated for episode admission |

"Not evaluated" means the read ends with a coverage error and the rule keeps its
state. The same happens when a rule has an application binding and a volume
finding has no application observation at all. The preview then shows the
measured flow pressure and the line "Application evidence is unavailable for
the configured TCP listener" ([`FlowDDoSAssessmentCard.tsx`](../web/src/routes/FlowDDoSAssessmentCard.tsx)
lines 294-295 and 317).

The [OpenTelemetry](glossary.md#opentelemetry) Protocol ([OTLP](glossary.md#otlp))
ingest path redacts span attribute values through the tenant's governance policy before it stores the span.
IP addresses are personal data by default, so a stored `network.local.address`
can be masked in part and then no longer equal the protected IP
([`otlpsignals.go`](../internal/pipeline/otlpsignals.go) lines 163-169;
[`redact.go`](../internal/govern/redact.go) lines 140-153 and 238-251). The
exact socket comparison cannot use a masked address. Confirm that the preview
shows comparable application counts for `shop-frontend` before you rely on
application corroboration.

For sampled tracing, use locally rooted HTTP server spans with consistent
OpenTelemetry probability metadata. The pipeline keeps a sampling threshold
only for a sampled, locally rooted server span with a `th` value under the `ot`
trace-state key ([`otlpsignals.go`](../internal/pipeline/otlpsignals.go) lines
188-231). Different known thresholds, or a mix of known and unknown ones, in the
two windows give `application_trace_sampling_incomparable`
([`ddos_application.go`](../internal/anomaly/ddos_application.go) line 96;
[`flow_ddos_application.go`](../internal/control/flow_ddos_application.go)
lines 136-140). Two windows with no metadata compare their recorded requests
as they are. The comparison reads only the stored thresholds, so it cannot
detect a sampling change when neither window carries one. The
[probability metadata specification](https://opentelemetry.io/docs/specs/otel/trace/tracestate-handling/)
defines the threshold. The [synthetic benchmark](ddos-detection-benchmark.md)
replays these cases.

### When coverage is unknown

The detector refuses to decide, rather than guess, when it cannot compare like
with like. The rule then keeps its previous episode state and evaluation clock.
Check for late exports or a change in collection before you interpret the
totals ([`alert_ddos_source.go`](../internal/control/alert_ddos_source.go)
lines 85-96 and 113). The refusal appears as a conflict with one of these
messages ([`flow_ddos_assessment.go`](../internal/control/flow_ddos_assessment.go)
lines 236-271):

| Message | What it means | What to check |
| --- | --- | --- |
| "the observed exporters or their reported sampling rates differ between comparison windows" | The two windows saw different exporter and sampling-rate sets. A short window includes exporters whose rate is 1. | Whether an exporter stopped, restarted or changed its sampling rate. |
| "a configured exporter has no stored observation in a required window" | A required exporter was absent from a window. | Exporter reachability. List required exporters when the rule must refuse a comparison that omits the same edge in both windows. An empty window can also mean an edge carried no traffic for this view. |
| "a sampling group has fewer original flow records than the configured minimum" | One exporter and sampling-rate group is too thin to count. | The observed-record floor against the export volume. |
| "a compared flow window has fewer original flow records than the configured minimum" | A whole window is too thin. | The same floor. |
| "flow reports spanning the window boundary leave its traffic state unconfirmed" | Reports that began before the window changed the verdict (see below). | Late or long-interval exports. |
| "missing historical transport, TCP flags or UDP ports leave network vector growth inconclusive" (and the mixed-vector and "current" variants) | Older or incomplete records could hide a vector. | The collector's field coverage. |
| "the stored counters do not match the original flow and reported sampling rate" | A corrected counter disagrees with its original evidence. | The exporter's sampling configuration. |
| "volume growth follows the original weekly trend and needs independent corroboration" | See [Choose the reference week](#choose-the-reference-week). | Bind application context. |
| "the pinned source cannot prove comparable original flow observations" | The saved view could not supply complete raw windows. | The saved view's lookback and source coverage. |

A **window-boundary check** applies to 5 and 10 second windows. The check runs
only when a flow report carries an exporter-interval clock and a known start
before the current window. The detector sets those reports aside and asks
whether the finding still qualifies. If those reports supplied necessary
traffic or application evidence, the assessment cannot confirm the state. A
quiet total also stays unconfirmed when the remaining reports are absent, lack
a required exporter or its reference sampling rates, or fall below the record
minimum for a sampled group. Reports with only fallback timestamps and older
records still count in the window where they end, and the receipt retains the
end-time totals from the pinned view
([`explorer_seasonal_flow_sql.go`](../internal/store/flowstore/explorer_seasonal_flow_sql.go)
lines 70-78; [`flow_ddos_projection.go`](../internal/control/flow_ddos_projection.go)
lines 230-278).

## Confirm the incident

1. Open the incident for the customer you are assisting. Check the tenant
   indicator ([`TopBar.tsx`](../web/src/shell/TopBar.tsx)) and the protected prefix before you review any traffic or decision.
   Select **Show original traffic evidence**. The button appears only when you
   hold `alert.read`, `ai.query` and `flow.read`
   ([`IncidentDDoSReceipt.tsx`](../web/src/routes/IncidentDDoSReceipt.tsx)
   lines 71-73 and 105). The incident comes from a signal of kind
   `alert.ddos_assessment` on the `flow` plane
   ([`alert_ddos_source.go`](../internal/control/alert_ddos_source.go) line
   167; [Incident evidence](incident-evidence.md#what-raises-a-signal)).
2. Record the vector, its confidence and the two completed observation windows.
   Select **Open DDoS incident report** for the highest window-average bit and
   packet rates, the observed duration and the leading observed source
   addresses. The same report is available from the command-line interface (CLI):
   `probectl incident ddos-report ID --query rule_id=RULE --query fingerprint=HANDLE`.
   The route needs `incident.read` ([`v1.go`](../internal/control/v1.go) line
   71; [Alerting](alerting.md#scheduled-ddos-pressure)). Keep the export with the
   customer's case.
3. Check source coverage and sampling before you compare rates with device
   counters. A window-average rate divides the counters of the reports that
   end in that window by the window duration
   ([`ddos_report.go`](../internal/alert/ddos_report.go) lines 66-68 and
   96-104). The report ranks up to 20 observed source addresses by bytes
   ([`incident_ddos_report.go`](../internal/control/incident_ddos_report.go)
   lines 163-170). Those addresses describe observations from the selected
   view. Treat a reflector association as evidence about the observed UDP
   service. Use independent evidence to establish where traffic came from.

For `192.0.2.10`, the report names the vector (for example `tcp_syn_pressure`),
the confidence, the two 5-second windows, and the largest source addresses.

## Stop it on your own router

This is the fast way out, and it is in every edition. It gives up one address
to save the rest of the network: your router throws away everything that goes
to the attacked address, so that address is down for everyone, and your
firewall, servers and other customers get their capacity back.

1. Open **Security → Attack detection**, and choose **Block it on your router**
   in the menu of the network under attack. The page names the addresses that
   received the most in the last five minutes, and starts with the first one.
2. Pick your router: Cisco IOS XE or IOS XR, Juniper Junos, Arista EOS, MikroTik
   RouterOS 7, Fortinet FortiGate, or Linux. The page writes the lines that drop
   the address, and below them the lines that undo it
   ([`trafficRule.ts`](../web/src/routes/trafficRule.ts)). For Cisco IOS XE and
   `192.0.2.10`:

   ```text
   configure terminal
   ip route 192.0.2.10 255.255.255.255 Null0
   end
   ```

3. Copy the lines and run them on the router where the attack comes in.
   probectl never connects to a router to change it.
4. Send your provider the message that the page has ready. Your own drop route
   does not empty your internet link: the attack still arrives at your router.
   Only your provider can drop it before that, either by hand or with their
   blackhole community, see [below](#use-a-published-transit-rtbh-template).
5. When the attack is over, run the undo lines, and tell your provider to lift
   the block. The card shows the network as **normal** again after a full
   minute below the limit. While the address is blocked, a router that counts
   traffic before it drops it still reports the attack, so watch that number
   before you undo the block.

The lines follow each vendor's own reference:
[Cisco](https://sec.cloudapps.cisco.com/security/center/resources/ipv6_remotely_triggered_black_hole),
[Juniper](https://www.juniper.net/documentation/en_US/junos/topics/example/policy-discard-interface.html),
[Arista](https://www.arista.com/en/um-eos/eos-ipv4),
[MikroTik](https://help.mikrotik.com/docs/spaces/ROS/pages/30474256/Moving+from+ROSv6+to+v7+with+examples) and
[Fortinet](https://docs.fortinet.com/document/fortigate/7.0.11/cli-reference/566620/config-router-static).
The tests compare the lines with these references and do not run them on the
vendors' devices, so try them on one address first.

## Review a response

Routing proposals are available only on an ingress receipt, to a user who holds
`remediation.propose`
([`IncidentDDoSReceipt.tsx`](../web/src/routes/IncidentDDoSReceipt.tsx) line
163; [`IncidentRoom.tsx`](../web/src/routes/IncidentRoom.tsx) lines 328 and 829). The
facts about previews, review expiry and FlowSpec profiles live in
[DDoS mitigation evidence](ddos-mitigation.md#file-and-approve-a-routing-review).
A routing proposal needs a receipt from a rule with a 1, 2 or 5 minute window.
A receipt from a 5 or 10 second rule is refused with `409`
([DDoS mitigation evidence](ddos-mitigation.md#limits-and-failure-modes)).
The editor offers three proposal methods: RTBH, which pairs a destination
prefix with a BGP community; FlowSpec, which matches a protocol and ports and
proposes a discard action; and a local diversion preview
([`IncidentRoutingProposal.tsx`](../web/src/routes/IncidentRoutingProposal.tsx)
lines 186-193; [`rtbh_review.go`](../internal/remediation/rtbh_review.go) lines
49-53; [DDoS mitigation evidence](ddos-mitigation.md#preview-and-review-flowspec)).
The steps for the responder are:

1. In the traffic receipt, select **Prepare routing proposal**. Choose the
   proposal method, the configured [routing context](glossary.md#routing-context),
   the protected prefix, an unfiltered whole-prefix flow view and a known benign
   source prefix. For RTBH, enter the community your routing policy agreed or
   pick a published transit template. For FlowSpec, enter an exact match
   ([`IncidentRoutingProposal.tsx`](../web/src/routes/IncidentRoutingProposal.tsx)
   lines 183-340; the unfiltered whole-prefix view is required by
   [DDoS mitigation evidence](ddos-mitigation.md#destination-rtbh-evidence-preview)).
2. Select **Preview scoped collateral**. For FlowSpec, compare **Whole protected
   prefix** with **Traffic matching the proposal**
   ([`FlowSpecEvidence.tsx`](../web/src/components/FlowSpecEvidence.tsx) lines
   26-30). Confirm the known benign packet count, the unclassified portion and
   the proposed prefix and community. Enter **Maximum known benign packets**,
   the most this response may affect, and select **File exact routing proposal**
   ([`IncidentRoutingProposal.tsx`](../web/src/routes/IncidentRoutingProposal.tsx)
   lines 374-428).
3. A different tenant account opens the proposal under **Admin → AI remediation
   proposals** and approves it from an interactive session. The conditions
   (`remediation.approve`, no bearer token, a different account from the
   proposer, the approvals switch on) are in
   [Remediation](remediation.md#approval-checks). Rejecting needs
   `remediation.approve` but not an interactive session: only approval refuses a
   bearer token ([`remediationapi.go`](../internal/control/remediationapi.go)
   lines 143-149; [`v1.go`](../internal/control/v1.go) lines 427-428). The RTBH approval request
   carries the reviewed `review_fingerprint`, and the service rechecks the
   current evidence before it records the decision
   ([`remediationapi.go`](../internal/control/remediationapi.go) lines 162-171;
   [`rtbh_proposals.go`](../ee/remediation/rtbh_proposals.go) lines 165-179).
   For a FlowSpec review, check the device's documented profile and its reported
   free entries before you accept the rule
   ([DDoS mitigation evidence](ddos-mitigation.md#check-a-router-profile)).
4. Carry the approved plan into the customer's established change process.
   Approval records a decision. It does not announce the route or send a rule to
   a router or scrubber ([Remediation](remediation.md#what-probectl-sends-to-devices-and-external-systems)).
   Record the device or provider acknowledgement and the time you observed it.
   Use those observations to tell apart an approved plan, a route accepted in
   the [control plane](glossary.md#control-plane) and an active forwarding action.

Filing, approval and refusal are written to the tenant audit stream
([Remediation](remediation.md#audit-events)), and every call is scoped to the
authenticated principal's tenant ([Remediation](remediation.md#tenant-scoping)).

## Use a published transit RTBH template

Under **Published transit template**, choose the exact transit product and the
BGP session
[ASN](glossary.md#asn) (autonomous system number). Each
template carries a provider requirement that you must confirm, such as that the
provider has enabled blackholing on that session. Confirm the allowed prefix
size and the provider's propagation scope too. The preview refuses a template
whose community differs from the one you entered, or that does not cover the
protected prefix ([`rtbh_review.go`](../ee/remediation/rtbh_review.go) lines
49-55 and 59-70). The preview also needs the routing-policy confirmation
(`routing_policy_agreed`) to be set (same file, lines 59-62). The review pins the template, identified by its versioned ID, the
community, the destination prefix and the observed collateral. The stored
template must match the ID and community
([`rtbh_record.go`](../ee/remediation/rtbh_record.go) lines 35 and 63-68), and
the review fingerprint covers the candidate that holds them
([`rtbh_proposals.go`](../ee/remediation/rtbh_proposals.go) lines 91 and
182-191; [`rtbh_proposals.go`](../internal/remediation/rtbh_proposals.go) lines
25-31). A different interactive tenant user still approves the same measured
proposal.

The catalog holds seven templates. Each shows its `requirement`, `scope`,
`source` and `verified_on` fields to the reviewer
([`rtbh_upstream.go`](../internal/remediation/rtbh_upstream.go) lines 16-72):

| Provider | Session ASN | Community | Smallest accepted prefix (IPv4, IPv6; Internet Protocol versions 4 and 6) | Scope | Source |
| --- | --- | --- | --- | --- | --- |
| Arelion IP Transit | 1299 | `1299:666` | /32, /128 | Global Arelion backbone | [bgp-communities](https://www.arelion.com/our-network/bgp-routing/bgp-communities) |
| GTT IP Transit | 3257 | `3257:2666` | /32, none | GTT AS3257 | [bgp-communities](https://www.gtt.net/services/managed-networking/internet/ip-transit/bgp-communities/) |
| Hurricane Electric IP Transit | 6939 | `6939:666` | /24, none | Hurricane Electric core | [blackhole](https://www.he.net/adm/blackhole.html) |
| Inter.link IP Transit | 5405 | `65535:666` | /20, /48 | Global Inter.link backbone with propagation to peers and upstreams | [knowledgebase](https://inter.link/knowledgebase/bgp-communities/) |
| Lumen Internet On-Demand | 3356 | `3356:9999` | /32, /128 | Individual host on the Lumen service | [docs](https://docs.lumen.com/intelligent-internet/adding-intelligent-internet-with-bgp-routing/) |
| NTT DATA Global IP Network | 2914 | `2914:666` | /32, /128 | Ingress to the NTT Global IP Network | [routing policy](https://www.gin.ntt.net/support-center/policies-procedures/routing/) |
| RETN IP Transit | 9002 | `9002:666` | /32, /128 | Ingress to the RETN network | [ddos-protection](https://retn.net/products/ddos-protection) |

"None" means the template defines no IPv6 minimum, so it supports no IPv6
prefix. A prefix is accepted when it is at least as specific as the minimum
([`rtbh_upstream.go`](../internal/remediation/rtbh_upstream.go) lines 87-96).
Some providers enable the feature per session or service, and the Inter.link
template can propagate to peers and other upstreams (same file, lines 31-53).

Run `probectl remediation rtbh-templates` to read the catalog from the
authorized control plane. The route needs `remediation.propose`
([`v1.go`](../internal/control/v1.go) line 400; [`surfaces.go`](../internal/cli/surfaces.go)
line 612). Use the exact community and `upstream_template_id` from its response
in the preview call. When no published template matches your agreement, use the
community from your verified routing policy. The community must be two numbers
from 0 to 65535 with no leading zeros, joined by a colon
([`rtbh_review.go`](../ee/remediation/rtbh_review.go) lines 72-80).

## Close and retain evidence

1. Confirm removal through the same authorized route or provider scope. Record
   the observed removal time and check that related traffic and service signals
   recovered.
2. Keep the exact report and the recorded approvals in the customer's incident
   record. If the collector or the source view was unavailable, record the
   coverage gap and the last complete observation time.
3. Review the benign packet limit and the detection policy with the customer
   after the incident, using the recorded observations and phase changes.

## Queue tenant report packs

Open the exact DDoS incident report and select **Save incident report**. The
button appears for a user who holds `metrics.write`. It creates a private
(unshared) dashboard report definition that names the incident, the rule and the
receipt fingerprint
([`IncidentDDoSReceipt.tsx`](../web/src/routes/IncidentDDoSReceipt.tsx) lines
130-156). Open that definition in Dashboards, and select **Generate CSV** (comma-separated values) or
**Generate PDF** (portable document format) for an immediate pack
([`DashboardReportingCard.tsx`](../web/src/routes/DashboardReportingCard.tsx)
line 799). The service checks current access to the underlying receipt again at
generation and again when the report is published and when it is downloaded; it needs `incident.read`
and `alert.read`
([`ddos_report_pack.go`](../internal/control/ddos_report_pack.go) lines 69-71;
[`dashboard_report_generate.go`](../internal/control/dashboard_report_generate.go)
line 253; [`dashboard_report_source_access.go`](../internal/control/dashboard_report_source_access.go)
line 68; [`dashboard_report_download.go`](../internal/control/dashboard_report_download.go)
lines 126 and 209). The pack has tables for the summary, the two windows, the peak rates and the
top sources, plus a decisions table when decisions are visible
([`ddos_report_pack.go`](../internal/control/ddos_report_pack.go) lines 230-266).

A pack includes the recorded mitigation decisions when the generating user holds
`audit.read` or, without it, `remediation.propose`. Without either permission the
decisions table is left out
([`ddos_report_pack.go`](../internal/control/ddos_report_pack.go) lines
159-193). The incident report [API](glossary.md#api) (application programming interface) shows decisions to a user who holds
`remediation.propose`
([`incident_ddos_report.go`](../internal/control/incident_ddos_report.go) lines
176-190).

To let a [managed service provider (MSP)](glossary.md#msp) operator queue a run, create a report schedule
and enable **Allow provider-triggered DDoS incident reports for this
schedule** ([`DashboardReportingCard.tsx`](../web/src/routes/DashboardReportingCard.tsx)
lines 769-790). The checkbox appears only when the control plane reports
`provider_trigger_available`, which it does when the provider service is
attached ([`dashboardreporting.go`](../internal/control/dashboardreporting.go)
line 809). The tenant can clear that consent on its schedule
([`dashboardreporting.go`](../internal/control/dashboardreporting.go) lines
707-719). A schedule
qualifies when it is enabled, allows provider triggers, and uses a dashboard
that has a DDoS report definition and is owned by the schedule owner or shared
([`provider_report_queue.go`](../internal/control/provider_report_queue.go)
lines 156-165).

In the provider console, choose the report family **DDoS incident reports**,
select the tenant or tenants and choose **Queue DDoS reports**
([`MonthlyReportsCard.tsx`](../ee/web/provider/MonthlyReportsCard.tsx) lines
63-67). The same call is a `POST` to
`/provider/v1/tenants/{id}/ddos-reports` with a `request_id` in the body, and
`GET /provider/v1/tenants/{id}/ddos-reports/{request_id}` reads the counts
([`handler.go`](../ee/provider/handler.go) lines 191-192). Both identifiers must
be canonical UUIDs (universally unique identifiers) ([`monthly_reports.go`](../ee/provider/monthly_reports.go)
lines 64-110).

```sh
probectl provider ddos-reports TENANT_ID --body '{"request_id":"REQUEST_ID"}'
probectl provider ddos-report-progress TENANT_ID REQUEST_ID
```

Pointing `--url` at a closed port shows which request each command builds,
without a server. This is real output from the command at this commit:

```text
$ probectl --url http://127.0.0.1:1 provider ddos-reports 11111111-1111-4111-8111-111111111111 --body '{"request_id":"22222222-2222-4222-8222-222222222222"}'
error: request failed: Post "http://127.0.0.1:1/provider/v1/tenants/11111111-1111-4111-8111-111111111111/ddos-reports": dial tcp 127.0.0.1:1: connect: connection refused
$ probectl --url http://127.0.0.1:1 provider ddos-report-progress 11111111-1111-4111-8111-111111111111 22222222-2222-4222-8222-222222222222
error: request failed: Get "http://127.0.0.1:1/provider/v1/tenants/11111111-1111-4111-8111-111111111111/ddos-reports/22222222-2222-4222-8222-222222222222": dial tcp 127.0.0.1:1: connect: connection refused
```

What the call does, in order ([`provider_report_queue.go`](../internal/control/provider_report_queue.go)
lines 91-176; [`monthly_reports.go`](../ee/provider/monthly_reports.go) lines
64-88):

1. For a queue request, the provider handler refuses the call when the
   [provider plane](glossary.md#provider-plane) is not fully licensed (read-only
   mode, [`service.go`](../ee/provider/service.go) lines 337-342;
   [`monthly_reports.go`](../ee/provider/monthly_reports.go) lines 64-66). A
   progress read has no such check (same file, lines 127-143). Both then record
   the operator's access in the provider stream with the action
   `provider.ddos_reports_requested` or `provider.ddos_reports_progress`.
2. Under the tenant's own scope, the queue looks for an earlier request with the
   same `request_id`. If one exists and its operator and kind match, it returns
   the original result with `replay` set to true. A mismatch is refused. You can
   reuse the request ID to retry.
3. Otherwise it moves the next run time of each eligible schedule that is not
   already due to now, and writes the tenant audit action `dashboard.provider_report_request`.
4. The response holds the `tenant_id`, the counts `eligible`, `queued`,
   `pending`, `delivered` and `inactive`, and the `replay` flag
   ([`provider_queue.go`](../internal/reporting/provider_queue.go) lines
   32-40). The provider never sees report content.

The normal tenant worker then generates each pack with the schedule owner's
current read-only authority and delivers it to the tenant's configured
destination (the queue's own comment states this split,
[`provider_report_queue.go`](../internal/control/provider_report_queue.go) lines
44-46). A run needs the retained receipt and its
original observations to stay readable; a changed receipt gives the conflict
"traffic report receipt changed"
([`ddos_report_pack.go`](../internal/control/ddos_report_pack.go) lines 195-224). Provider reporting in general is in
[Provider console](provider-console.md#tenant-consented-ddos-incident-reports).

The [synthetic detection benchmark](ddos-detection-benchmark.md) records the
replay corpus, alert outcomes and measurement limits.

## Reference: permissions and audit actions

| Action | Permission or role | Evidence |
| --- | --- | --- |
| Read the original traffic receipt (API) | `alert.read` | [`v1.go`](../internal/control/v1.go) line 373 |
| Read the DDoS incident report | `incident.read` | [`v1.go`](../internal/control/v1.go) line 71 |
| Run an ad-hoc assessment | `ai.query` | [`v1.go`](../internal/control/v1.go) line 220 |
| Read application evidence | `metrics.read` | [`flow_ddos_application.go`](../internal/control/flow_ddos_application.go) line 84 |
| Queue provider DDoS reports | provider operator role | [`handler.go`](../ee/provider/handler.go) lines 191-192 |

| Audit action | Written when | Evidence |
| --- | --- | --- |
| `alert.ddos.published` | An episode commits, with the rule ID | [`alert_ddos_source.go`](../internal/control/alert_ddos_source.go) line 191 |
| `provider.ddos_reports_requested`, `provider.ddos_reports_progress` | A provider operator queues or reads a run | [`monthly_reports.go`](../ee/provider/monthly_reports.go) lines 33 and 40 |
| `dashboard.provider_report_request` | The tenant stream records a queue request | [`provider_report_queue.go`](../internal/control/provider_report_queue.go) line 175 |

The routing proposal, approval and refusal permissions and audit actions are in
[Remediation](remediation.md#permissions) and
[Remediation](remediation.md#audit-events). Tenant scoping is in
[Remediation](remediation.md#tenant-scoping). The evaluator also reads the saved
view and the reference windows inside the tenant's scope and refuses an
observation whose tenant differs from the context
([`ddos.go`](../internal/anomaly/ddos.go) lines 165-171;
[`alert_ddos_source.go`](../internal/control/alert_ddos_source.go) lines 55-56
and 136).
