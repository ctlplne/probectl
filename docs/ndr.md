# NDR-lite detection engine

> - **Kind:** Concept
> - **What it is:** The detection engine inside the [control plane](glossary.md#control-plane) that watches [DNS](glossary.md#dns) lookups and network flows for attacker behaviour, such as beaconing, DNS tunnelling and lateral movement. It raises confidence-scored signals and never blocks anything.
> - **Why it exists:** A list of known-bad addresses cannot catch an attacker nobody has named yet. Behaviour can: a host that calls one address every thirty seconds, or probes ten neighbours in a minute, looks wrong whoever owns it. The engine turns that behaviour into signals an analyst can read, tune and suppress.
> - **Use it when:** You want to know which detectors exist and what each one measures, how to tune or switch off a detector, or why a detection fired.
> - **Read before:** [Threat-intel enrichment](threat-intel.md), the name-based half of threat detection that this engine complements.
> - **Read after:** [SIEM export](siem.md), for how detections reach your security team's tools, and [Configuration](configuration.md#ndr-lite-detection), for the two [NDR](glossary.md#ndr) keys.

## What this is

The [threat-intel](threat-intel.md) layer catches known-bad things by name. This engine catches suspicious
behaviour, which can look like an attack before any list names the attacker. That is the idea behind
NDR (network detection and response). The "lite" means probectl reads telemetry it
already collects. It does not capture packets of its own.

The engine reads two kinds of record and nothing else:

- **DNS (Domain Name System) lookups**, from DNS and DNS-trace synthetic tests
  ([`control/ndr.go`](../internal/control/ndr.go) line 250) and from [eBPF](glossary.md#ebpf) (extended Berkeley Packet Filter) layer-7 DNS calls
  (line 354).
- **Flow records**, from device flow collectors ([NetFlow](glossary.md#netflow), IPFIX (Internet Protocol Flow Information Export) and sFlow (sampled flow)) and from eBPF flows
  (lines 290 and 344).

Two optional sources add context. The threat-intel store scores a destination address, and the
[topology](topology.md) service map lists the neighbours a host is expected to talk to. If either is absent, the
detectors that use it run without it and do not error ([`ndr.go`](../internal/threat/ndr.go) lines 512 and 761).

The engine reads records that the bus already delivers and does not itself dial. Its detector code takes
observations through `ObserveDNS` and `ObserveFlow`, and reads reputation and neighbours through two small interfaces
([`ndr.go`](../internal/threat/ndr.go) lines 45 to 57 and 353 to 364).

### The one rule that shapes everything: signals, never blocks

An [IPS](glossary.md#ips) (intrusion prevention system) sits in the traffic path and drops what it dislikes.
This engine is never an IPS. probectl does not block traffic, end connections or act inline. Guardrail
[G7-9](guardrails.md#g7-9--detection-is-a-signal-never-an-ips) says every detector is confidence-scored,
tunable, suppressible and exportable to a [SIEM](glossary.md#siem) (security information and event
management system). Here is where the code establishes each property.

| Property | Where the code establishes it |
| --- | --- |
| Confidence-scored | `signal` writes `detector.confidence`, clamped to 0 to 100, on every signal ([`ndr.go`](../internal/threat/ndr.go) lines 316 to 348). |
| Tunable | A rule carries its thresholds, base confidence, severity and suppression window as fields ([`rules.go`](../internal/threat/rules.go) lines 56 to 79). |
| Suppressible | Per-tenant [mutes](threat-intel.md#mute-what-you-already-know), and a re-fire window per rule, [tenant](glossary.md#tenant) and entity ([`ndr.go`](../internal/threat/ndr.go) lines 297 to 312). A rule you switch off with `enabled: false` never runs (lines 131 to 135). |
| Exported to a SIEM | `NDRConsumer.export` hands every signal to the SIEM forwarder when one is configured ([`control/ndr.go`](../internal/control/ndr.go) lines 413 to 417). [SIEM export](siem.md) owns the format and the transports. |
| Cannot block or act | See the next list. |

Nothing in a detector can act on the network:

- The output type, `incident.Signal`, has no action field ([`incident.go`](../internal/incident/incident.go) lines 95 to 126). The rule type has no
  action or block field either, so a rule file cannot ask for one.
- A signal goes to three places: the [incident](glossary.md#incident) correlator, the SIEM forwarder and a log line
  ([`control/ndr.go`](../internal/control/ndr.go) lines 397 to 423).
- The package `internal/threat` imports `os/exec` nowhere. Its only `net/http` import is in `ct.go`, the
  certificate-transparency checker, which is not part of this engine.
- Production wires exactly three sinks for a signal (`control/ndr.go` lines 397 to 423), and none of them calls remediation. An incident that a detection opens can notify the on-call and ticket
  connectors you configured ([`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go) lines 262 to 264). That is a message to a person.

## How the engine works

```mermaid
flowchart LR
  DNS[DNS tests] --> C[NDRConsumer]
  L7[eBPF layer-7 DNS] --> C
  RES[resolver dnstap lookups] --> C
  EB[eBPF flows] --> C
  FL[device flows] --> C
  C --> E[threat.Engine: per-tenant state and rules]
  TI[threat-intel store] -.reputation.-> E
  TOPO[topology service map] -.expected neighbours.-> E
  E -->|"incident.Signal ndr.*"| X[export]
  X --> INC[incident correlator]
  INC --> TRI[stored signals: /v1/threat/detections]
  X --> SIEM[SIEM forwarder]
```

For each record, the engine does the following, in order:

1. **Verify the sender.** The consumer checks that the tenant a batch claims matches the registry for the sending agent. A
   mismatch drops the whole batch ([`control/ndr.go`](../internal/control/ndr.go) lines 173 to 185). A deployment that sets strict
   tenant lanes also refuses agent batches on the shared lane.
2. **Shed over-rate tenants.** A [fairness](fairness.md) gate drops flow and eBPF records from a tenant that exceeds its own
   rate, before they reach the engine (lines 119 to 138). A flooded tenant can lose detections. No other tenant does.
3. **Partition by tenant.** The engine drops any record whose tenant is empty ([`ndr.go`](../internal/threat/ndr.go) lines 354 and 492). It keeps each tenant's
   state under that tenant's own lock (lines 222 to 236). One tenant's records can never change another tenant's
   detections, and one tenant's slow work does not stall another's
   ([`TestNDRCrossTenantNonInterference`](../internal/threat/ndr_scale_test.go)). See
   [tenant isolation](security/tenant-isolation.md).
4. **Update the detector's window**, judge it against the rule, and check suppression.
5. **Emit a signal.** The signal has plane `threat` and kind `ndr.<detector kind>`. Its attributes carry `detector.rule`,
   `detector.rule_version`, `detector.kind`, `detector.confidence` and the evidence that fired it (lines 296 to 318).
   Its severity is the rule's severity.

State is bounded. Each detector keeps at most 4,096 tracked entities per tenant and evicts the stalest ([`ndr.go`](../internal/threat/ndr.go) lines 120 to 122 and 269 to 283). A
window holds at most 512 entries, and a beaconing history holds 32 arrivals (lines 244 and 245). A flood of new addresses cannot grow memory
without limit. State lives in memory only. After a restart, every baseline starts empty, and the cold-start guards below apply again.

## The detectors

The code registers six detector kinds ([`rules.go`](../internal/threat/rules.go) lines 38 to 45). The embedded ruleset
[`ndr-default.yaml`](../internal/threat/rules/ndr-default.yaml) ships one rule for each. Every number below is the shipped value in that
file. Each threshold is also the fallback the code uses when a new rule omits the key. The one exception is `lists.ports`, where a new rule without a list watches every port.

| Kind | Rule id | Input | Fires when | Shipped thresholds |
| --- | --- | --- | --- | --- |
| `dns_dga` | `ndr-dns-dga-default` | DNS lookups, per source | At least `min_names` distinct names are in the window, and at least `ratio` of them look generated. A name looks generated when the Shannon entropy of its first label is at least `entropy` bits per character and the label is at least 10 characters long. | `min_names` 20, `entropy` 3.8, `ratio` 0.5, `window_s` 600 |
| `dns_exfil` | `ndr-dns-exfil-default` | DNS lookups, per source and registered domain | At least `min_queries` queries to subdomains of one registered domain are in the window, their name bytes total at least `qname_bytes`, and the share of distinct subdomains is at least `unique_ratio`. | `min_queries` 30, `qname_bytes` 4096, `unique_ratio` 0.9, `window_s` 600 |
| `beaconing` | `ndr-beaconing-default` | Flows, per source, destination and port | The history holds `min_samples` intervals, the mean interval sits between `min_interval_s` and `max_interval_s`, and the [jitter](glossary.md#jitter) is at most `max_jitter`. | `min_samples` 8, `max_jitter` 0.12, `min_interval_s` 5, `max_interval_s` 3600, `internal_penalty` 30, `periodic_ports` 25 protocols |
| `egress_volume` | `ndr-egress-volume-default` | Flows to external destinations, per source | The source has sent at least `min_samples` flows, a flow is at least `min_bytes` and at least `spike_factor` times the source's own baseline. | `min_samples` 12, `spike_factor` 10, `min_bytes` 10485760 |
| `egress_intel` | `ndr-egress-intel-default` | Flows to external destinations | The destination matches a threat-intel indicator of at least `min_confidence`, or its autonomous system number is in `lists.bad_asns`. | `min_confidence` 50, `bad_asns` empty |
| `lateral` | `ndr-lateral-default` | Flows between two internal hosts, per source | A source reaches at least `fanout` distinct internal destinations in the window, on a port in `lists.ports`, ignoring destinations the topology map already lists as its neighbours. | `fanout` 10, `window_s` 300, `ports` 22, 445, 3389, 5985, 5986 |

The next table gives each rule's severity, base confidence and suppression window, then the exact confidence formula.
The code clamps the result to 0 to 100. The formulas are in [`ndr.go`](../internal/threat/ndr.go) at the cited lines.

| Kind | Severity | Base | Suppress | Confidence formula |
| --- | --- | --- | --- | --- |
| `dns_dga` | warning | 50 | 1h | base + 40 × (share of generated names), truncated (line 412) |
| `dns_exfil` | critical | 55 | 1h | base + 30 × unique ratio + 10 (line 472) |
| `beaconing` | warning, info for a private destination | 40 | 1h | base + 25 × (1 − jitter ÷ `max_jitter`); minus `internal_penalty` for a private destination, never below 1; plus 20 when threat-intel lists the destination (lines 541 to 562) |
| `egress_volume` | warning | 35 | 30m | base + the smaller of 30 and 3 × (bytes ÷ baseline) (line 657) |
| `egress_intel` | critical | 60 | 30m | base + the indicator's confidence ÷ 3; or base + 20 for a bad autonomous system (lines 686 and 694) |
| `lateral` | critical | 50 | 30m | base + the smaller of 30 and (fan-out − `fanout` + 10) (line 781) |

Rule ids, severities, base confidences and suppression windows come from the same file
([`ndr-default.yaml`](../internal/threat/rules/ndr-default.yaml)). Two limits cap what a threshold can be: a window keeps 512 entries, so
`min_queries` or `min_names` above 512 never fires, and a beaconing history keeps 32 arrivals, so `min_samples` above 31 never fires.

### How each detector decides

- **`dns_dga`** measures how random a name looks. *Entropy* counts how many bits of surprise each
  character of a string carries, so random text scores higher than a dictionary word. A DGA (domain generation algorithm) is
  malware that invents thousands of throwaway rendezvous names, so defenders cannot block one. The engine scores the first
  label only, and counts a distinct name once ([`ndr.go`](../internal/threat/ndr.go) lines 378 to 407). A label shorter than 10
  characters never counts as generated, however random it is.
- **`dns_exfil`** looks for data hidden in query names. It groups names by registered domain: the public-suffix-list
  domain one label left of the suffix, called the eTLD+1 (effective top-level domain plus one). `x.evil.co.uk`
  counts under `evil.co.uk`, not under `co.uk`. The list is compiled in and nothing is fetched
  ([`ndr.go`](../internal/threat/ndr.go) lines 924 to 931;
  [`TestDNSExfilGroupsByTheICANNRegisteredDomain`](../internal/threat/ndr_test.go)). A lookup of the bare domain carries no payload and is ignored.
- **`beaconing`** looks for a metronome. Jitter here means the coefficient of variation of the gaps between
  callbacks: the standard deviation divided by the mean ([`intervalStats`](../internal/threat/ndr.go) line 872). Malware that phones home to a command-and-control (C2)
  server tends to be regular, and a person browsing is not. A flow from a host to itself, or to a loopback address, never counts
  ([`selfTraffic`](../internal/threat/ndr.go) line 961). Much honest traffic is a metronome too, so four kinds of it are left alone or played down, unless threat-intel lists the destination:
  - A [TCP](glossary.md#tcp-and-udp) connection that stays open, such as a login, a tunnel or a session between routers. A router reports it by its own clock, once a minute, whatever happens inside. So only a new connection counts as a call, and a callback inside one long connection is not seen ([`goesOn`](../internal/threat/ndr.go)).
  - Protocols whose job is to repeat: time, monitoring, routing, tunnels, telephony and pings. `lists.periodic_ports` names their ports, for the calls and for the answers that come back from them, and you can change the list.
  - probectl's own tests. Every result says which address and port the test went to, and calls to it are quiet for two hours after the last run ([`ObserveProbe`](../internal/threat/ndr.go)). A test of one tenant never quiets another tenant. The memory is that of one replica, so with several a test may still be reported.
  - A private destination still fires, but as information, with `beacon.scope=internal` and a lower score, because keepalives and health checks look identical ([`TestInternalBeaconIsScoredDown`](../internal/threat/ndr_test.go)).
- **`egress_volume`** compares each flow with the source's own EWMA (exponentially weighted moving average, a running average that
  weights recent flows more). The weight is fixed at 0.2. The engine updates the baseline after it judges the flow, so a spike cannot raise its own bar
  (lines 654 to 663).
- **`egress_intel`** has no cold-start guard and fires on the first matching flow. It needs threat-intel enrichment for the indicator path; see
  [Threat-intel enrichment](threat-intel.md). Without that enrichment, only `lists.bad_asns` can match. An autonomous system number
  arrives only on device flow records, so eBPF flows never match `bad_asns` (lines 344 to 350 of [`control/ndr.go`](../internal/control/ndr.go)).
- **`lateral`** watches east-west traffic, host to host inside the network, as opposed to north-south traffic that enters or leaves it. Both ends must be internal and different. A non-IP name, such as a
  [Kubernetes](glossary.md#kubernetes) service name, counts as internal, and so do the shared address space `100.64.0.0/10` and the lab range `198.18.0.0/15` ([`isInternal`](../internal/threat/ndr.go) line 901).
  An empty `lists.ports` watches every port (line 824).

## False-positive management is the product

Raising a detection is not the hard part. Raising it without burying the analyst is. Four layers help, and an operator tunes each one without a code change.

1. **Cold-start guards.** A detector does not judge a thin window. `dns_dga` needs `min_names` distinct names, `dns_exfil` needs `min_queries`,
   `beaconing` needs `min_samples` intervals, `egress_volume` needs `min_samples` flows, and `lateral` needs `fanout` destinations. An empty baseline never fires.
   `egress_intel` has no guard, so `min_confidence` and suppression limit it instead.
2. **Confidence and evidence.** Every signal carries `detector.confidence` and the evidence behind it, so the analyst sees why it fired.

   | Detector | Evidence attributes |
   | --- | --- |
   | `dns_dga` | `dns.names_distinct`, `dns.generated_ratio`, `dns.example` |
   | `dns_exfil` | `dns.domain`, `dns.queries`, `dns.qname_bytes`, `dns.unique_ratio` |
   | `beaconing` | `beacon.interval_s`, `beacon.jitter`, `beacon.samples`, `beacon.scope`, plus `intel.*` when threat-intel matches |
   | `egress_volume` | `egress.bytes`, `egress.baseline_bytes`, `egress.ratio`, `egress.destination` |
   | `egress_intel` | `egress.destination`, plus `intel.*` or `egress.asn` |
   | `lateral` | `lateral.fanout`, `lateral.port`, `lateral.excluded` |

3. **Suppression.** After an entity trips a rule, it stays quiet until the rule's `suppress` window passes. This is a snooze, not a dismissal: the
   detector keeps watching and fires again if the behaviour continues. The entity is a source for `dns_dga`, `egress_volume` and `lateral`, a source
   and registered domain for `dns_exfil`, a source, destination and port for `beaconing`, and a source and destination for `egress_intel`
   (lines 409, 469, 544, 653, 703 and 777). A `suppress` of zero turns suppression off, because the window ends the instant it opens.
4. **Mutes.** A tenant can silence a kind, a target, or a kind on a target, for a while or until someone ends it
   ([Mute what you already know](threat-intel.md#mute-what-you-already-know)). Rules are the same for every tenant; mutes belong to one.
5. **Detection as code.** Rules are versioned YAML (a plain-text data format), in the Sigma style. You override any rule by id, switch one off, or add a new one. The next section shows how.

## Detection-as-code

The default ruleset is embedded in the control-plane binary, so the engine works with no files. You overlay it by pointing
`PROBECTL_NDR_RULES_DIR` at a directory ([Configuration](configuration.md#ndr-lite-detection) owns the key). The loader reads every
`*.yaml` and `*.yml` file in that directory, in file-name order, and merges by rule `id` ([`LoadRules`](../internal/threat/rules.go) line 105):

- A rule with the **same `id`** as a default changes the keys it names. A key you leave out, a single threshold included, keeps the default's value,
  so `{id: ndr-lateral-default, version: 2, thresholds: {fanout: 25}}` is a complete change ([`overlayRule`](../internal/threat/rules.go)).
  Write `suppress: 0s` for no suppression and `ports: []` for every port.
- A rule with a **new `id`** adds a detector, which may be a second one of the same kind: each rule keeps its own history. Leave `suppress` out and the new rule
  stays quiet for an hour after it fires; leave `name` out and its signals are titled with its `id`.
- Bump `version` when you change a rule. Every signal records it as `detector.rule_version`.

The loader validates every rule ([`validateRules`](../internal/threat/rules.go) line 230). The `id` must be non-empty and unique. The `version`
must be at least 1. The `kind` must be one of the six above. The `severity` must be `info`, `warning` or `critical`. The `base_confidence` must be 0 to 100,
and `suppress` must not be negative. A rule with no `version`, `kind` or `severity` fails validation, because zero and the empty string are not accepted
([`rules.go`](../internal/threat/rules.go) lines 238 to 243). Two rules with one `id` in a single file are an error, not a guess.

A bad overlay fails closed. If the directory is missing, a file does not parse, or a rule fails validation, the control plane refuses to
start ([`BuildNDR`](../internal/control/ndr.go) line 44), so tuning you believe is live is never silently dropped. The loader also reads at most 1 MiB from each
file and rejects a larger one before it parses YAML ([`rules.go`](../internal/threat/rules.go) lines 32 and 191 to 208).

### Read back what is live

The merged rule set is an [API](glossary.md#api) (application programming interface) answer, not a log line. `GET /v1/threat/rules` returns every rule, including rules you switched off, with its
version, kind, severity, base confidence, suppression window, thresholds and `enabled` flag, plus `rules_running` and the
overlay directory it merged from ([`threatrules.go`](../internal/control/threatrules.go) lines 20 to 74). The call needs the `diagnostics.read` permission ([`v1.go`](../internal/control/v1.go) line 99).
The rules are the same for every tenant. The `probectl threat rules` command and the **Detection rules** card on the Security page
([`SecurityPage.tsx`](../web/src/routes/SecurityPage.tsx) line 714) show the same answer.

## Worked example: tune one rule

This example tunes one rule on tenant `t1`, the tenant that the engine's own tests use. It marks one hostile autonomous system
and checks the three behaviours that matter for false positives: the overlay replaces the default, suppression holds the repeat, and a switched-off rule stays silent.

**Step 1: write the overlay.** The file replaces `ndr-egress-intel-default` with version 2 and puts AS64496 (a reserved example number) on the bad list.
The text is the fixture in [`TestBadASNEgressViaRuleOverride`](../internal/threat/ndr_test.go) line 442:

```yaml
rules:
  - id: ndr-egress-intel-default
    version: 2
    kind: egress_intel
    name: Egress to hostile infrastructure
    severity: critical
    base_confidence: 60
    suppress: 30m
    thresholds: { min_confidence: 50 }
    lists: { bad_asns: ["64496"] }
```

**Step 2: point the control plane at it.** Put the file in a directory, set `PROBECTL_NDR_RULES_DIR` to that directory, and restart the control plane.
If the file cannot be read, does not parse or repeats an `id`, the control plane stops and names the file or directory. If a rule fails validation, the error names only the rule `id`. Otherwise it logs the active rules with their versions at startup.

**Step 3: check it is live.** Run this on your workstation. It needs the same API token and tenant settings as any `probectl` command.

```sh
probectl threat rules
```

You should see `"rules_running": true`, the overlay directory, and `ndr-egress-intel-default` at version 2 with `"bad_asns": ["64496"]` *(unverified: no live control plane was available, so this page shows no output for the command)*. The command's own help is real:

```text
usage: GET /v1/threat/rules [--query k=v] [--body JSON | --body-file <0600-file|->]
the live NDR rule set (embedded defaults merged with the detection-as-code overlay)
```

**Step 4: see what the engine does with it.** One flow from `10.0.0.4` to `198.51.100.30` port 443, annotated with AS64496, raises one `ndr.egress_intel`
signal. The test asserts `egress.asn` is `64496` and `detector.rule_version` is `2`. A second test sends flows to a Tor-exit address that a threat-intel list names. The first flow raises a signal.
Ten more, one minute apart inside the 30-minute window, raise none. A flow at 31 minutes raises a signal again. A third test overlays the same id with `enabled: false`, and the flow raises nothing.
The recorded run, from `go test ./internal/threat -count=1 -v` with a `-run` filter on these tests, at this checkout on 2026-12-06:

```text
=== RUN   TestBadASNEgressViaRuleOverride
--- PASS: TestBadASNEgressViaRuleOverride (0.00s)
=== RUN   TestSuppressionWindowAndReFire
--- PASS: TestSuppressionWindowAndReFire (0.00s)
=== RUN   TestDisabledRuleIsSilent
--- PASS: TestDisabledRuleIsSilent (0.00s)
=== RUN   TestSignalsCarryNoActionFields
--- PASS: TestSignalsCarryNoActionFields (0.00s)
=== RUN   TestLoadRulesFailsClosed
--- PASS: TestLoadRulesFailsClosed (0.00s)
PASS
ok  	github.com/ctlplne/probectl/internal/threat	0.359s
```

Nothing in this run touched a network. The engine produced signals and the tests read them.

## Where detections show up

A detection reaches the places below, all tenant-scoped ([`control/ndr.go`](../internal/control/ndr.go) lines 397 to 423):

| Where | What you get |
| --- | --- |
| Incidents | The correlator adds the signal to an open incident or opens one, and stores it. |
| Triage | `GET /v1/threat/detections` (permission `threat.read`, [`v1.go`](../internal/control/v1.go) line 160), `probectl threat detections`, and the Security page at `/security`. The list is read back from the stored incident signals that carry a detector rule or an intel source ([`incidents.go`](../internal/store/incidents.go) lines 536 to 575), so NDR detections and threat-intel matches share it. Each item carries the rule, the confidence and the evidence. |
| SIEM | A `threat` event whose action is `ndr.<kind>` and whose attributes carry the `detector.*` and evidence keys ([`siem.go`](../internal/control/siem.go) lines 158 to 182). Export is off until you enable it; see [SIEM export](siem.md). |
| Log | One `ndr detection raised` line with tenant, kind, entity, rule, confidence and incident id. |

## Failure modes

| You see | Cause | What to do |
| --- | --- | --- |
| The control plane exits at start | The overlay directory is missing, a file is unreadable, not valid YAML or over 1 MiB, or a rule `id` repeats in one file (the error names the directory or file); or a rule failed validation (the error names only the rule `id`) | Fix the file or rule named in the error. The engine never starts on a half-loaded overlay. |
| `rules_running` is `false` | `PROBECTL_NDR_ENABLED` is off | Enable it. See [Configuration](configuration.md#ndr-lite-detection). |
| A tuned rule behaves like the default | Another file in the directory defines the same `id` and sorts later | The last file in name order wins. Search the directory for the `id`. |
| A changed rule fires too often | It says `suppress: 0s`, which turns suppression off, or `ports: []`, which watches every port | Leave the key out to keep the default. |
| A detector never fires | Its cold-start guard is not met, or the threshold sits above the 512-entry window or 32-arrival history | Lower the threshold. Check `GET /v1/threat/rules` for the value in force. |
| One tenant's detections go quiet during a flood | The fairness gate shed that tenant's flow records | Raise that tenant's flow rate bound; see [Fairness](fairness.md). |
| No SIEM event for a detection | SIEM export is off | Enable it; see [SIEM export](siem.md). |

## Proof on the shipped stack

Two-tenant integration tests drive the shipped collector, bus and control plane
with synthetic flow reports and read the detections back through the API:

- The egress-volume detector learns each tenant's own baseline, suppresses a
  repeat and keeps its incident through a control-plane restart
  ([`ndr_shipped_integration_test.go`](../internal/flow/ndr_shipped_integration_test.go)).
- The beaconing, lateral fan-out and egress-intel detectors fire on a
  20-second metronome, a fan-out to 10 hosts on port 22 and one flow to an
  address on a threat-intel feed served from a local mirror. Each carries its
  evidence (interval and jitter, fan-out, feed) on a tenant-owned incident.
  The other tenant's irregular callbacks and five-host fan-out raise nothing,
  and it cannot read the first tenant's incidents
  ([`ndr_flow_detections_shipped_integration_test.go`](../internal/flow/ndr_flow_detections_shipped_integration_test.go)).

- The DNS detectors (DGA and exfiltration) fire on a resolver's own client
  lookups. Stock BIND 9.20.31 streamed an infected client's generated names
  and tunnel queries to `probectl dnstap listen --lookups`, which reduced each
  to the client, the registered domain and keyed features on the resolver
  host. Over real [mTLS](glossary.md#mtls) to real [PostgreSQL](glossary.md#postgres) they raise one DGA and one
  exfiltration detection, naming the resolver, on the incident of the
  resolver's tenant; the sibling tenant's ordinary lookups raise none, and a
  raw name is refused
  ([`resolver_dns_lookups_integration_test.go`](../internal/control/resolver_dns_lookups_integration_test.go),
  [Resolver dnstap](resolver-dnstap.md#lookups-for-the-dns-detectors)).

## Limits

- DNS tests supply a lookup of the name the test targets, with the agent as the source ([`control/ndr.go`](../internal/control/ndr.go) lines 253 to 263). A name you chose to
  test is not a host's own lookup. Per-host DGA and tunnelling detection needs a host's own lookups: a resolver's dnstap stream with
  `--lookups` ([Resolver dnstap](resolver-dnstap.md#lookups-for-the-dns-detectors)), or the eBPF layer-7 DNS input where it emits calls
  ([eBPF L7 capture](ebpf-l7-capture.md)).
- [TLS](glossary.md#tls) (Transport Layer Security) posture and certificate findings are a separate pipeline; this engine does not read them. See [TLS observability](tls-observability.md).
- A detection is a signal. Treat a low-confidence one as a lead, not a verdict.
