# DDoS lab: from an attack to a router rule, timed

> - **Kind:** How-to
> - **What it is:** One command that replays a distributed denial of service (DDoS) attack through the shipped stack, from flow export to a FlowSpec rule in a real router's table and back out, and times every step.
> - **Why it exists:** A responder or an audience wants to see how long probectl takes between the attack and a rule a second person can approve, and what the router receives. The [benchmark](ddos-detection-benchmark.md) scores detection offline and notes that this needs a lab replay.
> - **Use it when:** You demonstrate the DDoS response end to end, check a build before a demo, or want the timeline numbers for your own hardware.
> - **Read before:** [DDoS response runbook](ddos-response-runbook.md), which explains the detector and its receipt, and [DDoS mitigation evidence](ddos-mitigation.md), which explains the FlowSpec review and handoff.
> - **Read after:** [DDoS detection benchmark](ddos-detection-benchmark.md#shipped-collector-timing), for the exporter-to-receipt timing the shipped collector measures with five-second windows.

## Run it

From a probectl checkout:

```sh
make ddos-lab
```

The lab needs Docker with Compose, Go, Node.js with npm, Python 3, OpenSSL, curl and a Chromium-family browser. It uses these local ports: 5432 for [Postgres](glossary.md#postgres) (`PROBECTL_PG_TLS_PORT` moves it), 9092 for [Kafka](glossary.md#kafka), 8123 and 9000 for [ClickHouse](glossary.md#clickhouse), 9090 for [Prometheus](glossary.md#prometheus), 5556 for the sign-in provider and 18443 for the [control plane](glossary.md#control-plane). It stops at once and names the port if one is taken.

It builds the web UI, starts the services in throwaway containers, runs the replay and removes everything it started when it ends. A run takes two to four minutes on a laptop, most of it building the UI and starting the services. The timeline lands in `ddos-lab/timeline.md` and `ddos-lab/timeline.json`, with the full log in `ddos-lab/run.log`. Set `PROBECTL_DDOS_LAB_OUT` to write them somewhere else.

To walk the UI during a run, set `PROBECTL_DDOS_LAB_HOLD` to a file path. The lab pauses twice: while the proposal waits for review, and at the end. Each time it writes the stage, the control plane's address and the reviewer's lab session to that file, and it resumes when you delete the file (each pause lasts at most 30 minutes). A pause shows in the timeline as its own step. The stack's certificates come from a throwaway test certificate authority, so your browser asks before it trusts them.

## What the lab does

The lab is the test `TestDDoSLabTimeline` in [`internal/flow/ddos_lab_integration_test.go`](../internal/flow/ddos_lab_integration_test.go). Each step uses the shipped binaries and [APIs](glossary.md#api):

1. **Two tenants, one attack.** The lab creates two tenants under one managed service provider. Each has an enrolled flow agent with its own [IPFIX](glossary.md#netflow) listener. Only the first [tenant](glossary.md#tenant) is attacked; the second sees a single burst.
2. **The attack and its reference week.** A lab exporter sends IPFIX records over [UDP](glossary.md#tcp-and-udp) to each agent. The detector compares two adjacent five-minute windows with the same windows one week earlier, so the lab sends the reference week first. IPFIX records carry their own start and end times, which is what lets a lab replay a week in seconds.
3. **Detection.** The lab saves a DDoS detector rule for the protected prefix, `10.183.1.0/24`. The scheduled detector reads the completed windows and opens one [incident](glossary.md#incident) in the attacked tenant. The other tenant gets none.
4. **A measured rule.** One benign UDP record lands in the same prefix. The tenant's owner previews a FlowSpec rule, TCP from source port 42001 into the prefix, against the stored flows: the bytes it matches, the known-benign packets it would also drop, and the traffic in the prefix that it leaves alone.
5. **Proposal.** The owner files the rule with a ceiling on known-benign packets. probectl refuses a filing whose measurement no longer holds.
6. **Independent approval.** A second person in the tenant checks the rule against the FRRouting 10.7.1 profile and approves it through the CLI with a 30-second handoff. The owner cannot approve their own proposal.
7. **The router.** The operator's change process reads the approved handoff and announces it to a pinned FRRouting 10.7.1 router in an isolated Docker network ([`test/flowspec/receiver.py`](../test/flowspec/receiver.py)). The lab waits until the router's table shows the rule. When the handoff expires, the change process withdraws it and the lab waits until the table no longer shows it. probectl marks the handoff expired.

probectl sends nothing to the router: it measures, records and hands off, and an operator's process makes the change (see [Remediation](remediation.md)).

## Measured timeline

One run on 20 December 2026: macOS on Apple silicon, Docker Desktop, a fresh stack. The "Clock" column names where each time comes from: a product record such as `incidents.created_at`, or the lab's own clock for steps the product does not record.

| Step | Time (UTC) | Took | Since the incident opened | Clock |
| --- | --- | --- | --- | --- |
| Attack exported over IPFIX to the attacked tenant's agent, after its reference week | 12:13:49.879 |  |  | lab |
| Attacked tenant's flows queryable in all four windows (a cold stack: the bus and store start on first use) | 12:14:13.520 | 23.641s |  | lab |
| Sibling tenant's traffic exported: one burst, no attack | 12:14:13.551 | 31ms |  | lab |
| Sibling tenant's flows queryable in all four windows (the stack is now warm) | 12:14:15.475 | 1.924s |  | lab |
| Detector rule saved (the lab saves it after the replayed week) | 12:14:15.804 | 329ms |  | rule created_at |
| Incident opened by the detector | 12:14:16.611 | 807ms | 0s | incidents.created_at |
| A benign record in the same prefix is queryable (the lab adds it; the rule must leave it alone) | 12:14:18.549 | 1.939s | 1.939s | lab |
| FlowSpec rule measured against stored flows in 401ms: 300000 bytes matched, 4000 known-benign packets | 12:14:18.950 | 401ms | 2.339s | lab |
| Proposal filed with its measured collateral | 12:14:18.965 | 15ms | 2.354s | proposal created_at |
| Approved by an independent reviewer, with a 30-second handoff | 12:14:20.499 | 1.534s | 3.888s | proposal decided_at |
| Rule in the router's RIB, announced by the operator's change process | 12:14:22.801 | 2.302s | 6.19s | lab, FRRouting 10.7.1 RIB |
| Approval expired | 12:14:50.499 | 27.698s | 33.888s | handoff expires_at |
| Rule withdrawn from the router's RIB | 12:14:51.225 | 726ms | 34.614s | lab, FRRouting 10.7.1 RIB |

## Reading the numbers

- **Flows reach the store in about two seconds once the stack is warm.** The attacked tenant's records were the stack's first, and took 23.6 seconds while the [message bus](glossary.md#message-bus) and the flow store started. The sibling tenant's records, sent next, took 1.9 seconds. That matches the 1.8 to 2.2 seconds the [shipped collector timing](ddos-detection-benchmark.md#shipped-collector-timing) measures for single records.
- **Detection.** The lab saves its detector rule after the replayed week, so the 0.8 seconds from the rule to the incident is one evaluation. In a running deployment the rule already exists and the detector evaluates each window as it closes: the shipped collector timing measures 1.4 to 1.6 seconds from a window's close to its receipt.
- **Detection to a proposal a second person can approve: 2.4 seconds,** of which 1.9 seconds is the lab adding its benign record. Measuring the rule against the stored flows took 0.4 seconds and filing it 15 milliseconds. In a real response, this is where a person reads the receipt and picks the rule.
- **Approval: 1.5 seconds** for the scripted reviewer to fetch the review, check the router profile and approve through the CLI. In a real response this is the second person's review time.
- **Approval to the router's table: 2.3 seconds,** most of it the lab router's [BGP](glossary.md#bgp) session coming up. A real change process sets its own pace; probectl's part ends when the handoff is readable.
- **The rule leaves when the approval does.** It stayed in the table for the approved 30 seconds and was gone 0.7 seconds after the approval expired.
