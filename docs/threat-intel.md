# Threat-intel enrichment

> - **Kind:** Concept
> - **What it is:** The optional feature that compares what probectl already observed (peer [IP](glossary.md#ip) addresses, hostnames, server certificates) with public lists of known-bad indicators, and records each match as a scored signal on an [incident](glossary.md#incident).
> - **Why it exists:** A match tells an analyst where to look first, and it shows which public list said so. The feature never blocks traffic, and it makes outbound calls only when you switch it on.
> - **Use it when:** You decide whether to enable threat-intel feeds, choose which feeds to load, check a feed's usage terms before an [MSP](glossary.md#msp) (managed service provider) resells the result, or read a match in the console.
> - **Read before:** [Guardrails](guardrails.md#g7-10--open-data-and-threat-intelligence), for the rule this page implements.
> - **Read after:** [NDR-lite detection engine](ndr.md), for the behavioral detectors that also consult these feeds, and [Configuration](configuration.md#threat-intel-enrichment), for the keys.

## What this is

Think of probectl as a security guard who already watches everyone who walks
through the building. Threat-intel enrichment hands that guard a **wanted
list**. When something probectl already saw matches an entry, probectl raises a
flag.

Each entry is an **indicator of compromise** (IOC): one value that a public
feed names as malicious or suspicious. probectl reads these types
([`ioc.go:13-18`](../internal/opendata/ioc.go)):

- an IP address or a [CIDR](glossary.md#prefix) (Classless Inter-Domain Routing) range;
- a domain name or a URL;
- the SHA-1 fingerprint of a server certificate;
- a [JA3](glossary.md#ja3) fingerprint, a hash of how a client introduces itself
  in a [TLS](glossary.md#tls) handshake. The same malware family keeps the same
  JA3 even when its server addresses change.

The feature lives in `internal/opendata` (the feed adapters and the shared
indicator store) and in
[`internal/control/threatintel.go`](../internal/control/threatintel.go) (the
consumer that scores results and raises signals).

## The one rule that shapes everything: a signal, not an IPS

probectl never blocks traffic and never sits inline. A match is a lead. It is
a confidence-scored signal, not an enforcement action. This is guardrail
[G7-9](guardrails.md#g7-9--detection-is-a-signal-never-an-ips): detection is a
signal, not an [IPS](glossary.md#ips) (intrusion prevention system), and probectl
does no inline blocking.

The reason is practical. A blocker that acts on a noisy public feed will
eventually drop legitimate traffic, such as a content delivery network that
once hosted malware or a Tor exit relay that attacks nobody. probectl tells a
person why to look, and the person decides.

What you can tune today:

- **The feed set.** `PROBECTL_THREATINTEL_FEEDS` picks which feeds load
  ([`threatintel.go:35-52`](../internal/control/threatintel.go)).
- **The downstream reaction.** Every signal carries its source, confidence and
  license as attributes. The console filters detections by severity, source
  and text, and your [SIEM](glossary.md#siem) (security information and event management system) receives the same attributes
  ([`siem.go:158-182`](../internal/control/siem.go);
  [The triage surface](#the-triage-surface)).

- **What you hear about.** [Mute](#mute-what-you-already-know) a kind of
  detection, a target, or one kind on one target.

### Mute what you already know

Some detections are true and still not news: your own mail relay on a spam list, a
backup job that calls out on a clock. Press **Mute** beside a detection on the
Security page, choose what to mute and for how long, and give a reason. The same
works from the command line:

```sh
probectl threat mute --body '{"kind":"ndr.beaconing","target":"192.0.2.10","reason":"nightly backup"}'
probectl threat mutes
probectl threat unmute MUTE_ID
```

| Field | Meaning |
| --- | --- |
| `kind` | A detection kind, such as `ioc.spam`, `ndr.beaconing` or `tls.cert_self_signed`. Leave it out to mute every kind on the target. |
| `target` | The address or host name the detection names, or the feed entry it matched, such as `198.51.100.0/24`. Leave it out to mute the kind everywhere. |
| `reason` | Required, at most 300 characters. |
| `expires_at` | When the mute ends by itself. Leave it out to keep it until someone ends it. |

A mute covers all three sources of detections: this feature, the behavioral rules
in [`ndr.md`](ndr.md) and the certificate findings in
[TLS observability](tls-observability.md). A muted detection raises no incident,
is not listed and is not sent to your SIEM. Incidents that are already open stay
open. `probectl_detections_muted_total` counts what was muted, so you can tell
quiet from broken. If the mutes cannot be read, the detection is raised.

Mutes belong to one [tenant](glossary.md#tenant), at most 500 of them. Reading
them needs `threat.read`; muting and unmuting need `alert.write`, and both are
audited (`threat.mute`, `threat.unmute`). The behavioral rules also have a
suppression window of their own, which only holds back repeats.

## Status: off by default

Enabling threat-intel makes outbound fetches. That crosses probectl's default
of zero outbound calls, the no-phone-home rule (guardrail
[G7-2](guardrails.md#g7-2--no-phone-home-ever)), so the feature stays off until
someone turns it on: an administrator, with **Addresses known from attacks** under
Admin, Data & retention, or the operator, with `PROBECTL_THREATINTEL_ENABLED`.
[Configuration](configuration.md#public-data-sources) says who may do which and holds
the keys.

While it is off, the [control plane](glossary.md#control-plane) contacts no feed and knows no indicator. Turning
it off drops the indicators it had. With `PROBECTL_PUBLIC_DATA_CONSOLE=false` and the
flag unset, `BuildThreatIntel` returns `(nil, nil, false)`
([`threatintel.go:32-35`](../internal/control/threatintel.go)), and nothing of it is
built at all. The tests `TestBuildThreatIntelGating`
([`threatintel_test.go:113-138`](../internal/control/threatintel_test.go)) and
`TestALoopFetchesOnlyWhileItsSwitchIsOn`
([`publicdata_test.go`](../internal/publicdata/publicdata_test.go)) cover this.

While it is on, these are the outbound fetches. There are no others in
the feed code, because `lineFeed.Fetch` is its only network call
([`intelsource.go:47-61`](../internal/opendata/intelsource.go)).

| Feed (`name`) | URL fetched |
| --- | --- |
| `spamhaus_drop` | `https://www.spamhaus.org/drop/drop.txt` |
| `feodo_tracker` | `https://feodotracker.abuse.ch/downloads/ipblocklist.txt` |
| `sslbl` | `https://sslbl.abuse.ch/blacklist/sslblacklist.csv` |
| `sslbl_ja3` | `https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv` |
| `tor_exit` | `https://check.torproject.org/torbulkexitlist` |
| `firehol_level1` | `https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset` |

Source: [`feeds.go:16-21`](../internal/opendata/feeds.go).

A seventh list, `urlhaus`, comes [from a mirror only](#urlhaus-needs-a-mirror).

When the fetches happen:

- The refresher fetches every selected feed once when the [control plane](glossary.md#control-plane)
  starts, then again on every interval
  ([`intelrefresher.go:134-145`](../internal/opendata/intelrefresher.go)).
  `PROBECTL_THREATINTEL_REFRESH` sets the interval.
- Each control-plane process runs its own refresher. Nothing elects one
  process to fetch for the others
  ([`serve_runtime.go:1003`](../cmd/probectl-control/serve_runtime.go)).
- Each request is an [HTTP](glossary.md#http) (Hypertext Transfer Protocol) GET with a 15-second client timeout
  ([`intelsource.go:81`](../internal/opendata/intelsource.go)). The client
  honors `HTTPS_PROXY` and `NO_PROXY`
  ([`tls.go:191`](../internal/crypto/tls.go)).
- A feed that answers with anything but 200 counts as a failed fetch
  ([`intelsource.go:57-59`](../internal/opendata/intelsource.go)).

To load feeds with no public internet call, set `PROBECTL_THREATINTEL_MIRROR`.
Each feed then loads from `<base>/<feed name>` instead of its public URL
([`mirror.go:34-57`](../internal/opendata/mirror.go)).
[Configuration](configuration.md#threat-intel-enrichment) documents the key
and the forms of its base. A `file://` mirror reads the local disk and opens
no connection, and a path that climbs out of the mirror directory is refused
([`mirror.go:93-96`](../internal/opendata/mirror.go),
[`mirror.go:130-139`](../internal/opendata/mirror.go)). An `https://` mirror
is fetched with the same certificate-validating client as the public URLs. An
`http://` mirror is refused before startup, and the mirror client also refuses
plaintext requests ([`config.go`](../internal/config/config.go),
[`mirror.go`](../internal/opendata/mirror.go)).

## How it works

Threat-intel reuses the open-data framework in `internal/opendata` and its
provenance and acceptable-use model. Three parts do the work.

1. **Feed adapters.** Each adapter fetches one public feed and normalizes each
   line into an IOC with a type, value, source, category, confidence and
   license ([`ioc.go:34-41`](../internal/opendata/ioc.go)). The adapter reads
   at most 32 MiB of the body, limits lines to 1 MiB, and rejects an oversized
   or unreadable body in full. Blank, comment and unparseable IOC lines are
   skipped ([`intelsource.go`](../internal/opendata/intelsource.go)).
2. **The shared indicator store.** The `IOCStore` is not tied to any [tenant](glossary.md#tenant).
   Every refresh builds a new index off to the side and swaps it in under a
   lock, so a query never sees a half-loaded list
   ([`intelstore.go:58-113`](../internal/opendata/intelstore.go);
   `TestIOCStoreLoadIsAtomicReplace`).
3. **The scorers.** Consumers compare what probectl observed with the store
   and emit one signal per hit. Section "The two scoring paths" below says
   which observations each scorer reads.

Feeds are ingested once and shared across all tenants. The wanted list is the
same for everyone, so a copy per tenant would fetch identical bytes from the
public feeds. "Once" means once per control-plane process, not once per
tenant. The tenant boundary is enforced
where a match lands. Each signal carries the tenant of the result that
produced it ([`threatintel.go:159-160`](../internal/control/threatintel.go)),
and the control plane reads detections back inside a tenant-scoped
transaction ([`tlsposture.go:117-125`](../internal/control/tlsposture.go),
[`store/incidents.go:499-534`](../internal/store/incidents.go)).
The test `TestSharedFeedsIngestOnceAndBGPIngestsPerTenantRealStack` shows it:
one refresh fills one store, two tenants see the same feed status, and each
tenant sees only its own matches
([`ingest_scope_integration_test.go:34-60`](../internal/control/ingest_scope_integration_test.go)).

```mermaid
flowchart LR
  subgraph feeds["Public feeds (TLS), or a mirror"]
    SH["spamhaus_drop"]
    FE["feodo_tracker"]
    SB["sslbl + sslbl_ja3"]
    UH["urlhaus<br/>(from a mirror only)"]
    TOR["tor_exit"]
    FH["firehol_level1"]
  end
  feeds --> REF["IntelRefresher<br/>keeps last-good per feed"]
  MIR["PROBECTL_THREATINTEL_MIRROR<br/>(optional)"] -.-> REF
  REF -->|"atomic rebuild"| STORE[("IOCStore<br/>ip, cidr, domain, url, cert, ja3")]
  RES["probectl.network.results"] --> IPC["IOCConsumer<br/>peer IP or host"]
  TLS["TLS posture analyzer<br/>captured leaf certificate"] --> AN["threat.Analyzer"]
  STORE --> IPC
  STORE --> AN
  STORE --> NDR["NDR rules"]
  IPC -->|"ioc.* signal"| COR["incident correlator<br/>tenant scoped"]
  AN -->|"tls.malicious_cert / tls.malicious_ja3"| COR
  COR --> TL["incident timeline, SIEM, console"]
```

### The two scoring paths

Two scorers compare an observation with the store. A third reader, the network detection and response ([NDR](glossary.md#ndr))
engine, also consults it.

**Peer address or host.** `IOCConsumer` reads every network result from
`probectl.network.results`, which carries network-plane probe results
([`bus.go:19-21`](../internal/bus/bus.go)). It takes the result's server
address and scores it ([`threatintel.go:111-139`](../internal/control/threatintel.go)):

- It strips a URL down to its host, and strips a `:port`, so
  `198.51.100.9:443` scores as `198.51.100.9`
  ([`threatintel.go:192-207`](../internal/control/threatintel.go);
  `TestPeerHostExtractsURLHost`).
- An IP matches exactly, and it also matches every containing CIDR range
  ([`intelstore.go:115-133`](../internal/opendata/intelstore.go)). One bad
  `/24` therefore flags every address inside it.
- A name matches exactly, in lower case, against `domain` indicators. None of
  the built-in feeds emits a `domain` indicator, so this index stays empty
  today ([`feeds.go:31-174`](../internal/opendata/feeds.go)).

**Certificate or JA3.** `threat.Analyzer` scores the leaf certificate's SHA-1
fingerprint and the client JA3 that probectl already captured
([`analyze.go:130-137`](../internal/threat/analyze.go)). The fingerprint comes
from `crypto.CertSHA1`, so no hash primitive leaves `internal/crypto`
([`certfp.go:23-32`](../internal/crypto/certfp.go)). The scorer reuses the
handshake the HTTPS [canary](glossary.md#canary) recorded. It never opens a new connection to the
target ([`observation.go:17-20`](../internal/threat/observation.go)). The
control plane attaches the store to the analyzer only when threat-intel is on
([`serve_runtime.go:1123-1127`](../cmd/probectl-control/serve_runtime.go)).
[TLS observability](tls-observability.md) covers the posture data itself.

> **JA3 client matching is scoring-only today, not served on live traffic.**
> The matcher reads `tls.ja3` and `tls.ja3s` off an observation
> ([`observation.go:35-36`](../internal/threat/observation.go)) and the SSLBL
> JA3 feed loads, but no shipped producer emits a client JA3 from live
> traffic. The HTTPS canary and the [eBPF](glossary.md#ebpf) [L7](glossary.md#l4-and-l7) TLS path do not set those
> attributes, so JA3 scoring is inert on real traffic. Certificate SHA-1
> matching is the delivered TLS indicator, and JA3 client-fingerprint
> emission is planned. Nothing here claims that JA3 detects anything on live
> traffic until a producer lands.

**Behavioral rules.** The NDR engine looks up a destination in the same store
for two rules. The beaconing rule adds 20 to its confidence on a hit
([`ndr.go:494`](../internal/threat/ndr.go)). For the egress-intel rule a hit is
a trigger: it fires when the match's confidence reaches the rule's
`min_confidence` threshold, and the signal's confidence is the rule's base plus
a third of the match's. A destination in the rule's bad-ASN list is the other
trigger ([`ndr.go:662-677`](../internal/threat/ndr.go)). [NDR-lite](ndr.md)
owns the rules and the threshold's default.

<a id="urlhaus-needs-a-mirror"></a>

**The `urlhaus` feed needs a mirror.** Since 21 October 2026, abuse.ch gives the
URLhaus files only to holders of a free personal key, and that key is a part of
the address. probectl keeps secrets out of addresses, because addresses end up in
logs. To use the list, download it with your own key, keep the CSV file as
`urlhaus` in your mirror, and set `PROBECTL_THREATINTEL_MIRROR`. Without a mirror
probectl skips the list, and says so in its log when
`PROBECTL_THREATINTEL_FEEDS` names it.

The `urlhaus` feed lists whole URLs, and nothing probectl watches carries one.
An entry whose host is an IP address matches traffic to that address. An entry
that names a site matches nothing, because one bad file on a shared site would
accuse everyone who visits it
([`intelstore.go:130`](../internal/opendata/intelstore.go)).

Everything scored is data probectl already had. The feature opens no
connection to a monitored target, which keeps detection observe-only. It is
like checking the guard's camera footage against the list, and never knocking
on doors to take new photographs.

### Severity comes from feed confidence

Each indicator carries a confidence number from 0 to 100, set in the feed
adapter ([`feeds.go:48-173`](../internal/opendata/feeds.go)). On the address
and host path, `severityForConfidence` maps it to an incident severity
([`threatintel.go:175-185`](../internal/control/threatintel.go)):

| Confidence | Severity |
| --- | --- |
| 80 or more | `critical` |
| 60 to 79 | `warning` |
| below 60 | `info` |

A botnet command-and-control (C2, the attacker's coordination server) address
at confidence 90 becomes `critical`. A Tor exit address at confidence 50 becomes
an `info` note. A Tor exit is the last relay of the Tor anonymity network, and
many legitimate people use one. A certificate or JA3 match skips this table.
It is always a `critical` finding
([`analyze.go:144-156`](../internal/threat/analyze.go)).

Every address-path signal carries these attributes so an analyst can see why
it fired: `intel.source`, `intel.category`, `intel.type`, `intel.indicator`,
`intel.confidence`, and `intel.license` when the feed sets one
([`threatintel.go:142-151`](../internal/control/threatintel.go)). The signal
kind is `ioc.` plus the category, for example `ioc.botnet_c2`.

## A worked example

A tenant with ID `t` runs an [ICMP](glossary.md#icmp) (Internet Control Message Protocol) test whose target is `192.0.2.66`. An
operator has switched on threat-intel for the one feed `feodo_tracker`, and
points the mirror at a local directory that holds a file named `feodo_tracker`.
The file holds a comment line, then this address line:

```text
192.0.2.66
```

The test `TestAirGappedThreatIntelAndASNFromLocalMirror` builds exactly this
through the real `BuildThreatIntel` seam, runs one refresh, and scores the
result ([`airgap_mirror_test.go:24-63`](../internal/control/airgap_mirror_test.go)).
It expects one indicator loaded and one signal of kind `ioc.botnet_c2` from
source `feodo_tracker`. `TestIOCConsumerSignalsIPMatch` expects that signal to
be `critical` with confidence 90, and `TestIOCConsumerCIDRPortAndDomain`
expects `198.51.100.9:443` to match a Spamhaus range and a Tor exit address to
come back as `info`.

```sh
go test ./internal/control -v -count=1 -run \
  'TestAirGappedThreatIntelAndASNFromLocalMirror|TestIOCConsumerSignalsIPMatch|TestIOCConsumerCIDRPortAndDomain|TestBuildThreatIntelGating'
```

The run at this commit printed:

```text
=== RUN   TestAirGappedThreatIntelAndASNFromLocalMirror
--- PASS: TestAirGappedThreatIntelAndASNFromLocalMirror (0.00s)
=== RUN   TestIOCConsumerSignalsIPMatch
--- PASS: TestIOCConsumerSignalsIPMatch (0.00s)
=== RUN   TestIOCConsumerCIDRPortAndDomain
--- PASS: TestIOCConsumerCIDRPortAndDomain (0.00s)
=== RUN   TestBuildThreatIntelGating
--- PASS: TestBuildThreatIntelGating (0.00s)
PASS
ok  	github.com/ctlplne/probectl/internal/control	0.666s
```

On a running control plane, read the same facts through the [API](glossary.md#api) (application programming interface) or the CLI (command-line interface).
Both need the `threat.read` permission
([`v1.go:157-157`](../internal/control/v1.go)). The commands print JSON, and
this page has no recorded output for them.

```sh
probectl threat intel-status
probectl threat detections
```

## Feeds and acceptable-use matrix

Each feed carries machine-readable **provenance** (where the data came from)
and **acceptable-use policy** ([AUP](glossary.md#aup), what its publisher lets you do with it) in
its descriptor ([`feeds.go:31-163`](../internal/opendata/feeds.go)). The terms
apply to every use. Resale by an MSP is the higher-risk case, because an
internal-use grant may not cover showing the data, or detections derived from
it, to end customers. [Open-data sources](opendata-aup.md#why-provenance-matters)
explains how to read the `commercial use` rating.

| Feed | `name` | IOC type | Category | Confidence | License string in the descriptor | Commercial use |
| --- | --- | --- | --- | --- | --- | --- |
| Spamhaus DROP | `spamhaus_drop` | CIDR | `spam` | 90 | Spamhaus DROP Fair Use Policy | restricted |
| Feodo Tracker (abuse.ch) | `feodo_tracker` | IP | `botnet_c2` | 90 | Feodo Tracker CC0 1.0 | allowed |
| SSLBL certificates (abuse.ch) | `sslbl` | certificate SHA-1 | `malicious_cert`, or the reason column of the feed | 95 | SSLBL CC0 1.0 | allowed |
| SSLBL JA3 (abuse.ch) | `sslbl_ja3` | JA3 | `malicious_ja3`, or the reason column of the feed | 85 | SSLBL CC0 1.0 | allowed |
| URLhaus (abuse.ch) | `urlhaus` | URL, matched when its host is an IP address | `malware` | 85 | URLhaus community API fair-use terms | restricted |
| Tor exit list | `tor_exit` | IP | `tor_exit` | 50 | Tor Project bulk exit list; dataset terms not established | unknown |
| FireHOL level 1 | `firehol_level1` | IP or CIDR | `blocklist` | 75 | FireHOL blocklist-ipsets (aggregate; mixed terms) | restricted |

The test `TestExternalSourceCommercialPostureFailsClosed` pins the last
column ([`intel_test.go:252-277`](../internal/opendata/intel_test.go)). The
descriptors give these reasons for the three non-`allowed` ratings:

- **Spamhaus DROP:** the policy states no IP-license grant, and commercial
  materials may not reference Spamhaus data. Use a commercial agreement
  before MSP use ([`feeds.go:35`](../internal/opendata/feeds.go)).
- **URLhaus:** commercial or for-profit use may need the paid abuse.ch API.
  Get written coverage before MSP use ([`feeds.go:121`](../internal/opendata/feeds.go)).
- **Tor exit list:** the dataset terms are not established. Verify them
  before MSP use or redistribution ([`feeds.go:143`](../internal/opendata/feeds.go)).
- **FireHOL:** the list aggregates upstream feeds with mixed licenses.
  Verify them before resale ([`feeds.go:160`](../internal/opendata/feeds.go)).

**Addresses inside networks never match.** FireHOL level 1 is made for the edge of a
network, so it also names private, shared, lab and multicast ranges: nothing may come in
from the internet with such an address. Your own hosts have them. probectl leaves
every entry that covers such a range out when it loads a list
([`public_address.go`](../internal/opendata/public_address.go) `publicRange`).

The rating is a label, not a switch. probectl shows it and does not refuse to
load a `restricted` or `unknown` feed in an MSP deployment. Check the terms
before you enable such a feed, and keep written rights for the exact use.

`PROBECTL_THREATINTEL_FEEDS` selects a subset of the `name` column
([Configuration](configuration.md#threat-intel-enrichment) holds its format and
default). An unknown name is skipped. If no name is known, the control plane logs a warning and runs with
threat-intel off ([`threatintel.go:34-53`](../internal/control/threatintel.go)).

`GET /v1/threat/intel/status` serves the live matrix, and so does the
Security page. For each feed it lists the AUP fields, enabled state, health
status, last successful refresh, last error and retained indicator count
([`opendata_status.go:36-46`](../internal/control/opendata_status.go)). With
threat-intel off, the route still lists the built-in descriptors with status
`disabled`, so you can read the terms before you allow outbound fetches
([`opendata_status.go:84-100`](../internal/control/opendata_status.go);
`TestOpenDataStatusRoute`).

## Reliability and accuracy caveats

- **Graceful degradation.** The `IntelRefresher` keeps each feed's last good
  indicators. A feed that is down, rate-limited, truncated or over size leaves them in
  place, logs a warning and never empties the store. The feed's status
  becomes `degraded`, or `failed` when it never had a good load
  ([`intelrefresher.go:51-89`](../internal/opendata/intelrefresher.go);
  `TestIntelRefresherGracefulDegradation`). A slightly stale list still
  catches wanted people. An empty one catches nobody. The shipped-stack test
  removes a mirror file and checks that the feed turns `degraded` while its
  indicator stays
  ([`shipped_tls_posture_integration_test.go:300-310`](../internal/canary/shipped_tls_posture_integration_test.go)).
- **Tenant scope.** In the same test a second tenant cannot read the first
  tenant's certificate detection, and its lookup of the incident returns 404.
  The detection and the incident stay with the tenant that observed the match
  ([`shipped_tls_posture_integration_test.go:292-297`](../internal/canary/shipped_tls_posture_integration_test.go)).
- **The cache lives in memory.** The last-good copy is held in the control
  plane process. After a restart the store is empty until the first refresh
  succeeds ([`intelrefresher.go:29-32`](../internal/opendata/intelrefresher.go)).
- **Freshness.** Indicators are only as current as the last successful
  refresh. A signal reflects feed state at that time, not now. The refresh
  interval applies to every feed alike, and `cadence_seconds` in the status route
  shows it ([`opendata_status.go:122`](../internal/control/opendata_status.go)).
  Each control-plane replica fetches the feeds for itself.
- **False positives.** Public feeds carry stale entries and shared
  infrastructure. Treat a match as a lead, weigh `intel.confidence`, and drop
  a noisy source with `PROBECTL_THREATINTEL_FEEDS`. This is enrichment, not
  adjudication. It adds context to what you saw and gives no verdict on it.
- **Overlapping feeds.** When two feeds list the same exact IP, a match names
  the one with the higher confidence, or the first by name when they are equal
  ([`intelstore.go:67`](../internal/opendata/intelstore.go)).
- **Untrusted input.** The refresher fetches the public URLs and an `https://`
  mirror with TLS and certificate validation on, through
  `crypto.HardenedHTTPClient`
  ([`intelsource.go:81`](../internal/opendata/intelsource.go)). A `file://`
  mirror makes no connection; plain `http://` mirrors are refused.
  That client sets a TLS 1.2 floor and verifies certificates
  ([`tls.go:40-53`](../internal/crypto/tls.go)). The parser treats the body as
  untrusted. It skips lines that do not parse, and the store skips IP and
  CIDR values that do not parse ([`intelstore.go:58-108`](../internal/opendata/intelstore.go)).
  A compromised feed is itself a threat vector, and the parser assumes so.

## The triage surface

Matches reach analysts as tenant-scoped **detections**, newest first.
`GET /v1/threat/detections` serves them to callers with the `threat.read`
permission ([`v1.go:157`](../internal/control/v1.go)). The control plane reads
them back from the durable incident signal timeline, at most 1,000 per tenant
([`detections.go:98-99`](../internal/threat/detections.go),
[`store/incidents.go:499-534`](../internal/store/incidents.go)). One
recognizer, `DetectionFromSignal`, accepts any threat-plane signal that
carries `intel.*` provenance or an NDR rule, so [NDR-lite](ndr.md) detections
share the same list ([`detections.go:45-96`](../internal/threat/detections.go)).

Each detection carries the flagged entity, the matched indicator, the feed
with its confidence, category and license, and the correlated incident ID
([`detections.go:23-39`](../internal/threat/detections.go)).

Without a database, the route has no reader. It answers with an empty list and
`detections_running: false`, so an empty list there means "nobody was
watching", not "nothing was found"
([`tlsposture.go:84-117`](../internal/control/tlsposture.go)).

The console page `/security` shows the feed-status table and a detection list
with severity, source and text filters
([`SecurityPage.tsx:336-350`](../web/src/routes/SecurityPage.tsx),
[`SecurityPage.tsx:440-460`](../web/src/routes/SecurityPage.tsx)). A detail
view states that feeds can list benign infrastructure and that probectl never
blocks traffic ([`SecurityPage.tsx:273-276`](../web/src/routes/SecurityPage.tsx)).
Its "Open incident timeline" link opens `/incidents` with the incident ID in a
`ctx_incident` query field
([`pivotContext.ts:233-234`](../web/src/routes/pivotContext.ts)). The older
`?incident=<id>` form still works
([`IncidentsPage.tsx:92`](../web/src/routes/IncidentsPage.tsx)).

Matches also flow to your SIEM. The consumer enqueues each signal when a SIEM
forwarder is configured ([`threatintel.go:111-113`](../internal/control/threatintel.go)).
[SIEM export](siem.md) covers that path.

The durable trail is the incident record plus the SIEM export.
