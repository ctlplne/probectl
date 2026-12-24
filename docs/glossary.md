# Glossary

> - **Kind:** Reference
> - **What it is:** One plain definition for every term of art the probectl docs use, with a link to the page that explains it in depth.
> - **Why it exists:** The docs are written so a reader with no networking or probectl background can follow them. Every page links a term here the first time it uses it, so each term is defined once, in one place.
> - **Use it when:** A page uses a word you do not know, or you want to check what probectl means by a word it uses in a specific way.
> - **Read before:** Nothing. This is a lookup page.
> - **Read after:** [Architecture](architecture.md), which shows how the parts named here fit together.

## How to read an entry

Each entry starts with one sentence that defines the term. The sentences after
it say what probectl does with the thing, and link to the page that is its
home. Entries are grouped by subject. Within a group, read top to bottom: later
entries use earlier ones.

A docs test enforces the links. When an entry's heading is followed by a
`terms` comment, every docs page that uses one of the listed spellings must
link its first use to that entry. [The style guide](style-guide.md#terms)
explains the rule.

## Basics

### API
<!-- terms: API, APIs -->
An API (application programming interface) is the set of requests one program
accepts from another. probectl's control plane serves a REST (representational
state transfer) API over HTTP under `/v1` that the web user interface, the
`probectl` command and your scripts all use. A request
carries an API token that says which user, and so which tenant, is asking.
[The OpenAPI document](../internal/control/openapi.json) lists every route.

### OpenAPI
OpenAPI is a machine-readable format that describes an HTTP API's routes,
parameters and responses. probectl's control plane describes `/v1` in an
OpenAPI 3.1 document, [`openapi.json`](../internal/control/openapi.json), and
serves the same document at `/openapi.json`.
[Configuration](configuration.md#api-lifecycle) explains the lifecycle fields it
carries.

### TTL
<!-- terms: TTL, TTLs -->
A TTL (time to live) is how long a stored or cached item counts as valid
before it expires.

probectl uses TTLs for its CMDB lookup cache (`PROBECTL_CMDB_CACHE_TTL`, ten
minutes by default) and for ClickHouse flow retention
([`config.go`](../internal/config/config.go)).

### gRPC
<!-- terms: gRPC -->
gRPC is a remote-procedure-call framework: one program calls a named method
on another over the network, with the request and reply defined in a schema.
probectl sensors use it to talk to the control plane over mTLS. The methods
are in [`agent.proto`](../proto/probectl/agent/v1/agent.proto), and the Go
library is `google.golang.org/grpc` ([`go.mod`](../go.mod)).

### SSH
<!-- terms: SSH -->
SSH (Secure Shell) is the encrypted protocol used to log in to and run
commands on a remote machine. Ansible uses it to reach Linux hosts.

### VRF
<!-- terms: VRF, VRFs -->
A VRF (virtual routing and forwarding instance) is a separate routing table
inside one router, so the same address can mean different hosts in different
VRFs.

## The parts of probectl

### tenant
<!-- terms: tenant, tenants -->
A tenant is one customer or organization whose data probectl keeps separate
from every other customer's data in the same deployment.

Every record, query, metric and agent belongs to exactly one tenant. The
tenant is checked before anything else, including permissions. A
single-customer deployment is one tenant. [Tenant isolation](isolation.md)
explains how the separation is enforced.

### routing context
<!-- terms: routing context, routing contexts -->
A routing context is one site and one VRF inside a tenant: the place where an
address names exactly one thing.

probectl stores each routing context per tenant, keyed by a site and a VRF,
and the server, not an API request or a hop address, decides which context a
record belongs to ([`0136_entity_registry.sql`](../migrations/0136_entity_registry.sql)).
Two contexts can hold the same address without conflict.

### control plane
<!-- terms: control plane -->
The control plane is the central probectl server: it serves the web user interface (UI) and the
API, accepts data from sensors, stores it, and runs analysis on it.

It ships as one program, `probectl-control`. [Architecture](architecture.md)
describes what runs inside it.

### sensor
<!-- terms: sensor, sensors -->
A sensor is a small probectl program that runs near the network you want to
measure and sends what it measures to the control plane.

The code and package names call sensors *agents*: `probectl-agent` (synthetic
tests), `probectl-flow-agent`, `probectl-device-agent`, `probectl-ebpf-agent`
and `probectl-endpoint`. Each is a separate program with its own system
account ([`install_sensors.go`](../internal/cli/install_sensors.go)).
[Deploying agents](deploying-agents.md) covers how they connect.

### canary
<!-- terms: canary -->
A canary is one test type compiled into a sensor: it runs one kind of probe,
such as an ICMP echo, a DNS query or an HTTP request, and returns a result.

Each canary implements the `Canary` interface, whose `Run` method returns one
result ([`canary.go`](../internal/canary/canary.go)). The synthetic sensor
registers its canaries by type name at start
([`main.go`](../cmd/probectl-agent/main.go)).
[Active testing](features/active-testing.md) lists the test types.

A staged fleet rollout uses the same word for something else: `canary` is the
name of its small first cohort of agents ([`fleet.go`](../internal/lifecycle/fleet.go)).
[Staged fleet rollout](ops/fleet-rollout.md) covers the cohorts.

### telemetry plane
<!-- terms: telemetry plane, telemetry planes -->
A telemetry plane is one kind of measurement probectl collects, with its own
sensors and its own data.

The five planes are active or synthetic testing, BGP routing, flow, device
telemetry, and eBPF host telemetry. [Telemetry planes](features/telemetry-planes.md)
describes each one.

### message bus
<!-- terms: message bus -->
A message bus is a service that carries messages from programs that produce
them to programs that consume them, and holds them until they are read.

probectl's bus carries sensor results to the control plane. It runs in one of
three modes: in memory inside the control plane, on NATS, or on Kafka.
[Configuration](configuration.md) explains each mode and the setting that
picks it.

### Kafka
<!-- terms: Kafka -->
Kafka is an open-source message bus built to carry large volumes of records
across a cluster of servers called brokers. probectl uses it in `kafka` bus
mode.

### NATS
<!-- terms: NATS -->
NATS is an open-source messaging server; its JetStream feature stores messages
on disk. probectl uses it in `nats` bus mode.

### Postgres
<!-- terms: Postgres, PostgreSQL -->
Postgres (PostgreSQL) is an open-source relational database. probectl keeps
its state in it: tenants, users, tests, agents, settings and audit records.

### ClickHouse
<!-- terms: ClickHouse -->
ClickHouse is an open-source database built for fast queries over very large
tables of events. probectl stores event data such as flow records in it, with
the tenant in each table's partition key. [Architecture](architecture.md)
lists what goes where.

### MSP
<!-- terms: MSP, MSPs -->
An MSP (managed service provider) is a company that runs IT or network
services for other companies.

An MSP runs one probectl deployment and hosts each of its customers as a
separate tenant. The MSP licence tier adds the provider plane, which holds the
provider console and per-customer branding, and usage metering
([`license.go`](../internal/license/license.go)). [Editions](editions.md) and
[Provider plane](provider-plane.md) explain the MSP model.

### provider plane
<!-- terms: provider plane -->
The provider plane is the part of probectl that an MSP's own staff use to run
many tenants: creating and suspending tenants, watching fleet health across
them, and branding. Its operators are a separate kind of account from tenant
users, and its database role holds no grant on tenant telemetry
([`ee/provider/provider.go:10-24`](../ee/provider/provider.go)). It is part of
the MSP tier ([`license.go`](../internal/license/license.go)).
[Provider plane](provider-plane.md) describes it.

### break-glass
<!-- terms: break-glass -->
A break-glass grant is the one way a provider operator can read one tenant's
data. It is explicit, it expires (`expires_at`), the tenant consents to it,
and every access through it is written to the provider audit stream before
data is returned ([`ee/provider/provider.go:22-24`](../ee/provider/provider.go),
[`0004_provider.sql:27`](../migrations/0004_provider.sql)).

## Installing and deploying

### Kubernetes
<!-- terms: Kubernetes -->
Kubernetes is an open-source system that runs containers across a cluster of
machines and restarts them when they fail. The probectl control plane installs
on Kubernetes with Helm. [Install](install.md) covers it.

### Helm
<!-- terms: Helm -->
Helm is a package manager for Kubernetes; a Helm *chart* is a package of
Kubernetes resources with settings called *values*.

probectl ships two charts: `probectl` for the control plane and
`probectl-agent` for the eBPF sensor ([`deploy/helm`](../deploy/helm/README.md)).

### DaemonSet
<!-- terms: DaemonSet -->
A DaemonSet is a Kubernetes resource that runs one copy of a container on
every node of a cluster. The `probectl-agent` chart deploys the eBPF sensor as
one ([`daemonset.yaml`](../deploy/helm/probectl-agent/templates/daemonset.yaml)).

### Ansible
<!-- terms: Ansible -->
Ansible is an open-source tool that configures remote machines over SSH by
running a list of tasks, called a playbook, against them. `probectl install`
uses it to put sensors on Linux hosts ([Install probectl: start here](ops/install-front-door.md)).

### Terraform
<!-- terms: Terraform, OpenTofu -->
Terraform is a tool that creates cloud resources from text files that describe
them; OpenTofu is an open-source fork that reads the same files.

probectl ships Terraform modules that deploy a synthetic sensor in AWS, Azure
or GCP. The installer accepts either `terraform` or `tofu`
([`install_preflight.go`](../internal/cli/install_preflight.go)).

### RMM
<!-- terms: RMM -->
An RMM (remote monitoring and management) tool is the software an MSP uses to
run scripts and jobs on its customers' machines.

probectl can deploy its synthetic sensor through an RMM job. The control-plane
RMM inventory sync attaches only when the licence includes the provider plane,
which is MSP tier ([`ee_attach.go`](../cmd/probectl-control/ee_attach.go)).
[RMM deployment](ops/rmm-deployment.md) covers it.

### systemd
<!-- terms: systemd -->
systemd is the program that starts, stops and supervises services on most
Linux systems; each service is described by a *unit* file.

Every probectl sensor package installs a systemd unit that runs the sensor
under its own account ([`deploy/packaging/systemd`](../deploy/packaging/systemd)).

### Linux capability
<!-- terms: Linux capability, Linux capabilities -->
A Linux capability is one slice of the administrator's (root's) power, such as
`CAP_NET_RAW` to send raw packets, that the system can give a program without
giving it full root.

Each sensor's unit grants only the capabilities it needs. Sensors that need
none have an empty capability bounding set, the list of capabilities a process
can ever gain ([`probectl-agent.service`](../deploy/packaging/systemd/probectl-agent.service)).

### Sigstore
<!-- terms: Sigstore, cosign -->
Sigstore is an open-source project for signing software with short-lived
certificates tied to an identity, with a public transparency log that can
record each signature; `cosign` is its command-line tool.

probectl's release workflow signs its archives, packages and images with
Sigstore. You check a download with `cosign verify-blob`.
[Verify release artifacts](ops/verify-artifacts.md) shows how.

### SBOM
<!-- terms: SBOM, SBOMs -->
An SBOM (software bill of materials) is a list of every component and version
inside a piece of software, so you can check it against known
vulnerabilities and licenses.

probectl's release workflow generates an SBOM for each image it publishes
([`release.yml`](../.github/workflows/release.yml)).
[Releasing](releasing.md) covers it.

### SPDX
<!-- terms: SPDX -->
SPDX (Software Package Data Exchange) is a standard for naming licenses and
describing software packages, such as the one-line license tag at the top of
a source file that names its license, for example `BUSL-1.1`.

Every probectl source file carries an SPDX license tag for its directory's
license ([`apply_license_headers.sh`](../scripts/apply_license_headers.sh)).
[Editions and licensing](editions.md) covers which license applies where.

### SHA-256
<!-- terms: SHA-256 -->
SHA-256 is a hash function: it turns any file into a 64-character fingerprint,
called a digest, that changes completely if one byte of the file changes.

probectl pins files and container images by their SHA-256 digest, so a
changed file is detected. The deployment bundle's signed ledger lists the
digest of every file ([`install_bundle.go`](../internal/cli/install_bundle.go)).

### CA
<!-- terms: CA -->
A CA (certificate authority) is a key that signs certificates, so anyone who
trusts the CA can trust the certificates it signed.

The control plane runs its own CA for sensors: a root and an intermediate. The
intermediate key is sealed and kept in Postgres. The root key is handed to the
operator for offline custody and is never stored
([`enroll.go`](../internal/enroll/enroll.go)). [Agent enrollment](agent/enrollment.md)
covers the lifetimes.

### CSR
<!-- terms: CSR, CSRs -->
A CSR (certificate signing request) is a message that carries a new public
key and asks a CA to sign a certificate for it, while the matching private key
stays with the sender.

A probectl sensor makes its own key pair and sends only a CSR to the control
plane. The private key stays on the sensor's host, and only the public key
travels
([`identity.go`](../internal/agent/identity.go)). The control plane, not the
CSR, decides the identity written into the certificate
([`agentca.go`](../internal/crypto/agentca.go)). [Agent enrollment](agent/enrollment.md)
covers the exchange.

### enrollment token
<!-- terms: enrollment token, enrollment tokens -->
An enrollment token is a one-time secret that lets a new sensor prove it
belongs to a tenant and receive its first certificate.

A token works once, is stored only as a hash, and expires
([`enroll.go`](../internal/enroll/enroll.go)). [Agent enrollment](agent/enrollment.md)
covers the exchange and the lifetimes.

### air gap
<!-- terms: air gap -->
An air gap is a network with no connection to the internet.

probectl ships an offline bundle that holds every file and container image an
install needs, so nothing has to be downloaded inside the isolated network.
[The offline install guide](ops/air-gap.md) covers it. <!-- claim-exempt: the file name of the linked page; no capability claim -->

## Networks

### IP
<!-- terms: IP -->
IP (Internet Protocol) is the protocol that moves packets between machines on
a network; every machine has an IP address, such as `192.0.2.10`, and every
packet carries the address it came from and the one it goes to.

### HTTP
<!-- terms: HTTP -->
HTTP (Hypertext Transfer Protocol) is the request-and-response protocol of the
web: a client asks for a path, such as `/health`, and the server answers with
a status code, such as 200 for success, and a body.

### TCP and UDP
<!-- terms: TCP, UDP -->
TCP and UDP are the two common ways programs send data over an IP network: TCP
sets up a connection and resends lost data, and UDP sends single messages with
no connection and no resend.

### ICMP
<!-- terms: ICMP -->
ICMP (Internet Control Message Protocol) carries network status messages, such
as "echo reply" (what `ping` uses) and "time exceeded" (what `traceroute`
uses).

probectl has an ICMP test, and its path discovery reads time-exceeded replies
hop by hop ([`internal/path/model.go`](../internal/path/model.go)).
[Path discovery](path-discovery.md) covers it.

### DNS
<!-- terms: DNS -->
DNS (Domain Name System) is the internet's directory: it turns a name such as
`example.com` into an IP address. probectl's DNS test queries a resolver, or
traces the delegation from the root servers, from wherever a sensor runs
([`dns.go`](../internal/canary/dns.go)). [Active testing](features/active-testing.md) lists the test types.

### DNSSEC
<!-- terms: DNSSEC -->
DNSSEC (DNS Security Extensions) adds signatures to DNS answers so a resolver
can prove an answer was not forged.

A probectl DNS test with `dnssec` set reports the answer as `secure`,
`insecure`, `bogus` or `indeterminate`, and reports `secure` only when the
signature chain reaches a trusted anchor ([`dnssec.go`](../internal/canary/dnssec.go)).

### jitter
<!-- terms: jitter -->
Jitter is the variation in delay between packets that should arrive evenly
spaced. Latency is how long one packet takes; packet loss is the share of
packets that never arrive. Voice and video suffer when any of the three is
high. [Voice](voice.md) shows how probectl measures them.

### DSCP
<!-- terms: DSCP -->
DSCP (Differentiated Services Code Point) is a number from 0 to 63 in each IP
packet's header that asks the network for a class of service, such as
priority for voice.

probectl's ICMP, TCP, UDP and voice tests can set the DSCP value on the
packets they send ([`icmp.go`](../internal/canary/icmp.go)). The tests contain
no code that reads the value back, so a test does not show whether the network
kept the marking.

### ECMP
<!-- terms: ECMP -->
ECMP (equal-cost multipath) is when a router spreads traffic across several
paths that are equally good, so two flows to the same place can take different
routes.

probectl's path discovery varies the flow identity of its probes to find each
branch ([`internal/path/doc.go`](../internal/path/doc.go)).

### MPLS
<!-- terms: MPLS -->
MPLS (Multiprotocol Label Switching) is a way for a provider network to
forward packets by a short label instead of the destination address, so a
whole stretch of routers can look like one hop from outside.

probectl's path discovery reads the MPLS label stacks that routers attach to
their time-exceeded replies and shows them on each hop
([`internal/path/doc.go`](../internal/path/doc.go)).

### L4 and L7
<!-- terms: L4, L7 -->
L4 and L7 are layers of the network model: L4 (layer 4, transport) is TCP and
UDP connections between addresses and ports, and L7 (layer 7, application) is
what the programs say, such as HTTP requests.

The eBPF sensor records L4 connections, and with L7 capture turned on it reads
decrypted application traffic. [eBPF L7 capture](ebpf-l7-capture.md) covers
the L7 part.

## Internet routing

### BGP
<!-- terms: BGP -->
BGP (Border Gateway Protocol) is the protocol the networks of the internet use
to tell each other which addresses they can deliver traffic to.

There is no central map: each network passes routes to its neighbours. probectl
watches BGP for changes that affect your addresses. [BGP](bgp.md) covers it.

### BMP
<!-- terms: BMP -->
BMP (BGP Monitoring Protocol) lets a router stream a copy of its BGP sessions
to a monitoring station. probectl's `probectl-bmp-listener` receives BMP.
[BGP deployment](bgp-deploy.md) covers it.

### ASN
<!-- terms: ASN, ASNs -->
An ASN (autonomous system number) is the number that identifies one
independently run network on the internet, written for example `AS64500`.

### prefix
<!-- terms: CIDR -->
A prefix is a block of IP addresses written as a start address and a length,
for example `203.0.113.0/24`, which is 256 addresses. This way of writing an
address block is called CIDR (Classless Inter-Domain Routing) notation. BGP
announces routes per prefix.

### origin AS
<!-- terms: origin AS -->
The origin AS is the network that a BGP route names as the source of a prefix.
A new origin AS for your prefix can mean a mistake or a hijack.

### route leak
<!-- terms: route leak, route leaks -->
A route leak is when a network passes on routes it should have kept to itself,
pulling traffic onto a path it should not take.

probectl's analyzer flags a possible leak when a network on your configured
no-transit list appears in the middle of a route's path
([`monitor.py`](../analyzer/probectl_analyzer/monitor.py)). It is a signal to
check, not a verdict.

### RPKI
<!-- terms: RPKI -->
RPKI (Resource Public Key Infrastructure) is a signed registry of which
network may originate which prefix.

probectl checks each announcement against it and labels it `valid`, `invalid`,
`not_found` or `unknown`; `unknown` means validation was not available
([`events.py`](../analyzer/probectl_analyzer/events.py)).

### ROA
<!-- terms: ROA, ROAs -->
A ROA (Route Origin Authorization) is one signed RPKI record that says
"network N may originate prefix P". An announcement that contradicts a ROA is
RPKI-invalid.

### MRT
<!-- terms: MRT -->
MRT is the standard file format for recorded BGP data, defined in RFC 6396 (an
RFC, or Request for Comments, is an internet standard document). probectl
parses MRT archives to replay past routing state
([`mrt.py`](../analyzer/probectl_analyzer/mrt.py)).

### RIS and RouteViews
<!-- terms: RIS, RouteViews -->
RIS (RIPE NCC's Routing Information Service) and RouteViews are public
projects that record what BGP routers around the world announce.

probectl reads both as public data: RIS Live as a stream and RouteViews
archives as files. [Open data sources](opendata-sources.md) lists every
external source.

### IXP
<!-- terms: IXP, IXPs -->
An IXP (internet exchange point) is a shared facility where many networks
connect to swap traffic directly.

probectl reads IXP prefixes and memberships from PeeringDB data to label paths
that cross an exchange ([`peeringdb_prefixes.go`](../internal/opendata/peeringdb_prefixes.go)).
[Open-data sources](opendata-sources.md) covers it.

### RIR
<!-- terms: RIR, RIRs -->
An RIR (regional internet registry) is one of the five organizations that
hand out IP address blocks and AS numbers for a region of the world.

probectl records which RIR registered a prefix when its open-data lookups
return one ([`cymru.go`](../internal/opendata/cymru.go)).

### AUP
<!-- terms: AUP, AUPs -->
An AUP (acceptable use policy) is the set of terms a data provider attaches to
its data, such as whether it may be used commercially.

probectl tracks each open-data source's AUP and can turn off a source whose
terms forbid your use ([`enricher.go`](../internal/opendata/enricher.go)).
[Open-data sources](opendata-sources.md) covers it.

## Telemetry

### NetFlow
<!-- terms: NetFlow, IPFIX, sFlow -->
NetFlow, IPFIX and sFlow are formats routers and switches use to export flow
records: one summary per conversation (who talked to whom, how much, on which
ports) instead of the packets themselves.

NetFlow is Cisco's format, IPFIX (IP Flow Information Export) is the IETF
(Internet Engineering Task Force) standard based on it, and sFlow
sends samples of packets. probectl decodes NetFlow v5 and v9, IPFIX and sFlow
v5 ([`decode.go`](../internal/flow/decode.go)). [Flow](flow.md) covers it.

### SNMP
<!-- terms: SNMP -->
SNMP (Simple Network Management Protocol) is the long-standing way to read
counters and health from network devices by polling them.

probectl's device sensor polls SNMP v2c and v3 and can receive SNMP traps
([`snmp.go`](../internal/device/snmp.go)). [Device telemetry](device-telemetry.md)
covers it.

### LLDP and CDP
<!-- terms: LLDP, CDP -->
LLDP (Link Layer Discovery Protocol) and CDP (Cisco Discovery Protocol) let a
network device tell its directly connected neighbors who it is and which port
links them.

probectl can read a device's LLDP and CDP neighbor tables over SNMP, read-only,
when neighbor collection is enabled for that device
([`config.go`](../internal/device/config.go)).
[Device telemetry](device-telemetry.md) covers it.

### gNMI
<!-- terms: gNMI -->
gNMI (gRPC Network Management Interface; gRPC is a remote-procedure-call
protocol) is a newer way to read device data:
the device streams updates instead of being polled. probectl's device sensor
can subscribe over gNMI ([`gnmi.go`](../internal/device/gnmi.go)).

### eBPF
<!-- terms: eBPF -->
eBPF (extended Berkeley Packet Filter) lets small, checked programs run inside
the Linux kernel to observe what the system does.

probectl's eBPF sensor uses it observe-only: it attaches to connection-state
events and TLS library calls, and loads no program that can drop or change
packets ([`ebpf-agent.md`](ebpf-agent.md), [`l4flow.bpf.c`](../internal/ebpf/bpf/l4flow.bpf.c)).

### BTF
<!-- terms: BTF -->
BTF (BPF Type Format) is type information the Linux kernel publishes about its
own data structures. probectl's eBPF programs need it to run unchanged on
different kernel versions, so preflight checks for it before it installs the
eBPF sensor ([`prerequisites.yml`](../deploy/ansible/playbooks/tasks/prerequisites.yml)).

### CO-RE
<!-- terms: CO-RE -->
CO-RE (compile once, run everywhere) is the eBPF technique that lets one
compiled program run on many kernel versions by adjusting it to each kernel's
BTF at load time.

probectl's eBPF sensor needs kernel BTF for CO-RE and reports itself
unavailable without it ([`capability_linux.go`](../internal/ebpf/capability_linux.go)).

### OpenTelemetry
<!-- terms: OpenTelemetry, OTel -->
OpenTelemetry (OTel) is an open standard for telemetry data (metrics, traces
and logs) and for the names of the attributes attached to it. probectl names
its signals by OpenTelemetry conventions. [OTel mapping](otel-mapping.md) lists
them.

### OTLP
<!-- terms: OTLP -->
OTLP (OpenTelemetry Protocol) is the wire protocol that carries OpenTelemetry
data.

probectl receives OTLP metrics, traces and logs, and exports them over gRPC
and HTTP ([`receiver.go`](../internal/otel/otlp/receiver.go),
[`exporter.go`](../internal/otel/otlp/exporter.go)). [OTLP](otlp.md) covers it.

### OBI
<!-- terms: OBI -->
OBI (OpenTelemetry eBPF Instrumentation) is an OpenTelemetry project that uses
eBPF to produce telemetry from running programs without changing them. probectl
accepts its OTLP output like any other OTLP source ([OTLP](otlp.md)).

### RUM
<!-- terms: RUM -->
RUM (real user monitoring) measures what real users experience in their
browsers, such as page load time and errors. probectl ships a small browser
script for it ([`probectl-rum.js`](../web/public/probectl-rum.js)). [RUM](rum.md)
covers it.

### DEM
<!-- terms: DEM -->
DEM (digital experience monitoring) measures the whole path from a person's own
device, through Wi-Fi and their internet provider, to the application.
probectl's endpoint sensor does this. [Endpoint DEM](endpoint-dem.md) covers it.

### SIP
<!-- terms: SIP -->
SIP (Session Initiation Protocol) sets up phone calls. Phones and phone servers use it to
register, ring and hang up; the sound itself travels as [RTP](#rtp). probectl's `sip` test
asks a phone server whether it is alive ([Voice](voice.md#check-that-a-phone-server-answers)).

### RTP
<!-- terms: RTP -->
RTP (Real-time Transport Protocol) carries voice and video media. probectl's
voice test sends a simulated RTP call and measures it
([`voice.go`](../internal/canary/voice.go)).

### MOS
<!-- terms: MOS -->
MOS (mean opinion score) is a number that estimates how good a call sounds,
from 1 (bad) to 5 (excellent) on the scale people use to rate calls.

probectl computes it from delay and loss with the E-model in ITU-T G.107, a
standard from the International Telecommunication Union. The
model's mapping gives values from 1.0 to 4.5
([`voice.go`](../internal/canary/voice.go)). [Voice](voice.md) covers it.

### TSDB
<!-- terms: TSDB -->
A TSDB (time-series database) stores numbers that change over time, each
sample tagged with a name, labels and a timestamp.

probectl keeps its metrics in an in-memory TSDB by default, or writes them to
a Prometheus-compatible server when `PROBECTL_TSDB_MODE` is `prometheus`
([`config.go`](../internal/config/config.go)).
[Configuration](configuration.md) documents the key.

### Prometheus
<!-- terms: Prometheus -->
Prometheus is an open-source monitoring system that collects metrics by
fetching ("scraping") them over [HTTP](#http) and stores them in a TSDB.

probectl answers the Prometheus query API, so Prometheus tools can read its
metrics, and it can use a Prometheus server as its metric store
([`v1.go`](../internal/control/v1.go)).
[Ecosystem integrations](ecosystem-integrations.md) covers it.

### Grafana
<!-- terms: Grafana -->
Grafana is a dashboard tool that draws charts from data sources such as
Prometheus.

probectl serves Grafana a Prometheus-style data source under
`/v1/grafana/api/v1/` ([`v1.go`](../internal/control/v1.go)).
[Ecosystem integrations](ecosystem-integrations.md) covers it.

### remote-write
<!-- terms: remote-write -->
Remote-write is Prometheus's push protocol: a sender posts batches of samples,
compressed and encoded, to a receiver over HTTP.

probectl accepts remote-write at `POST /v1/prometheus/write`
([`v1.go`](../internal/control/v1.go)).
[Ecosystem integrations](ecosystem-integrations.md) covers the limits.

### federation
<!-- terms: federation -->
Federation is one Prometheus-style server exposing selected series so that
another Prometheus can scrape them.

probectl serves federation at `GET /v1/prometheus/federate`, scoped to the
caller's tenant ([`v1.go`](../internal/control/v1.go)).
[Ecosystem integrations](ecosystem-integrations.md) covers it.

## Reliability, cost and AI

### alert
<!-- terms: alert, alerts -->
An alert is one firing series of an alert rule: the rule plus one set of
labels, named by an opaque fingerprint. The control plane re-evaluates each
rule on every pass, an operator can acknowledge or silence a firing alert, and
each change to firing or resolved goes to the correlator as a signal
([`internal/alert/active.go:62-68`](../internal/alert/active.go)).
[Alerting](alerting.md) owns rules, states and limits.

### incident
<!-- terms: incident, incidents -->
An incident is one tenant's group of related signals from any plane. A new
signal joins an open incident when it falls inside the time window and matches
its target or prefix ([`internal/incident/correlate.go:18-33`](../internal/incident/correlate.go)).
An incident is `open` or `resolved` ([`incident.go:75-78`](../internal/incident/incident.go)),
and ends by itself once everything in it is over.
[Incident evidence](incident-evidence.md) describes the incident view.

### HA
<!-- terms: HA -->
HA (high availability) means a service keeps working when one of its parts
fails.

probectl runs several identical control-plane replicas over shared backends,
and a lease decides which replica runs each background loop
([`cluster.go`](../internal/cluster/cluster.go)).
[High availability](ha.md) covers it.

### RPO and RTO
<!-- terms: RPO, RTO -->
RPO (recovery point objective) is how much recent data a recovery may lose,
measured in time. RTO (recovery time objective) is how long a recovery may
take before the system works again.

[Disaster recovery](ops/dr.md#recovery-objectives) states probectl's targets
for each data store.

### DLQ
<!-- terms: DLQ, DLQs -->
A DLQ (dead-letter queue) is a holding place for messages a consumer could not
process, so they are kept for inspection and replay instead of lost.

probectl's dead-letter topics are named `probectl.deadletter.<plane>`
([`bus.go`](../internal/bus/bus.go)).
[Dead-letter replay](ops/dead-letter-replay.md) covers it.

### SLO
<!-- terms: SLO, SLOs, SLI, SLIs -->
An SLI (service level indicator) is a measured signal of health, such as the
share of requests faster than 200 ms; an SLO (service level objective) is the
target you hold it to, such as 99.9% over 30 days. [SLO](slo.md) covers them.

### burn rate
<!-- terms: burn rate -->
Burn rate is how fast a service is using up the failures its SLO allows: burn
rate 1 uses exactly the allowance over the SLO's window.

probectl computes it as the error rate in a window divided by one minus the
target. It alerts only when a long window and a short window are both over
their threshold: the fast-burning pairs page someone, and the slowest pair
opens a ticket ([`engine.go`](../internal/slo/engine.go)).

### FinOps
<!-- terms: FinOps -->
FinOps (financial operations) is the practice of tracking and controlling what
cloud and network usage costs. [FinOps](finops.md) covers probectl's egress
cost features.

### RCA
<!-- terms: RCA -->
RCA (root-cause analysis) is working out why something broke.

probectl's AI assistant proposes a root cause with citations to the evidence
it used, and says so when the evidence is not enough
([`rca.go`](../internal/ai/rca.go)). [AI root cause](ai-rca.md) covers it.

### LLM
<!-- terms: LLM, LLMs -->
An LLM (large language model) is an AI model that reads and writes text.
probectl can use one to answer questions about your data.
[AI egress](ai-egress.md) covers which models it can call and what leaves the
deployment.

### MCP
<!-- terms: MCP -->
MCP (Model Context Protocol) is an open standard that lets an AI assistant call
tools on a server in a structured way.

probectl runs an MCP server. Each call is bound to one tenant first, then
checked against the caller's roles and policies
([`internal/ai/mcp/doc.go`](../internal/ai/mcp/doc.go)). [MCP](mcp.md) covers it.

## Security and identity

### TLS
<!-- terms: TLS, HTTPS -->
TLS (Transport Layer Security) encrypts a network connection and proves the
server's identity with a certificate; HTTPS is HTTP sent over TLS.
[Hardening](hardening.md) covers probectl's TLS settings.

### PEM
PEM (Privacy-Enhanced Mail) is a text format that stores a certificate or key
as base64 between `-----BEGIN …-----` and `-----END …-----` lines. probectl reads
certificates, private keys and certificate authority bundles as PEM files, for
example the CLI's `--ca-file` bundle ([`cli.go`](../internal/cli/cli.go)).

### SASL
SASL (Simple Authentication and Security Layer) is a framework a client uses to
prove its identity to a server, such as a [Kafka](#kafka) broker. probectl's bus
clients accept the SASL mechanisms `plain`, `scram-sha-256` and `scram-sha-512`;
SCRAM is the Salted Challenge Response Authentication Mechanism
([`security.go`](../internal/bus/security.go)). [Configuration](configuration.md)
lists the bus keys that set them.

### mTLS
<!-- terms: mTLS -->
mTLS (mutual TLS) is TLS in which the client also proves its identity with a
certificate. Sensors and the control plane use it, so each side knows who the
other is. [Agent enrollment](agent/enrollment.md) covers how a sensor gets its
certificate.

### SPIFFE
<!-- terms: SPIFFE, SVID, SVIDs -->
SPIFFE (Secure Production Identity Framework For Everyone) is a standard way
to name a workload, as a URI, and prove that name with a certificate called an
SVID (SPIFFE Verifiable Identity Document).

A probectl sensor's identity has the form
`spiffe://probectl/tenant/<tenantID>/<plane>/<agentID>`, so its tenant comes
from its certificate, never from what it sends
([`spiffe.go`](../internal/crypto/spiffe.go)).

### CT
<!-- terms: CT -->
CT (Certificate Transparency) is a set of public logs that record every TLS
certificate a public CA issues.

probectl can look up a certificate it sees in CT through crt.sh, a public
search service for CT logs ([`ct.go`](../internal/threat/ct.go)).
[TLS observability](tls-observability.md) covers when the lookup runs.

### JA3
<!-- terms: JA3 -->
JA3 is a fingerprint of the hello message a TLS client sends at the start of a
handshake. JA3S is the same idea for the server's reply.

A TLS observation can carry both values
([`model.go`](../internal/threat/model.go)). When threat intelligence is turned
on, probectl matches the client JA3 against the feeds and records a
`malicious_ja3` finding on a match
([`analyze.go`](../internal/threat/analyze.go)).
[TLS observability](tls-observability.md) says which sources fill these fields.

### trustctl
<!-- terms: trustctl -->
trustctl is probectl's sibling product for certificate and machine-identity
lifecycle work, such as renewing certificates.

probectl does not call trustctl. It builds a hand-off link and payload for a
certificate finding ([`analyze.go`](../internal/threat/analyze.go)), and it can
propose a trustctl renewal as a suggestion that a person reviews
([`remediation.go`](../internal/remediation/remediation.go)).
[TLS observability](tls-observability.md) covers the hand-off.

### RLS
<!-- terms: RLS -->
RLS (Row-Level Security) is a Postgres feature that filters every query to the
rows a policy allows, enforced by the database rather than by application code.

probectl's tenant-owned Postgres tables carry a `tenant_isolation` policy that
matches each row's `tenant_id` to the tenant of the current session; the first
ones are in [`0002_tenancy_core.sql`](../migrations/0002_tenancy_core.sql).
[Tenant isolation](security/tenant-isolation.md) covers it.

### AEAD
<!-- terms: AEAD -->
AEAD (authenticated encryption with associated data) is encryption that also
detects tampering: decryption fails if anyone changed the ciphertext or the
extra data bound to it.

probectl seals data with AES-GCM, an AEAD cipher, and a fresh random nonce for
every message ([`crypto.go`](../internal/crypto/crypto.go)).

### HMAC
<!-- terms: HMAC -->
An HMAC (hash-based message authentication code) is a short value computed
from a message and a shared secret; only someone holding the secret can produce
a matching one.

probectl accepts inbound ticket webhooks signed with an HMAC of the request
body ([`inbound.go`](../internal/notify/inbound.go)).
[On-call and ITSM](oncall-itsm.md) covers it.

### WORM
<!-- terms: WORM -->
WORM (write once, read many) storage accepts new data but refuses changes to
data already written.

probectl writes signed copies of the provider audit stream to a WORM volume
set by `PROBECTL_AUDIT_WORM_DIR` ([`config.go`](../internal/config/config.go),
[`export.go`](../internal/audit/export.go)).
[Audit log](audit.md#the-signed-copy-of-the-provider-stream) covers it.

### envelope encryption
<!-- terms: envelope encryption, KEK, DEK -->
Envelope encryption encrypts data with a data encryption key (DEK) and then
encrypts that key with a key encryption key (KEK), so changing access means
changing one key, not re-encrypting all the data.

probectl uses a fresh DEK for each value it seals
([`envelope.go`](../internal/crypto/envelope.go)).

### BYOK
<!-- terms: BYOK -->
BYOK (bring your own key) means the customer keeps a tenant's KEK in their own
key system. probectl stores only a reference to the key, such as a `vault:` or
`aws:` reference, never the key itself
([`tenantkeys.go`](../ee/tenantkeys/tenantkeys.go)). [BYOK](byok.md) covers it.

### FIPS
<!-- terms: FIPS -->
FIPS (Federal Information Processing Standards) 140 is the US government
standard for validated cryptographic modules.

`make build-fips` builds probectl against Go's FIPS 140 module
([`Makefile`](../Makefile)). [Hardening](hardening.md) covers it.

### NHI
<!-- terms: NHI -->
An NHI (non-human identity) is an identity that belongs to a program, service
or sensor rather than a person, such as a sensor's certificate or an API token.

### SSO
<!-- terms: SSO, OIDC -->
SSO (single sign-on) lets people log in once with their organization's identity
provider; OIDC (OpenID Connect) is the protocol probectl uses for it
([`oidc.go`](../internal/auth/oidc.go)). [Self-hosted identity provider](auth/self-hosted-idp.md)
covers the setup.

The release workflow also uses an OIDC identity, for a machine instead of a
person. It asks GitHub's OIDC issuer for a token (`id-token: write`), signs
with it, and every verification checks that issuer,
`https://token.actions.githubusercontent.com`
([`release.yml`](../.github/workflows/release.yml)).

### IdP
<!-- terms: IdP, IdPs -->
An IdP (identity provider) is the service that knows who your people are and
vouches for them at login, such as Okta, Microsoft Entra ID or Keycloak.

probectl signs people in through an IdP over [OIDC](#sso)
([`oidc.go`](../internal/auth/oidc.go)).
[Self-hosted identity provider](auth/self-hosted-idp.md) covers the setup.

### PKCE
<!-- terms: PKCE -->
PKCE (Proof Key for Code Exchange) is a login safeguard: the client sends a
hash of a secret when the login starts and the secret itself when it finishes,
so a stolen login code is useless to anyone else.

probectl sends an S256 PKCE challenge on every OIDC login
([`oidc.go`](../internal/auth/oidc.go), [`pkce.go`](../internal/crypto/pkce.go)).

### MFA
<!-- terms: MFA -->
MFA (multi-factor authentication) means proving who you are with more than one
kind of evidence, such as a password plus a code from a phone.

probectl reads whether the IdP performed MFA from the ID token's `amr` and
`acr` claims, and `PROBECTL_REQUIRE_MFA` can make it mandatory
([`auth.go`](../internal/auth/auth.go), [`config.go`](../internal/config/config.go)).
[Administration](admin.md) covers it.

### TOTP
<!-- terms: TOTP -->
TOTP (time-based one-time password) is a six-digit code from an authenticator
app that changes every 30 seconds. probectl requires it for provider-plane
operators ([`totp.go`](../internal/crypto/totp.go)).

### SCIM
<!-- terms: SCIM -->
SCIM (System for Cross-domain Identity Management) is a standard API that lets
an identity provider create and remove user accounts in other systems.
probectl serves SCIM 2.0 under `/scim/v2`. [SCIM and ABAC](scim-abac.md) covers
it.

### RBAC and ABAC
<!-- terms: RBAC, ABAC -->
RBAC (role-based access control) grants permissions by role, such as admin or
viewer; ABAC (attribute-based access control) adds rules on attributes, such
as "only this team's sites".

probectl checks the tenant first, then RBAC, then ABAC deny rules
([`abac.go`](../internal/control/abac.go)). [SCIM and ABAC](scim-abac.md) covers
the rules.

### SIEM
<!-- terms: SIEM -->
A SIEM (security information and event management) system collects and
searches security events for a security team.

probectl sends its detections and audit events to a SIEM as syslog (the
standard Unix log message format), CEF (Common Event Format), ECS (Elastic
Common Schema) or OTLP ([`format.go`](../internal/siem/format.go)). [SIEM](siem.md) covers it.

### CEF and ECS
<!-- terms: CEF, ECS -->
CEF (Common Event Format) and ECS (Elastic Common Schema) are two standard
layouts for security events, so a SIEM can read events from many tools.

probectl's SIEM export can format events as CEF or ECS, among others
([`format.go`](../internal/siem/format.go)).
[SIEM export](siem.md#wire-formats) covers it.

### NDR
<!-- terms: NDR -->
NDR (network detection and response) is finding suspicious behaviour, such as
scanning or beaconing, in network telemetry.

probectl's NDR-lite detections carry a confidence score, tunable thresholds and
suppression windows ([`ndr.go`](../internal/threat/ndr.go)). [NDR](ndr.md)
covers them.

### IPS
<!-- terms: IPS -->
An IPS (intrusion prevention system) is a device in the traffic path that
blocks traffic it judges malicious. probectl does not block traffic; it
detects and reports. [Guardrails](guardrails.md) records this rule.

## Operations tools

### ITSM
<!-- terms: ITSM -->
ITSM (IT service management) tools hold tickets for incidents and changes.
probectl can open them in ServiceNow and Jira, and page through PagerDuty and
Opsgenie ([`factory.go`](../internal/notify/factory.go)).
[On-call and ITSM](oncall-itsm.md) lists every connector.

### PSA
<!-- terms: PSA, PSAs -->
A PSA (professional services automation) system is an MSP's tool for
customers, contracts, tickets, time and billing, such as Autotask or HaloPSA.

probectl can open tickets in a PSA and, with a metering license, sync agent
and device counts to it ([`internal/notify`](../internal/notify/notify.go)).
[On-call and ITSM](oncall-itsm.md) and [Metering](metering.md#psa-billing-sync)
cover it.

### CMDB
<!-- terms: CMDB -->
A CMDB (configuration management database) is an organization's record of its
devices and services.

probectl looks items up in ServiceNow and NetBox, read-only, and never writes
to them ([`cmdb.go`](../internal/cmdb/cmdb.go)).
[Ecosystem integrations](ecosystem-integrations.md) covers it.
