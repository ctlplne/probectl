# probectl

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-ctlplne-probectl-389ddb55/badge.svg)](https://www.tensorblock.co/mcp/servers/github-ctlplne-probectl-389ddb55)

<p align="center">
<a href="https://github.com/ctlplne/probectl/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ctlplne/probectl/actions/workflows/ci.yml/badge.svg"></a>
<img alt="Go: 1.26+" src="docs/assets/badges/go.svg">
<img alt="status: alpha" src="docs/assets/badges/status.svg">
<a href="LICENSING.md"><img alt="license: BUSL-1.1 core · MPL-2.0 client · commercial ee/" src="docs/assets/badges/license.svg"></a>
</p>

**See what broke in your network, and what changed before it.** Tests from your own
sites, internet routes, traffic, devices and servers, in one place that you run yourself
and that sends nothing home.

**Start here:** Look around in the [demo](https://demo.probectl.com/), a recording of the
real console with a walkthrough of two minutes. Then run it on your own computer. With
Docker on a Mac or a Linux machine:

```sh
curl -fsSL https://github.com/ctlplne/probectl/releases/latest/download/probectl-trial.tar.gz | tar xz
./probectl-trial/trial.sh
```

The first start downloads about 600 MB. Then it shows an address, a user and a password, and
two test agents are already measuring. Only your own computer can reach it
([Getting started](docs/getting-started.md)). To run it in your own company, follow
[Install on one server](docs/server-install.md).

| What broke, and what changed before it | The way between two sites, in both directions |
| --- | --- |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/incident-dark.webp"><img alt="A checkout page answers 404. The explanation names a release 39 seconds earlier as the most likely cause and cites both." src="docs/assets/screens/incident-light.webp"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/path-dark.webp"><img alt="The path between two agents, hop by hop, in both directions" src="docs/assets/screens/path-light.webp"></picture> |
| **Traffic against the limit of a rule** | **Which devices and services belong together** |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/traffic-dark.webp"><img alt="The traffic of one router over two hours, well above the 500 Kbps that a rule allows" src="docs/assets/screens/traffic-light.webp"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/map-dark.webp"><img alt="The service map: routers with their addresses, and services with their connections" src="docs/assets/screens/map-light.webp"></picture> |

These pictures come from the trial with its samples: `./probectl-trial/trial.sh samples`.

## What probectl is

probectl is self-hosted, multi-tenant network observability. It measures a
network from five angles, called [telemetry planes](docs/glossary.md#telemetry-plane),
and sends every measurement to one [control plane](docs/glossary.md#control-plane)
that stores it, correlates it into [incidents](docs/glossary.md#incident) and serves it. The five planes
are listed in the [product contract](docs/contract/product-contract.json) and
described in [Telemetry planes](docs/features/telemetry-planes.md):

| Plane | What it measures | Read more |
| --- | --- | --- |
| Active/synthetic | Scheduled probes that send traffic and time the answer. | [Active testing](docs/features/active-testing.md) |
| [BGP](docs/glossary.md#bgp)/routing | Which routes the internet announces, from public collectors and from your own routers. | [BGP and routing](docs/bgp.md) |
| Flow analytics | The per-connection traffic summaries that routers and cloud networks export. | [Flow analytics](docs/flow.md) |
| Device telemetry | Interface counters and device health, read from switches and routers. | [Device telemetry](docs/device-telemetry.md) |
| [eBPF](docs/glossary.md#ebpf) host/[L7](docs/glossary.md#l4-and-l7) | Connections and application calls, observed from inside the Linux kernel of a host. | [eBPF host agent](docs/ebpf-agent.md) |

On top of the planes, probectl adds an AI (artificial intelligence) assistant that explains root cause across them with **cited evidence**. The assistant is scoped to exactly what the caller is allowed to see ([AI quickstart](docs/ai-quickstart.md)). Its default engine is a deterministic program inside the control plane that contacts no language model unless you connect one, so an air-gapped deployment works ([AI egress](docs/ai-egress.md)). probectl also adds change-aware topology ([Topology](docs/topology.md)) and cost and service-level reporting ([Feature index](docs/features.md)).

A [tenant](docs/glossary.md#tenant) is one part of your company whose data
probectl keeps separate from every other tenant's. One codebase serves two
modes. In **single-tenant** mode, the whole deployment is one tenant. In
**multi-tenant** mode, one installation serves many isolated tenants, such as
business units or countries.
Single-tenant is the one-tenant case of the same code
([Tenant isolation](docs/isolation.md)). The provider side spans tenants for
operations only: any access to tenant data is explicit, time-bounded and
separately audited ([Provider plane](docs/provider-plane.md)).

By default probectl has no phone-home path: no call-home, no product
telemetry, and license verification is offline. Egress exists only where you
turn it on, such as a remote AI model, which needs per-tenant consent
([Remote-AI egress](docs/ai-egress.md), [Guardrails](docs/guardrails.md)).

> **Status: alpha.** probectl is free, source-available and built in public,
> and it is pre-1.0. Everything in the free core is yours to use. There are no support
> hours: expect rough edges, file what you find as a GitHub issue, and report
> security problems privately through GitHub ([Security](SECURITY.md)). The
> [product contract](docs/contract/product-contract.json) records what
> is delivered, and it names the proofs that are deliberately parked instead
> of implying they pass: three (`E2`, `E3` and `E4`) need reference hardware this
> project does not have, and one (`L4`) needs external legal review. Verified scale
> figures stay provisional until reference-hardware runs are recorded in
> [Scale gate](docs/scale-gate.md). Treat developer-machine figures as smoke
> tests, not capacity claims.

## Who it is for

- **Regulated and sovereignty-conscious organizations** that need deep network
  visibility without sending telemetry to a third-party cloud.
- **Platform teams** that serve many business units from one control plane
  ([Provider plane](docs/provider-plane.md)).
- **Network and platform engineers** who correlate several dashboards by hand
  today and want one source of truth they own.

## Why one product for five planes

A symptom and its cause often live in different places. A slow checkout page
can come from a routing change three networks away, a saturated link, a [DNS](docs/glossary.md#dns)
timeout or a configuration change from ten minutes ago, and each of those
usually has its own tool. probectl puts all five planes in one tenant-scoped
store, correlates them into one incident, and shows the evidence together.

What exists today is evidence consolidation: the incident view puts
cross-plane evidence, owner context and the next safe human action in one
place. Shorter time to identify or resolve an incident is a design intent, not a measured outcome: the repository holds no customer or proof-of-value receipt that measures either one.

## How the parts fit

Small programs called [sensors](docs/glossary.md#sensor) run near the network,
take measurements and send them over a
[message bus](docs/glossary.md#message-bus) to the control plane. Each sensor
is bound to one tenant. The control plane stores state,
events and metrics, and every access decision checks the caller's tenant
before it checks the caller's role permissions
([`abac.go`](internal/control/abac.go)). The bus mode, `PROBECTL_BUS_MODE`, is
described in [Configuration](docs/configuration.md). The diagram, the data flow
and the per-subsystem detail are in [Architecture](docs/architecture.md), and
the package map is in [Repository layout](docs/repository-layout.md).

A control plane with no sensors attached collects nothing. `/readyz` turns
green and the dashboards stay empty. That is expected: the control plane
consumes data and never observes the network itself.

## Try it

**Try it on your computer.** The two commands [at the top of this page](#probectl)
start a console you can sign in to. They need Docker with Compose v2, `openssl`,
1 GB of memory and about 3 GB of free disk, and work on macOS, on Linux and on Windows inside WSL 2.
`./probectl-trial/trial.sh down --images` removes everything again.
[Getting started](docs/getting-started.md#path-a-try-it-on-your-computer) says
what you are looking at and what to try first. In a checkout, `./scripts/trial.sh`
builds the same from the code, which can take 10 minutes or more the first time.

**Run it in your own company, on one server.** Two commands and four questions: a name,
a certificate, a way to sign in, and your address. It keeps its data, renews its
certificate, takes flow records from your routers and backs itself up into one file.
[Install on one server](docs/server-install.md).

**Run it in your own company, across many sites.** Start at
[Install across many sites](docs/ops/install-front-door.md). One signed
deployment bundle and the command `probectl install` deploy the control plane
and the sensors, wave by wave, with a person approving each wave. Download the
bundle from the [latest release](https://github.com/ctlplne/probectl/releases/latest).
Manual procedures are in [Advanced operations](docs/advanced-operations.md).

**Put a control plane together yourself.** Follow [Install](docs/install.md)
for the [HTTPS](docs/glossary.md#tls) Compose stack, real certificates and [Kubernetes](docs/glossary.md#kubernetes) with [Helm](docs/glossary.md#helm). Pin a
version tag or digest for images: `ghcr.io/ctlplne/probectl-*:latest` is a
mutable pointer that follows the newest release.

**Build from source.** See [Getting started from source](docs/getting-started-from-source.md)
and [Development](docs/development.md).

## What probectl is not

probectl is a signal layer, not an enforcement layer. Detections are
confidence-scored signals that you export to your [SIEM](docs/glossary.md#siem) (security information and event management
system) ([SIEM export](docs/siem.md)). An [IPS](docs/glossary.md#ips)
(intrusion prevention system) blocks traffic inline. probectl is not an IPS.
Remediation is human-gated: the assistant proposes, a person approves, and an
operator acts in their own change process, because probectl never executes a
network change ([Remediation](docs/remediation.md)). probectl complements an
application-performance or distributed-tracing stack and a log platform, and
it is not a vendor-hosted public SaaS (software as a service). [Limitations and non-goals](docs/limitations.md)
lists every edge.

## Editions and license

The full five-plane platform, the AI assistant, single-tenant self-hosting and
tenant isolation are core, and free to run in production under the license
below. Commercial capabilities live in the `ee/` tree, which stays publicly
readable, and a signed license file that is verified offline turns them on.
**Enterprise** and **[MSP](docs/glossary.md#msp)** are the commercial tiers. Commercial terms are set
per agreement, and no price list is published. [Editions](docs/editions.md)
and [Plans and metering](docs/pricing.md#plan-boundary) state the boundary.

probectl is source-available. The path of a file decides its license
([`LICENSING.md`](LICENSING.md), [`LICENSE`](LICENSE)):

| Where | License | [SPDX](docs/glossary.md#spdx) (Software Package Data Exchange) identifier in the file header |
| --- | --- | --- |
| Everything outside `ee/`, `pkg/`, `proto/` and `examples/` | Business Source License 1.1. Production use is allowed under the Additional Use Grant's four conditions: do not offer it to third parties as a hosted or managed service (running a customer's own deployment as their service provider is allowed), do not embed it in a competing product, do not circumvent the license-key functionality, and keep the probectl name, logos and “Powered by probectl” attribution. Each version converts to MPL-2.0 four years after publication. | `BUSL-1.1` |
| `pkg/`, `proto/`, `examples/` | Mozilla Public License 2.0 | `MPL-2.0` |
| `ee/` | The commercial terms in [`ee/LICENSE`](ee/LICENSE), which the file marks as a draft for counsel, not final terms | `LicenseRef-Probectl-Commercial` |

[`REUSE.toml`](REUSE.toml) and [`LICENSES/`](LICENSES/) make each file's license
machine-readable. A few third-party files inside the core keep their own
licenses; `REUSE.toml` lists each one.

## Where to go next

| You want to | Read |
| --- | --- |
| Follow an end-to-end task, such as onboarding or [alert](docs/glossary.md#alert) to root cause | [User journeys](docs/journeys.md) |
| Find the page for one capability | [Feature index](docs/features.md) |
| Look up a word | [Glossary](docs/glossary.md) |
| Attach sensors | [Deploying agents](docs/deploying-agents.md) |
| Run it day to day | [Admin](docs/admin.md) |
| Set a configuration key | [Configuration](docs/configuration.md) |
| Understand how the system is built | [Architecture](docs/architecture.md) |
| Learn the AI assistant | [AI quickstart](docs/ai-quickstart.md) |
| Run the canonical demo | [Demo script](docs/pov-demo-script.md) |
| Report a vulnerability | [`SECURITY.md`](SECURITY.md) |

## Getting help

Open a GitHub issue for bugs and questions. Never report a security
vulnerability in a public issue: follow [`SECURITY.md`](SECURITY.md).

## Contributing

Read [`CONTRIBUTING.md`](CONTRIBUTING.md). It covers Conventional Commits, the
Developer Certificate of Origin sign-off, `make ci` and the rules that every
change must keep.
