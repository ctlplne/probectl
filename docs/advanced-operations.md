# Advanced operations

> - **Kind:** Index
> - **What it is:** A list of the manual procedures that stand in for `probectl install`, each with the page that owns it.
> - **Why it exists:** `probectl install` covers a fixed set of platforms and telemetry types, and it refuses the rest. A reader who hits a refusal, or who wants to do a step by hand, needs one place that says which page to open.
> - **Use it when:** The installer refused your environment, or you want to verify, install, repair or upgrade one piece yourself.
> - **Read before:** [Install probectl: start here](ops/install-front-door.md), the supported path. Start there unless you have a reason not to.
> - **Read after:** [Deploying agents](deploying-agents.md), the manual procedure for placing each [sensor](glossary.md#sensor).

## What the installer covers

`probectl install` picks a deployment path from the site's environment. It
runs [Ansible](glossary.md#ansible) on Linux hosts and [Helm](glossary.md#helm)
for the [eBPF](glossary.md#ebpf) (extended Berkeley Packet Filter) sensor on
[Kubernetes](glossary.md#kubernetes). For AWS, Azure, Google Cloud and an
[RMM](glossary.md#rmm) (remote monitoring and management) tool it prepares a kit
that you run ([`install_sensors.go`](../internal/cli/install_sensors.go), the
`installPaths` table). It deploys the [control plane](glossary.md#control-plane)
to Kubernetes only.

The same file lists what it refuses (`installUnsupported`). The
[install front door](ops/install-front-door.md#not-yet-installable-through-this-door)
owns that list. The tables below start from the task you want to do by hand.

## Do by hand what the installer does

| Task | Open | Choose it when |
| --- | --- | --- |
| Check a release artifact | [Verifying release artifacts](ops/verify-artifacts.md) | You install a binary, image, chart or package without the installer. |
| Run the control plane on a host with Docker Compose (a tool that starts several containers from one file), or install its chart yourself | [Install](install.md) | You do not use a Kubernetes install plan, or you need to inspect or repair one. |
| Install on a network with no internet access | [Air-gapped install](ops/air-gap.md) | You deploy from the offline bundle by hand. |
| Place, enroll or repair one sensor; use the Ansible role directly; run a static binary | [Deploying agents](deploying-agents.md) | You manage hosts with your own Ansible, or the host has no [systemd](glossary.md#systemd) or runs Linux outside the Debian and Red Hat families. |
| Give a sensor its identity, renew it, revoke it | [Enrollment](agent/enrollment.md) | You enroll outside an install plan. |
| Deploy a cloud vantage point | [Terraform vantage modules](../deploy/terraform/README.md#tenant-owned-cloud-vantages) | You run the `examples/vantage-*` [Terraform](glossary.md#terraform) roots yourself. |
| Deploy from an RMM tool | [Deploy sensors from an RMM tool](ops/rmm-deployment.md) | You are an [MSP](glossary.md#msp) (managed service provider) with an RMM job runner. |
| Upgrade enrolled agents in waves | [Staged fleet rollout](ops/fleet-rollout.md) | The agents are already enrolled and need a new version. |
| Require signed, digest-pinned eBPF images in a cluster | [Image admission](ops/image-admission.md) | You install the eBPF chart or mirror its image. |
| Keep the deployment in Git | [IaC and GitOps](iac-gitops.md) | You manage installs and upgrades through Terraform or a GitOps tool such as Argo CD or Flux, which reconcile a cluster from Git. |

## If the installer refused your environment

The [install front door](ops/install-front-door.md#not-yet-installable-through-this-door)
holds the full list of refusals. Once you know what you need, open the page
that owns the procedure:

| You want | Open |
| --- | --- |
| An endpoint agent on Windows or macOS | [Deploying the endpoint agent](endpoint-deploy.md) |
| [BGP](glossary.md#bgp) (Border Gateway Protocol) analysis or a [BMP](glossary.md#bmp) (BGP Monitoring Protocol) listener | [Deploying BGP monitoring](bgp-deploy.md) |
| The cloud metrics importer | [Deploying agents](deploying-agents.md#cloud-metrics-importer-probectl-cloud-metrics) |
| The browser synthetic agent | [Browser synthetics](browser-synthetic.md#deploy) |
| A sensor on a host without systemd, or on Linux outside the Debian and Red Hat families | [Deploying agents](deploying-agents.md#a-static-binary-you-start-yourself) |

Key names and defaults for everything above live in
[Configuration](configuration.md).
