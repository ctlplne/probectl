# Advanced operations

**Most installs should not start here.** The supported way to deploy probectl
is the [install front door](ops/install-front-door.md): one signed bundle and
`probectl install`, which chooses the artifacts and the deployment path for
you, checks prerequisites, gates rollout waves on human approval, and proves a
fresh connection and a real measurement for every site.

This page indexes the manual, per-tool procedures underneath that door. Use
them when you need to do by hand what the installer does for you, when you are
repairing or inspecting a deployment, or when your platform is one the
installer [cannot install yet](ops/install-front-door.md#not-yet-installable-through-this-door).

When you work by hand you take over the checks the installer makes: verifying
every artifact, keeping credentials out of plans and logs, staging rollouts,
and confirming that each sensor actually connected and measured.

## Doing by hand what the installer does

| Task | Manual procedure |
| --- | --- |
| Verify individual release artifacts (binaries, images, charts, packages, SBOMs) | [Verifying release artifacts](ops/verify-artifacts.md) |
| Install the control plane with Helm directly, or on a Docker Compose host | [Install](install.md) |
| Install, enroll and configure one agent or collector by hand | [Deploying agents](deploying-agents.md) |
| Run the Ansible role yourself, outside the installer | [`deploy/ansible`](../deploy/ansible/roles/probectl_agents/defaults/main.yml) and [Deploying agents](deploying-agents.md) |
| Deploy a cloud vantage point with Terraform directly | [`deploy/terraform`](../deploy/terraform/README.md) |
| Manage fleet upgrades with registry-derived cohorts | [Staged fleet rollout](ops/fleet-rollout.md) |
| Air-gapped installs by hand | [Air-gapped install](ops/air-gap.md) |
| Manage deployments as code | [IaC and GitOps](iac-gitops.md) |

## Platforms the installer does not cover yet

| Platform or telemetry | Procedure |
| --- | --- |
| Windows and macOS endpoint agents (no signed MSI or pkg is published; you build and sign) | [Endpoint DEM](endpoint-dem.md) |
| Control plane on a Docker Compose host | [Install](install.md) |
| BGP analyzer and BMP listener | [BGP](bgp.md) |
| Cloud metrics collector | [Deploying agents](deploying-agents.md) |
| Browser synthetic agent | [Browser synthetics](browser-synthetic.md) |
| Flow, device or endpoint sensors in Kubernetes, or any non-synthetic sensor in a cloud or RMM site | Run the sensor on a Linux host through the front door, or follow [Deploying agents](deploying-agents.md) |
| Linux hosts without systemd, or outside the Debian and RHEL families | Static binaries, per [Deploying agents](deploying-agents.md) |

## Operating a running deployment

| Task | Procedure |
| --- | --- |
| Harden a deployment | [Hardening](hardening.md) |
| Back up and restore | [Backup and restore](ops/backup-restore.md) |
| Disaster recovery and multi-region | [DR](ops/dr.md), [Multi-region](multi-region.md) |
| High availability | [HA](ha.md) |
| Data-plane operations and dead-letter replay | [Data plane](ops/data-plane.md), [Dead-letter replay](ops/dead-letter-replay.md) |
| Configuration reference | [Configuration](configuration.md) |
