# Install runs on published bundles: the record

## What this has been proven on

These runs use **published** bundles, not source builds: a cold one-site
install, a 100-site rollout in waves of 5, 20 and 75 with dead, unroutable and
misconfigured hosts, recovery and deferral, an upgrade that keeps identities,
and an install on a network with no route out. A release that is not named
below had none of them. The harness is in
[`test/install-lab`](../../test/install-lab/README.md).

With the published v0.7.4 bundles: 98 of 100 sites verified (the other two
deliberately deferred: no route, and a failing target), each retry touching
only the failed host; 10 sites upgraded into 0.7.4, including five that the
installer had not deployed, with every certificate identity kept and no new
enrollment token; a Kubernetes control plane deployed by the installer on a
single-node kind cluster running the exact image digest in the signed ledger,
with a site verified and a repeat run changing nothing; and an air-gap install
whose bundle verified offline on a network with no route out. That last run
was on arm64, and the v0.7.4 air-gap images are amd64 only, so its control
plane ran from the bundle's arm64 binary instead.

With the published v0.7.6 arm64 air-gap bundle, the arm64 images ran
themselves: the control-plane image was loaded only from the bundle's archive
(the arm64 entry of the image index in the signed ledger), and the control
plane, deployment controller and site sat on a network with no route out.
The bundle verified offline, and the site was verified at 0.7.6 by a fresh
tenant-scoped connection and a successful measurement. No file in the plan
or its logs held the API token.

The same bundle then ran a 100-site rollout inside the air gap, with
[`test/install-lab/airgap-rollout.sh`](../../test/install-lab/airgap-rollout.sh):
103 containers on one network with no route out, the control plane loaded
from the bundle's archive, waves of 5, 20 and 75, a host down in wave 1 and a
masked service in wave 3, each named, fixed and retried alone. The control
plane's API proved all 100 sites at 0.7.6.

The amd64 air-gap bundle ran the same way on an x86 GitHub runner (the
manual `replay-release-install` workflow): its linux/amd64 control-plane
image loaded from the bundle's archive, 20 sites in three waves with the same
two failures, nothing reachable outside, and all 20 proven at 0.7.6.

With the published v0.7.6 and v0.7.7 arm64 air-gap bundles, an upgrade ran
inside the air gap: 10 sites installed at 0.7.6, the control plane moved to
the 0.7.7 image from the new bundle's archive, then `install upgrade` from
the 0.7.7 bundle in three approved waves. The control plane's API proved all
10 sites at 0.7.7 under the same agent ids, with no new enrollment token. On
a host that also ran the flow collector, the 0.7.6 packages let the
collector's account read the synthetic agent's mTLS key; after the upgrade
each sensor ran as its own account and the collector's account could read
neither the agent's key nor its config.

With the published v0.7.10 and v0.7.11 arm64 deployment bundles, on 25 December
2026: two sites installed at 0.7.10 by the steps of
[Install across many sites](install-front-door.md), then the control plane
moved to the 0.7.11 image and `install upgrade` ran from the 0.7.11 bundle, in
two approved waves. Both sites were verified at 0.7.11 under the same agent ids,
with no new enrollment token. Two fresh sites then installed from the 0.7.11
bundle, from its signature check to the last verified site in 35 seconds. The
commands that the console gives for a new agent (Docker, deb and rpm) and for a
Linux laptop ran word for word against the published files, and each joined at
0.7.11.

On the same day the v0.7.11 amd64 air-gap bundle ran on an x86 GitHub runner
(the manual `replay-release-install` workflow, run 51653753785): the control
plane loaded from the bundle's archive, 20 sites in waves of 1, 4 and 15, a host
down in wave 1 and a masked service in wave 3, each named, fixed and retried
alone, and nothing outside reachable. The control plane's API proved all 20
sites at 0.7.11.

v0.7.12 went through the same on its first day, 25 December 2026: the upgrade of
two sites from v0.7.11 in 62 seconds under the same agent ids, two fresh sites in
59 seconds, the console's commands for a new agent and a laptop, and the 20 sites
of its amd64 air-gap bundle (`replay-release-install`, run 51758606260). That run
also did what the homepage tells a visitor, on an x86 machine that had nothing:
the published [trial](../getting-started.md#path-a-try-it-on-your-computer) was up,
with its first tests answered, 60 seconds after the command, download included.

v0.7.15 did so on 26 December 2026: two sites from v0.7.14 in 27 seconds, two
fresh ones in 43 seconds, and the console's commands with Docker, on Debian and on
Rocky Linux. The two computers then restarted, and their agents came back by
themselves. The run `replay-release-install` 51978141822 repeated the 20 sites and
the trial, and set up the published [server](../server-install.md) on an x86
machine that had nothing.

That harness uses containers as site hosts. It proves the installer, the
packages, the role and the evidence gates. It is **not** a throughput, latency
or hardware performance proof; the reference-hardware gate is separate in
[Scale gate](../scale-gate.md).
