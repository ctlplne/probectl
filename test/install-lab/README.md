# Installer lab

A local harness that runs `probectl install` end to end against **released**
artifacts: a published control-plane image, signed packages from a real
deployment bundle, and site hosts that run systemd and sshd. It is how the
front door's rollout claims are exercised before and after a release:

- a cold one-site install,
- a 100-site rollout in waves of 5, 20 and 75,
- failed hosts (down, no route to the control plane, masked service, a target
  that fails), recovery by retry, and deferral,
- an upgrade that keeps every sensor's identity,
- an install on a network with no route out.

Everything is a container on one private Docker network, so it needs only
Docker. Site hosts are privileged containers because they run systemd; use a
machine you are happy to do that on. The lab proves the installer, the
packages, the Ansible role and the evidence gates. It is not a performance or
hardware proof.

The Debian, Rocky and controller Dockerfiles pin their base images by digest.
`lab.sh images` selects the Debian and Rocky stages explicitly; change a pin
only after reviewing the new image and running the supply-pins gate. Dependabot
proposes base-image updates under `test/install-lab/`. Package installs inside
those images use the current Debian and Rocky repositories, as a customer's host
does, so the base digests alone do not reproduce a build. `lab.sh images`
writes the package versions it got to `packages-debian.txt`,
`packages-rocky.txt` and `packages-controller.txt` in the lab folder: keep them
with a failing run.

## Run it

```sh
export PROBECTL_INSTALL_LAB_DIR="$HOME/probectl-install-lab"   # private scratch; holds lab secrets
./lab.sh images               # build the site and controller images
./lab.sh control 0.7.4        # published control plane + sensor listener, API on 127.0.0.1:28443
./lab.sh sites 20             # site-001..site-020 (Debian; every 10th is Rocky)
./lab.sh sites 40             # then 60, 80, 100: existing sites are skipped
./lab.sh controller           # Linux deployment controller with the lab directory at /lab
```

Each site host runs its own systemd, which needs inotify instances: on a
Linux Docker host raise `fs.inotify.max_user_instances` (8192 is plenty)
before starting more than about 20 sites, or later hosts exit at boot.
Start sites in batches of about 20 and wait for each batch to settle
(`docker exec probectl-install-lab-site-020 systemctl is-system-running`)
before the next. Starting 100 privileged systemd containers back to back on a
busy machine has hung Docker Desktop's VM.

`lab.sh control` writes the control plane's public CA to
`$PROBECTL_INSTALL_LAB_DIR/control-ca.pem` and a tenant API token to
`private/api-token`. Download and verify the deployment bundle as the
[front-door guide](../../docs/ops/install-front-door.md) describes, extract it
under `$PROBECTL_INSTALL_LAB_DIR`, and run the installer from inside the
controller:

```sh
docker exec -it probectl-install-lab-controller bash
cd /lab/probectl-deploy-0.7.4
export PROBECTL_TENANT=00000000-0000-0000-0000-000000000001
export PROBECTL_API_TOKEN="$(cat /lab/private/api-token)"
./probectl install plan --file /lab/intent.json --out /lab/deployment
./probectl install preflight --dir /lab/deployment
./probectl install approve --dir /lab/deployment --wave 1 --by lab-operator --reason "lab canary"
./probectl install run --dir /lab/deployment --token-dir /root/enroll-tokens
```

In the intent, the control plane is `https://control:8443`, the sensor
listener is `control:9443`, sites are `site-001` and so on, and a site's
target can be `https://control:8443/readyz` with `allow_private_target` and
`target_ca_file` set to the lab CA. The lab controller image turns SSH
host-key checking off because its hosts are throwaway containers; a real
controller should keep it on.

## Failures to inject

| Failure | How | What the installer should say |
| --- | --- | --- |
| Host down | `docker stop probectl-install-lab-site-003` | unreachable over SSH |
| No route to the control plane | add a wrong `control` entry to the host's `/etc/hosts` | cannot open a TCP connection to `control:8443` |
| Service cannot start | `systemctl mask probectl-agent.service` on the host | the unit is masked |
| Target fails | a site target that returns 404 | the probe check names the status |

Fix the host and run `install run` again (only failed hosts are retried), or
`install defer` the site.

## Air-gap

```sh
./lab.sh airgap 3
```

starts `air-001..air-003` and a second controller on a Docker `--internal`
network, which has no gateway: nothing on it can reach a registry, a package
mirror, Sigstore or GitHub. The control plane joins it under the same name.
Run the same commands from `probectl-install-lab-airgap-controller` with
`"mode": "airgap"`.

To make the **whole** lab an air gap, control plane included, extract a
cosign-verified air-gap bundle for this machine's architecture under
`$PROBECTL_INSTALL_LAB_DIR` and run:

```sh
./airgap-rollout.sh 0.7.6 100
```

It loads the control plane from the bundle's own image archive (no registry),
puts every container on one `--internal` network, and rolls out the sites in
the installer's three waves with a host down in wave 1 and a masked service in
wave 3, each fixed and retried. It fails unless the failures are named, each
retry touches only the failed host, nothing can reach the outside, no file
holds the API token, and the control plane's API proves every site with a
fresh tenant-scoped connection and a successful measurement. Evidence lands in
`$PROBECTL_INSTALL_LAB_DIR/evidence`. The manual `replay-release-install`
workflow runs the same script with the amd64 bundle on an x86 runner. The two
settings it uses, `PROBECTL_INSTALL_LAB_CONTROL_ARCHIVE` and
`PROBECTL_INSTALL_LAB_AIRGAP=1`, also work with `lab.sh` directly.

## Clean up

```sh
./lab.sh destroy
```

removes every container, network and volume the lab created. It touches only
resources labelled for this lab's project name.
