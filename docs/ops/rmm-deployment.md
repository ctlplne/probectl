# Deploy sensors from an RMM tool (MSP)

> - **Kind:** How-to
> - **What it is:** The procedure an [MSP](../glossary.md#msp) (managed service provider) follows to install and enroll probectl's synthetic [sensor](../glossary.md#sensor) on Linux machines from a job in its [RMM](../glossary.md#rmm) (remote monitoring and management) tool, and to read a site's device list into a review plan.
> - **Why it exists:** An RMM job runs unattended, as root, on a customer's machine, and a one-time secret has to reach that machine without landing in a log. The site script checks every input and every existing file before it changes the host, takes the secret on standard input, and refuses to guess when a host is in an unexpected state.
> - **Use it when:** You resell probectl, you run an RMM tool (NinjaOne, ConnectWise RMM or Datto RMM), and you want a customer site's Linux machines to report to that customer's [tenant](../glossary.md#tenant).
> - **Read before:** [Agent enrollment](../agent/enrollment.md), for what an [enrollment token](../glossary.md#enrollment-token) is and how to mint one.
> - **Read after:** [Incumbent NMS import](../nms-import.md) (NMS: network management system), to review the device plan that the inventory sync creates.

## What the RMM path does

The RMM path installs and enrolls **one** program: the synthetic sensor,
`probectl-agent`, on a Linux machine that runs [systemd](../glossary.md#systemd).
The installer's platform table lists the `rmm` environment for the `synthetic`
telemetry type only
([`install_sensors.go`](../../internal/cli/install_sensors.go)). Flow, device,
[eBPF](../glossary.md#ebpf) (extended Berkeley Packet Filter) and endpoint sensors do not have an RMM path.

The work is done by one shell script, [`install-linux.sh`](../../ee/rmm/install-linux.sh).
It is commercial code under `ee/`. Its licence header says production use
needs a commercial agreement and resale needs an MSP entitlement. The
offline bundle build copies it into the bundle's `rmm/` directory, but only
when the file exists in the source tree
([the bundle build script](../../scripts/airgap-bundle.sh)). Your RMM tool runs the
script on each machine, as root, with six environment variables.

Two parts of this page relate to the MSP licence tier, in different ways:

- The script is a licence term, not a code check. The script has no licence
  test; its header states the terms
  ([`install-linux.sh`](../../ee/rmm/install-linux.sh)), and the installer
  labels the path "MSP tier, Linux"
  ([`install_sensors.go`](../../internal/cli/install_sensors.go)).
- The inventory sync in [Read a site's devices for review](#read-a-sites-devices-for-review)
  is enforced by code. It attaches only when the licence includes the
  [provider plane](../glossary.md#provider-plane), a feature of the MSP tier
  only ([`license.go`](../../internal/license/license.go),
  [`ee_attach.go`](../../cmd/probectl-control/ee_attach.go)).

[Install probectl: start here](install-front-door.md) plans an `rmm` site in
its waves, writes a job kit for it and waits for proof that the sensor
measured; [its RMM section](install-front-door.md#cloud-and-rmm-sites) says
what the kit holds. [Deploying agents](../deploying-agents.md) covers sensor
placement and packages in general. This page covers what the site script does
and how to run it.

## How the site script works

The script does these steps in order. It stops at the first failure. Its own
checks print `probectl RMM: <reason>` on standard error and exit with status 1.
The script runs under `set -euo pipefail`, so a failing `apt-get` or `dnf`
install, `systemctl daemon-reload` or `systemctl enable --now` ends the job
with that tool's own exit status and no `probectl RMM:` line
([`install-linux.sh`](../../ee/rmm/install-linux.sh)). The
[failure table](#when-a-job-fails) lists every reason.

| # | Step | What happens inside |
| --- | --- | --- |
| 1 | Protect the secret | Turns shell tracing off, sets `umask 077`, copies `PROBECTL_RMM_JOIN_TOKEN` into a shell variable and removes it from the environment, so no child process inherits it. |
| 2 | Check the inputs | Matches each variable against a fixed pattern (see [the variables](#the-six-variables)). The token may be empty. |
| 3 | Check the host | Requires root, a systemd host and the `flock` command (a tool that takes a file lock). Takes a lock on `/run/probectl-rmm/agent.lock`, inside a root-only directory of mode 0700. A second job on the same machine does not wait: it stops with `another enrollment job is in progress`. |
| 4 | Check the staged files | The directory `/etc/probectl-rmm`, the [CA](../glossary.md#ca) (certificate authority) file `control-ca.pem` and any existing `agent.yaml` must be owned by root, must not be writable by group or others, and must not be links. |
| 5 | Decide who owns the host | With no managed `agent.yaml`, the script refuses a host that already has an identity, a file at the managed drop-in path (a systemd override file), or a running `probectl-agent` service. The script calls that an unmanaged agent. |
| 6 | Check the identity | A host whose `cert.pem` is missing or empty needs a token. If `cert.pem` is a link, it must have exactly the link layout the agent writes; a plain-file `cert.pem` skips that check. The script does not judge validity: `enroll --if-needed` does that later. |
| 7 | Install the package | If `/usr/bin/probectl-agent` is missing, runs `apt-get install` (with unauthenticated packages refused) or `dnf install` with package and repository signature checks on. It does not configure a package repository. |
| 8 | Write the configuration | Writes `/etc/probectl-rmm/agent.yaml` and the systemd drop-in `60-probectl-rmm.conf`. An existing file with different content stops the job. |
| 9 | Enroll | Pipes the token to `probectl-agent enroll` on standard input, run as the `probectl-agent` account. |
| 10 | Check the trust | Requires the enrolled `server-ca.pem` to be byte-identical to the staged CA bundle. |
| 11 | Start | Runs `systemctl daemon-reload`, confirms the effective `ExecStart` uses the managed configuration, then `systemctl enable --now probectl-agent.service`. |

Four design choices explain the table.

**The configuration lives outside `/etc/probectl`.** The package resets
ownership under `/etc/probectl`, so the script keeps the site policy and the
staged CA in its own root-owned directory, `/etc/probectl-rmm`. The drop-in
replaces the package unit's `ExecStart` so that the service reads the managed
file ([`install-linux.sh`](../../ee/rmm/install-linux.sh)).

**The token never appears on a command line.** `printf` is a shell built-in,
so the token is not in any process's argument list. `enroll --token-stdin`
reads it from the pipe and refuses input that is not one valid token
([`enroll.go`](../../cmd/probectl-agent/enroll.go),
[`identity.go`](../../internal/agent/identity.go)).

**The tenant is checked twice.** The script passes `--expected-tenant`, so the
[control plane](../glossary.md#control-plane) compares your tenant with the token's tenant before it spends
the token. The agent then checks that the returned certificate names the same
tenant. `--expected-tenant` can only veto; it cannot move an identity to
another tenant. [Agent enrollment](../agent/enrollment.md) explains both
checks.

**A retry spends no token.** The script passes `--if-needed`. When the host
already has a current identity for that tenant, `enroll` prints
`existing identity matches the expected tenant` and exits before it reads the
pipe. A partial, expired or foreign identity ends in an error that needs an
operator ([`identity.go`](../../internal/agent/identity.go)).

The package's fresh-install hook does not start the service, because an
un-enrolled sensor has no identity
([`postinstall.sh`](../../deploy/packaging/scripts/postinstall.sh)). The script
starts it, and only after enrollment and the trust check succeed.

## What you need

- **A Linux machine with systemd** per site machine, reachable by your RMM
  agent, running the job as root. The script has no other platform path.
- **A signed package repository** that the machine's `apt-get` or `dnf` can
  install `probectl-agent` from, with its verification key already staged by
  your policy. The script does not stage either
  ([`install-linux.sh`](../../ee/rmm/install-linux.sh)).
- **The control plane's [CA](../glossary.md#ca) (certificate authority)
  bundle**, verified by you, staged on each machine (step 1 below). The
  agent's enrollment, its [gRPC](../glossary.md#grpc) connection and its
  certificate renewal all trust it.
- **A control plane that supports tenant-bound enrollment.** The script always
  passes `--expected-tenant`. Both sides must support it
  ([Agent enrollment](../agent/enrollment.md)).
- **An enrollment token for each new machine**, minted in the tenant that owns
  the site. Mint one per machine: a token is single-use
  ([Agent enrollment](../agent/enrollment.md#step-1-mint-an-enrollment-token)).

### The six variables

The script reads these from its environment. Your RMM tool supplies them from
the site's policy. The token is the only secret.

| Variable | What it holds | What the script accepts |
| --- | --- | --- |
| `PROBECTL_RMM_VENDOR` | Which RMM tool runs the job. | `ninjaone`, `connectwise-rmm` or `datto-rmm`. |
| `PROBECTL_RMM_SITE_ID` | The stable site or location ID you mapped. | 1 to 128 characters from letters, digits, `.`, `_`, `:` and `-`. |
| `PROBECTL_RMM_TENANT_ID` | The tenant's UUID (universally unique identifier). | A lower-case UUID that is not all zeros. |
| `PROBECTL_RMM_ENROLL_URL` | The control plane's [HTTPS](../glossary.md#tls) (Hypertext Transfer Protocol Secure) origin. | `https://host` or `https://host:port`, with no path, user name or query. The port is 1 to 65535. |
| `PROBECTL_RMM_GRPC_ADDR` | The control plane's agent mutual-[TLS](../glossary.md#tls) (Transport Layer Security) listener. | `host:port`, with no scheme. |
| `PROBECTL_RMM_JOIN_TOKEN` | The enrollment token for this one machine. | `pjt_` followed by 64 lower-case hexadecimal characters, or empty. |

How a vendor's tool passes variables and protected values to a script is that
vendor's feature, and this repository does not document it. The vendors
document it themselves
*(unverified here: vendor documentation, outside this repository)*:
[NinjaOne script variables](https://www.ninjaone.com/docs/endpoint-management/scripting-and-automation/using-variables-automation-scripts/),
[ConnectWise Platform developer documentation](https://developer.connectwise.com/Products/ConnectWise_Platform),
[Datto RMM component variables](https://rmm.datto.com/help/en/Content/3NEWUI/Automation/Components/CreateAComponent.htm).
Pass the token through your tool's protected input, and keep any default value
for it empty: the script treats an empty token as "no token" and refuses to
enroll a machine that has no identity.

## MSP deployment from RMM

This example enrolls one machine at one customer site. It uses these values
from start to finish:

| Value | Example |
| --- | --- |
| Tenant | `11111111-1111-4111-8111-111111111111` |
| Control plane (HTTPS) | `https://control.example:8443` |
| Control plane (agents) | `control.example:9443` |
| RMM tool and site | `ninjaone`, organization 1 and location 7, so `1:7` |
| CA bundle on your workstation | `control-ca.pem` |

### Step 1: stage the CA bundle on the machine

Your RMM tool copies the verified bundle to the machine. The directory and
the file must be owned by root and not writable by anyone else. The packaged
`probectl-agent` account must be able to read the file, so use mode 0755 for
the directory and 0644 for the file:

```sh
install -d -m 0755 -o root -g root /etc/probectl-rmm
install -m 0644 -o root -g root control-ca.pem /etc/probectl-rmm/control-ca.pem
```

The script tests the read access with `runuser -u probectl-agent -- test -r`
and stops with `the agent cannot read the staged CA bundle` if it fails.

### Step 2: mint one token for this machine

Follow [step 1 of Agent enrollment](../agent/enrollment.md#step-1-mint-an-enrollment-token)
in the customer's tenant. Put the resulting `pjt_...` value in your RMM
tool's protected input for this one machine. Do not put it in the job's
command line, a script body or a shared default.

### Step 3: create the job

Create a Linux script job from `install-linux.sh`. Give it the six variables.
Scope it to the one site. For this example the five public values are:

```text
PROBECTL_RMM_VENDOR=ninjaone
PROBECTL_RMM_SITE_ID=1:7
PROBECTL_RMM_TENANT_ID=11111111-1111-4111-8111-111111111111
PROBECTL_RMM_ENROLL_URL=https://control.example:8443
PROBECTL_RMM_GRPC_ADDR=control.example:9443
```

If you plan the site with `probectl install`, the installer writes these five
lines into `job-variables.env` and a copy of the script for you. It leaves the
token out and tells you where it stored the token
([`install_paths.go`](../../internal/cli/install_paths.go),
[install guide](install-front-door.md#cloud-and-rmm-sites)).

### Step 4: run the job as root

The RMM tool runs the script on the machine with the variables set. This is
what the script generates for the example. The files below are rendered from
the script's own templates with the example values:

```text
# /etc/probectl-rmm/agent.yaml  (mode 0640, owner root, group probectl-agent)
# Managed by probectl RMM for ninjaone / 1:7 / 11111111-1111-4111-8111-111111111111
apiVersion: probectl.io/agent/v1
control_plane:
  grpc_addr: "control.example:9443"
tls:
  cert_file: "/var/lib/probectl-agent/identity/cert.pem"
  key_file: "/var/lib/probectl-agent/identity/key.pem"
  ca_file: "/etc/probectl-rmm/control-ca.pem"
identity:
  server: "https://control.example:8443"
agent:
  heartbeat_interval: 30s

# /etc/systemd/system/probectl-agent.service.d/60-probectl-rmm.conf  (mode 0644)
[Service]
ExecStart=
ExecStart=/usr/bin/probectl-agent --config /etc/probectl-rmm/agent.yaml
```

The file holds no tests. The installer's source says an RMM sensor runs the
tenant's centrally assigned tests
([`install_sensors.go`](../../internal/cli/install_sensors.go); see
[Central test distribution](../adr/central-test-distribution.md)).

**What you should see.** A successful run prints the output of
`probectl-agent enroll`: a line `enrolled:` with the sensor's
[SPIFFE](../glossary.md#spiffe) (Secure Production Identity Framework for Everyone) name, a line `svid expires:` and a
configuration snippet
([`enroll.go`](../../cmd/probectl-agent/enroll.go)). Then systemd starts
`probectl-agent.service`. The control-plane side of enrollment needs a
database, so this page shows no recorded output for a full success. The
repository exercises the pieces in
[`install_script_test.go`](../../ee/rmm/install_script_test.go) (the script's
file and identity checks) and
[`enroll_integration_test.go`](../../internal/enroll/enroll_integration_test.go)
(the control-plane side).

The script's input checks run before anything touches the host. These are
real runs of the script at this commit on a macOS workstation, so they stop at
the first check that fails. Each run changed nothing:

```text
$ bash install-linux.sh            # no variables set
probectl RMM: select the vendor of this site policy

$ PROBECTL_RMM_ENROLL_URL=http://control.example:8443 ... bash install-linux.sh
probectl RMM: set the HTTPS enrollment origin

$ PROBECTL_RMM_JOIN_TOKEN=bad ... bash install-linux.sh
probectl RMM: the protected token variable has invalid contents

$ (all variables valid, not root, not Linux) bash install-linux.sh
probectl RMM: run as root on a Linux systemd host
```

### Step 5: confirm the sensor reports

Check the service on the machine with `systemctl status probectl-agent`, and
check that the control plane lists the sensor (`GET /v1/agents`, which needs the `agent.read` permission; [`v1.go`](../../internal/control/v1.go)).
If you used `probectl install`, run `install run` again: it waits for the
site's evidence and marks the site verified only when the sensor has
connected and sent a real measurement
([install guide](install-front-door.md#what-installed-means)).

## Retry and rollback behaviour

The script is built to run again. What a second run does depends on what the
first run left behind. `TestLinuxInstallerRetriesManagedIdentityLayout` in
[`install_script_test.go`](../../ee/rmm/install_script_test.go) covers rows 1
to 4 and row 7, as its subtests `managed versioned identity`, `managed legacy
identity`, `unmanaged identity`, `missing identity` and the three `group
writable` cases. It passes at this commit (`go test ./ee/rmm/`). Rows 5 and 6
are checked by the script only; no test covers them.

| State of the machine | Token supplied | Result |
| --- | --- | --- |
| Managed `agent.yaml`, current identity in the agent's versioned layout | no | Continues; `enroll` keeps the identity and spends nothing. |
| Managed `agent.yaml`, current identity in the older plain-file layout | no | Continues the same way. |
| No managed `agent.yaml`, but an identity exists | any | Stops: `this host already has an unmanaged agent`. |
| Managed `agent.yaml`, no identity | no | Stops: `set the protected join token to enroll an agent`. |
| Managed `agent.yaml` written for a different site mapping | any | Stops: `this host already has a different managed site configuration`. |
| A different systemd drop-in at the managed path | any | Stops: `a different managed systemd override is present`. |
| A group-writable staged directory, CA file or existing `agent.yaml` | any | Stops: `staged RMM files and their directory must be writable only by root`. |

The script writes `agent.yaml` before it enrolls. If an enrollment succeeds and
the job is killed before the service starts, the next run recognizes the host
as managed and continues from the identity that exists
([`install-linux.sh`](../../ee/rmm/install-linux.sh)). An unmanaged
installation, or a different mapping, needs an operator to review it. The
script never overwrites either.

## When a job fails

Every message below is printed as `probectl RMM: <message>`.

| Message | Cause | What to do |
| --- | --- | --- |
| `select the vendor of this site policy` | `PROBECTL_RMM_VENDOR` is not one of the three values. | Set it. |
| `set the mapped site ID` | The site ID is empty, too long or has other characters. | Use the stable ID from your mapping. |
| `set the mapped tenant UUID` | The tenant is not a lower-case UUID, or is all zeros. | Copy the tenant UUID from the control plane. |
| `set the HTTPS enrollment origin`, `enrollment port is out of range` | The URL is not an `https://host[:port]` origin. | Use `https://host` or `https://host:port`. |
| `set the TLS agent host and port`, `agent port is out of range` | The agent listener is not `host:port`. | Use the agent mutual-TLS address. |
| `the protected token variable has invalid contents` | The token is not `pjt_` plus 64 hexadecimal characters. | Re-copy it; the script never prints it. |
| `run as root on a Linux systemd host` | The job is not root, or the host has no systemd. | Run it as root on a supported machine. |
| `flock is required for concurrent RMM jobs` | The `flock` command is missing. | Install it. |
| `another enrollment job is in progress` | A second job holds the lock. | Wait and run again. |
| `the RMM lock directory must be private to root`, `unexpected link at the RMM lock directory`, `unexpected RMM lock file` | `/run/probectl-rmm` is not a root-only plain directory and file. | Inspect it. Do not create links there. |
| `stage the verified control-plane CA bundle` | `control-ca.pem` is missing, or it or its directory is a link. | Do [step 1](#step-1-stage-the-ca-bundle-on-the-machine). |
| `staged RMM files and their directory must be owned by root`, `... must be writable only by root` | A staged path has the wrong owner or is group or world writable. | Fix the owner and mode. |
| `the managed RMM configuration must be a regular file` | `agent.yaml` exists but is not a regular file. | Inspect and remove it. |
| `cannot read the staged RMM file permissions` | `stat` failed on a staged path. | Check the path and the host's tools. |
| `unexpected link in the managed unit or configuration` | The config, drop-in or drop-in directory is a link. | Remove the link after inspection. |
| `this host already has an unmanaged agent` | An identity, a drop-in or a running service exists without the managed `agent.yaml`. | Review the host by hand. |
| `unexpected link in the managed identity`, `unexpected link in the agent state directory` | The identity directory is not the agent's own layout. | Review the host by hand. |
| `set the protected join token to enroll an agent` | No identity and no token. | Mint and supply a token. |
| `install the signed probectl-agent package for this distribution` | The package is missing and neither `apt-get` nor `dnf` exists. | Install the signed package by your own means. |
| `the agent package did not create the probectl-agent account` | The package did not create its account. | Check the package install. |
| `the agent cannot read the staged CA bundle` | The agent account cannot read the CA file or its directory. | Use modes 0755 and 0644. |
| `this host already has a different managed site configuration`, `a different managed systemd override is present` | A managed file exists with other content. | Review the host. The script will not overwrite it. |
| `agent enrollment refused or failed` | `enroll` exited non-zero: a used, expired or revoked token, a wrong tenant, an unreachable control plane, or a bad CA. | Run the same `enroll` command by hand to see its message ([Agent enrollment](../agent/enrollment.md)). |
| `the enrolled identity uses a different control-plane trust bundle` | `server-ca.pem` differs from the staged CA. | Restage the right CA bundle. |
| `the effective unit does not use the managed agent configuration` | Another systemd file overrides the drop-in. | Find the override with `systemctl cat probectl-agent`. |

## Read a site's devices for review

Use this second task when you want a customer site's existing RMM device list
as a review plan in probectl. It does not enroll anything and does not need
the site script.

The inventory sync is separate from enrollment. It reads the device list of
one RMM site and turns it into a **review plan**: a sealed list of candidate
devices that a person reviews. It supports NinjaOne and Datto RMM.
ConnectWise RMM can run the enrollment script, but the inventory sync does not
accept it as a vendor
([`sync.go`](../../ee/rmm/sync.go)).

### How it works

1. You configure site mappings once, in the deployment's secret store.
2. An operator names a site by its alias. The control plane looks the alias up
   in the caller's own tenant and [routing context](../glossary.md#routing-context). Another tenant's alias
   fails the same way as a missing one.
3. Only then does the control plane resolve the vendor credential from the
   secret reference, request an access token if the vendor needs one, and
   read the site's device pages.
4. It checks that every device belongs to the configured site, then writes one
   sealed plan and returns its ID.

The sync creates a plan only. It never creates or changes a device record:
the plan has no review choices, and the apply step writes only rows that carry a recorded review choice
([`discovery.go`](../../internal/nmsimport/discovery.go),
[`apply.go`](../../internal/nmsimport/apply.go);
[Incumbent NMS import](../nms-import.md) explains the review).

### Configure the site mappings

Set `PROBECTL_RMM_INVENTORY_CONFIG` on the control plane
([Configuration](../configuration.md#msp-device-inventory-from-rmm) is the
home of the key and its default). Its value must be a
[secret reference](../secrets.md) such as `env:NAME` or `vault:...`, not the
JSON itself: the control plane stops at startup with
`PROBECTL_RMM_INVENTORY_CONFIG requires a deployment secret reference` when it
is not, and with `could not be resolved` when the reference does not resolve.
The control plane reads the key only when the licence includes the provider
plane ([`ee_attach.go`](../../cmd/probectl-control/ee_attach.go)).

The reference resolves to a JSON (JavaScript Object Notation) array. Each element maps one RMM site:

| Field | Meaning |
| --- | --- |
| `vendor` | `ninjaone` or `datto-rmm`. |
| `account` | Your name for the vendor account. Starts with a letter or digit, then letters, digits, `.`, `_`, `:` and `-`, up to 128 characters. |
| `site_id` | The vendor's stable ID for the site. For NinjaOne it is `organization:location`, two positive whole numbers. For Datto RMM it is the site UID (unique identifier). |
| `tenant_id` | The tenant that owns the site, as a lower-case UUID. |
| `context_id` | The routing context the plan belongs to, as a lower-case UUID. |
| `enrollment_url`, `agent_grpc_addr` | The same destinations as the enrollment variables. The sync validates them but does not use them to enroll. |
| `inventory_alias` | The name an operator types. Unique inside its tenant. Starts with a letter or digit, then letters, digits, `.`, `_` and `-`, up to 128 characters. |
| `inventory_origin` | The HTTPS origin of the vendor's [API](../glossary.md#api) (application programming interface) for your region. |
| `inventory_credential_ref` | A secret reference to the vendor credential. |

The loader refuses unknown fields, any invalid value, a duplicate
alias inside a tenant, a duplicate site mapping, and one credential reference
shared by two different accounts. The array is at most 1 MiB
([`sync.go`](../../ee/rmm/sync.go), [`site.go`](../../ee/rmm/site.go)).

The credential differs by vendor:

| Vendor | Credential reference resolves to | What probectl does with it |
| --- | --- | --- |
| NinjaOne | A JSON object with `client_id` and `client_secret`. | Requests an OAuth (open authorization) token with the `monitoring` scope and accepts it only if the reply is a bearer token with exactly that scope. Reads `/v2/devices`, 250 devices per page, filtered by both the organization and the location. Rejects any returned device from another organization or location. |
| Datto RMM | A JSON object with `access_token`. | Reads `/api/v2/site/<site UID>/devices` with that token. probectl does not refresh it, so keep the token in your secret store current. Rejects any returned device from another site and any continuation link that leaves the configured site. |

Vendor OAuth documentation
*(unverified here: vendor documentation, outside this repository)*:
[NinjaOne OAuth](https://app.ninjaone.com/apidocs-beta/authorization/flows/client-credentials-flow),
[NinjaOne list devices API](https://app.ninjaone.com/apidocs-beta/core-resources/operations/getDevices),
[Datto RMM API](https://rmm.datto.com/help/en/Content/2SETUP/APIv2.htm).

### Start a sync

The caller needs the `nms.import.write` permission on the routing context.
Three entry points run the same sync:

- **Web UI (user interface).** In the import screen, enter the site alias and select **Sync RMM
  inventory**. The button appears only when the sync is available for that
  tenant ([`NMSImportCard.tsx`](../../web/src/routes/admin/NMSImportCard.tsx)).
- **API.** `POST /v1/nms-imports/live-plans` with
  `context_id`, `instance_ref` set to the alias and `source_kind` set to
  `rmm`. The command `probectl nms-import start-live --body` sends the same
  body ([`nmsimportapi.go`](../../internal/control/nmsimportapi.go),
  [`surfaces.go`](../../internal/cli/surfaces.go)).
- **[MCP](../glossary.md#mcp) (Model Context Protocol).** The tool `nms_import_inventory_sync` takes
  `context_id` and `instance_ref`
  ([`nms_import_tools.go`](../../internal/ai/mcp/nms_import_tools.go)).

A complete sync returns [HTTP](../glossary.md#http) (Hypertext Transfer Protocol) status 201 with the plan ID, the snapshot hash, the row
count and `"state":"sealed"`. The plan holds, for each device, its vendor ID,
its host name if it is valid text, and its [IP](../glossary.md#ip) (Internet Protocol) address if one exists and is not
unspecified, multicast, loopback or link-local. The sealed plan has no review
choices yet ([`inventory.go`](../../ee/rmm/inventory.go),
[`sync.go`](../../ee/rmm/sync.go),
[`discovery.go`](../../internal/nmsimport/discovery.go)).

### Limits and failures

| Limit | Value |
| --- | --- |
| Time for the whole sync | 12 seconds |
| Devices per site | 10,000 |
| Pages per sync | 80 |
| Size of one vendor reply page | 4 MiB |
| Redirects from the vendor | Not followed |

([`nmsimportapi.go`](../../internal/control/nmsimportapi.go),
[`inventory.go`](../../ee/rmm/inventory.go).) A sync that reaches a limit,
reads a device from the wrong site, or cannot resolve the credential returns
HTTP 503 `configured inventory source is unavailable`. An unknown alias, or an
alias in another context or tenant, returns 404
`enabled import source not found in this routing context`. A licence in
the read-only state (after the grace period; during grace the sync still works) returns 403, and no credential is resolved. A failed sync
writes no plan: the plan is published in one step after all vendor reads end.
