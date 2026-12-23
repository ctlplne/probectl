# Deploying the endpoint agent

> - **Kind:** How-to
> - **What it is:** The procedure for putting `probectl-endpoint`, the endpoint [sensor](glossary.md#sensor), on a user's device: write its configuration, enroll it, run it, build the macOS package and Windows installer, update managed devices with a rollout, or send its results to the [message bus](glossary.md#message-bus) instead.
> - **Why it exists:** The endpoint agent runs on laptops that you do not control like servers. It has two delivery routes with different identity rules, and the macOS and Windows packages have a signing and measuring procedure that no other sensor has. This page keeps those steps in one place.
> - **Use it when:** You are rolling the endpoint agent out to a fleet of devices, building a macOS or Windows package, or choosing between the enrolled route and the direct-bus route.
> - **Read before:** [Deploying agents and collectors](deploying-agents.md), for the [control plane](glossary.md#control-plane), the bus and the other sensors, and [Endpoint DEM](endpoint-dem.md), for what the agent measures, which operating systems are supported and what it keeps.
> - **Read after:** [Fleet rollout](ops/fleet-rollout.md), to plan and advance the waves that update managed devices, and [Endpoint DEM](endpoint-dem.md#the-fleet-surface), to read what the devices report.

## How it works

`probectl-endpoint` measures the last mile from a user's own device: the Wi-Fi
link, the gateway and the path to your targets. Its results reach probectl by
one of two routes. You pick the route in the configuration file, and the file
can hold only one of them.

| | Enrolled route (control transport) | Direct-bus route |
| --- | --- | --- |
| Config block | `control:` with `address`, `enrollment_url`, `identity_dir` | `bus:` with `mode`, `brokers` and, on a siloed [tenant](glossary.md#tenant), `namespace` |
| Identity | A short-lived certificate the device earns by redeeming a one-time [enrollment token](glossary.md#enrollment-token) | A registry ID that `POST /v1/collectors/register` returns. No certificate. |
| Where results go | An [mTLS](glossary.md#mtls) (mutual [TLS](glossary.md#tls)) stream to the control plane's agent listener | Straight to [Kafka](glossary.md#kafka) or [NATS](glossary.md#nats), topic `probectl.endpoint.results` |
| Who sets the tenant | The control plane, from the device certificate | The device asserts it. The receiving consumer checks the assertion against the registry. |
| Bus credentials on the device | None | Yes, in `PROBECTL_ENDPOINT_BUS_*` environment variables |
| Rollouts and package delivery | macOS and Windows only | None |

The code enforces the "only one route" rule when it loads the file: a
`control:` block with any `bus:` setting is refused
([`config.go`](../internal/endpoint/config.go), `validate`).
The device then starts on whichever route holds the settings
([`main.go`](../cmd/probectl-endpoint/main.go), `run`).

Two commands both register a device, and they give different results.
`probectl-endpoint enroll` calls `agent.Enroll` and receives an agent-plane
certificate ([`enroll.go`](../cmd/probectl-endpoint/enroll.go)).
`POST /v1/collectors/register` with `plane=endpoint` returns a registry ID
and no certificate. [Agent enrollment](agent/enrollment.md#four-identity-planes)
explains the difference.

### What the enrolled route does

1. `probectl-endpoint enroll` reads the configuration, then reads one
   [enrollment token](glossary.md#enrollment-token) from standard input, and
   redeems it over [HTTPS](glossary.md#tls) (the web protocol over TLS) at `control.enrollment_url`. The identity lands in
   `control.identity_dir`. [Agent enrollment](agent/enrollment.md) owns the
   token rules and the mechanics.
2. The running agent loads that identity, dials `control.address` over mTLS,
   and registers. It stops with an error unless the control plane answers with
   the same tenant and agent IDs as the certificate and advertises the
   endpoint-results capability
   ([`enrolled.go`](../cmd/probectl-endpoint/enrolled.go), `runEnrolled`).
3. From then on, it sends a heartbeat every 30 seconds, streams each sample as
   a result frame, and checks once a minute whether its certificate is past
   two thirds of its life, which starts a renewal
   ([`identity_unix.go`](../cmd/probectl-endpoint/identity_unix.go),
   [`RotationDue`](../internal/agent/identity.go)).
4. The control plane overwrites the tenant and agent on every result with the
   values in the certificate, then publishes it to the tenant's endpoint lane
   ([`service.go`](../internal/agenttransport/service.go), `ingest`,
   `publishEndpointResult`).

The agent does not need root. The packaged Linux unit runs it as the
`probectl-endpoint` user with only the `CAP_NET_RAW` [Linux capability](glossary.md#linux-capability)
([`probectl-endpoint.service`](../deploy/packaging/systemd/probectl-endpoint.service)).
It runs the operating system's own
`traceroute` (or `tracert` on Windows), or traces by itself where Linux has no such command, and reads Wi-Fi state through
`nmcli`, `/proc/net/wireless`, CoreWLAN or `netsh`
([`netprobe_unix.go`](../internal/endpoint/netprobe_unix.go),
[`wifi_linux.go`](../internal/endpoint/wifi_linux.go)).

### What is supported

[Endpoint DEM](endpoint-dem.md) states which operating systems are supported,
and it decides any conflict with this page. The contract row for the endpoint
agent (F16, [`product-contract.json`](contract/product-contract.json)) cites
`TestLinuxEndpointsReachOnlyTheirOwnShippedFleet`, which runs two shipped Linux
collectors, verifies HTTPS measurements through tenant Kafka lanes and reads the
fleet back through the [API](glossary.md#api) (application programming
interface), the command-line tool and the console. That is the direct-bus
route. The row does not cover the enrolled mTLS route or physical Wi-Fi (it
says Wi-Fi has separate evidence). A separate contract row says the same
contract says no signed macOS or Windows build measuring its own executable
identity has been exercised: the managed-endpoint identity in the rollout test
is declared by the test device. Treat the macOS package, the Windows installer
and the rollout steps below as built and tested with stand-in certificates,
not as proven on signed production builds
([`endpoint-package-standins.yml`](../.github/workflows/endpoint-package-standins.yml)).

No [Helm](glossary.md#helm) chart or compose file deploys this agent, because it runs on user
devices. The [RMM](glossary.md#rmm) (remote monitoring and management) kit
does not cover it either ([RMM deployment](ops/rmm-deployment.md)).

## Deploy

### Add one laptop from the console

For one laptop, or a few, there is no file to write. In the console, open
**Endpoints**, press **Add a laptop**, choose Windows, macOS or Linux, and name
the sites to check from there. Send the command it shows to the laptop's user,
who pastes it into PowerShell or a terminal. The page says when the laptop has
joined. You need the `agent.write` permission; the user needs no administrator.

The command downloads the program and runs `probectl-endpoint join`, which:

1. asks the server for its certificate, and goes on only if its fingerprint is
   the one in the command (`--ca-pin`), or, without one, if the computer trusts
   it already;
2. reads the one-time key from standard input, never from the command line, and
   earns the device's certificate with it. The key works once, within an hour;
3. keeps a copy of the program, the identity and the configuration in the
   user's own settings folder;
4. starts the agent now and whenever the user signs in: a Run entry of that
   user on Windows, a LaunchAgent on macOS, a [systemd](glossary.md#systemd) user service on Linux;
5. prints the command that removes all of it.

| | What the user gets |
| --- | --- |
| Windows 10 and later, x64 and Arm64 | the released program. No publisher certificate signs it, so a browser download would warn; this command downloads it without the browser. The project has not run it on Windows. |
| macOS | no download, because macOS refuses programs that no registered developer signed. The command builds it there, which needs Go and Xcode's command line tools. |
| Linux with systemd | the released program. With the `traceroute` package installed it also sees the way through the provider; without administrator rights it cannot trace that itself. |

`probectl-endpoint join` takes `--server`, `--expected-tenant`, `--ca-pin`,
`--name`, `--target` (repeat it for more) and `--grpc-addr`, for an agent
listener that is not the same host on port 9443. Each laptop needs its own key.
For a whole fleet, use the steps below with your device management system.
[Endpoint DEM](endpoint-dem.md#which-systems-the-repository-supports) says what
has been proven on which system.

### Before you start

The steps below follow one example. The tenant is
`11111111-1111-4111-8111-111111111111`, the device is `laptop-001`, the agent
listener is `control.example:8444`, and the HTTPS origin is
`https://control.example:8443`.

You need:

- the tenant's [control plane](glossary.md#control-plane) running with its agent
  [CA](glossary.md#ca) (certificate authority) set up, as
  [Agent enrollment](agent/enrollment.md#one-time-deployment-setup) describes;
- one enrollment token for the device, from your device management system or
  vault. [Agent enrollment](agent/enrollment.md#step-1-mint-an-enrollment-token)
  shows how to mint it;
- the control plane's CA bundle (a PEM, Privacy-Enhanced Mail, text file) on the device;
- a user or service account that will run the agent. Enrollment and the running
  agent must use the same account.

### Step 1: write the configuration

Create the YAML (a plain-text configuration format) file. For the enrolled route:

```yaml
apiVersion: probectl.io/endpoint/v1
tenant_id: 11111111-1111-4111-8111-111111111111
agent_id: laptop-001
control:
  address: control.example:8444
  enrollment_url: https://control.example:8443
  identity_dir: /var/lib/probectl-endpoint/identity
targets: ["https://portal.example"]
```

What the loader checks
([`config.go`](../internal/endpoint/config.go), `validate`):

- `tenant_id` is required. On the enrolled route, every command that loads the
  identity (`enroll`, the running agent and `stage-update`) also requires it to
  be a lowercase UUID (universally unique identifier) in canonical form
  ([`identity.go`](../internal/agent/identity.go), `CheckExistingEnrollment`).
- `control.enrollment_url` must be an [HTTPS](glossary.md#tls) origin.
- The `bus:` block must stay at its defaults.

[Configuration](configuration.md#endpoint--dem-agent-probectl-endpoint) lists
the other checks on `control.address` and `control.identity_dir`.

`targets` has no default. With none set, the agent measures only the local
Wi-Fi link and gateway and probes nothing off the device. Every key and
default lives in
[Configuration](configuration.md#endpoint--dem-agent-probectl-endpoint). The
file can also carry the sampling keys listed there.
Environment variables named `PROBECTL_ENDPOINT_*` override the file.

Enrollment and the running agent read this same file, so they cannot disagree
about the tenant or the identity directory.

### Step 2: enroll the device

Run enrollment as the account that will run the agent. Supply the token on
standard input. The command refuses a token on its command line.

```sh
probectl-endpoint enroll --config "$ENDPOINT_CONFIG" --ca-file "$CONTROL_CA"
```

What happens inside, in order
([`enroll.go`](../cmd/probectl-endpoint/enroll.go)):

1. It loads the configuration and requires a `control.address`.
2. It looks for an identity in `control.identity_dir`. If one exists for the
   configured tenant, it prints `Existing endpoint identity matches the
   configured tenant.` and stops without reading the token. If you pass
   `--ca-file`, the bundle must hold the same trust anchors the device
   recorded, or it stops with `enroll: supplied CA bundle differs from the
   enrolled device's control-plane trust`. An identity for another tenant also
   stops it here. The test
   `TestEndpointEnrollmentChecksExistingTenantBeforeReadingToken` proves that
   none of these paths consume the token.
3. With no identity, `--ca-file` is required, and the file must parse as a CA
   bundle.
4. It reads one token from standard input and redeems it within one minute. The
   token is 128 bytes at most and must be `pjt_` followed by 64 lowercase
   hexadecimal characters ([`identity.go`](../internal/agent/identity.go),
   `ReadEnrollmentToken`).
5. On success it prints `Endpoint enrolled until <time>`, with the time in UTC
   (Coordinated Universal Time) as a timestamp. When the control plane rejects the token, the error carries
   the [HTTP](glossary.md#http) (Hypertext Transfer Protocol) status only (`endpoint enrollment returned HTTP 401`), never the
   response body.

Where the identity lives depends on the operating system. On Linux and macOS
it is a private directory ([Identity files on disk](agent/enrollment.md#identity-files-on-disk)).
On Windows it is one protected record (see [Windows installer](#windows-managed-msi)).

Real output from this build, with the example configuration above:

```text
$ probectl-endpoint enroll
probectl-endpoint: usage: probectl-endpoint enroll --config FILE --ca-file CONTROL_CA_PEM (token on stdin)
$ probectl-endpoint enroll --config endpoint.yaml    # no identity yet, no --ca-file
probectl-endpoint: endpoint enrollment requires --ca-file for this device
```

No successful enrollment is shown, because it needs a live control plane. The
`Endpoint enrolled until` line comes from the code above.

### Step 3: run the agent and check it

Start the agent with the same file.

```sh
probectl-endpoint --config "$ENDPOINT_CONFIG"
```

Before enrollment, the agent stops with
`endpoint: enroll the device before starting its control transport`. A `bus:`
block next to the `control:` block stops it with
`endpoint: control transport requires identity_dir and no direct bus configuration`.

The device is working when `GET /v1/endpoints` lists it with an attribution
verdict, not when the process starts. [Endpoint DEM](endpoint-dem.md#the-fleet-surface)
describes that route. The caller needs the `agent.read` permission.

The agent logs as JSON (JavaScript Object Notation) at `info` by default. Metrics are off in both endpoint modes
unless you set `PROBECTL_ENDPOINT_METRICS_*`, and then both a TLS
certificate and key are required ([Configuration](configuration.md)). With no address
set, the metrics listener takes an operating-system-assigned port on `127.0.0.1`, so each
signed-in user's launcher can run on the same device at once
([`main.go:162-164`](../cmd/probectl-endpoint/main.go)).

### Linux packages and the Ansible role

The Linux package, the [systemd](glossary.md#systemd) unit and its hardening are described in
[Deploying agents](deploying-agents.md#packages-and-systemd). The unit reads
`/etc/probectl/endpoint.yaml`, and its identity directory sits under
`/var/lib/probectl-endpoint`.

The [Ansible](glossary.md#ansible) role `probectl_agents` ([Deploying agents](deploying-agents.md#the-ansible-role))
uses the bus route by default. To use the enrolled route, set these variables
([`defaults/main.yml`](../deploy/ansible/roles/probectl_agents/defaults/main.yml),
[`endpoint-managed.yaml.j2`](../deploy/ansible/roles/probectl_agents/templates/endpoint-managed.yaml.j2)):

| Variable | What it does |
| --- | --- |
| `probectl_endpoint_transport: control` | Selects the enrolled route |
| `probectl_tenant_id` | Becomes `tenant_id` |
| `probectl_agent_id` | Becomes `agent_id`. It defaults to the inventory host name. |
| `probectl_endpoint_grpc_address` | Becomes `control.address`: the agent listener's `host:port` |
| `probectl_control_api_url` | Becomes `control.enrollment_url`; set the HTTPS control-plane origin |
| `probectl_endpoint_targets` | At least one target is required |
| `probectl_endpoint_enroll_ca_file` | Path of the control-plane CA PEM on the device. The role requires it before first contact. |
| `probectl_enroll_ca_source_file` | Optional controller-side public CA PEM; the role copies it to `probectl_endpoint_enroll_ca_file` before first contact. |
| `probectl_enroll_token` | The one-time token, from your vault |

The role requires the state directory to stay `/var/lib/probectl-endpoint` and
writes `identity_dir` as `/var/lib/probectl-endpoint/identity`. It enrolls only
when `cert.pem` is absent from that directory. It runs `probectl-endpoint
enroll` as the service account, passes the token on standard input, and hides
the task output
([`tasks/main.yml`](../deploy/ansible/roles/probectl_agents/tasks/main.yml)).
The installer's Linux plan sets these variables itself
([`install_plan.go`](../internal/cli/install_plan.go); [Install probectl](ops/install-front-door.md)).

The role checks `/readyz` over trusted HTTPS and tests the managed endpoint's
`probectl_endpoint_grpc_address` listener separately. Run the play on one
device before scaling it across the fleet.

### macOS managed package

The source under [`deploy/packaging/macos`](../deploy/packaging/macos) wraps a
CoreWLAN-linked endpoint binary in a signed app and installer. Build on macOS
with cgo on, as the CI job does
([`endpoint-package-standins.yml`](../.github/workflows/endpoint-package-standins.yml)):

```sh
CGO_ENABLED=1 go build -trimpath -o "$MACOS_ENDPOINT_BINARY" ./cmd/probectl-endpoint
```

Then package, notarize, staple and measure the file. The script takes an
existing binary; it neither builds nor notarizes. The `xcrun` lines are Apple
tooling that this repository does not contain or test *(unverified here)*.

```sh
bash deploy/packaging/macos/build-endpoint-pkg.sh \
  --binary "$MACOS_ENDPOINT_BINARY" --version "$NUMERIC_VERSION" \
  --output "$ENDPOINT_PKG" --application-identity "$DEVELOPER_ID_APPLICATION" \
  --installer-identity "$DEVELOPER_ID_INSTALLER"
xcrun notarytool submit "$ENDPOINT_PKG" --keychain-profile "$NOTARY_PROFILE" --wait
xcrun stapler staple "$ENDPOINT_PKG"
xcrun stapler validate "$ENDPOINT_PKG"
/usr/bin/shasum -a 256 "$ENDPOINT_PKG"
```

What the script does and refuses
([`build-endpoint-pkg.sh`](../deploy/packaging/macos/build-endpoint-pkg.sh)):

- `--version` must be three numeric parts, such as `1.2.3`. The output must end
  in `.pkg` and must not exist.
- The identities must start with `Developer ID Application: ` and
  `Developer ID Installer: `. The `--test-unsigned` flag builds an unsigned
  fixture and is not a release path.
- It refuses to run off macOS.
- It checks every Mach-O slice with `otool -arch all -L` for the CoreWLAN
  framework. Without it, it stops: `Build the macOS endpoint with
  CGO_ENABLED=1 and the CoreWLAN framework.`
- It signs the app with the hardened runtime and a timestamp, verifies it,
  builds the package, signs it, and checks the package signature.

The package installs `probectl Endpoint.app` under `/Applications`, with
`LICENSE` and `NOTICE` in `Contents/Resources`, and a launch agent at
`/Library/LaunchAgents/com.probectl.endpoint.plist`. That agent runs
`probectl-endpoint --managed` only in a graphical (Aqua) login session, at
load, and restarts it after an unsuccessful exit with a 30-second throttle. The
package carries no tenant configuration and no token.

In `--managed` mode the agent reads `probectl/endpoint.yaml` under the user's
configuration directory, which is
`~/Library/Application Support/probectl/endpoint.yaml` on macOS. If that file
does not exist, the agent exits with status 0 and does nothing, so your device
management can deliver the file after the package. If the file has no
`control.address`, it stops with `managed endpoint configuration requires
enrolled control transport`.

Deploy the YAML, the CA bundle and the token separately. Enroll as the managed
account (Step 2), then reload the launch agent or wait for the next login.
What Wi-Fi identifiers CoreWLAN returns, and the effect of macOS Location
Services on them, is described in
[Endpoint DEM](endpoint-dem.md#cross-os-collection-matrix); Apple's behavior is
outside this repository *(unverified here)*. Apple documents
[packaging](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution)
and [Location Services](https://developer.apple.com/documentation/CoreLocation/requesting-authorization-to-use-location-services).

Use the [SHA-256](glossary.md#sha-256) (Secure Hash Algorithm, 256-bit) digest of the final, stapled file as the rollout digest and as the
object-store key (see [Update managed devices](#update-managed-devices-with-a-rollout)).

Install the verified package on a test Mac of each target architecture, then
measure the installed executable:

```sh
"/Applications/probectl Endpoint.app/Contents/MacOS/probectl-endpoint" \
  version --executable-identity
```

On a signed, hardened, team-signed build, the command prints `cdhash:` and 40
hexadecimal digits. Use that value as the rollout's `executable_identity`. The
code asks the kernel for the running process's code-directory hash and
requires a signed, hardened-runtime, valid, non-debugged image with a Team ID
([`running_code_darwin.go`](../internal/crypto/running_code_darwin.go)). On an
unsigned local build, the same command fails. Real output from this build:

```text
$ probectl-endpoint version --executable-identity
probectl-endpoint: running code identity unavailable: expected a hardened, team-signed, and undebugged image
```

### Windows managed MSI

Build the endpoint for the target architecture without cgo, as the CI job does:

```powershell
$env:CGO_ENABLED = '0'; $env:GOARCH = 'amd64'   # or 'arm64'
go build -trimpath -o $EndpointBinary ./cmd/probectl-endpoint
```

Then, on a Windows host with Windows Installer, `makecab.exe` and the Windows
SDK SignTool, build and verify the MSI (Windows Installer package)
([`Build-EndpointMsi.ps1`](../deploy/packaging/windows/Build-EndpointMsi.ps1),
[`Test-EndpointMsi.ps1`](../deploy/packaging/windows/Test-EndpointMsi.ps1)):

```powershell
.\deploy\packaging\windows\Build-EndpointMsi.ps1 -Binary $EndpointBinary `
  -Version $NumericVersion -Architecture $Architecture -OutputMsi $EndpointMsi `
  -SignTool $SignTool -CertificateThumbprint $SigningCertificateThumbprint `
  -TimestampServer $TimestampServer
.\deploy\packaging\windows\Test-EndpointMsi.ps1 -Msi $EndpointMsi `
  -ExpectedVersion $NumericVersion -Architecture $Architecture `
  -CertificateThumbprint $PublisherCertificate
```

What the builder enforces: `-Architecture` is `x64` or `Arm64` and must match
the executable's PE header. The version has three numeric parts (major and
minor up to 255, build up to 65535). The timestamp server must be an HTTPS URL
with no credentials. The output must be a new `.msi` path. It signs the
executable and the MSI with SignTool and verifies both signatures.
`-TestUnsigned` builds a fixture only.

The MSI installs for all users under `Program Files\probectl\Endpoint`: the
executable, `LICENSE.txt` and `NOTICE.txt`. It registers a per-machine
`Run` key that starts `probectl-endpoint.exe --managed` when any user signs in.
It has no custom actions and carries no tenant configuration or token. One
upgrade family covers both architectures, so a device holds at most one copy,
and a newer version blocks installing an older one. Uninstall removes the
files and the `Run` key. It does not touch the per-user enrollment.

The verifier reads the embedded cabinet, checks that the executable's SHA-256
matches the digest the MSI declares, and checks the Authenticode signature
against the publisher thumbprint you pass. A signed run prints one JSON line
with four fields: `package_version`, `platform`, `package_digest` and
`executable_identity`. They are different values: the package digest is the
rollout `digest`, and `executable_identity` is the SHA-256 of the signed
executable inside it.

In `--managed` mode on Windows, the agent reads `%AppData%\probectl\endpoint.yaml`
for the signed-in user and exits if the file is absent. Pass the token on
standard input in that user's session. Distribute the MSI with your device management; Intune handles it as a
line-of-business app *(vendor behavior, unverified here)* ([Intune](https://learn.microsoft.com/en-us/intune/app-management/deployment/add-lob-windows);
[SignTool](https://learn.microsoft.com/dotnet/framework/tools/signtool-exe)).

Set `control.identity_dir` to an absolute path on a local fixed NTFS (Windows file system) volume, for
example a new `probectl\identity` directory under the account's local app
data ([`identityfile_windows.go`](../internal/crypto/identityfile_windows.go)).
Windows keeps the private key, certificate and trust roots in one record,
`endpoint-identity.json`. The directory has a protected ACL (access control
list) for the running account and SYSTEM. Enrollment and renewal take an
exclusive lock and replace the whole record. An existing identity for another
tenant is refused before the token is read. Create the configuration directory
with device management and let enrollment create the identity directory.

On Windows, `probectl-endpoint version --executable-identity` prints `sha256:`
and the SHA-256 of the running executable, including its Authenticode bytes. It
first checks that the opened file still backs the loaded image, and it fails
if the file was replaced or the comparison is unavailable
([`running_code_windows.go`](../internal/crypto/running_code_windows.go)).

To retire a device, revoke it in the tenant registry first
([Agent enrollment](agent/enrollment.md#revoking-an-agent)), then remove its
local enrollment.

### Update managed devices with a rollout

A rollout replaces the installer on macOS or Windows devices in approved waves.
The device never trusts the network: the control plane serves only bytes that
match a digest an operator recorded, and the rollout counts a device as updated
only when the device measures the new code itself.

**1. Stage the installer.** Verify the publisher and the detached signature of
the exact file you deliver. Put it in the deployment's object store at the key
below. Only the object-store operator needs access to that store.

| Tenant model | Object key |
| --- | --- |
| Pooled | `tenant/<tenant-uuid>/endpoint-packages/<os>/<arch>/<digest-hex>` |
| Siloed or hybrid | `silo/<tenant-uuid>/endpoint-packages/<os>/<arch>/<digest-hex>` |

`<os>/<arch>` is the platform (`darwin/arm64`, `windows/amd64`) and
`<digest-hex>` is the 64 hexadecimal digits after `sha256:`
([`rollout_endpoint_package.go`](../internal/control/rollout_endpoint_package.go),
[`isolation.go`](../internal/tenancy/isolation.go); the shipped rollout test
places an installer the same way). The package size limit is 64 MiB
([`managed_process.go`](../internal/endpoint/wire/managed_process.go)).

**2. Plan the rollout.** Send `POST /v1/rollouts` as a user with `agent.write`:

| Field | Value |
| --- | --- |
| `version` | The version the devices report. They send their own build version when they register, and a wave completes only for devices registered on this version ([`rollout.go`](../internal/agent/rollout.go), `Verify`). |
| `digest` | `sha256:<digest-hex>` of the installer |
| `verify_method` | The record of how you verified it. It must start with `cosign verify` or `cosign verify-blob`. |
| `endpoint.platform` | `darwin/amd64`, `darwin/arm64`, `windows/amd64` or `windows/arm64` |
| `endpoint.executable_identity` | `cdhash:<40 hex>` for macOS, `sha256:<64 hex>` for Windows. It must differ from `digest`. |

The control plane reads the staged bytes and refuses the plan if they are
missing, empty, too large or do not match the digest
([`rolloutapi.go`](../internal/control/rolloutapi.go);
[`rollout.go`](../internal/agent/rollout.go), `Validate`). The plan includes only
devices that report that platform ([`rollout.go`](../internal/agent/rollout.go), `targets`). [Fleet rollout](ops/fleet-rollout.md) owns waves,
advance, verify, halt and resume.

**3. Stage on the device.** After an operator releases a wave, run this on a
device in it, as the enrolled account:

```sh
probectl-endpoint stage-update --config "$ENDPOINT_CONFIG" \
  --rollout "$ROLLOUT_ID" --output "$LOCAL_INSTALLER"
```

The command works only on macOS and Windows. Before it serves the file, the control plane
([`AuthorizeEndpointRolloutRelease`](../internal/control/rollout_endpoint.go))
requires an agent-plane certificate with a tenant and agent ID, a tenant in
the `active` state, a registry row for that device with the same certificate
name, status `online` and the same reported platform, and a rollout whose
current wave is applying, inside its verification window, with this device in
the wave. It repeats the check before it completes the transfer and fails with
a conflict if the release changed. The device hashes what
it received, compares the SHA-256 with the approved digest, and publishes the
file with a hard link only then. Choose a new output path, in a directory only
the account controls, on a local filesystem that supports hard links (APFS, the Apple file system, or NTFS). If the directory is renamed or replaced, staging fails and the
temporary file is removed
([`endpoint_update.go`](../internal/agent/endpoint_update.go),
[`stage_update.go`](../cmd/probectl-endpoint/stage_update.go)).

**4. Install it.** `stage-update` does not install. Run the operating system's
signature check and your managed installer (your MDM, mobile device management, or Intune) on the staged file.

**5. Verify.** The new process registers with a fresh generation and sends its
executable identity on heartbeats. The wave completes for a device only when
the identity equals the one you declared and the control plane received it in a
heartbeat after the wave's release
([`rollout.go`](../internal/agent/rollout.go), `Verify`). An ordinary heartbeat
cannot renew the evidence, and a restart or an unavailable measurement clears
the old evidence
([`agents.go`](../internal/store/agents.go), `ObserveEndpointProcess`). The
agent and control plane negotiate this as the capability
`agent.endpoint_process.v1` on the existing agent listener, carried in
authenticated RPC metadata. Only macOS and Windows devices take part; a Linux
device sends no process evidence
([`managed_process.go`](../internal/endpoint/wire/managed_process.go)).

### Direct-bus deployment

Use this route when the device cannot reach the agent listener, or you want a
bus consumer to own delivery. Push the single static binary with your MDM, the tool that
distributes software to managed laptops.

1. Register a collector identity: `POST /v1/collectors/register` or
   `probectl-control register-collector --plane endpoint`
   ([Deploying agents](deploying-agents.md#register-bus-collectors)). Keep the
   response's `agent_id` and `tenant_id`, and `config.bus.namespace` when it is
   present (a siloed lane only). A tenant ID alone is
   not enrollment.
2. Put them in the configuration, with `bus:` instead of `control:`:

   ```yaml
   apiVersion: probectl.io/endpoint/v1
   tenant_id: 11111111-1111-4111-8111-111111111111
   agent_id: <agent_id from the registration response>
   bus:
     mode: nats
     brokers: ["tls://nats.example:4222"]
   targets: ["https://portal.example"]
   ```

3. Set the broker credentials in the environment, not in the file:
   `PROBECTL_ENDPOINT_BUS_TLS_*` and `PROBECTL_ENDPOINT_BUS_SASL_*`
   ([Configuration](configuration.md#agentbus-tlssasl-ebpf-endpoint-flow-and-device-agents)).

Choose Kafka or the durable lightweight NATS JetStream bus. A standalone
endpoint cannot deliver through the in-process `memory` bus, because no
consumer in its process reads it. Use a networked bus even on one node. The agent logs a
warning when `bus.mode` is `memory`
([`bus.go`](../internal/bus/bus.go), `WarnIfInProcess`).

## Failure modes

| You see | Cause | Fix |
| --- | --- | --- |
| `endpoint enrollment requires --ca-file for this device` | No identity yet and no CA bundle | Pass `--ca-file` |
| `enroll: supplied CA bundle differs from the enrolled device's control-plane trust` | The device is enrolled against another CA | Pass the original bundle, or revoke and re-enroll |
| `enroll: existing identity does not match the expected tenant` | `tenant_id` differs from the certificate in `identity_dir` | Fix `tenant_id`, or use a new identity directory |
| `enroll: existing identity is incomplete or cannot be used`, or `... certificate is invalid or expired` | The identity directory is non-empty but unusable. Enrollment never replaces it. | Remove the directory after you revoke the device, then enroll again |
| `enroll: an identity directory and canonical expected tenant UUID are required` | `tenant_id` is not a lowercase canonical UUID, or `control.identity_dir` is empty. | Fix `tenant_id` and `control.identity_dir` in the endpoint config |
| `endpoint enrollment returned HTTP 401` | The token is wrong, used or expired | Mint a new token ([Agent enrollment](agent/enrollment.md)) |
| `endpoint: enroll the device before starting its control transport` | The agent started before enrollment | Run Step 2 |
| `endpoint: control transport requires identity_dir and no direct bus configuration` | `control:` and `bus:` are both set | Keep one route |
| `endpoint: control plane did not accept enrolled endpoint results for this identity` | The control plane answered with other IDs or does not advertise endpoint results | Check that every control replica runs a build with enrolled endpoint delivery, and that its bus and database are configured |
| `stage-update requires a managed macOS or Windows endpoint` | `stage-update` on Linux | Update Linux packages with the Ansible role |
| `running code identity unavailable: …` | An unsigned, ad-hoc, debugged or replaced build, or no kernel measurement | Measure the signed, installed build |
| The device never appears in `GET /v1/endpoints` | Unregistered bus identity, a `memory` bus, or no targets | Check the registration, the bus mode and `targets` |

## Reference

**Commands** ([`main.go`](../cmd/probectl-endpoint/main.go)):

| Command | Purpose |
| --- | --- |
| `probectl-endpoint --config FILE` | Run the agent. `PROBECTL_ENDPOINT_CONFIG` supplies the default path. |
| `probectl-endpoint --managed` | Run with the user's `probectl/endpoint.yaml`; exit 0 if it is absent |
| `probectl-endpoint enroll --config FILE --ca-file PEM` | Redeem a token read from standard input |
| `probectl-endpoint stage-update --config FILE --rollout ID --output FILE` | Download an approved installer (macOS, Windows) |
| `probectl-endpoint version` | Print the build version |
| `probectl-endpoint version --executable-identity` | Print the measured identity of the running executable (macOS, Windows) |

**Paths**:

| What | Path |
| --- | --- |
| Linux config | `/etc/probectl/endpoint.yaml` |
| Linux identity | `/var/lib/probectl-endpoint/identity` |
| macOS config | `~/Library/Application Support/probectl/endpoint.yaml` |
| macOS app | `/Applications/probectl Endpoint.app` |
| macOS launch agent | `/Library/LaunchAgents/com.probectl.endpoint.plist` |
| Windows config | `%AppData%\probectl\endpoint.yaml` |
| Windows install | `Program Files\probectl\Endpoint` |

The default ports are not fixed by the agent: you set `control.address` and
`control.enrollment_url`. Privacy settings, such as keeping the access-point
MAC address or public hop addresses, are off by default and documented in
[Endpoint DEM](endpoint-dem.md#privacy--it-runs-on-someones-personal-device)
and [Configuration](configuration.md#endpoint--dem-agent-probectl-endpoint).
