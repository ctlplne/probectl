# Staged fleet rollout

> - **Kind:** Operations
> - **What it is:** The procedure for moving agents that are already enrolled to a new version, one wave at a time. The [control plane](../glossary.md#control-plane) plans the waves from the agent registry and proves each wave from the same registry. Your own tool ([Helm](../glossary.md#helm), [Ansible](../glossary.md#ansible) or a device manager) applies each wave.
> - **Why it exists:** A bad release should reach a few agents first and stop there. The control plane releases one wave, checks what the agents report, and halts the whole rollout when a wave fails.
> - **Use it when:** You upgrade or roll back a fleet of enrolled agents and want the control plane to plan the waves and verify each one. For a first install, or an upgrade driven by an install plan, use the install front door instead.
> - **Read before:** [Install probectl: start here](install-front-door.md) — it owns the installer's own site waves, approvals and exit codes, which are a different mechanism.
> - **Read after:** [Verifying release artifacts](verify-artifacts.md) — how to check the signature of what you deploy.

## How this page relates to the install front door

Two mechanisms move [sensors](../glossary.md#sensor) to a new version. They do not share state.

| | [Install front door](install-front-door.md) | This page |
| --- | --- | --- |
| Who plans the waves | `probectl install plan`, from your sites file | The control plane, from the agent registry |
| Who applies a wave | `probectl install run` | Your tool: Helm, Ansible or a device manager |
| What proves a wave | A fresh connection and measurement from each sensor | The registry: target version, executable digest and a fresh heartbeat |
| Command | `probectl install upgrade` | `probectl rollout` |

Wave sizes, approvals, blast radius, verify minutes and exit codes of the
installer live in the [install front door](install-front-door.md) and the
[install reference](install-reference.md). This page does not repeat them.

## How it works

The control plane never changes an agent. It does two jobs around your tool.
Before a wave it **plans**: it reads the registry and splits the agents into
waves. After a wave it **verifies**: it reads the registry again and checks that
every agent in the wave runs the new code. There is no agent self-update channel: nothing in an agent fetches or runs new code, so update authority
stays with your orchestrator
([`internal/agent/rollout.go`](../../internal/agent/rollout.go)).

Four words carry the model:

- A **wave** is one slice of the fleet upgraded together.
- A **[canary](../glossary.md#canary)** is the deliberately small first wave. It meets a bad release
  while few agents run it.
- The **agent registry** is the control plane's per-[tenant](../glossary.md#tenant)
  record of agents: version, platform and last heartbeat (the periodic "still
  alive" check-in).
- A **digest pin** deploys by content hash (`@sha256:...`). A tag is a movable
  label. A digest names one artifact.

Think of a railway timetable. Each wave is a train. The next train never leaves
until every car of the last one is confirmed arrived. One missing car
stops the schedule until a person records why.

### Where the version comes from

Agents report their own version. The [gRPC](../glossary.md#grpc) agent sends it when it enrolls. Bus
collectors (flow, device, [eBPF](../glossary.md#ebpf), endpoint) send it in every batch. The
[BMP](../glossary.md#bmp) listener sends it in its heartbeat ([`main.go`](../../cmd/probectl-bmp-listener/main.go)).

The gRPC agent (`probectl-agent`) also measures the
[SHA-256](../glossary.md#sha-256) of the executable it runs, once at start. It
sends that digest and its platform with every registration and heartbeat on its
[mTLS](../glossary.md#mtls) channel. The control plane stores both on the agent's tenant-scoped
registry row, with the time it last saw them. The version string alone never
completes a wave, because an old or tampered binary can carry any label.

### Waves and cohorts

The planner assigns each agent to a **cohort** by hashing the agent id into
one of 100 buckets
([`CohortOf`](../../internal/lifecycle/fleet.go)). The default split is 5
canary, 20 early and the rest main. The same id always lands in the same
cohort, so membership cannot change during a rollout. `canary_percent` and
`early_percent` in the create request change the split.

Buckets below `CanaryPercent` are canary, the next `EarlyPercent` are early, and
the rest are main. The percentages are shares of hash buckets, so a small fleet
can land a different share in each cohort than the nominal split. The
`lifecycle` package also holds a `Rollout` type with a `Stage` and an unexported
`desiredVersion` method
([`fleet.go`](../../internal/lifecycle/fleet.go)). Nothing in the control plane
calls them. The live pace is the plan's wave status: `pending`, `applying`,
`complete` or `halted`. There is no Stage setting in the [API](../glossary.md#api).

Planning leaves out an agent that is already on the target. It also lists agents
whose last heartbeat is older than the heartbeat limit (five minutes) under
`skipped_offline` instead of blocking a wave they cannot pass. They take the
target on the next rollout.

### What planning refuses

Planning fails closed. It refuses a plan when:

- the artifact record lacks a version, a digest of the form `sha256:<64 hex>`,
  a verification method that names `cosign verify` or `cosign verify-blob`, or
  a verifier;
- the target version is outside the default skew window against the control plane;
- no live agent needs the target.

Two checks use the skew policy, with different settings. Planning uses the
default policy: a window of one minor version on either side, within the same major version, and no floor
([`rolloutapi.go`](../../internal/control/rolloutapi.go)). Agent registration
uses the keys `PROBECTL_AGENT_SKEW_WINDOW` and `PROBECTL_AGENT_MIN_VERSION`
([Configuration](../configuration.md) has their defaults). An agent outside that
window, on a different major version, below the floor or with an unparseable
version is refused at registration with gRPC `FailedPrecondition`, which means
"upgrade required"; retrying does not help
([`service.go`](../../internal/agenttransport/service.go) lines 221-230). A
development build on either side skips the check
([`Policy.Check`](../../internal/lifecycle/version.go) lines 128-152). Because the two can
differ once you change the keys, planning and registration can disagree: a
plan can pass and its agents still be refused at registration, or a plan can
be refused that registration would accept.

## Run a rollout

### Before you start

1. Load an operator token into `PROBECTL_API_TOKEN`. Creating and driving a
   rollout needs `agent.write` (list and get need `agent.read`)
   ([routes](../../internal/control/v1.go)). Do not pass it with `--token`: that
   puts it in the process list.
2. Scripts may send one `X-Probectl-Tenant` header. The server compares it with
   the authenticated tenant and refuses a mismatch. `--tenant "$TENANT_ID"` sets it.
3. Run `probectl rollout` with no subcommand to list `create`, `get`, `list`, `advance`, `verify`, `halt` and `resume`.

### Step 0: Verify the artifact and record it

Confirm the artifact came from this repository's release workflow before you
plan. [Verifying release artifacts](verify-artifacts.md) owns the checks. Two
kinds verify differently:

- **Container images** are signed by [cosign](../glossary.md#sigstore) by
  digest and carry provenance and a software bill of materials. Resolve the
  exact digest, then verify that digest:

  ```sh
  TAG=v0.7.4
  IMG=ghcr.io/ctlplne/probectl-ebpf-agent:${TAG#v}
  DIGEST="$(docker buildx imagetools inspect "$IMG" --format '{{.Manifest.Digest}}')"
  cosign verify \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    --certificate-identity "https://github.com/ctlplne/probectl/.github/workflows/release.yml@refs/tags/${TAG}" \
    "ghcr.io/ctlplne/probectl-ebpf-agent@${DIGEST}"
  ```

- **VM binaries** are signed keyless. Run the `cosign verify-blob` checks in
  [Verifying release artifacts](verify-artifacts.md) against the binary and
  the signed `checksums.txt`.

Record the digest and the method you used. The control plane stores the
signed-in operator as the verifier and checks that the method names a cosign
verify command. It cannot run the check for you.

### Step 1: Plan

```sh
probectl --url "$PROBECTL_URL" --tenant "$TENANT_ID" \
  rollout create --body '{
    "version": "v0.7.4",
    "digest": "sha256:<exact artifact digest>",
    "verify_method": "cosign verify-blob ...",
    "canary_percent": 5,
    "early_percent": 20
}' \
  --executable "linux/amd64=sha256:<agent binary digest for amd64>" \
  --executable "linux/arm64=sha256:<agent binary digest for arm64>"
```

The command calls `POST /v1/rollouts` and prints the rollout as JSON, including
its `id`. The response carries each wave's cohort, agent count and status, plus
a `progress` line shaped `rollout to <version> (<digest>): <cohort>[<count>]=<status> ...`.
Agent ids appear only in `stragglers` and `skipped_offline`.

Each `--executable <os>/<arch>=sha256:<hex>` records the SHA-256 of the agent
binary for one platform. It fills the `executables` object of the body. Take the
value from what you verified in step 0:

- **Virtual machine (VM) binaries:** the binary's line in the release's signed `checksums.txt`.
- **Container images:** hash the agent binary inside the digest-verified image.

`digest` is what your tool deploys (the image or package digest).
`executables` is what verification compares.

A rollout with `executables` targets the gRPC agents on those platforms. It
leaves out managed endpoint devices, agents measured on a platform with no
digest, and the rows the registry records as bus collectors or BMP listeners
(collectors run other binaries and cannot report the measurement). The response
counts the collectors in `excluded_collectors`, and the console shows "Collectors
left out". A collector registered before that record existed stays in the plan
and holds its wave until it registers again. A gRPC agent that has reported no
measurement yet stays in the plan, so a fleet can move onto a build that
measures. A rollout without `executables` takes every registry row, but it has
nothing to compare a measurement with, so its waves cannot complete (see step 3).

For a managed endpoint wave the plan carries an installer SHA-256, a platform
and the expected running executable identity instead of `executables`. A single
rollout does one kind or the other, never both
([`Validate`](../../internal/agent/rollout.go)). The endpoint runbook covers the
install side: [Deploy the endpoint agent](../endpoint-deploy.md#deploy).

### Step 2: Advance one wave

```sh
probectl --url "$PROBECTL_URL" --tenant "$TENANT_ID" \
  rollout advance "$ROLLOUT_ID"
```

`Advance` releases exactly one wave and starts its verify window (default 15
minutes). It refuses while a wave is unverified, so waves never overlap or skip.
Advance changes only the recorded state from pending to applying. Then you apply
that wave with your tool, by digest:

- **[Kubernetes](../glossary.md#kubernetes):** the agent chart renders a
  [DaemonSet](../glossary.md#daemonset) for the eBPF agent. Run `helm upgrade
  probectl-agent deploy/helm/probectl-agent --reuse-values --set
  image.tag="<version>@sha256:<digest>"`. The chart refuses a tag without a
  digest ([`values.yaml`](../../deploy/helm/probectl-agent/values.yaml)). Scope a
  wave with `nodeSelector` or one release per ring. The chart also renders a
  Kyverno image-integrity policy (Kyverno is a Kubernetes admission controller), so admission checks the
  release signature on that digest. A new `image.repository` or attestor needs
  the policy re-applied first; see [Image-integrity
  admission](image-admission.md#image-integrity-admission-kubernetes).
- **VMs:** run `sudo deploy/agent/install.sh --release-tag v<version> ./probectl-ebpf-agent-<version>` on
  the wave's hosts, after `cosign verify-blob`.
- **Managed endpoints:** advancing also makes the pinned installer eligible for
  `probectl-endpoint stage-update` on enrolled devices of that tenant. A person
  or device manager still runs the installer.
- **Ansible:** the `probectl_agents` role checks the registry after install,
  below.

### Step 3: Verify from the registry

```sh
probectl --url "$PROBECTL_URL" --tenant "$TENANT_ID" \
  rollout verify "$ROLLOUT_ID"
```

A wave completes only when every member shows all of these, observed after the
wave was released and within the last five minutes:

- the target version;
- for a gRPC agent, a measured executable digest equal to the `executables`
  digest for its platform; for a managed endpoint, the expected platform and
  running executable identity;
- a fresh authenticated heartbeat.

Each agent that falls short is a **straggler**, named with a reason: not on the
target version, no measurement, a platform the rollout has no digest for, another
executable than expected, a measurement from before the release, or missing from
the registry. `rollout verify`, `GET /v1/rollouts/{id}` and the console list
stragglers. A rollout created without `executables` gives its members the reason
`has not reported the deployed artifact digest`.

`probectl_agent_executable_measurements_total` counts gRPC agent registrations by
`outcome`: `measured`, `absent` or `rejected` ([`server.go`](../../internal/agenttransport/server.go)).
Collectors installed through the install front door upgrade with `probectl
install upgrade`.

**Ansible check.** The `probectl_agents` role confirms `systemctl is-active`,
then reads `GET /v1/agents/{id}` and waits for `agent_version` to equal the
expected version, `status` to be `online`, and `last_seen_at` to be newer than
the start of the check. It needs `probectl_control_api_url`,
`probectl_control_api_token` (an `agent.read` token from a vault) and
`probectl_registry_agent_id`. Optional:
`probectl_registry_expected_version` and
`probectl_registry_heartbeat_freshness_seconds` (default 300). Missing
credentials or a stale row fail the play
([`defaults/main.yml`](../../deploy/ansible/roles/probectl_agents/defaults/main.yml),
[`tasks/main.yml`](../../deploy/ansible/roles/probectl_agents/tasks/main.yml)).

### Step 4: Halt on error

When the verify window ends with any straggler, Verify halts the whole rollout,
names the agents, and records the halt and its audit event. A halted rollout
accepts neither Advance nor Verify until Resume. You can also halt by hand:

```sh
probectl --url "$PROBECTL_URL" --tenant "$TENANT_ID" \
  rollout halt "$ROLLOUT_ID" --body '{"reason":"canary error budget burned"}'
```

### Step 5: Resume

After you fix the cause (roll the node back, replace it, or correct the
artifact), Resume returns the failed wave to applying with a fresh window.

```sh
probectl --url "$PROBECTL_URL" --tenant "$TENANT_ID" \
  rollout resume "$ROLLOUT_ID" --body '{"reason":"node replaced and heartbeat healthy"}'
```

If you send a body, `reason` must not be blank. The console requires a written
reason for both Halt and Resume.

### Roll back

Plan a new rollout to the previous version, which you have already verified.
The skew window that let old and new agents coexist going forward lets them
coexist going back. Planning still refuses a target outside the window.

## Run it from the console

**Admin & Settings** has two layers. They are not deploy buttons: the web
application holds no agent-update endpoint, artifact URL or executable.

1. The **Agents** table is read-only evidence. `GET /v1/agents` joins each
   registry row to the tenant's newest rollout membership and derives one
   readiness state per agent ([`agentfleet.go`](../../internal/control/agentfleet.go)).
   The console labels are Ready, Stale heartbeat, No heartbeat, Capability
   unavailable, Version skew and Health unavailable; the API also reports
   `identity_expired` and `identity_renewal_overdue`. Each row carries one next
   safe action, which is advice only.
2. **Staged rollout control** loads `GET /v1/rollouts` and shows every wave, its
   agent count, the digest pin, progress and halt evidence. You can Advance,
   Verify, Halt or Resume an existing plan. Each action opens a confirmation
   that repeats the rollout id, target and wave. Halt and Resume stay disabled
   until you write a reason. Planning has no console control: you create plans
   with the CLI or API.

If rollout storage is unavailable, the Agents table stays visible and rollout
evidence shows as unavailable.

![Staged rollout console showing canary, early, and main wave status](images/fleet-rollout-console.jpg)

![Human-gated halt confirmation with an operator audit reason](images/fleet-rollout-human-gate.jpg)

After a Halt, the applying wave turns red, Advance and Verify are disabled, and
Resume is the only forward action.

![Halted rollout with server evidence and explicit Resume control](images/fleet-rollout-halted.jpg)

To reproduce the screenshots without tenant credentials, run the Vite
development server on loopback port 4174, then run `node
scripts/web_rollout_fixture.mjs` from the repository root and open
`http://127.0.0.1:4175/admin`. The fixture serves fixed, same-origin API shapes
for documentation only.

## Properties you can rely on

| Property | Where it is enforced |
|---|---|
| Verified artifacts only | the plan refuses without digest, method and verifier; deploys are by digest |
| No self-update | nothing in the agent fetches code; the orchestrator applies waves |
| Skew gate stays green | the plan refuses any target outside the skew window against the control plane |
| Deterministic waves | stable-hash cohorts, fixed at plan time, with sorted membership |
| No overlap, no skipping | Advance refuses while a wave is unverified |
| Running code, not a label | a gRPC agent's wave completes on its measured executable digest |
| Halt on error | stragglers or dark agents past the window freeze the rollout |
| Mixed versions are safe | the skew window lets old and new agents coexist throughout |

## Staged fleet rollout (cohorts + pace)

This section moved. Cohorts, the default split and the pace of a rollout are
described in [Waves and cohorts](#waves-and-cohorts).

## When a wave halts

The halt message names each straggler and its reason. Fix the cause on that
host, then Resume.

| Reason in the message | Meaning |
| --- | --- |
| `still on <version>` | The agent never took the new version. |
| `has not reported a measured executable digest` | The agent runs a build that does not measure, or has not registered since the upgrade. |
| `runs executable ... not the expected ...` | The label matches but the binary differs. Compare what you deployed with the digest from step 0. |
| `no heartbeat for ... dark after upgrade?` | The agent upgraded and then went quiet. |
| `missing from the registry` | The agent row is gone. |

The `ProbectlAgentDarkFleet` [alert](../glossary.md#alert) points here; see [Self-alerts](../runbooks/probectl-self-alerts.md).
