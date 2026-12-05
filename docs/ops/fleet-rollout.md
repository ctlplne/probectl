# Staged fleet rollout

> **Start with the [install front door](install-front-door.md).** `probectl
> install` rolls sensors out and upgrades them in human-approved waves, and
> proves a fresh connection and measurement for each site. The model below is
> an [advanced operation](../advanced-operations.md) for fleet controllers
> that drive their own cohorts from the agent registry; those cohorts are
> separate from the installer's site waves.

## What this is

How a fleet of probectl agents moves to a new version: in **waves**, from
**verified, digest-pinned** artifacts, with the agent registry **confirming**
every wave, and any failure **halting the train**. The goal is that a bad
version reaches a small canary first and stops there, instead of taking out
the whole fleet at once.

Terms, quickly. A **wave** is one slice of the fleet upgraded together. A
**canary** — named for the coal-mine bird — is the deliberately small first
wave that meets trouble while trouble is still small. A **digest pin** means
deploying by content hash (`@sha256:…`) instead of by tag: a tag is a movable
label that can be repointed at different bytes, while a digest names exactly
one artifact, forever. The **agent registry** is the control plane's
per-tenant record of agents, their versions, and their last **heartbeat** (the
periodic "still alive" check-in). Versions come from the agents themselves: the gRPC
agent reports it at enrollment, bus collectors (flow, device, eBPF, endpoint) in
every batch they publish, the BMP listener in its heartbeat. **Skew** is the version distance between the
control plane and an agent. The shape of the whole process is a railway
timetable: each wave is a train that departs alone, the next never leaves
until every car of the previous one is confirmed arrived, and one missing car
stops the entire schedule until a human signs the incident book.

## The model — and what is deliberately absent

There is no agent self-update channel. Update authority stays with the operator's
orchestrator (Helm, `install.sh`, or your device manager). The control plane
**plans** waves from the agent registry and **verifies** the result against that
registry. For managed macOS and Windows endpoints it can serve a wave's approved
installer to an enrolled device through `probectl-endpoint stage-update`. The
operator or device manager invokes that command to stage the verified file and
separately runs the installer.
See [the endpoint deployment runbook](../endpoint-deploy.md#deploy).

The engine is `internal/agent/rollout.go` — a pure, fully-tested state machine
(plan → advance → verify → resume) that operator tooling drives; the agent
registry is both its only input and its only evidence. It builds
**deterministic waves** from the lifecycle cohorts — canary (~5% of the fleet)
→ early (~20%) → main (the rest) — fixed at plan time by a stable hash of each
agent's id (the same id always lands in the same cohort, so membership can
never flap mid-rollout), with agents already on the target version excluded.
Planning **fails closed** on three things:

- an artifact with no recorded signature verification (you must verify it first);
- a target version outside the supported N/N-1 version-skew window against the
  control plane (the skew gate, `internal/lifecycle.Policy.Check`, accepts ±1
  minor — so an agent one minor ahead of or behind the control plane is fine);
- an empty or already-up-to-date fleet (nothing to do).

The same skew policy is also enforced **live**, independent of any rollout: an
agent outside the window is refused at registration with gRPC
`FailedPrecondition` ("upgrade required" — retrying without upgrading won't
help). The window is configurable (`PROBECTL_AGENT_SKEW_WINDOW`, default 1),
`PROBECTL_AGENT_MIN_VERSION` force-retires anything older than an explicit
floor, and development builds skip the check.

## Operator flow

### Fleet health action center and rollout control

The tenant **Admin & Settings** page has two deliberately different layers:

1. The **Agents** table is the read-only evidence layer. `GET /v1/agents` joins
   each RLS-scoped registry row to that tenant's newest persisted rollout
   membership and derives one honest readiness state: fresh, stale, never
   connected, capability unavailable, or version skew. Each row includes
   heartbeat age and reason, control/agent version evidence, reported
   capabilities, rollout cohort/state/target, the last known failure, and
   exactly one safe next action.
2. **Staged rollout control** loads existing plans from `GET /v1/rollouts` and
   renders every fixed wave, agent count, digest pin, current server progress,
   halt evidence, and the most recent action receipt from this browser session.
   It can Advance, Verify, Halt, or Resume an existing plan through the matching
   `/v1/rollouts/{id}/...` endpoint. Every mutation opens a human confirmation;
   Halt and Resume also require a written audit note.

Neither layer is a deploy button. The web application has no agent-update
endpoint, artifact URL, script, executable, or hidden autonomous action.
**Advance changes the audited state machine from pending to applying.** For a
managed endpoint wave that also makes the pinned installer eligible for staging
from the tenant's control plane. A human still directs the install through Helm,
Ansible, or a device manager. **Verify** then reads the live, tenant-scoped
registry for the target version, artifact evidence, and a fresh authenticated
heartbeat. If rollout storage is unavailable, Admin keeps the registry rows
visible and labels rollout evidence unavailable.

### Web-console walkthrough

The control card uses the same cards, status dots, compact badges,
keyboard-focus treatment, and always-visible tenant indicator as the rest of the
operator console. Start at **Admin & Settings → Staged rollout control**. The
overview answers four questions without opening another page: which digest is
fixed, which wave is applying, how many agents are in every wave, and what the
registry health gate will check.

![Staged rollout console showing canary, early, and main wave status](images/fleet-rollout-console.jpg)

Choose an enabled action. Nothing is sent until the confirmation dialog is
submitted. The dialog repeats the rollout id, verified target, current wave, and
the non-execution boundary. Halt and Resume keep the confirmation disabled until
the operator writes an audit reason.

![Human-gated halt confirmation with an operator audit reason](images/fleet-rollout-human-gate.jpg)

After Halt, the applying wave turns red, the server-provided halt reason and
receipt are visible together, Advance and Verify are disabled, and Resume is the
only forward action. Resume opens the same human gate and requires a remediation
note; it never happens automatically.

![Halted rollout with server evidence and explicit Resume control](images/fleet-rollout-halted.jpg)

The screenshots are reproducible without tenant credentials or outbound calls:
run the Vite development server on loopback port 4174, then run
`node scripts/web_rollout_fixture.mjs` from the repository root and open
`http://127.0.0.1:4175/admin`. The fixture proxies the real application and
serves deterministic, same-origin API shapes only for documentation capture.

### 0. Verify the artifact — and record it

Per [verify-artifacts.md](verify-artifacts.md), confirm the artifact was built
by this repository's release workflow before you plan anything. The two
artifact kinds verify differently:

- **Container images** are **cosign-keyless signed by digest** and also carry
  **SLSA provenance + SBOM attestations**. Provenance is a signed build receipt
  naming the workflow and commit that produced the image; an SBOM — software
  bill of materials — is its ingredient list; an attestation is such a
  statement signed and attached to the image. Resolve the exact digest you will
  deploy and verify that digest before planning:

  ```sh
  TAG=v0.7.4
  IMG=ghcr.io/ctlplne/probectl-ebpf-agent:${TAG#v}
  DIGEST="$(docker buildx imagetools inspect "$IMG" --format '{{.Manifest.Digest}}')"
  cosign verify \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    --certificate-identity "https://github.com/ctlplne/probectl/.github/workflows/release.yml@refs/tags/${TAG}" \
    "ghcr.io/ctlplne/probectl-ebpf-agent@${DIGEST}"
  ```

- **VM binaries** are **cosign-keyless signed** — signed via a short-lived
  certificate tied to the release workflow's identity, so there is no
  long-lived signing key to steal. Run the `cosign verify-blob` checks from
  [verify-artifacts.md](verify-artifacts.md) against the binary and the signed
  `checksums.txt` — the identity pin proves the signature chains to this
  repository's release workflow running on a release tag.

Record the exact **digest** and the **method** after you verify the signature.
Use `cosign verify` for an image and `cosign verify-blob` for a VM binary.
The controller records the signed-in operator as verifier. It checks the
record's method when planning. The operator performs the signature check.

### 1. Plan

Snapshot the fleet from the registry (`GET /v1/agents`) and plan. Waves render
like `canary[3]=pending early[11]=pending main[46]=pending`. The wave
membership — the exact agent ids in each wave — is the orchestrator's worklist.
Planning excludes a current agent once the registry has both the target
version and a fresh measurement of the expected executable. A same-version
rebuild with a different executable digest remains eligible for the rollout.
A rollout that carries executable digests plans the gRPC agents on those
platforms. Managed endpoint devices and agents measured on a platform the
rollout carries no digest for are left out. An agent that has not reported a
measurement yet stays in, so a fleet can move onto a measuring build.
Agents whose last heartbeat is older than the heartbeat SLO at planning time —
offline before the rollout, or never connected — are left out of the waves and
listed under `skipped_offline` (they take the target on the next rollout once
they are back) instead of blocking a wave they can never verify. A rollout
artifact digest must be the exact `sha256:<64 hex>` the orchestrator deploys.
Planning remains deliberately **CLI + API + runbook**: an operator verifies the
artifact and fixes cohort membership before anything appears in the web console.
For native endpoints, the plan records the **installer SHA-256**, **endpoint
platform**, and **expected running executable identity**. The console shows
all three in the review panel and when confirming a decision.

Browser fleet and rollout requests include the tenant the operator is viewing
in `X-Probectl-Tenant`. The server compares it with the authenticated tenant
and refuses a mismatch or multiple header values. Scripts and API clients can
send one optional assertion. Load the operator token from your secret store into
`PROBECTL_API_TOKEN` before the commands below; do not pass it with `--token`,
which would expose it in process arguments.

```sh
probectl --url "$PROBECTL_URL" --tenant "$TENANT_ID" \
  rollout create --body '{
    "version": "v0.2.1",
    "digest": "sha256:<exact artifact digest>",
    "verify_method": "cosign verify-blob ...",
    "canary_percent": 5,
    "early_percent": 20
}' \
  --executable "linux/amd64=sha256:<agent binary digest for amd64>" \
  --executable "linux/arm64=sha256:<agent binary digest for arm64>"
```

Each `--executable <os>/<arch>=sha256:<hex>` records the SHA-256 of the agent
**binary** for one platform. It fills the `executables` object of the request
body, which you can also write directly. Take the value from the artifact you
verified in step 0:

- **VM binaries**: the binary's line in the release's signed `checksums.txt`.
- **Container images**: hash the agent binary inside the digest-verified
  image, for example `docker create` the image by digest, `docker cp` the
  binary out and run `sha256sum` on it.

`digest` stays the artifact your orchestrator deploys by (the image or package
digest). `executables` is what verification compares.

The command calls `POST /v1/rollouts`; use `--json` when a script needs the
returned rollout id exactly.

### 2. Advance one wave

`Advance` releases exactly **one** wave (never two, never out of order) and
starts its verify window (default 15 m) — the train departs, and the clock for
confirming its arrival starts. Apply that wave with your orchestrator,
**by digest**:

```sh
probectl --url "$PROBECTL_URL" --tenant "$TENANT_ID" \
  rollout advance "$ROLLOUT_ID"
```

- **Kubernetes** (the agent chart): `helm upgrade probectl-agent
  deploy/helm/probectl-agent --reuse-values --set
  image.tag="<version>@sha256:<digest>"`. Scope a wave to a set of nodes with
  `nodeSelector` or a separate release per ring. The chart renders the Kyverno
  image-integrity policy by default, so admission also enforces the
  release-workflow cosign signature on that digest. A version bump leaves the
  policy unchanged; a wave that changes `image.repository` (a new mirror) or the
  attestor must re-apply the policy first — the chart refuses the upgrade until
  it is live and Ready ([Image-integrity admission](image-admission.md#image-integrity-admission-kubernetes)). Use
  `deploy/admission/probectl-agent-image-integrity.kyverno.yaml` only when your
  GitOps flow manages admission policy separately from the workload chart.
- **VMs**: `sudo deploy/agent/install.sh ./probectl-ebpf-agent-<version>` on the
  wave's hosts (after `cosign verify-blob`).

### 3. Verify from the registry — the agents are the evidence

Every wave member needs the **target version** and a **fresh authenticated
heartbeat** after wave release, seen within the last five minutes. Agent
rollouts verify the **measured executable digest**. Managed endpoint rollouts verify
the platform and **running executable identity** measured on the enrolled device.
The staged installer checksum identifies the package and is checked before the
device accepts the file. Missing or mismatched evidence appears in the straggler
list. An unverified wave halts when its verification window expires.

The gRPC agent (`probectl-agent`) measures the SHA-256 of the executable it
is running when it starts and sends it, with its platform, in every
registration and heartbeat on its mTLS channel. The control plane stores the
measurement on the agent's tenant-scoped registry row with the time it last
observed it. Verify completes a wave only when each member is online on the
target version and its measurement equals the `executables` digest for its
platform, observed after the wave was released. A straggler is named with the
reason: no measurement, a platform the rollout carries no digest for, another
executable than expected, or a measurement that predates the release.

The version string alone never completes a wave. A rollout created without
`executables` has no measurement to compare. Its members stay stragglers that
have `not reported the deployed artifact digest`, and the wave halts when its
window expires. The control plane counts agent registrations with and without a
measurement in `probectl_agent_executable_measurements_total`.

A rollout with `executables` names the `probectl-agent` binary, so its
members are the agents on the mTLS gRPC agent channel. Bus collectors (BGP,
flow, device, eBPF, endpoint) and BMP listeners run other binaries and cannot
report that measurement. When one registers through `POST
/v1/collectors/register`, the control plane records its plane on the tenant's
registry row; an executables rollout leaves those rows out and reports how many
in `excluded_collectors`, which the console shows as "Collectors left out". A
row loses the record only by registering on the gRPC agent channel. A collector
registered before the release that added the record has none: it stays a member
and holds the wave until it is registered again. A gRPC agent is never left out
this way: one with no measurement, a stale one or a different executable holds
the wave and is named. A rollout without `executables` takes every registry row
as before. Collectors installed through the install front door are upgraded
with `probectl install upgrade` (see [install-front-door.md](install-front-door.md)).

The `probectl_agents` Ansible role checks liveness and version after install.
Its local `systemctl is-active` check verifies service liveness. The role also
queries `GET /v1/agents/{id}` and waits until the tenant-scoped registry row has
the expected `agent_version`, `online` status, and a `last_seen_at` newer than
the start of the role run. Provide `probectl_control_api_url`,
`probectl_control_api_token` (an `agent.read` bearer token from vault),
`probectl_registry_agent_id`, and optionally
`probectl_registry_expected_version`/`probectl_registry_heartbeat_freshness_seconds`.
Missing API credentials or a stale registry row fail the play closed.

```sh
probectl --url "$PROBECTL_URL" --tenant "$TENANT_ID" \
  rollout verify "$ROLLOUT_ID"
```

While the verify window runs, `POST /v1/rollouts/{id}/verify`, `GET
/v1/rollouts/{id}` and the console list the wave's **stragglers** — the agents
that have not yet reported the target version with a fresh heartbeat — so the
orchestrator's remaining worklist is explicit rather than inferred from a count.

### 4. Halt-on-error

Once the verify window expires, **any** straggler — still on the old version,
reporting nothing, or vanished from the registry entirely ("upgraded, then went
dark") — **halts the whole rollout** and names the offending agents. A halted
rollout requires an explicit Resume before it can advance or verify again.
When Verify reports the timeout, the controller has recorded the halt and its
audit event. `GET /v1/rollouts/{id}` returns that saved state.

```sh
probectl --url "$PROBECTL_URL" --tenant "$TENANT_ID" \
  rollout halt "$ROLLOUT_ID" --body '{"reason":"canary error budget burned"}'
```

### 5. Resume is explicit

After you remediate (roll the node back, replace it, or fix the artifact),
`Resume` takes a **written remediation note** and returns the failed wave to the
applying state with a fresh window. That note is the audit trail of what went
wrong mid-rollout.

```sh
probectl --url "$PROBECTL_URL" --tenant "$TENANT_ID" \
  rollout resume "$ROLLOUT_ID" --body '{"reason":"node replaced and heartbeat healthy"}'
```

## Properties worth relying on

| Property | Where it is enforced |
|---|---|
| Verified artifacts only | the plan refuses without digest + method + verifier; deploys are by digest |
| No self-update | nothing in the agent fetches code — orchestrator-only |
| Skew gate stays green | the plan refuses any target outside N/N-1 vs the control plane |
| Deterministic waves | stable-hash cohorts, fixed at plan time, with sorted membership |
| No overlap / no skipping | Advance refuses while a wave is still unverified |
| Running code, not a label | a gRPC agent's wave completes on its measured executable digest, never the version string |
| Halt-on-error | registry-verified — stragglers or dark agents past the window freeze the train |
| Mid-rollout safety | N/N-1 means old and new agents coexist on the bus throughout |

**Rollback** is the same machine pointed backward: plan a rollout to the
previous (still-verified) version. The same skew window that lets waves coexist
going forward lets them coexist coming back.

## Staged fleet rollout (cohorts + pace)

You don't push a new agent version to the whole fleet at once — you promote it
**ring by ring**, watching health between rings. `internal/lifecycle` assigns each
agent to a **cohort** by a stable hash of its id (stable so an agent never flaps
between rings from one evaluation to the next — the way students assigned to
homerooms by surname always land in the same room): a small **canary** ring
first (named for the coal-mine canary: it meets the new version first, so a bad
release hurts a few percent of the fleet, not all of it),
then **early**, then the **main** fleet. A `Rollout` carries the target version
and a `Stage` that the operator advances one ring at a time:

```mermaid
%%{init: {'theme':'base','themeVariables':{'background':'#0d1117','primaryColor':'#161b22','primaryTextColor':'#e6edf3','primaryBorderColor':'#3b82f6','lineColor':'#8b949e','secondaryColor':'#21262d','tertiaryColor':'#0d1117','clusterBkg':'#161b22','clusterBorder':'#30363d','fontFamily':'ui-monospace, SFMono-Regular, Menlo, monospace'},'flowchart':{'curve':'basis','nodeSpacing':55,'rankSpacing':55,'padding':12}}}%%
flowchart LR
  S0[Stage 0: none] --> S1[Stage 1: canary] --> S2[Stage 2: + early] --> S3[Stage 3: all]
```

`DesiredVersion(agentID, current)` returns the target version once that agent's
cohort has
been released, and the agent's current version otherwise. The cohort split is
configurable (default 5% canary / 20% early, leaving the remaining ~75% as the
main fleet). Note the boundary: this is the cohort + pace *model* plus the
version-skew enforcement that makes a staged roll safe to attempt. Actually
*delivering* a self-update to the agent (advertising the desired version down to
it) is a separate follow-up.
