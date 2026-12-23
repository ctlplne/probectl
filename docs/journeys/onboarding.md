# Onboarding: from zero to first data

> - **Kind:** How-to
> - **What it is:** Journey J1: the route from a running [control plane](../glossary.md#control-plane) to a first [tenant](../glossary.md#tenant) with a first [sensor](../glossary.md#sensor), a first test and a first real result, with the page, route or command that owns each step.
> - **Why it exists:** A control plane that answers `/readyz` has no data behind it. Five different pages each own one link in the chain from there to a first measurement. This page puts the links in order, says what you should see after each one, and tells you which page holds the flags.
> - **Use it when:** You are an operator or managed service provider ([MSP](../glossary.md#msp)) who has finished installing probectl and wants to prove the whole loop for one tenant.
> - **Read before:** [Install probectl: start here](../ops/install-front-door.md), which deploys the control plane, and [Glossary](../glossary.md), for any term below you do not know.
> - **Read after:** [From alert to root cause](alert-to-root-cause.md), which turns this data into objectives, [alerts](../glossary.md#alert) and a cited cause.

## Who this is for

An operator or MSP who has a running control plane and no data yet, and who wants to reach one tenant's first real measurement.

## How it works

probectl has two kinds of moving part: a **consumer** and **producers**.
The control plane stores, correlates and serves data. It observes nothing
itself. A sensor is a producer: it measures the network and sends what it saw
to the control plane. No producer means no data. A green `/readyz` and an empty
dashboard are expected on a new install ([Getting started](../getting-started.md#how-it-works)
explains the model in full).

The journey has six steps. Each step leaves a state you can check.

| Step | You do | State you should see | Owned by |
| --- | --- | --- | --- |
| 1. Confirm | Ask `/readyz` whether the control plane is up. | `{"status":"ready"}` | this page |
| 2. Tenant | Pick the tenant the data will belong to. | A tenant universally unique identifier (UUID) you will use in every later step. | [Stand up and isolate a tenant](tenant-setup.md) |
| 3. Admin and token | Grant the first admin, then mint an application programming interface ([API](../glossary.md#api)) token. | A role-bound user and a token that `probectl me show` accepts. | [Getting started, steps 1 and 2](../getting-started.md#step-1-grant-the-first-admin) |
| 4. Sensor | Mint an [enrollment token](../glossary.md#enrollment-token), then enroll one sensor. | `enrolled: spiffe://probectl/tenant/<tenant>/agent/<agent>`, then a connected sensor. | [Getting started, step 3](../getting-started.md#step-3-enroll-the-first-sensor), [Agent enrollment](../agent/enrollment.md) |
| 5. Test | Create one test. | A test ID, and the sensor running it within its pull interval. | [Getting started, step 4](../getting-started.md#step-4-create-the-first-test), or the Get started page |
| 6. Result | Read the first result and the first finding. | `success: true` for your target, and four of four steps done. | [Getting started, step 5](../getting-started.md#step-5-read-the-first-result) and below |

The tenant is named by the credential you hold, not by the request. The
enrollment token names the sensor's tenant, and the API token names the user's
tenant ([Getting started](../getting-started.md#how-it-works)). That is why step 2
comes before every credential.

## What you need

- A running control plane in session auth. Install it with the
  [install front door](../ops/install-front-door.md), or by hand with
  [Install](../install.md). The trial is the other route:
  [`./scripts/trial.sh`](../getting-started.md#path-a-try-it-on-your-computer)
  starts a throwaway control plane, its console and two sensors on one computer.
  Use it to see the loop once, not to install.
- The control plane's sensor listener turned on, with the agent
  [certificate authority](../glossary.md#ca) created. The production-shaped
  stack ships with the listener off. [Install](../install.md#deploy-your-first-agent--see-data)
  has the commands that turn it on.
- A shell on the control host, and the control plane's `ca.crt` on the machines
  that run the command-line interface (CLI) and the sensor.

The example values below match [Getting started](../getting-started.md#path-b-against-a-running-control-plane):
tenant `00000000-0000-0000-0000-000000000001`, the person
`operator@example.com`, the API at `https://control.example:8443` and the sensor
listener at `control.example:9443`.

## Step 1: confirm the control plane is up

```sh
curl --cacert ./ca.crt https://control.example:8443/readyz
```

`/readyz` checks the database. Without a session it returns Hypertext Transfer Protocol ([HTTP](../glossary.md#http)) status 200 with
`{"status":"ready"}` when the database answers, and 503 with `"status":
"not_ready"` when it does not ([`handlers.go`](../../internal/control/handlers.go)).
You see a ready control plane and no data behind it. If it is not ready, stop:
the next steps need the database.

## Step 2: choose the tenant

A [tenant](../glossary.md#tenant) is the unit that every record, sensor and
query belongs to. You need its UUID before any credential exists.

| You run | Use this tenant | Where it comes from |
| --- | --- | --- |
| One organization (single-tenant, `PROBECTL_DEPLOYMENT_PROFILE=single`, the default) | The built-in tenant `00000000-0000-0000-0000-000000000001` | `DefaultTenantID` in [`tenancy.go`](../../internal/tenancy/tenancy.go) |
| An [MSP](../glossary.md#msp) hosting customers | A tenant you provision first | [Stand up and isolate a tenant](tenant-setup.md) (journey J4) |

The deployment profile key and its values are in
[Configuration](../configuration.md). The profile also decides one setting
later in this journey: see [Step 5](#step-5-create-the-first-test).

## Step 3: grant the first admin and mint an API token

A person created by first sign-in through single sign-on ([SSO](../glossary.md#sso)) gets no roles ([`auth.go`](../../internal/control/auth.go) lines 953 to 955), so a new deployment has nobody who can grant the
first one. Two commands run on the control host, with database access, and fix
that:

- `probectl-control bootstrap-admin -tenant <uuid> -email <email>` binds the
  admin role.
- `probectl-control mcp-token -tenant <uuid> -user <user-id> -name <label>`
  prints an API token once.

Flags, defaults, the exact output and the container wrapper are in
[Getting started, step 1](../getting-started.md#step-1-grant-the-first-admin)
and [step 2](../getting-started.md#step-2-mint-the-first-api-token). Check the
token with the CLI, which reads `PROBECTL_API_URL`, `PROBECTL_API_TOKEN`,
`PROBECTL_TENANT` and `PROBECTL_CA_FILE` ([Configuration](../configuration.md#cli-environment)):

```sh
probectl me show
```

You should see your tenant ID, user ID and permission keys. `me show` calls
`GET /v1/me` ([`v1.go`](../../internal/control/v1.go) line 274).

## Step 4: enroll the first sensor

A sensor needs an identity before it can report. The control plane mints a
single-use [enrollment token](../glossary.md#enrollment-token); the sensor
redeems it, generates its private key locally and receives a short-lived
certificate whose Secure Production Identity Framework for Everyone ([SPIFFE](../glossary.md#spiffe)) identity names its tenant.
After that the sensor connects over [mTLS](../glossary.md#mtls) (mutual
[TLS](../glossary.md#tls)) to the sensor listener.

In the web user interface (UI), Get started, **Add a test agent**, makes one
command that does all of this on the sensor's host (permission `agent.write`).
For your own tooling, mint the token with the command below.
The control-host database-direct form and its flags are in
[Getting started, step 3](../getting-started.md#step-3-enroll-the-first-sensor).

```sh
probectl agent enroll-token --body '{"name":"first-sensor","ttl_seconds":3600}'
```

The command calls `POST /v1/agents/enroll-tokens` (permission `agent.write`,
[`v1.go`](../../internal/control/v1.go) line 61).

The token lifetime, the flags of `probectl-agent enroll`, the files it writes
and the sensor configuration file are in
[Getting started, step 3](../getting-started.md#step-3-enroll-the-first-sensor)
and [Agent enrollment](../agent/enrollment.md). To enroll many sites in
approved waves instead, use the [install front door](../ops/install-front-door.md).

You should see `enrolled: spiffe://probectl/tenant/<tenant>/agent/<agent>`.
Start the sensor with its configuration. The sensor is connected when the
**Agent connected** line on the Get started page is done (see
[Step 6](#step-6-read-the-first-result-and-the-first-finding)).

## Step 5: create the first test

A test tells the tenant's sensors what to measure. Create it in either place:

- **Web UI:** open **Get started** in the left navigation, at `/ui/onboarding`. The
  **Create the first test** card starts with an example: does `https://example.com/`
  answer, every 60 seconds. Without a way to the internet, put an address of your own
  there. The interval field refuses less than 10 seconds. Choose **Create first test**
  ([`OnboardingPage.tsx`](../../web/src/routes/OnboardingPage.tsx), `onboarding.*` strings in
  [`messages.ts`](../../web/src/i18n/messages.ts)).
- **CLI:** `probectl test create --name first-http --type http --target https://example.com/ --interval 60`.
  The flags are in
  [Getting started, step 4](../getting-started.md#step-4-create-the-first-test).

Either way the control plane stores the test with `POST /v1/tests` (permission
`test.write`). Each enrolled sensor of the tenant pulls its signed test set and
starts the test within about a minute. The control plane never edits a sensor
host ([Central tests](../configuration.md#central-tests-test_sync)).

### An address inside your network and `allow_private_targets`

Tests refuse private and loopback addresses unless two things agree. The test carries
the per-test `allow_private_targets` exception, and the sensor's own configuration
allows it. The web form has **Allow an address inside your network**, which is
off until you choose it and goes off again when you change the type. When the target looks
like such an address and the box is off, the form asks before it creates the test
([`OnboardingPage.tsx`](../../web/src/routes/OnboardingPage.tsx)). The exception needs the admin-only `test.allow_private` permission and is
written to the audit trail
([Configuration](../configuration.md#when-to-set-allow_private_targets-true)).

**Add a test agent** asks whether the sensor's tests may reach private addresses. For a
sensor whose configuration file you wrote yourself, that half depends on the deployment
profile, which the Get started page reads from `deployment_profile` in `GET
/v1/onboarding/progress`. After you create the test it shows a `test_sync:` block for
that file. The server reports only
`single`, `multi-tenant` and `regulated` and omits any other value
([`onboardingapi.go`](../../internal/control/onboardingapi.go) lines 156 to
166). Which value the block carries for each profile, and why, is in
[When to set `allow_private_targets: true`](../configuration.md#when-to-set-allow_private_targets-true).
On a hosted install the sensor refuses a test against `127.0.0.1` or another private
address, and counts it in
`probectl_agent_testsync_refused_total{reason="private_target"}`. Use a public target there.

## Step 6: read the first result and the first finding

Read the newest result per test, type, target and sensor:

```sh
probectl --json result latest
```

`GET /v1/results/latest` (permission `test.read`) returns it
([`v1.go`](../../internal/control/v1.go) line 153) from an in-memory view of the
latest result per series ([`resultview.go`](../../internal/control/resultview.go) lines 141 to 166). A successful HTTP check
shows `"success": true`. A failed probe is also a result, with `"success":
false`. The fields are listed in
[Getting started, step 5](../getting-started.md#step-5-read-the-first-result).

The Get started page shows the same progress from server-side state.
`probectl onboarding progress` calls the same route,
`GET /v1/onboarding/progress` (permission `agent.read`,
[`v1.go`](../../internal/control/v1.go) line 60). The page counts four
steps, and the count ignores token and test creation; the **Install command**
has a place of its own, before them
([`onboardingapi.go`](../../internal/control/onboardingapi.go) lines 261 to
273). Results are read in the `allowed(permTestRead) && s.latestResults != nil` branch of the handler:

| Step on the page | Counts when |
| --- | --- |
| **Agent connected** | a sensor of the tenant has completed an authenticated registration or heartbeat |
| **Agent reports** | a sensor is online with a heartbeat less than 2 minutes old (`onboardingHeartbeatFreshness`) |
| **First answer** | the tenant has at least one result. The server reads results only when the caller holds `test.read` and the result collector is running; otherwise this step and **See the answer** stay open. |
| **See the answer** | the newest result is on the page |

The receipt is a title such as `HTTP check healthy — https://example.com/`
(`<TYPE> check <healthy|failed> — <target>`). Its **Open the results** button
opens the targets page. Below, **What probectl can watch** has a card for each
kind of sensor, and **What this server runs** opens a list of its engines. A
sensor kind without a sensor reads *not connected*, and an engine without its
setting reads *off*. When your role lacks the permission to inspect a plane, the
server appends `the next step takes the <permission> permission` to that plane's
detail and points its next action back at `/onboarding`, instead of showing
whether the plane has data. Every other next action opens the page that shows the
plane, which also says which setting turns it on when it is off ([`onboardingapi.go`](../../internal/control/onboardingapi.go)
lines 168 to 216). Making an install command is not one of the four.

## Optional: see the map and add a second plane

The same result feeds the service map. Read it with `probectl topology show`
(`GET /v1/topology`, [`v1.go`](../../internal/control/v1.go) line 167), and read
[Topology and change](../features/topology-and-change.md) for how the graph is
built. To add real host connections next to synthetic results, deploy the
[eBPF](../glossary.md#ebpf) (extended Berkeley Packet Filter) sensor from
[eBPF agent](../ebpf-agent.md). [Deploying agents](../deploying-agents.md)
catalogs every other sensor and the channel each one uses.

## Failure modes

| You see | Why | What to do |
| --- | --- | --- |
| `/readyz` returns 503 | The database is not answering. | Fix the database first; see [Install](../install.md). |
| Empty dashboards, `/readyz` green | No sensor has connected. | Open Get started and find the first step that is not done. |
| The token mints but **Agent connected** never turns ready | The sensor never redeemed it, or cannot reach the sensor listener. | Check [Getting started, step 3](../getting-started.md#step-3-enroll-the-first-sensor) and the [failure table](../getting-started.md#failure-modes). |
| The test exists but no result arrives | The sensor refused it (`type_not_allowed` or `private_target`), or has no `testsync.pub`. | See the [failure table](../getting-started.md#failure-modes) and [Central tests](../configuration.md#central-tests-test_sync). |
| A hosted install refuses a test against a private address | Profile is not `single`, so the handed-out block has `allow_private_targets: false`. | Use a public target. |

## You are done when

The Get started page shows **4 of 4 steps done** and a named finding
receipt. A minted token or a saved test alone does not complete it. The loop is
then proven for your tenant: a sensor observed, the control plane consumed it,
and the API served it back. The web journey gate asserts the budget for this
path on a healthy reference stack: at most seven pointer interactions and at
most 15 minutes of active time
([`install-insight.test.tsx`](../../web/src/test/journeys/install-insight.test.tsx)).

## Next

With data flowing, walk the on-call path: turn it into objectives, alerts and a cited
root cause in [from alert to root cause](alert-to-root-cause.md).

**Journey:** J1 · **Visits:** F1 (Canary agent), F2 (Network tests), F4, F5 (HTTP / [DNS](../glossary.md#dns) tests)
