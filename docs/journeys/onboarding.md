# Onboarding: from zero to first data

This is a **journey**, not a feature tour. You walk one continuous path — install
the platform, attach the thing that actually watches the network, ask it to run a
test, and read real data back — and at the end you have proven the whole loop end
to end.

## Who this is for

A new operator or site-reliability engineer (SRE) standing up probectl for the
first time. The customer path below uses a Linux deployment controller with
Ansible and reachable Linux site hosts. The manual evaluation path needs a
Linux or macOS machine, Docker, and about 15 minutes after its reference Compose
stack is healthy. Both paths prove that the platform received a **fresh real
measurement**.

You do not need to understand every plane yet. You need one mental model: the
**control plane** is a *consumer* (it stores and serves data but observes nothing
itself), and an **agent** is a *producer* (it actually watches the network and
ships what it sees). No producer attached means no data — that is expected, not a
bug. Unfamiliar terms (agent, canary, mutual Transport Layer Security, tenant) are
defined in the [glossary](../glossary.md).

## Customer path: install the first branch probe

1. Choose an existing TLS-enabled control plane from the
   [production Compose or Kubernetes guide](../install.md), or let the installer
   deploy the signed Kubernetes chart. For an existing control plane, enable
   its mTLS agent listener and keep its public CA certificate. The Kubernetes
   installer initializes that listener after the chart is installed. Create a
   tenant-scoped operator token for enrollment and verification.
2. Download and verify the signed deployment bundle, then follow the
   [install front door](../ops/install-front-door.md) with your site, HTTPS
   target, and CA. The installer plans a version-pinned deployment, checks the
   prerequisites, mints a one-use enrollment token into a private directory
   once you approve the wave, installs the agent, and verifies the result.
3. Treat a wave as complete only after the CLI observes that agent's fresh
   tenant-scoped heartbeat **and** a successful measurement of the named target.
   Add flow, device, endpoint, or eBPF sensors separately when those planes are
   needed; [Deploying agents](../deploying-agents.md) maps each one.

The hand-run steps below teach the same producer-to-control-plane path on a
local evaluation stack. They are an advanced troubleshooting and migration
recipe for operators who need to perform enrollment themselves.

## Before you start (local evaluation)

- A machine with Docker and a shell. The full from-source setup needs Go 1.26+;
  the one-command evaluation stack needs only Docker.
- The build and run commands for the control plane, certificates, and agent
  enrollment live in the [getting-started guide](../getting-started.md). This
  journey points you to the exact command in that guide for each step rather than
  repeating it, so you run one verified copy.
- A **tenant** to work in. A tenant is one isolated customer or organization — the
  outermost boundary every record, agent, and query is scoped by. This journey
  uses the built-in default tenant
  `00000000-0000-0000-0000-000000000001`; in a real multi-tenant deployment you
  create tenants first.

Throughout, the control plane is reachable at `https://127.0.0.1:8443` and you
trust its self-signed certificate by passing `--cacert ./certs/ca.crt` to `curl`.

## The manual evaluation path

1. **Install and start the control plane.** Follow the shared setup in the
   [getting-started guide](../getting-started.md) to build the binaries, start the
   backing services, and run the control plane from source on loopback. Confirm
   the consumer is up and empty:

   ```sh
   curl --cacert ./certs/ca.crt https://127.0.0.1:8443/readyz   # -> {"status":"ready"}
   ```

   You observe a ready control plane with no data behind it yet — a healthy, empty
   database waiting for a producer.

2. **Enroll a canary agent with a one-time join token.** A *canary* is a small
   agent that sends real test traffic on a schedule and times the answer; it
   streams results over mutual Transport Layer Security (mTLS), so each agent
   proves its identity and is bound to exactly one tenant. Mint a single-use join
   token for the agent's tenant by posting to the enroll-tokens route:

   ```sh
   curl --cacert ./certs/ca.crt -X POST https://127.0.0.1:8443/v1/agents/enroll-tokens \
     -H 'Content-Type: application/json' \
     -d '{"name": "laptop"}'
   ```

   You observe a `pjt_…` token that expires in about an hour and works once. Hand
   it to the agent, which generates its private key locally and enrolls itself (the
   enrollment commands are in the [getting-started guide](../getting-started.md)).
   This is the agent described in [active / synthetic testing](../features/active-testing.md).
   The browser's **First-run setup** page shows token creation separately from
   operational readiness: the token does not count as ready. Readiness advances
   only after the server observes the authenticated connection and a current
   producer heartbeat.
   Producer and engine next actions are permission-aware: if your tenant role
   cannot inspect a plane, the server returns a closed state instead of leaking
   whether that plane contains data.

3. **Define and run your first network / HTTP / DNS test.** The First-run setup
   page defaults to an ICMP check of `127.0.0.1`, a real loopback observation
   that does not require outbound Internet access. You may use that default or
   create another synthetic test. Because loopback and private addresses are
   denied by default, the page visibly selects the existing per-test
   `allow_private_targets` exception for this default only. The exception is
   admin-only, tenant-scoped, and written to the audit trail; changing the probe
   type clears it so a public target cannot inherit privileged reachability.
   You can also create an HTTP check, an Internet Control Message Protocol
   (ICMP) ping, or a Domain Name System (DNS) lookup — by posting to the tests
   route:

   ```sh
   curl --cacert ./certs/ca.crt -X POST https://127.0.0.1:8443/v1/tests \
     -H 'Content-Type: application/json' \
     -d '{"name": "homepage", "type": "http", "target": "https://example.com/", "interval_seconds": 30, "params": {"method": "GET", "expect_status": "2xx,3xx"}}'
   ```

   You observe the test registered. Enrolled agents of the tenant pull it as
   part of their signed central test set and start it within about a minute
   ([central tests](../configuration.md#central-tests-test_sync)); the control
   plane never edits an agent host. What stays in the agent's own config is its
   bound on what any test may make it probe, so the receipt hands out the agent
   `test_sync:` block, and its `allow_private_targets` value follows the
   deployment profile (`deployment_profile` in `GET /v1/onboarding/progress`):

   - **`single`** (single-tenant / sovereign): `allow_private_targets: true`,
     with a comment saying why. You operate both the control plane and the
     agent, so the agent may run the audited loopback default above.
   - **`multi-tenant`, `regulated`, or unknown**: `allow_private_targets: false`,
     with a note. In an MSP-hosted install this agent-side guard is what stops
     the hosted control plane from making a customer's agent probe that
     customer's internal network, so the agent refuses the `127.0.0.1` test
     (`probectl_agent_testsync_refused_total{reason="private_target"}`). Use a
     public target, or set `true` only in the config of an agent whose network
     you own.

   The agent's own default stays `false`, and nothing the control plane sends
   can change it. Add the block, start (or restart) the agent with the shown
   config command, and within one interval it runs the probe and streams a
   result back. The API receipt still carries a `canaries:` entry
   (`config.canary`) for an agent configured by hand without the test-bundle
   key. The test types and their parameters are detailed in
   [active / synthetic testing](../features/active-testing.md).

4. **Read the first finding receipt, then see the path map.** First-run setup
   polls tenant-scoped server state and ends on a named receipt such as
   `ICMP check healthy — 127.0.0.1`. Its **View first finding** action opens the
   target without a tenant picker. You can inspect the same result and topology
   over the API:
   target, then read the topology graph the result feeds into:

   ```sh
   curl --cacert ./certs/ca.crt https://127.0.0.1:8443/v1/results/latest
   curl --cacert ./certs/ca.crt https://127.0.0.1:8443/v1/topology
   ```

   You observe one entry per target — the HTTP result carries `success: true` plus
   a phase breakdown (DNS, connect, TLS handshake, time-to-first-byte, total) — and
   the topology response returns nodes and edges with a coverage block. That graph,
   and the hop-by-hop path your probe took, is [topology & change
   intelligence](../features/topology-and-change.md).

5. **(Optional) Add real host flows with the eBPF agent.** To see real connections
   alongside synthetic results, attach the extended Berkeley Packet Filter (eBPF)
   agent. It watches every Transmission Control Protocol connection the host makes
   and folds them into the same service map. On Linux it reads the live kernel; on
   any operating system you can replay a recorded sample. Run it per the
   [getting-started guide](../getting-started.md), then read the map again:

   ```sh
   curl --cacert ./certs/ca.crt https://127.0.0.1:8443/v1/topology
   ```

   You observe new flow edges between hosts and services. This agent is one of the
   [passive telemetry planes](../features/telemetry-planes.md).

## You're done when

First-run setup reports all four operational milestones—agent connected,
producer healthy, first result, and first finding—and shows the named finding
receipt. A minted token or saved test alone does not satisfy completion. The
loop is proven: a producer observed, the control plane consumed it, and the
application programming interface (API) served it back—all within your tenant
and within 15 minutes after the reference Compose stack became healthy.

## Next

With data flowing and a topology to reason over, walk the on-call path: turn that
data into objectives, alerts, and a cited root cause in
[from alert to root cause](./alert-to-root-cause.md).

**Journey:** J1 · **Visits:** F1, F2, F3, F4, F5, F11
