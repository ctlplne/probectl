# Getting started: from zero to first real data

> **Installing for real? Start with the [install front door](ops/install-front-door.md).**
> One signed bundle and `probectl install` deploy the control plane and the
> sensors and prove every site measured. The evaluation stack and hand-run
> enrollment below are for learning and troubleshooting the data path; they
> are not prerequisites for a customer install.

Most "install" guides stop the moment the control plane answers `/readyz`. That
feels like success — but a control plane on its own **observes nothing**. This
guide takes you the rest of the way: to **actual data on the screen**.

## The one idea that explains everything: consumer vs. producer

probectl has two kinds of moving part, and almost every "why do I see nothing?"
question comes from blurring them:

- The **control plane** is a **consumer**. It receives data, stores it, correlates
  it, and serves the API/UI. It produces *no* observations of its own. (Its
  tagline — *see everything, send nothing* — is about telemetry never leaving
  your network, not about the box magically seeing traffic.)
- **Agents and collectors** are the **producers**. They are what actually watch
  the network: a synthetic probe *sends* traffic and times the answer; an eBPF
  agent *reads* the kernel's view of real connections; a flow collector *receives*
  NetFlow from your routers. Each one ships what it sees to the control plane.

> **No producers = no data.** A freshly installed control plane is a perfectly
> healthy database with nothing writing to it. `/readyz` is green and the
> dashboards are empty — that is expected, not a bug. The fix is always the same:
> **attach a producer.**

This guide brings up one control plane, then walks **three independent ways** to
put first data behind it, and finally **combines** them into the payoff probectl
is built for — a single correlated incident drawn from more than one plane.

```mermaid
%%{init: {'theme':'base','themeVariables':{'background':'#0d1117','primaryColor':'#161b22','primaryTextColor':'#e6edf3','primaryBorderColor':'#3b82f6','lineColor':'#8b949e','secondaryColor':'#21262d','tertiaryColor':'#0d1117','fontFamily':'ui-monospace, SFMono-Regular, Menlo, monospace'},'flowchart':{'curve':'basis','nodeSpacing':50,'rankSpacing':45,'padding':12}}}%%
flowchart LR
  subgraph P["producers (what you add in this guide)"]
    A["canary agent<br/>(synthetic probes)"]
    E["eBPF host agent<br/>(real flows)"]
  end
  A -- "gRPC / mTLS" --> CP["control plane<br/>(consumer)"]
  E -- "bus (Kafka)" --> CP
  CP --> UI["API / UI<br/>(data on the screen)"]
```

---

## One command, if you just want to see it work

```sh
make first-data
```

That drives the evaluation stack plus its synthetic overlay end to end: Postgres, Kafka, the
control plane, the agent CA, an enrolled canary, and a probe whose result travels the same path
production uses — agent, mutual TLS over gRPC, the bus, the consumer, the tenant-scoped API. It
waits on readiness rather than a clock, prints the first measurement it receives, and names the
commands for reading more. It generates the one secret this path needs into
`deploy/compose/.env.eval` and reuses it on later runs.

It is **evaluation only**, for the reasons the next section explains, and as written it ends at the
API rather than the web UI: dev auth is refused on anything but a loopback bind, so nothing on this
stack is reachable from a browser.

**To evaluate the interface, add one overlay** — `deploy/compose/eval-sso.yml`. It turns dev auth
off and puts the same demo identity provider in front, so the stack runs real session auth; the
loopback rule governs dev auth alone, so with it off the UI is simply reachable:

```sh
export DEX_CLIENT_SECRET="$(openssl rand -hex 32)"
export DEX_DEMO_PASSWORD_HASH="$(htpasswd -bnBC 12 demo 'choose-a-password' | cut -d: -f2)"
export PROBECTL_SESSION_HMAC_KEY="$(openssl rand -hex 32)"
docker compose -f deploy/compose/eval.yml -f deploy/compose/eval-sso.yml up --build -d
open https://localhost:8443/ui/     # sign in as demo@probectl.local
```

That is real OIDC, real sessions and real RBAC on a stack whose bus and certificate are still the
evaluation ones. For the full production shape, use the production-shaped stack
([`install.md`](install.md) plus `deploy/compose/dex-demo.yml`).

The rest of this section is the same path by hand, which is worth reading once.

## The fastest way to first data: the evaluation stack

If you just want to *watch probectl collect data* with one command and no Go
toolchain, use the **evaluation stack** ([`deploy/compose/eval.yml`](../deploy/compose/eval.yml)).
It is a local-only, clearly-fenced build that removes the three things stopping
the shipped all-in-one from showing data on a laptop (it publishes no agent port,
ships no evaluation auth, and expects an external identity provider). Everything
here runs entirely inside Docker.

> **Eval-only, on purpose.** The eval stack runs the API in `dev` auth — every
> request is an unauthenticated, all-powerful admin — so the control plane
> **binds loopback only and is never published to your network** (loopback is
> `127.0.0.1`, the interface whose packets never leave their host — an API bound
> there is physically unreachable from outside); you read it
> through an in-container helper. It also uses a plaintext bus and a self-signed
> certificate. Perfect for a laptop, never for production. The production-shaped
> stack is [`deploy/compose/probectl.yml`](../deploy/compose/probectl.yml) (see
> [`install.md`](install.md)).

### See first data — no enrollment, any OS

This brings up Postgres + Kafka + the control plane, plus an **eBPF agent in
fixture mode** that replays a recorded **SAMPLE** flow file onto the bus. The
control plane consumes it and folds the flows into the service-map (topology)
graph:

```sh
# Builds the local eval images on first run; duration depends on host and cache.
docker compose -f deploy/compose/eval.yml up --build -d

# The viewer waits for control-plane readiness and sample topology data:
docker compose -f deploy/compose/eval.yml --profile tools run --rm --no-deps viewer
```

The `viewer` is a tiny `curl` helper that **shares the control plane's network
namespace** — the only way to reach the loopback-only API. It prints the
`/v1/topology` graph: nodes and flow edges built from the sample connections
(e.g. `10.0.1.5 → 10.0.2.9:443`). That JSON is **real data through the real
pipeline** — agent → Kafka → consumer → topology — proving the loop end to end.
It is clearly *sample input*, not traffic on your machine. The viewer retries
readiness and the sample topology for a bounded window, then fails loudly
instead of printing an empty graph as success. If it exhausts that window,
watch `docker compose -f deploy/compose/eval.yml logs control` for
`tenant isolation posture verified` followed by `starting probectl-control`.
The `--no-deps` flag is intentional: the preceding `up` command already started
the stack, and this prevents Compose from rerunning the one-shot certificate
generator underneath the live control plane.

Tear it all down with `docker compose -f deploy/compose/eval.yml down -v`. If you
also layered the synthetic overlay below, name it and its profile too, or
`down` leaves the canary container and its identity volume behind (DPR-138) —
and the next run reuses an agent certificate signed by a CA that no longer
exists, which surfaces much later as `tls: unknown certificate authority`:

```sh
docker compose --env-file deploy/compose/.env.eval -f deploy/compose/eval.yml \
  -f deploy/compose/eval-synthetic.yml \
  --profile synthetic --profile browser-synthetic down -v
```

### Add synthetic probes — the canary, with enrollment

Active probes need an enrolled, mutually-authenticated agent, so they layer on
[`deploy/compose/eval-synthetic.yml`](../deploy/compose/eval-synthetic.yml),
which provisions the agent CA and turns on the control plane's agent gRPC
listener. The agent CA's signing key is sealed with an envelope key that the
control plane must unseal with the same value, so generate that once into
`deploy/compose/.env.eval` (gitignored; `make first-data` does the same) and
pass it with `--env-file` on **every** command below. Mint a join token, hand
it to the canary (which **self-enrolls on boot**), then read its results:

```sh
# 0. the one secret this overlay needs, generated once and reused:
[ -s deploy/compose/.env.eval ] || (umask 077; printf 'PROBECTL_EVAL_ENVELOPE_KEY=%s\n' \
  "$(openssl rand -base64 32)" > deploy/compose/.env.eval)

docker compose --env-file deploy/compose/.env.eval -f deploy/compose/eval.yml \
  -f deploy/compose/eval-synthetic.yml up --build -d

# 1. mint a one-time join token (prints pjt_…):
docker compose --env-file deploy/compose/.env.eval -f deploy/compose/eval.yml \
  -f deploy/compose/eval-synthetic.yml \
  exec control /usr/local/bin/app enroll-token \
  -tenant 00000000-0000-0000-0000-000000000001 -name laptop

# 2. hand the token to the canary — it enrolls itself on boot, then probes:
# Paste the token from step 1 at the hidden prompt; the literal secret stays
# out of shell history. This evaluation overlay passes it to one container.
printf 'Paste one-time join token, then press Enter: ' >&2
read -rs PROBECTL_JOIN_TOKEN
printf '\n'
export PROBECTL_JOIN_TOKEN
docker compose --env-file deploy/compose/.env.eval \
  -f deploy/compose/eval.yml -f deploy/compose/eval-synthetic.yml \
  --profile synthetic up --build -d --no-deps canary
unset PROBECTL_JOIN_TOKEN

# 3. read its synthetic results:
docker compose --env-file deploy/compose/.env.eval -f deploy/compose/eval.yml \
  -f deploy/compose/eval-synthetic.yml --profile tools run --rm --no-deps \
  -e URL=/v1/results/latest viewer
```

Keep the same `--env-file` and `-f` set, and `--no-deps`, on every command
against a running overlay stack (DPR-307). A command that names fewer files, or
no env file, describes a different `control` service, and Compose recreates the
running one to match it: it drops the agent listener or the envelope key, reruns
the certificate one-shot under the live stack, and the canary stops reporting.

The web **First-run setup** page measures the same end-to-end path. It keeps
credential creation outside the readiness count, then waits for four
server-observed milestones: authenticated agent connection, fresh producer
heartbeat, first tenant-scoped result, and a named first-finding receipt. The
default first test is an ICMP check of `127.0.0.1`, so the proof is a real local
observation and does not depend on outbound Internet access. From a healthy
reference Compose stack, this path is budgeted at no more than seven UI
interactions and 15 minutes; the deterministic journey test records four UI
interactions plus the shell enrollment handoff.

> **The synthetic overlay is the most intricate part of the eval stack and the
> least exercised.** If a step misbehaves, don't fight it — the **from-source
> walkthrough below** is the fully verified canary path and needs none of this
> overlay.

You already have data — you can jump to [where to go next](#you-have-data--where-to-go-next).
The rest of this guide builds the same thing **by hand from source**, which is
worth reading if you want to understand every moving part, or to drive the real
production-shaped control plane rather than the eval build.

---

## Building it yourself from source (the ground truth under the eval stack)

Moved to [Building it yourself from source (the ground truth under the eval stack)](getting-started-from-source.md#building-it-yourself-from-source-the-ground-truth-under-the-eval-stack).

## Path 1 — Synthetic probes (the canary agent)

Moved to [Path 1 — Synthetic probes (the canary agent)](getting-started-from-source.md#path-1--synthetic-probes-the-canary-agent).

## Path 2 — Real host flows (the eBPF agent)

Moved to [Path 2 — Real host flows (the eBPF agent)](getting-started-from-source.md#path-2--real-host-flows-the-ebpf-agent).

## Path 3 — Combine both (the actual payoff)

Moved to [Path 3 — Combine both (the actual payoff)](getting-started-from-source.md#path-3--combine-both-the-actual-payoff).

## You have data — where to go next

You have proven the loop end to end: producers observe, the control plane consumes
and correlates, the API and UI show it. From here:

- **Add more producers.** [`deploying-agents.md`](deploying-agents.md) is the
  catalog of every producer and which infrastructure each needs (gRPC-to-control
  vs. bus). The depth docs per plane:
  - synthetic — [`agent/enrollment.md`](agent/enrollment.md), [`configuration.md`](configuration.md)
  - device/cloud flow analytics (NetFlow/IPFIX/sFlow + cloud flow logs) — [`flow.md`](flow.md)
  - eBPF host/L7 — [`ebpf-agent.md`](ebpf-agent.md)
  - device / streaming telemetry (SNMP/gNMI) — [`device-telemetry.md`](device-telemetry.md)
- **Make it production-shaped.** Swap dev auth for OIDC SSO and run behind real
  TLS — start with [`install.md`](install.md) (the shipped all-in-one and the Helm
  chart) and [`admin.md`](admin.md) (tenants, roles, audit, SSO).
- **Tune every knob.** Every `PROBECTL_*` control-plane variable and every agent
  config key is documented in [`configuration.md`](configuration.md).
