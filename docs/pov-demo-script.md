# Proof-of-value demo script

> - **Kind:** How-to
> - **What it is:** A step-by-step script for showing probectl to a buyer: eight screens of the built-in sample tour, a way to repeat the same screens on a developer fixture, and short answers to the questions buyers ask.
> - **Why it exists:** A demo on a call must show only what the product does. Every screen, label and number in this script comes from the shipped code, so a presenter never has to explain away a claim the product cannot back.
> - **Use it when:** You present probectl to a buyer, rehearse a demo, or plan a proof of value on the buyer's own network.
> - **Read before:** [Demo mode](ux/demo-mode.md), which defines what `?demo=1` does, how `Shift+D` exits, and why the provider console refuses to show sample data.
> - **Read after:** [Install probectl: start here](ops/install-front-door.md), to put real [sensors](glossary.md#sensor) on the buyer's network after the tour.

## What you are showing

The tour is a static, read-only set of sample pages. It proves what the screens
look like and how the sample evidence lines up. It does not prove anything
about the buyer's network, and this script makes no claim about how fast or how
well probectl diagnoses a real fault. Say so out loud at the start.

Two vehicles exist. Know which one you are driving.

| Vehicle | How you reach it | What it shows | Use it for |
| --- | --- | --- | --- |
| **Sample tour** | Open any [tenant](glossary.md#tenant) route with `?demo=1`, for example `/ui/dashboards?demo=1`, on a deployed probectl. [Demo mode](ux/demo-mode.md) explains the mechanism and the exit. | Static sample pages for every navigation item, with a `Demo data` badge on each. | The call. No live query can run, so nothing real appears on screen. |
| **Fixture loop** | `cd web && npm run dev:fixtures` on a developer machine. [Development](development.md#frontend-design-loop-no-backend-required) is the home for the loop. | The real screens, filled from the web test fixtures. No backend runs. | A rehearsal of the live screens. It is development-only, so a release build does not carry it. |

The two vehicles tell different stories. The tour tells the checkout story
below. The fixture loop tells a different one, described in
[The fixture loop](#the-fixture-loop). Do not mix their numbers.

## Set up

1. Install probectl with [Install](install.md) or
   [Install probectl: start here](ops/install-front-door.md). The tour needs a
   running deployment, because the web shell signs you in before it shows any
   page
   ([`AppRoutes.tsx`](../web/src/routes/AppRoutes.tsx)).
2. Sign in, then open `/ui/dashboards?demo=1` on your deployment's address. The
   web app lives under `/ui/` ([`vite.config.ts`](../web/vite.config.ts)).
3. Check that the banner reads `Demo mode · sample data`, and that the page
   heading carries a `Demo data` badge. Without both, you are not in the tour.
4. Rehearse the exit once. Press `Shift+D`, press the banner button `Exit demo
   mode`, or run "Exit demo mode" from the command palette. Open the palette
   with `Ctrl+K` or `Cmd+K` ([`AppShell.tsx`](../web/src/shell/AppShell.tsx)).
   The palette also lists a "Go to" command for each navigation item
   ([`CommandPalette.tsx`](../web/src/shell/CommandPalette.tsx)), so you can
   change screens without the mouse.

Once you are in the tour, a link inside the app drops the marker from the address, and an effect in
the web app puts `demo=1` back, so you stay in the tour. If a
tour component ever tried a live request, the [API](glossary.md#api) (application programming interface) client fails closed and
refuses it ([Demo mode](ux/demo-mode.md#what-happens-inside)).
[Demo mode](ux/demo-mode.md#what-happens-inside) lists the steps.

Two hazards to know before you present:

- `Shift+D` listens on the whole page. Typing a capital D in any text field
  exits the tour ([Demo mode](ux/demo-mode.md#how-to-exit)).
- The provider console at `/provider` is not part of the tour. With `?demo=1` it
  refuses to show sample data
  ([Demo mode](ux/demo-mode.md#what-you-see)). Do not plan to demo it here.

## The story the sample data tells

Every tour page shows the sample tenant `Default Tenant` and the fixed window
09:30 to 09:45 Coordinated Universal Time (UTC)
([`DemoWorkspace.tsx`](../web/src/demo/DemoWorkspace.tsx)). The pages in this
walk-through share one fictional [incident](glossary.md#incident). Other tour
pages, such as Cost, [SLOs](glossary.md#slo) (service level objectives), API docs and Admin, carry unrelated figures.

| Time (UTC) | Event | Where it appears |
| --- | --- | --- |
| 09:32 | An `edge-r1` routing policy update, shown as a change | The incident clock, lane `Changes` ([`DemoViz.tsx`](../web/src/demo/DemoViz.tsx)) |
| 09:37 | The AS path (the list of [autonomous systems](glossary.md#asn) a route crosses) for the checkout prefix changes | The incident clock, lane `BGP`; the `Path changes` table |
| 09:38 | 41% of transit traffic shifts | The incident clock, lane `Flow` |
| 09:39 | The clock marker reads `Checkout p95 rose to 91 ms` | The incident clock, lane `Synthetic` |

Checkout p95 latency (the response time that 95% of requests beat) is 42 ms at the start of the window. The chart line steps
up at 09:37 and reaches 91 ms at 09:40, one minute after the clock marker says
it did
([`DemoViz.tsx`](../web/src/demo/DemoViz.tsx), the `SERIES_CHECKOUT` array).
If a buyer reads the chart closely, say the marker is rounded. All of these
values are fiction. The sample addresses come from the documentation ranges
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Some sample host names
end in `.example`, and others, such as `edge-r1`, do not.

## The walk-through

Eight screens, in this order. Pace each screen to your audience: this script
sets no times, because none were measured. For each screen, show what is
listed, then say the line. Each line makes only a claim the cited page proves.

### 1. Dashboards

Route: `/dashboards?demo=1`. Source: `dashboards` in
[`demoPages.ts`](../web/src/demo/demoPages.ts).

- Show the four metric cards: `Service availability` 99.94%, `Healthy tests`
  23 / 24, `Open incidents` 2 and `SLOs at risk` 1 / 12. Each card has its own
  `Demo data` badge.
- Show the chart `Latency during the sample window`. `checkout p95` steps at
  09:37 and `payments p95` stays flat.
- Say: "In this sample, the latency step shows on the chart before any [alert](glossary.md#alert).
  Every number on this page is sample data."

### 2. Incidents

Route: `/incidents`. Source: `incident-clock` in
[`DemoViz.tsx`](../web/src/demo/DemoViz.tsx).

- Show the clock: four lanes (`Changes`, `BGP`, `Flow`, `Synthetic`) on one
  time axis, with four markers.
- Click a marker. The line under the clock changes to `Selected evidence:` and
  the marker's title. That is all the tour does on selection. The tables below
  do not change.
- Say: "One timeline puts the change, the routing event, the traffic shift and
  the latency symptom in order. The change comes first."

### 3. Path

Route: `/path`. Source: `path-graph` in
[`DemoViz.tsx`](../web/src/demo/DemoViz.tsx).

- Show the graph. Three parallel branches (equal-cost multipath, [ECMP](glossary.md#ecmp)) leave
  the first hop at [TTL](glossary.md#ttl) (time to live) 2. The node at TTL 3 (`203.0.113.1`) carries an
  [MPLS](glossary.md#mpls) (Multiprotocol Label Switching) label. The node at TTL 6 (`192.0.2.9`) shows 3.8%
  loss.
- Use the buttons `Topology`, `Latency profile` and `Geography` to show the
  same hops three ways. Click a hop to focus it.
- In the `Path changes` table, point to the `Current` round with `+49 ms` and
  the `Previous` round as the baseline.
- Say: "The tables and the graph cite the same hops."

### 4. Planes

Route: `/planes`. Source: `/planes` in
[`demoPages.ts`](../web/src/demo/demoPages.ts).

- Show `Plane status`: five planes (Synthetic, [BGP](glossary.md#bgp) (Border Gateway Protocol), Flow, Device, [eBPF](glossary.md#ebpf) (extended Berkeley Packet Filter)), each
  with a coverage count and a last-ingest age.
- Point to Device: `4 min ago` and `Delayed`. The metric card says `Device
  poller is 4 min behind`.
- Say: "A late producer shows as late, not as healthy."
- Each plane also has its own sample page: `/planes/synthetic`, `/planes/bgp`,
  `/planes/flow`, `/planes/device` and `/planes/ebpf`.

### 5. Topology

Route: `/topology`.

- Show `Observe-only simulation`. The `edge-r1` row reads `3 services / 2
  regions`, evidence `Flow + path + BGP`, assessment `Elevated`.
- The tour page is two static tables, and you cannot select a node on it. The
  live screen has the `Simulate failure (dry-run)` button on a selected node,
  with the text "Observe only"
  ([`TopologyPage.tsx`](../web/src/routes/TopologyPage.tsx)). Show that in the
  [fixture loop](#the-fixture-loop) if the buyer asks.
- Say: "The impact preview is a dry run. It changes nothing on the network."

### 6. Ask

Route: `/ask`.

- Show `Sample answer: why is checkout slow?`. It has three findings, each
  with its evidence: `BGP event #204`, `Flow edge #881` and `Synthetic round
  #771`.
- The tour page says that no model or live telemetry runs in demo mode. Say
  that too.
- Say: "The default artificial intelligence (AI) adapter is a deterministic one that runs inside the
  [control plane](glossary.md#control-plane), so it works air-gapped. The query checks the tenant first and
  then the person's permissions. A remote model is consent-gated: it needs an
  operator's acknowledgment and the tenant's consent, and the request is redacted and
  audited." The evidence is in [Remote-AI egress](ai-egress.md) and
  [AI RCA](ai-rca.md).

### 7. Security

Route: `/security`.

- Show `Threat signals` with confidence scores (92%, 71%, 64%) and `Certificate
  posture`.
- Say: "Detections are scored and suppressible signals that you export to your
  [SIEM](glossary.md#siem) (security information and event management). probectl is never an [IPS](glossary.md#ips) (intrusion prevention system) and never blocks traffic inline." The proof is
  [G7-9 in the guardrails](guardrails.md#g7-9--detection-is-a-signal-never-an-ips).

### 8. Admin

Route: `/admin`.

- Show the `Edition` card (`Core`, "Commercial features hidden") and the table
  `Tenant settings`.
- Say: "Commercial features that your license does not grant are hidden, not
  locked. The one place that lists them is Admin, then Editions." The proof,
  and what happens when a license expires, is in
  [Editions and licensing](editions.md#runtime-states-the-expiry-ladder). The
  tour's Admin page only shows the `Core` edition. It does not show the
  Editions screen itself.

### Close

Say only what the repository proves:

- probectl is self-hosted. One codebase runs single-tenant or as an
  [MSP](glossary.md#msp) (managed service provider) service with many tenants
  ([Architecture](architecture.md)).
- It makes no call-home by default, and it checks licenses offline
  ([G7-2](guardrails.md#g7-2--no-phone-home-ever)).
- The core is licensed Business Source License 1.1 (BUSL-1.1), and each version
  converts to Mozilla Public License 2.0 (MPL-2.0) four
  years after it is published ([`LICENSE`](../LICENSE), the `Change Date`
  and `Change License` lines).
- A proof of value on the buyer's network starts with the install in
  [Install probectl: start here](ops/install-front-door.md). Define the
  success measure with the buyer, because this repository measures none.

## The fixture loop

The fixture loop answers every `/v1` call from the web test fixtures. You see
the real screens signed in as an obviously fake operator. The fixture data is
not the checkout story above. [Development](development.md#frontend-design-loop-no-backend-required)
explains how to start it and how the loop stays out of release builds.

Install the web dependencies first, as
[Development](development.md#web-tooling-and-checks) describes (`npm ci`, run
through `scripts/web_npm.sh`). Then start the loop:

```sh
cd web
npm run dev:fixtures
```

Open `http://localhost:5173/ui/`. These contents come from
[`fixtureApi.ts`](../web/src/test/fixtureApi.ts):

| Screen | What the fixtures hold |
| --- | --- |
| Incidents | One incident, `checkout latency burn`, whose signals include `HTTP latency above SLO` and `edge-r1 throughput spike`. |
| Path | The test `edge-dns` with three recorded rounds. The newest round has a second parallel branch at TTL 2 that the older two lack. |
| Topology | A simulate call answers with one broken path, `service:checkout` to `service:payments`, and `slo:checkout-availability` as impacted. |
| Ask | A built-in-adapter answer with two cited findings. The root cause is `edge-r1 throughput spike` saturating the checkout path. |

The tour does not run the Path round comparison, the Topology simulation or
an Ask query. The loop renders those screens from the fixtures above. *(Not run
for this page.)*

## Objection handling

Each answer states what the repository establishes and links the proof.

- **"Is there a SaaS?"** probectl is self-hosted
  ([Architecture](architecture.md)). A single organization can run it
  single-tenant, or an MSP can host many tenants on the same code
  ([README](../README.md)).
- **"What leaves my network?"** An operator chooses each outbound path,
  for example an [OTLP](glossary.md#otlp) ([OpenTelemetry](glossary.md#opentelemetry) protocol) export.
  By default, no probectl call-home or product
  telemetry egress occurs, and license verification is offline. Operator-enabled
  outbound paths are explicit and off until configured: remote AI (tenant
  consent, redaction, and audit), read-only public-data/threat/outage feed
  fetches, OTLP/SIEM/on-call exports, and active probes to their configured
  targets. Disabled or unreachable external feeds degrade gracefully. See
  [G7-2](guardrails.md#g7-2--no-phone-home-ever).
- **"Is this an IPS or full [NDR](glossary.md#ndr) (network detection and response)?"** Detections are scored signals, never an
  inline IPS ([G7-9](guardrails.md#g7-9--detection-is-a-signal-never-an-ips)).
  Remediation is observe-only or human-gated
  ([G7-8](guardrails.md#g7-8--remediation-is-observe-only-or-human-gated)).
  Detections export to your SIEM.
- **"Can we white-label it?"** The MSP tier lets a provider set a customer's
  name, logo, colors and domain. Every branded screen keeps the fixed
  **Powered by probectl** attribution ([MSP customer branding](white-label.md)).
  A deployment-wide theme is a separate key, `PROBECTL_THEME_OVERRIDES`, in
  [Configuration](configuration.md).
- **"What scale?"** The numeric service-level objectives (SLOs) for the large tiers
  are provisional until a full-scale run on reference hardware is recorded.
  Do not present them as customer capacity
  ([Scale gate](scale-gate.md#the-numeric-slos-are-provisional--not-yet-validated-at-full-scale)).
- **"Does the AI see our data?"** The built-in adapter runs inside the control
  plane. A remote adapter needs the operator's acknowledgment and the tenant's
  consent, redacts the request and writes an audit record
  ([Remote-AI egress](ai-egress.md#the-three-gates)).

## When the tour misbehaves

| You see | Why | What to do |
| --- | --- | --- |
| A sign-in page, not the tour | The tour sits inside the web shell's sign-in gate. | Sign in, then reopen the address with `?demo=1`. |
| No banner and no `Demo data` badge | The address lacks `demo=1`, or you pressed `Shift+D`. | Add `?demo=1` to the address. |
| The Dashboards sample on a screen you did not expect | A path with no sample page of its own falls back to Dashboards ([`demoPages.ts`](../web/src/demo/demoPages.ts)). | Use the routes in the walk-through. |
| The tour ends while you type | A capital D in a text field is `Shift+D`. | Do not type in fields during the tour. |
| `/provider` shows no sample | The provider console does not take part in demo mode. | Skip it. |
