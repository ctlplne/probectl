# probectl UX design principles

> - **Kind:** Reference
> - **What it is:** Ten rules for how the web user interface (UI) must behave, each paired with the test or continuous integration (CI) gate that checks it, plus the performance, accessibility and styling budgets those gates enforce.
> - **Why it exists:** "Make it clear and fast" cannot be reviewed. A rule with a named test can. These rules turn the measured journeys in [`journey-baseline.json`](./journey-baseline.json) and the security contract in [Guardrails](../guardrails.md) into review criteria that fail a build when they break.
> - **Use it when:** You design or review a web UI change, you need the budget a page must meet, or you want to know which test proves a UX promise.
> - **Read before:** [Architecture](../architecture.md), for the [tenant](../glossary.md#tenant) and [control plane](../glossary.md#control-plane) model the UI sits on.
> - **Read after:** [Cross-plane context contract](cross-plane-context.md), the URL envelope behind principle 2, and [Truthful data states and isolated demo mode](demo-mode.md), the contract behind principle 7. The palette commands behind principle 5 are in the generated [keyboard and command reference](keyboard-command-reference.md).

## How the rules are organized

Each principle gives the rule, the reason, and the check. The check names a
test file or a CI job, so a reviewer can run it. Where a principle changed what
the code does, the text says so under "Implementation".

The six journeys, J1 to J6, are the scripted tasks the checks use. The measured
counts below come from [`journey-baseline.json`](./journey-baseline.json), which
the test [`measurement.test.tsx`](../../web/src/test/journeys/measurement.test.tsx)
regenerates from deterministic fixtures and compares to the committed file.

| Journey | Task | Landing route | Pointer interactions | Typed characters |
| --- | --- | --- | --- | --- |
| J1 | Install to first real insight | `/onboarding` | 4 | 0 |
| J2 | Incident to cited root-cause analysis ([RCA](../glossary.md#rca)) to share | `/incidents` | 4 | 0 |
| J3 | Explore to answer ten canonical questions | `/explore` | 20 | 0 |
| J4 | Debug a lossy equal-cost multipath ([ECMP](../glossary.md#ecmp)) path | `/path` | 5 | 0 |
| J5 | Find and act on fleet health | `/admin` | 2 | 0 |
| J6 | Managed service provider ([MSP](../glossary.md#msp)) multi-tenant operations | `/provider` | 8 | 16 |

The keyboard-only count equals the pointer count for every journey. The landing
routes come from [`scripts/check_web_perf_budgets.mjs`](../../scripts/check_web_perf_budgets.mjs).

## 1. Evidence before eloquence

An artificial intelligence (AI) sentence is useful only when the operator can inspect why it exists. Every
causal claim links to the exact tenant-authorized evidence object. Activating the
link keeps the [incident](../glossary.md#incident), the time range, the filters and the selection. If the
evidence is missing or outside the reader's authority, the UI says "Insufficient
evidence" and leaves the claim out. Confidence never replaces provenance.

Why: the server already refuses to pass an uncited claim from a model. The model
adapter only synthesizes text, and the pipeline verifies every citation
([`internal/ai/model_http.go`](../../internal/ai/model_http.go)). The browser
checks again, because a stale proxy or a malformed answer should not turn an
unresolved claim into prose
([`explanationGrounding.ts`](../../web/src/routes/explanationGrounding.ts)).

Check: [`explain-view.test.tsx`](../../web/src/test/explain-view.test.tsx) feeds an
answer with one resolvable finding and unresolved headline and finding citations.
It asserts that only the resolvable finding renders, that the inspector says
"Insufficient evidence" and "2 unresolved causal claims suppressed", and that the
evidence link carries the cited ID. A second test shows that a copied `tenant`,
`tenant_id` or `evidence_id` never enters the request the UI sends to the AI.

Implementation: the `Explain this view` action
([`ExplainView.tsx`](../../web/src/routes/ExplainView.tsx)) is mounted on the
incident room, Path, Topology, the plane workspaces, Ask and the Explorer
([`ExplorerPage.tsx`](../../web/src/routes/ExplorerPage.tsx)). It sends the current
window, filters and entity to `/v1/ai/ask`, shows the answer in an inspector on
the same page, and renders only claims whose citations resolve to evidence in
that answer. A reader without the `ai.query` permission sees a disabled button
and the reason.

## 2. One incident, five planes, one clock

Network, routing, flow, device and extended Berkeley Packet Filter ([eBPF](../glossary.md#ebpf)) signals are lenses
on one event, not five products. Every incident surface shows one time range and
one tenant scope. A move to another plane takes one interaction and carries the
incident, the window, the filters and the selection. The tenant comes from the
server session, never from the link. The destination may narrow the context. It
may not silently reset it.

Why: the cross-plane correlation gate in CI covers five planes, and a pivot that
dropped the clock would make each plane a separate investigation.

Check: [`cross-plane-pivots.test.tsx`](../../web/src/test/cross-plane-pivots.test.tsx)
opens `/planes/bgp` with a full envelope, clicks each plane tab, and asserts the
incident, filters and selection are identical after every click and that no
tenant appears in the context. The envelope itself is specified in
[Cross-plane context contract](cross-plane-context.md).

## 3. Sovereignty is observable state

AI surfaces show where the reasoning ran. The built-in model shows
`Built-in · local/air-gapped`. A local adapter shows its name as a local adapter.
An external adapter shows its name and "tenant consent granted". The badge is
never decoration: the server reports the state, and the UI renders it. The
screen stays useful without third-party fonts, scripts, analytics or model calls.

The five badge states in
[`ExplainView.tsx`](../../web/src/routes/ExplainView.tsx) are: built-in local,
local adapter, external adapter with consent, built-in fallback after an adapter
was unavailable, and "Sovereignty state unavailable" when the server sent no
receipt.

Check: [`ask.test.tsx`](../../web/src/test/ask.test.tsx) asserts the
`Built-in · local/air-gapped` badge. The Go test
`TestBuiltinModelNeverConsultsEgress` in
[`internal/ai/egress_test.go`](../../internal/ai/egress_test.go) proves the
built-in path never asks the egress policy or writes an egress audit record.
`TestRemoteModelEgressDeniedWithoutConsent` in the same file proves a remote
adapter without consent fails closed. The web test in
[`explain-view.test.tsx`](../../web/src/test/explain-view.test.tsx) proves the
external badge comes from the server's `reasoning` field and not from parsing the
model name.

Implementation: `AIAnswer.reasoning` is structured state the server writes. A
refused remote attempt is recorded as `ai.remote_egress_denied`
([`internal/control/ai.go`](../../internal/control/ai.go)) before the adapter can
be called.

## 4. The tenant boundary is visible and structural

The current tenant indicator is always in the top bar of the tenant application
([`TopBar.tsx`](../../web/src/shell/TopBar.tsx),
[`TenantIndicator.tsx`](../../web/src/shell/TenantIndicator.tsx)). The server
resolves the tenant from the session. The browser has no editable tenant field.
The provider console is a separate route outside the tenant shell, so it shows no
tenant indicator and says plainly that operators hold no implicit access to
tenant telemetry. Break-glass access is explicit, time-bound, tenant-consented and
separately audited ([Guardrails G7-1](../guardrails.md)).

Check: [`tenant-indicator.test.tsx`](../../web/src/test/tenant-indicator.test.tsx)
proves the indicator stays visible and non-interactive for a single-tenant
session and becomes a working switcher for several. The shell renders the
indicator for every tenant route because `TopBar` is part of `AppShell`, and the
provider route is a sibling that never mounts it
([`AppRoutes.tsx`](../../web/src/routes/AppRoutes.tsx)).
[`context-contract.test.tsx`](../../web/src/test/context-contract.test.tsx)
proves that incident and selection IDs from a link become empty when the
destination cannot authorize them, which is what a link opened in the wrong
tenant looks like.

## 5. Keyboard is a first-class API

Every journey has a stable command vocabulary. The command palette
([`CommandPalette.tsx`](../../web/src/shell/CommandPalette.tsx)) opens with Ctrl+K
or Cmd+K and follows the combobox pattern from the Accessible Rich Internet
Applications (ARIA) standard: the arrow keys move, Enter runs a command, Escape
closes. Focus is always visible. Dialogs trap focus and restore it. Graph actions
have equivalent list or table actions. No essential state exists only on hover.
Command labels name the outcome ("Compare path rounds"), not the widget ("Open
modal").

Check: [`keyboard-only.test.tsx`](../../web/src/test/journeys/keyboard-only.test.tsx)
completes J1 to J6 through the keyboard and fails if any `pointerdown` event
fires. It also asserts that each journey's keyboard count does not exceed its
pointer count.

Implementation: the generated
[keyboard and command reference](keyboard-command-reference.md) comes from the
same typed registry as the palette
([`journeyCommands.ts`](../../web/src/shell/journeyCommands.ts)). Cross-plane
commands serialize only the `ctx_*` fields. A command that cannot run stays
visible and states why. When a session lists several tenants, a tenant switch
first navigates to a neutral `/onboarding` route, which clears object and action
parameters before the session changes.

## 6. Dense, then disclose

An expert sees scope, time, health, magnitude, change and the next action without
scrolling through decoration. Tables keep exact values. Visualizations show
shape. The same selection drives both. Secondary evidence opens in an inspector
or a drawer, and raw data is available without being the default view. Colour is
always paired with text, an icon or a shape.

On a narrow screen, the selected tab's workspace comes first and the overview
cards follow it, instead of pushing the evidence below summaries
([`planes.test.tsx`](../../web/src/test/planes.test.tsx), the test "prioritizes the
active workspace over redundant overview cards on mobile").

Check: the rendered accessibility gate (principle 10) runs every native route in
both themes at a desktop and a mobile size. Density tests cover individual
views: [`path-density.test.tsx`](../../web/src/test/path-density.test.tsx) keeps
all 400 responders of a large path searchable and selectable while the graph is
bounded, and puts the worst hop before the graph and the rest after it, in both themes;
[`topology-density.test.tsx`](../../web/src/test/topology-density.test.tsx) keeps
the graph primary while history, filters and saved views stay reachable. There is
no screenshot-comparison gate. The script
[`web_dashboard_fixture.mjs`](../../scripts/web_dashboard_fixture.mjs) supplies
deterministic application programming interface ([API](../glossary.md#api)) answers for a manual 1440x900
review of the dashboard surface.

## 7. Empty means truthful state, never "zero-ish"

Every tenant-data empty state names one of six states derived from the server:
ready but no data, blocked by configuration, permission denied, degraded,
genuinely quiet, or isolated demo. It shows producer (the component that creates the data) readiness, the last
successful ingest when known, the coverage limit, and one action the reader is
authorized to take. Sample data carries a persistent badge, and `Shift+D` exits
demo mode. Sample pixels never mix with live tenant data.

Check: the three test files listed in
[Truthful data states and isolated demo mode](demo-mode.md#how-to-check-it)
cover all six states, and the surface-coverage gate fails when a native data
route is missing from the audited list.

## 8. Hero views answer an operational question

Path answers "where did this flow degrade, what changed, and who is affected?"
Topology answers "what depends on this, and what happens if it fails?" Incidents
answer "what is the most likely cause, which evidence proves it, and what safe,
human-gated step comes next?" A hero view is finished only when its answer can be
compared over time and shared without losing tenant authorization or context.

Check: the journey tests assert answers, not screenshots.
[`incident-room.test.tsx`](../../web/src/test/journeys/incident-room.test.tsx)
reaches a cited likely cause without typing;
[`incident-share.test.tsx`](../../web/src/test/journeys/incident-share.test.tsx)
copies and replays one stable snapshot in four clicks, and asserts the copied URL and the share request bodies contain no tenant ID;
[`path-debug.test.tsx`](../../web/src/test/journeys/path-debug.test.tsx) isolates a
branch, compares rounds, pivots to incident evidence and shares in five
interactions.

## 9. Human gates are product state, not fine print

Detection never looks like prevention, and a proposal never looks executed.
Remediation stays human-gated, as [Remediation](../remediation.md) explains. The
remediation card in Admin ([`AdminCards.tsx`](../../web/src/routes/admin/AdminCards.tsx))
shows the dry-run blast radius and the impacted services and prefixes before a
decision, shows who decided (`by <actor>`), and labels the whole card
`advisory-only` when approvals are off. The row never decides; Approve and Reject
exist only in the review dialog. Threat detections are worded as signals: the
Security page shows "A confidence-scored signal" with its confidence and the
feed that named it
([`SecurityPage.tsx`](../../web/src/routes/SecurityPage.tsx)). A disabled action says which authority is missing. The UI never uses urgency or
animation to pressure an approval. The topology "Simulate" action is an
observe-only blast-radius preview: it runs the same query from the graph and from
the list, and it changes nothing
([keyboard and command reference](keyboard-command-reference.md), journey J4).

Check: [`remediation.test.tsx`](../../web/src/test/remediation.test.tsx) proves that
in the default advisory-only mode the Approve button in the review dialog is
disabled, that a decision happens only in that dialog, and that cancelling the
dialog posts no decision. The same file proves that with approvals enabled, a
keyboard Approve posts to the approve route and nothing executes.

## 10. Performance and accessibility are correctness

A feature that breaks a budget is incomplete, even if its API is correct. The
design-token files (a design token is a named value, such as a colour or a spacing step, that stylesheets read instead of a raw number) own colour, spacing, type, radius, density, the chart palette
and motion. Motion respects `prefers-reduced-motion` and never carries unique
meaning. Every native route meets the Web Content Accessibility Guidelines
(WCAG) 2.2 level AA, plus explicit performance and bundle budgets.

### The gates

| Gate | What it enforces | Where it runs |
| --- | --- | --- |
| Rendered accessibility | Every native route from [`web/src/surfaces.ts`](../../web/src/surfaces.ts), in the `light` and `dark` themes, at 1366x900 (desktop) and 390x844 (mobile). The axe checker (axe-core, an open-source accessibility rules engine) runs the tags `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`, `wcag22aa` and `best-practice`; every reported violation fails the run. | `web-rendered-a11y` job, `npm run a11y:browser` ([`web_rendered_a11y.mjs`](../../scripts/web_rendered_a11y.mjs)) |
| Largest Contentful Paint (LCP) and Interaction to Next Paint (INP) | The 75th percentile of five runs per landing route is under 2.5 s for LCP and under 200 ms for INP. | `web-rendered-a11y` job, [`check_web_perf_budgets.mjs`](../../scripts/check_web_perf_budgets.mjs) |
| Bundle size | One initial JavaScript entry of at most 250 kibibytes (KiB, 1,024 bytes) after gzip compression, and every lazy route entry of at most 150 KiB gzip. The check also fails if the build has no dynamic route entries. | `web-build` job, `npm run bundle:check` ([`check_web_bundle_budget.mjs`](../../scripts/check_web_bundle_budget.mjs)) |
| Design tokens | No raw colour, spacing, type, radius, `z-index`, duration or easing value in product Cascading Style Sheets (CSS). | `web` job, [`design-tokens-v2.test.tsx`](../../web/src/test/design-tokens-v2.test.tsx) |
| Unit accessibility | Page-level axe checks in unit tests (`jest-axe`), for example the targets and [alerts](../glossary.md#alert) pages. | `web` job, [`a11y.test.tsx`](../../web/src/test/a11y.test.tsx) |
| Theme contrast | Every text and non-text colour pair meets its minimum ratio in both shipped themes, and a brand override that breaks contrast is discarded. | `web` job, [`theme-contrast.test.ts`](../../web/src/test/theme-contrast.test.ts) |

The ceilings are constants in the checker scripts, not generated baselines. A
receipt cannot raise them. Changing one needs a reviewed code change.

### The performance profile

The performance run uses one fixed, local profile: the production build served in
Chromium (the open-source browser engine behind Chrome) driven by Playwright (a browser automation library), in a container image pinned by digest
([`ci.yml`](../../.github/workflows/ci.yml), job `web-rendered-a11y`), the
`dark` theme, a 1366x900 window, deterministic same-origin API fixtures, and a
fresh browser context for every run. It runs each of the six landing routes five
times. For J1 to J5 the measured interaction is opening the command palette; for
J6 it is the provider tenant-lifecycle anchor. The checker takes the nearest-rank
75th percentile of the five samples (the fourth smallest). It measures LCP with a
`PerformanceObserver` and takes INP as the longest Event Timing duration of the
exercised interaction, not the full web-vitals INP.

CI keeps three JavaScript Object Notation (JSON) receipts under `receipts/web-ux/`: `rendered-a11y.json` and
`web-performance.json` from the accessibility job, and `bundle-budget.json` from
the bundle job. A missing route, matrix cell, run, dynamic entry or receipt fails
the build.

### Tokens and density

All values live in [`web/src/styles/tokens.css`](../../web/src/styles/tokens.css).
Light is the default theme and dark is a full second theme; both define the same
tokens ([`theme.test.tsx`](../../web/src/test/theme.test.tsx)). The token test
scans product CSS in `web/src` and in `ee/web`, the commercial UI tree, and rejects
raw values. A deployment may override a short allowlist of tokens through
[white-label branding](../white-label.md); the client keeps only overrides that
pass the allowlist and the contrast check
([`brand.ts`](../../web/src/api/brand.ts)), and the token stylesheet holds no
tenant selector.

Two density sets, `comfortable` (the default on the document root) and
`compact`, expose the same variables for control height, row height, panel
padding and table cell padding. On a coarse pointer, such as a touch screen, every
control keeps a 44-pixel target in both sets. Nothing in `web/src` sets
`data-density="compact"` today, so compact is available to a deployment
stylesheet and not yet switchable from the UI.

Six chart colours each have a paired dash pattern, and the observed, estimated
and missing data states each have a distinct border style, so colour alone never
separates series or states. Graph selection adds a thicker outline to the colour
change. Focus, selection, layer, duration and easing are tokens too.
`prefers-reduced-motion` sets every duration token to `0ms`.

The web UI stores one value in the browser: the theme preference, under the key
`probectl.theme` ([`ThemeProvider.tsx`](../../web/src/theme/ThemeProvider.tsx),
[Guardrails G7-11](../guardrails.md)). The UI makes no third-party request by
default and loads no third-party fonts.

## Review shorthand

A UX change is ready when a reviewer can answer yes to all five questions:

1. Can I tell which tenant, time and data state I am viewing?
2. Can I reach the exact evidence and see what is uncertain or unavailable?
3. Can I finish the relevant scripted journey within its measured interaction
   budget using only the keyboard?
4. Does the same flow fail closed across tenants and keep its human gates?
5. Do the rendered accessibility, performance, bundle and token gates pass with
   real fixture data?
