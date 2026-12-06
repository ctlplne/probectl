# Frontend-coverage gate

> - **Kind:** Reference
> - **What it is:** The web continuous integration (CI) checks that keep every shipped capability reachable by a user: the surface registry `web/src/surfaces.ts`, the `coverage-gate` test that enforces it, the rendered-browser accessibility gate, and the separate code-coverage floor.
> - **Why it exists:** A backend feature can ship with no screen, [API](glossary.md#api) (application programming interface) or command that a user can reach, and nothing in a backend test notices. These checks turn that silent drift into a red build.
> - **Use it when:** You add or remove a screen, route, navigation item or capability, a `web` or `web-rendered-a11y` CI job fails, or you need to know which of the three web "coverage" checks is which.
> - **Read before:** [Development](development.md), for how to build and run the web app.
> - **Read after:** [CI pipeline overview](ci-pipeline.md#3-tests-and-coverage), for where the `web` and `web-rendered-a11y` jobs sit among the others.

## The idea

Every capability probectl ships needs somewhere a user can use it. Usually
that is a first-party screen. When no visual workflow is needed, an API or a
command-line command is enough.

Think of the registry as a passenger manifest and the gate as the headcount.
Someone aboard who is not on the list fails the count. Someone on the list who
is not aboard fails it too. Checking in both directions is the point: a
one-way check would let the registry drift into fiction.

The name is easy to misread. "Frontend coverage" here means *every capability
has a surface*. It does not mean *tests cover the code*. The web job runs
three different checks, and this page covers all three.

| Check | Command | CI job | What it measures |
| --- | --- | --- | --- |
| Surface-coverage gate | `npm run coverage-gate` | `web` | Every capability declares a surface, and the declaration is true. |
| Code-coverage floor | `npm run coverage` | `web` | The share of web code the unit tests execute stays above a floor. |
| Rendered accessibility gate | `npm run a11y:browser` | `web-rendered-a11y` | Every native route passes accessibility checks in a real browser. |

All three commands run from the `web/` directory and are defined in
[`web/package.json`](../web/package.json). The job steps are in
[`ci.yml`](../.github/workflows/ci.yml) (the `web` and `web-rendered-a11y`
jobs).

## The registry

[`web/src/surfaces.ts`](../web/src/surfaces.ts) holds `SURFACES`, a list of
`SurfaceDecl` entries. Each entry names one user-facing capability and declares
where it surfaces.

| Field | Meaning |
| --- | --- |
| `capability` | The capability in product language. |
| `sprint` | Required by the type: the sprint that owns the surface. |
| `featureIds` | The feature or [telemetry plane](glossary.md#telemetry-plane) identifiers it covers, from [`featureCatalog.ts`](../web/src/featureCatalog.ts). |
| `kind` | One of four surface kinds, below. |
| `route` | The app route, for `native` and `dev-showcase`. |
| `evidence` | Served proof, for `federated`. Optional proof of API or command parity on a `native` entry. |
| `noneReason` | The reason, for `none-by-design`. |
| `offNav` | `true` for a native surface that is deliberately not in the [tenant](glossary.md#tenant) navigation, such as the provider console. |
| `liveReceipt` | What proves the surface works end to end: `live-green`, `static-only` or `non-live`, with evidence and a note. |

The four kinds, and what the gate checks for each:

| Kind | Meaning | What the gate verifies |
| --- | --- | --- |
| `native` | A first-class screen in the app. | The route renders a real screen, not the placeholder (text matching `lands in a later sprint`). It has a `<main>` landmark (the HTML element that lets assistive technology jump to the page content) and a level-one heading. It passes the jsdom `axe` test (`axe` is an automated accessibility checker). The rendered browser gate then covers it, below. |
| `federated` | Served through an interoperability surface by design: a Prometheus-compatible API, [OTLP](glossary.md#otlp) (the [OpenTelemetry](glossary.md#opentelemetry) protocol), the raw API or the command-line interface (CLI). | The declared evidence exists. A `file:<repo path>` is on disk, an `openapi:<path>` is a path in [`internal/control/openapi.json`](../internal/control/openapi.json), and a `cli:<probectl command>` is registered in [`internal/cli/surfaces.go`](../internal/cli/surfaces.go). A federated surface never substitutes for a visual workflow the product promises. |
| `none-by-design` | Deliberately no current surface. | The entry carries a reason and declares no route and no evidence. Features outside the current release stay in the count this way. |
| `dev-showcase` | A routed development aid. | It is outside the capability count and the tenant navigation. It still needs a route and a live receipt. |

### Where the list of capabilities comes from

The registry is checked against a list it does not write. The
[product contract](contract/product-contract.json) holds the [feature delivery
matrix](features.md) and the telemetry planes. [`featureCatalog.ts`](../web/src/featureCatalog.ts)
mirrors that file as `REQUIRED_FEATURES`, and the gate compares the two. A
feature the contract declares and no registry entry covers fails the build. A
catalog status that differs from the contract status fails it too, so when you
change a status in `product-contract.json` you change `featureCatalog.ts` in
the same commit.

## What the surface-coverage gate checks

`npm run coverage-gate` runs two test files with
Vitest (the web test runner): `src/test/surface-coverage.test.tsx` and
`src/test/i18n.test.tsx` (the second checks that every shipped locale has
every user-facing message key). The surface file fails on drift in either
direction:

| Check | It fails when |
| --- | --- |
| Navigation | A navigation destination has no registered surface, or a routed entry sits outside the navigation and is not marked `offNav`. Two entries on one route declare different kinds. |
| Shape | An entry other than `dev-showcase` declares no `featureIds`. A `none-by-design` entry has no reason, or has a route or evidence. A `federated` entry has no evidence. A `native` or `dev-showcase` entry has no route. |
| Native screens | A native route renders the placeholder, has no `<main>`, or has no `<h1>`. One test case runs per route, so a failure names the route. |
| Accessibility in jsdom | A native route, or one of the four plane routes `/planes/bgp`, `/planes/flow`, `/planes/device`, `/planes/ebpf`, has a violation in the `axe` check, run with `jest-axe` default rules. The test names this the Web Content Accessibility Guidelines (WCAG) 2.2 AA bar, the accepted standard for accessible web content,. The plane routes must also select their own tab. |
| Server-truth states | A native route that shows data lacks a contract for all six honest states (`ready-no-data`, `blocked`, `permission-denied`, `degraded`, `quiet`, `demo`) with its producer, server truth, last ingest, coverage limit and next action ([`surfaceTruth.ts`](../web/src/data/surfaceTruth.ts)). |
| Feature count | A contract feature or plane has no surface kind, or has no native route, evidence or reason. The test pins the count at 63. |
| Contract parity | A catalog status differs from the contract, or an audited row such as F6, F11, F18, F24, F26 or F47 loses its declared native route, evidence or reason. |
| Future features | A feature the contract marks `future` does not have exactly one declaration, that declaration is not `none-by-design`, or its reason does not match `/future|no current GA/i`. |
| Evidence | A `file:` path is missing, an `openapi:` path is not in the spec, or a `cli:` command is not registered. The path `/openapi.json` is exempt. An unknown prefix fails with `unknown evidence kind`. |
| Live receipts | A receipt is missing, has no note or evidence, uses `static-only` on a non-native surface, uses `non-live` on a native one, or claims `live-green` without both `ci:` and `test:` evidence that contain their literal needle. A `live-green` receipt may not cite the static gate itself. |
| Orphan styles | A `routes/*.module.css` stylesheet that no route file imports. |

The gate also tests itself. Planted bad registries must produce the expected
violations, so a gate that stopped checking would fail its own tests.

## The rendered accessibility gate

A jsdom (a JavaScript simulation of a browser, with no real layout) test cannot compute real colors or see real focus. The `web-rendered-a11y`
job runs [`scripts/web_rendered_a11y.mjs`](../scripts/web_rendered_a11y.mjs)
in Chromium (the open-source browser Chrome is built on), inside the digest-pinned Playwright (a browser-automation library) container named in
[`ci.yml`](../.github/workflows/ci.yml). `npm run a11y:browser` first builds the
app.

Inside the script:

1. `nativeRoutes()` reads `web/src/surfaces.ts` and collects every route whose
   entry has `kind: 'native'`. The registry therefore decides which routes the
   browser gate covers.
2. A Vite preview server (Vite's static server for a production build) on `127.0.0.1` serves the production build, and the script answers every API
   call from local fixtures, so no [control plane](glossary.md#control-plane) runs.
3. For each route, each theme and each viewport, the script runs `axe` with the
   tags `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa` and `wcag22aa`. The themes
   are `light` and `dark`, the two themes probectl ships. The reference
   viewports are desktop (1366 by 900) and mobile (390 by 844).
4. It checks keyboard focus is visible, that no focus target is hidden behind
   another element, that no element uses a positive `tabindex`, and that every
   interactive element is at least 24 by 24 pixels.
5. It checks layout problems that `axe` misses, such as horizontal overflow and
   clipped controls, and runs extra assertions for the targets, topology, path,
   Explorer, flow and device-configuration screens.

`/dashboards` has a data-depth assertion in the same pass. The eight dashboard
tables (active tests, [BGP](glossary.md#bgp) (Border Gateway Protocol), flow, device, [eBPF](glossary.md#ebpf) (extended Berkeley Packet Filter), cost, threat and tenant health)
must each render rows from tenant-scoped fixtures. The page must show the tenant
name, the immutable tenant ID, the absolute time, the time preset and the
coverage details. The report inbox must state "no outbound default". The
browser must send no `tenant_id` query parameter on any request.

The same job then runs [`scripts/check_web_perf_budgets.mjs`](../scripts/check_web_perf_budgets.mjs)
over the largest contentful paint (LCP) and interaction to next paint (INP)
samples the script records for the six customer journeys (J1 to J6). The 75th
percentile must stay under 2,500 ms for LCP and 200 ms for INP. The script
writes JSON receipts under `receipts/web-ux/`.

To run it locally, use `cd web && npm run a11y:browser` with a local Chromium,
or `make web-rendered-a11y` from the repository root, which uses the CI
container. `PROBECTL_A11Y_THEMES` narrows the themes (`light`, `dark`, or
both); [Development](development.md) describes the options. `npm run a11y:browser` runs `npm run build` first, so the `prebuild` script
also runs the gate's own self-test (`web_rendered_a11y.mjs --selftest`).

## The code-coverage floor

`npm run coverage` runs the whole Vitest suite with the V8 (the JavaScript engine's built-in) coverage provider.
The build fails if any metric falls below the floor in
[`web/vite.config.ts`](../web/vite.config.ts), `test.coverage.thresholds`:

| Metric | Floor |
| --- | --- |
| Lines | 87 |
| Functions | 84 |
| Statements | 85 |
| Branches | 71 |

The file's comments set the rule: a floor sits two points below the last
measured total and only goes up. The excluded paths are tests, `src/test/`,
the generated `src/api/sdk.gen.ts` (checked by `make sdk-gate`), build output,
config files and `dev/`. Deleting a well-tested component's test drops
coverage below the floor and fails the build.

## Working with it

Add the screen and its registry entry in the **same** pull request. To move a
capability from `none-by-design` to a real surface, replace the reason with a
`native` route or `federated` evidence in that same change. To add a screen:

1. Add the route and its page under `web/src/routes/`.
2. Add it to the navigation in `web/src/nav/ia.ts`, or set `offNav: true` on
   its entry if it must stay hidden from the tenant app.
3. Add a `SurfaceDecl` to `SURFACES` with its `capability`, `sprint`, `featureIds`, `kind`, `route`
   and `liveReceipt`.
4. For a data screen, add its server-truth contract in `surfaceTruth.ts`.
5. Run the gate:

```sh
cd web && npm run coverage-gate
```

The command renders every native route and runs `axe` on it, which is slow.
This page shows no output for it because the run is long.

### Failure messages

| Message | Meaning and fix |
| --- | --- |
| `nav destination has no registered surface (register it native)` | A navigation item has no entry. Add one. |
| `route <route> is not a nav destination` | A routed entry is not in the navigation. Add it to the navigation or set `offNav`. |
| `surface declares no PRD featureIds` | PRD means product requirements document, the historical source of the F-numbers. Add the `featureIds` the entry covers. |
| `<route> is declared native but renders the placeholder` | The route still shows the placeholder text. Build the screen or change the kind. |
| `<id> <name>: missing surface declaration` | A contract feature has no entry. Add it to `featureIds` of an entry. |
| `<command> not in internal/cli/surfaces.go` | The `cli:` evidence names a command that does not exist. |
| `<path> not in openapi.json` | The `openapi:` evidence names a path the spec lacks. |
| `orphaned route stylesheet: <file>` | A `routes/*.module.css` file is imported by no route. Import or delete it. |
| `live-green receipt requires ci: and test: evidence` | Add both, each naming a literal string in its file. |

## What the gate does not judge

The gate checks that a capability is present, reachable and accessible. It
does not judge design polish. Deeper per-page accessibility checks (empty,
loading and data states) live in
[`web/src/test/a11y.test.tsx`](../web/src/test/a11y.test.tsx), which the
code-coverage run executes. Browser-only checks live in
[`scripts/web_rendered_a11y.mjs`](../scripts/web_rendered_a11y.mjs). Visual
quality stays a design-led, human-reviewed concern.
