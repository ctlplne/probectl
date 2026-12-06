# Truthful data states and isolated demo mode

> - **Kind:** Reference
> - **What it is:** The six states that a [tenant](../glossary.md#tenant) data screen may show when it has nothing to draw, and the isolated demo workspace that shows sample data without touching a live [tenant](../glossary.md#tenant).
> - **Why it exists:** An empty chart can mean "no events", "the collector is off", "you may not see this" or "the database is down". If the screen draws a zero for all four, it lies, and an operator can read a failure as health. A fixed set of states, chosen from what the server reports, stops that. A separate demo mode lets people tour the product without sample pixels ever mixing with live data.
> - **Use it when:** You add a data screen and must decide what it shows when it is empty, you review one, or you present the product and need the sample tour.
> - **Read before:** [UX design principles](design-principles.md), for principle 7 ("Empty means truthful state"), which this page implements.
> - **Read after:** [10-minute demo script and proof-of-value kit](../pov-demo-script.md), for the talk track that uses the tour.

## The six data states

A native tenant-data screen classifies the server's answer as exactly one of
these states. The **producer** is the component that creates a screen's data, for
example the collector that records test results or flow records. The classifier is `classifySurfaceTruth` in
[`web/src/data/classifySurfaceTruth.ts`](../../web/src/data/classifySurfaceTruth.ts).

| State | Badge text on screen | The server told the UI | The screen must not show |
| --- | --- | --- | --- |
| Ready, no data | `Ready · no data yet` | The producer answered successfully and has not produced a record yet. | A zero chart or a table that implies health. |
| Blocked | `Blocked · configuration required` | The producer is not running or is not configured (`producerRunning` is `false`). | A quiet or healthy state. |
| Permission denied | `Permission denied` | The tenant-scoped application programming interface ([API](../glossary.md#api)) answered `403`. | A retry that widens authority, or a generic empty table. |
| Degraded | `Degraded · incomplete coverage` | The query failed, a store is unavailable, or the server reports partial coverage. | Cached samples presented as current truth. |
| Quiet | `Quiet · producer is ready` | A ready producer reported no events in the selected observation window. | "Not configured" wording, or an invented zero series. |
| Demo | `Demo · not tenant telemetry` | The whole product is in the isolated sample workspace. | Any live tenant route, query, export, [alert](../glossary.md#alert) or [incident](../glossary.md#incident) action. |

### How the classifier decides

The checks run in a fixed order, and the first match wins:

1. `demo` is set: the state is Demo.
2. The error is an `ApiError` with status `403`: Permission denied.
3. Any other error, or the server reports `degraded`: Degraded.
4. `producerRunning` is `false`: Blocked.
5. The server reports `quiet`: Quiet.
6. Otherwise: Ready, no data.

The order is the point. A failure outranks an empty result, so an unavailable
store cannot turn into a healthy-looking zero, and a `403` cannot turn into "no
data". Demo outranks everything, so sample values never pass for live ones.

### What each state must show

`HonestDataState`
([`web/src/components/HonestDataState.tsx`](../../web/src/components/HonestDataState.tsx))
is the only empty-state component for tenant data. It requires four facts on
every state:

- the producer and its readiness;
- the last successful ingest, when the server reports one (otherwise the screen
  says "Not reported by the producer");
- the exact coverage limitation;
- one next action the reader is authorized to take.

Search and filter results that come back empty may use the plain `EmptyState`
component instead. In the Ready, Blocked and Quiet states the component also
shows a quiet link, "See a sample of this screen", that opens the same route in
demo mode. It does not show that link in Permission denied or Degraded, because
a sample is the wrong next step for a failure.

### The audited route list

[`web/src/data/surfaceTruth.ts`](../../web/src/data/surfaceTruth.ts) lists every
native data route (23 at this commit). Each entry names its producer, the
server response that tells the truth, where the ingest timestamp comes from, the
coverage limit, the safe next action, and all six states. The test
`every native data route declares all six server-truth states and their evidence fields`
in [`surface-coverage.test.tsx`](../../web/src/test/surface-coverage.test.tsx) fails
when a new native data route is missing from the list.

## Demo mode

Demo mode is a static product tour. You enter it by opening any tenant route
with `?demo=1`, for example `/ui/dashboards?demo=1` on a built deployment.
Entry is explicit in the Uniform Resource Locator (URL). It is not a stored preference, and it uses no
browser storage.

### What happens inside

`DemoModeProvider`
([`web/src/demo/DemoMode.tsx`](../../web/src/demo/DemoMode.tsx)) wraps the
tenant shell and works in this order:

1. It reads `demo=1` from the URL and latches demo mode on.
2. In the same render, before any child runs, it tells the shared API client to
   refuse live calls (`setDemoTransportIsolation(true)`). A live query cannot
   start during the render that enters demo mode.
3. If the URL later loses the marker because the reader followed an in-app link,
   it puts `demo=1` back with a history replacement (the address bar changes, but the browser gets no new Back entry). A browser refresh therefore
   stays inside the tour.
4. [`AppShell`](../../web/src/shell/AppShell.tsx) renders `DemoWorkspace` where
   the router's route outlet would normally go. The tenant route components are
   never mounted, so their data hooks, exports, alerts and incident actions do
   not exist in the page.
5. The shared API client refuses on its own as a second layer. While isolation is
   on, `apiFetch` and `apiFetchBytes` throw a `403` `ApiError` for every path
   except `/me` (the authenticated identity lookup that the shell needs), and
   file downloads and event streams throw too
   ([`web/src/api/client.ts`](../../web/src/api/client.ts)). The pre-login
   helper `publicFetch` (branding and sign-in) is not part of this boundary.
   If a future demo component tried a live request, the client fails closed.

### What you see

- A persistent banner (accessible name "Demo mode is active") with the badge
  `Demo mode · sample data` and the text "Live tenant queries, exports, alerts,
  and incidents are disabled."
- A `Demo data` badge on the page heading, on every metric card and on every
  table panel.
- A sample tenant, a fixed window (09:30 to 09:45 Coordinated Universal Time, UTC) and a note that the
  workspace is read-only.
- One sample page for each of the 20 sidebar navigation items, plus five more
  for the plane sub-routes, 25 pages in all. They are defined in
  [`web/src/demo/demoPages.ts`](../../web/src/demo/demoPages.ts); the sidebar list
  is in [`web/src/nav/ia.ts`](../../web/src/nav/ia.ts). The five extra pages are
  `/planes/synthetic`, `/planes/bgp`, `/planes/flow`, `/planes/device` and
  `/planes/ebpf`, so each plane has its own sample. A
  path with no sample page of its own falls back to the Dashboards sample.
- On the incidents, path and dashboards pages, the real presentational
  components (the incident clock, the path graph and the time series) drawn from
  static sample values. They load as a separate chunk, so the tour adds nothing
  to the entry bundle, and no data hook sits below the demo boundary.
- No edition banner and no "no role" notice; both are hidden in demo mode.
- All sample addresses come from the documentation ranges, never private or
  loopback space. A test scans the demo source files to enforce it.

The provider console at `/provider` sits outside the tenant shell on purpose.
With `?demo=1` it shows "The demo workspace does not cover the [provider plane](../glossary.md#provider-plane)"
and fetches nothing, so it never labels live provider data as a sample
([`ProviderConsole.tsx`](../../ee/web/provider/ProviderConsole.tsx)).

### How to exit

Press **Shift+D**, or run "Exit demo mode" from the command palette (Ctrl or
Cmd+K). You can also press the banner button. All three call the same `exit()`
function in [`DemoMode.tsx`](../../web/src/demo/DemoMode.tsx), which works in
this order:

1. It sets an `exiting` flag, clears the latch and turns off the transport
   isolation. From the next render, demo mode is inactive and the shell mounts
   the live route, which starts its own queries.
2. It then removes the `demo` marker from the URL with a history replacement.
3. When the URL no longer carries the marker, an effect clears the `exiting`
   flag.

The test `Shift+D exits in one keyboard command and only then permits the live route query`
in [`demo-mode.test.tsx`](../../web/src/test/demo-mode.test.tsx) checks that the
live `/v1/tests` request happens only after the exit.

The Shift+D listener is attached to the whole document and does not check where
focus is. Typing a capital D into a text field while demo mode is active exits
the tour.

## How to check it

Run these from `web/`. They cover the six classifications, a producer that
reports `running:false`, failed and forbidden requests, degraded feed health, a
quiet window, the persistent badges, the transport denial and the Shift+D exit:

```sh
npx vitest run src/test/empty-states.test.tsx src/test/demo-mode.test.tsx src/test/surface-coverage.test.tsx
```

This exact command, run from `web/` on 2026-12-06 with Vitest 4.1.12, printed these summary lines:

```text
 Test Files  3 passed (3)
      Tests  85 passed (85)
```

To try the tour by hand, start the web app against fixtures with
`npm run dev:fixtures` and open `/ui/dashboards?demo=1` on the address Vite
prints. The Vite base path is `/ui/`
([`vite.config.ts`](../../web/vite.config.ts)). *(Not run for this page.)*
