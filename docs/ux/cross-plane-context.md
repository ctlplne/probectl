# Cross-plane context contract

> - **Kind:** Reference
> - **What it is:** The list of `ctx_*` Uniform Resource Locator (URL) query fields that carry an investigation (an [incident](../glossary.md#incident), a time window, filters and one selected object) from one page of the web UI to another, and the rules a page applies when it reads them.
> - **Why it exists:** An operator moves between an incident, Ask, topology, path and the Border Gateway Protocol ([BGP](../glossary.md#bgp)), flow, device and extended Berkeley Packet Filter ([eBPF](../glossary.md#ebpf)) workspaces. Without one shared envelope, each move would reset the clock and the filters, and a URL could name an object the reader may not see. One typed contract keeps the investigation intact and treats every URL as untrusted.
> - **Use it when:** You add a link or a page that must hand an investigation to another page, you review one that does, or you need to know why a pasted link opened with part of its context removed.
> - **Read before:** [UX design principles](design-principles.md), for principle 2 ("One incident, five planes, one clock"), which this contract implements.
> - **Read after:** [Keyboard and command reference](keyboard-command-reference.md), the generated list of palette commands that build these URLs.

## How it works

Think of the query string as a small envelope that travels with the reader. The
envelope holds a clock, some filters, an incident and one selected object. It
never holds the [tenant](../glossary.md#tenant). The server session already
knows the tenant, so the web UI never puts a tenant in a link.

The code is one file, [`web/src/routes/pivotContext.ts`](../../web/src/routes/pivotContext.ts).
It exports these helpers:

| Helper | What it does |
| --- | --- |
| `serializePivotContext` | Turns a `PivotContext` into `ctx_*` query parameters. It drops unsafe values and sets `ctx_expires` to 30 minutes after `now` unless the caller passes a later expiry. |
| `parsePivotContext` | Reads the parameters back. It returns the safe context, `hasContract` (any `ctx_*` field was present) and `referencesValid` (the incident and selection may be used). |
| `replacePivotContext` | Removes every `ctx_*` field from a URL and writes a fresh set. Page-specific parameters stay. |
| `pivotHref` | Builds `path?query` for any destination, with optional extra parameters. |
| `planePivotHref` | Calls `pivotHref` for one of the four registered plane paths: `/planes/bgp`, `/planes/flow`, `/planes/device` and `/planes/ebpf`. |

A page that receives a pivot follows five steps:

1. It calls `parsePivotContext` on the current URL. The parser treats the URL as
   untrusted input.
2. The parser checks the version, the expiry, the times, the filters and the
   return location. If anything is malformed, it sets `referencesValid` to
   false.
3. The page looks the incident or the selected object up in its own response,
   which the server has already limited to the session's tenant and the
   reader's permissions. If the lookup finds nothing, the page treats the
   reference as invalid.
4. When the contract is invalid, the page calls `replacePivotContext` with the
   unsafe references removed, using a history replacement (the address bar changes, but the browser gets no new Back entry). The bad reference
   leaves the address bar and the browser history, so no page retries it.
5. The page renders what survived. Absolute times and ordinary filters carry no
   authority, so they survive even when a reference does not.

## Wire fields

| Query field | Meaning | Rule the parser applies |
| --- | --- | --- |
| `ctx_v` | Contract version. | Must equal `1`. Any other value, or a missing value, makes the references invalid. |
| `ctx_expires` | Absolute expiry of the references. | Required whenever any `ctx_*` field is present. Must be at most 64 characters, begin `YYYY-MM-DDT` and parse as a date-time, for example `2026-12-06T10:30:00Z`. An expiry at or before the current time makes the references invalid. |
| `ctx_incident` | The incident in focus. | Trimmed, at most 256 characters, no control characters. The destination then checks it against its own response. |
| `ctx_from`, `ctx_to` | The investigation window. | Absolute date-times only, each at most 64 characters; relative windows such as "last hour" are not accepted. If both are present, `ctx_from` must not be later than `ctx_to`. |
| `ctx_filter` | One filter, as `key:value`. The field repeats once per filter. | At most 24 filters. A key starts with a letter, may continue with letters, digits, `_`, `.` or `-`, has at most 64 characters, and is never `tenant` or `tenant_id`. A value is at most 512 characters. |
| `ctx_selected_kind`, `ctx_selected_id` | The selected object. | The kind is `evidence` or `entity`. Both fields are required together, and the ID follows the same limits as `ctx_incident`. |
| `ctx_return` | Where a "back" action returns to. | A local path only, at most 2048 characters. It must start with a single `/` (a leading `//` is rejected) and begin with one of `/alerts`, `/ask`, `/explore`, `/incidents`, `/path`, `/planes`, `/results`, `/security` or `/topology`. It may not carry a `ctx_*` field or a tenant key. |

Any other field that starts with `ctx_` also makes the references invalid.
Reasons live in the parser: version, expiry and unknown keys at
[`pivotContext.ts` lines 163-170](../../web/src/routes/pivotContext.ts); the limits
at lines 63-77.

The tenant is absent on purpose. `tenant_id` is not in the `PivotContext` type, a
filter whose key normalizes to `tenant` or `tenantid` is dropped, and a return
location that carries one is rejected.

One other parameter can appear next to the contract fields: `login_tenant`.
The shell adds it on installs whose tenant is not the default one, so that a
sign-in after a session expiry returns to the right tenant. It is a routing hint
only. It is not part of the contract, the client uses it only to choose the sign-in
destination and never as an application programming interface ([API](../glossary.md#api)) input, and the shell corrects a forged value from the server's own `/me` answer
([`TenantLoginHint.tsx`](../../web/src/auth/TenantLoginHint.tsx)).

## One example

This example uses the real helpers with a fixed clock (`2026-12-06T10:00:00Z`)
so the output repeats. It builds a link from an incident to the BGP workspace,
then parses it back three times. Run it from the `web/` directory (Node 26
runs the TypeScript file directly; the snippet writes nothing to disk):

```sh
cd web
node --input-type=module <<'EOF'
import { pivotHref, parsePivotContext } from './src/routes/pivotContext.ts'
const href = pivotHref('/planes/bgp', {
  incidentId: 'inc-1042',
  from: '2026-12-06T09:30:00Z',
  to: '2026-12-06T09:45:00Z',
  filters: { site: 'edge-1', severity: 'critical' },
  selection: { kind: 'entity', id: 'prefix:203.0.113.0/24' },
  returnTo: '/incidents?incident=inc-1042',
}, {}, new Date('2026-12-06T10:00:00Z'))
console.log(href)
const params = new URL(href, 'https://probectl.invalid').searchParams
for (const now of ['2026-12-06T10:10:00Z', '2026-12-06T10:31:00Z']) {
  console.log(JSON.stringify(parsePivotContext(params, { now: new Date(now) })))
}
params.append('ctx_filter', 'tenant_id:other')
console.log(JSON.stringify(parsePivotContext(params, { now: new Date('2026-12-06T10:10:00Z') })))
EOF
```

The first line it prints is the link:

```text
/planes/bgp?ctx_v=1&ctx_expires=2026-12-06T10%3A30%3A00.000Z&ctx_from=2026-12-06T09%3A30%3A00.000Z&ctx_to=2026-12-06T09%3A45%3A00.000Z&ctx_incident=inc-1042&ctx_filter=severity%3Acritical&ctx_filter=site%3Aedge-1&ctx_selected_kind=entity&ctx_selected_id=prefix%3A203.0.113.0%2F24&ctx_return=%2Fincidents%3Fincident%3Dinc-1042
```

Decoded, one field per line:

```text
ctx_v=1
ctx_expires=2026-12-06T10:30:00.000Z
ctx_from=2026-12-06T09:30:00.000Z
ctx_to=2026-12-06T09:45:00.000Z
ctx_incident=inc-1042
ctx_filter=severity:critical
ctx_filter=site:edge-1
ctx_selected_kind=entity
ctx_selected_id=prefix:203.0.113.0/24
ctx_return=/incidents?incident=inc-1042
```

The second printed line parses at `10:10:00Z`: `parsePivotContext` returns
`referencesValid: true` and the full context: the two filters, the window, the
return path, the incident and the entity selection.

The third printed line parses at `10:31:00Z`, after the expiry. The same URL now parses to
`referencesValid: false`. The incident and the selection are gone, and the
filters, the window and the return path remain:

```text
{"hasContract":true,"referencesValid":false,"context":{"filters":{"severity":"critical","site":"edge-1"},"from":"2026-12-06T09:30:00.000Z","to":"2026-12-06T09:45:00.000Z","expiresAt":"2026-12-06T10:30:00.000Z","returnTo":"/incidents?incident=inc-1042"}}
```

The fourth printed line adds `ctx_filter=tenant_id:other` to the live URL and gives the same result: the
tenant filter is dropped, the references become invalid, and the safe context
stays.

## What each page checks

A reference is useful only after the destination finds it in a response that the
server has already scoped to the session's tenant and the reader's permissions.
Each page checks what it can:

| Destination | Reference it checks | How it checks | Source |
| --- | --- | --- | --- |
| Incidents | `ctx_incident` | Once the list has loaded, the ID must be in it. | [`IncidentsPage.tsx`](../../web/src/routes/IncidentsPage.tsx) |
| Ask | `ctx_incident` and evidence selection | The incident is fetched and its returned ID must match. An evidence selection must match an item in the returned answer. If either fails, Ask clears it. | [`AskPage.tsx`](../../web/src/routes/AskPage.tsx) |
| Topology | `ctx_incident` and entity selection | The incident fetch must succeed. The entity must exist in the topology graph for the chosen time. | [`TopologyPage.tsx`](../../web/src/routes/TopologyPage.tsx) |
| Path | Entity selection and the `path_test` filter | The node must be in the displayed path. The test must be in the tenant's test list. | [`PathPage.tsx`](../../web/src/routes/PathPage.tsx) |
| Planes (BGP, flow, device, eBPF) | Entity selection | The entity must exist in the topology response. | [`PlanesPage.tsx`](../../web/src/routes/PlanesPage.tsx) |

When a lookup fails, the destination removes only the reference that failed and
keeps the rest of the envelope. When the whole contract is invalid, it removes
the incident and the selection together.

The tenant switcher does one more thing. If a session ever lists more than one
tenant, choosing another tenant first navigates to `/onboarding` with a history
replacement, so object references and task parameters from the old tenant leave
the URL before the session changes
([`TenantIndicator.tsx`](../../web/src/shell/TenantIndicator.tsx)). A tenant
user belongs to exactly one tenant today, so the web UI lists one tenant and
`switchTenant` does nothing
([`AuthProvider.tsx`](../../web/src/auth/AuthProvider.tsx)). The case that matters
in practice is a link pasted into another tenant's session: the incident and
entity IDs are absent from that tenant's responses, so the destination clears
them.

## Fail-closed behavior

The URL is untrusted input. A malformed, expired, unauthorized or unavailable
incident or selection becomes an empty selection; the page fails closed.
Valid absolute times and ordinary filter values survive because they carry no
authority. The reader keeps useful orientation, and a URL-carried object ID is
never treated as proof of access.

## History and saved views

A selection change adds a normal history entry, so the browser Back and Forward
buttons replay the focus. Filter edits use history replacement, so typing in a
filter does not create one entry per keystroke. The Path page shows both
patterns: filter changes replace the entry, and selecting a node adds one
([`PathPage.tsx`](../../web/src/routes/PathPage.tsx)).

Saved views stay server-side records, listed by
[`savedViews.ts`](../../web/src/api/savedViews.ts) for the surfaces `endpoints`,
`targets`, `agents`, `incidents`, `alerts`, `topology` and `explorer`. Applying a
view hands its filters to the page, which writes them into the URL. The contract
code never reads or writes `localStorage` or `sessionStorage`; a test spies on
`Storage.prototype` to prove it. The web UI keeps one storage entry for the
theme preference, which is outside this contract
([UX design principles](design-principles.md#10-performance-and-accessibility-are-correctness)).

## How to check it

Two test files hold the contract:

- [`web/src/test/context-contract.test.tsx`](../../web/src/test/context-contract.test.tsx)
  covers the encoder and decoder round trip, expiry, a rejected tenant filter, a
  rejected foreign return location, reference re-authorization, saved-view
  filters and the four registered plane paths.
- [`web/src/test/cross-plane-pivots.test.tsx`](../../web/src/test/cross-plane-pivots.test.tsx)
  covers the native pivots: browser history replay, plane tabs that keep the
  envelope, a destination that drops an unavailable entity and keeps the safe
  context, and Ask re-checking a URL-carried incident before it enters an AI
  request.

Run the first file from `web/`:

```sh
npx vitest run src/test/context-contract.test.tsx
```
