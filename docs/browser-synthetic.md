# Browser / transaction synthetic

> - **Kind:** Reference
> - **What it is:** The `browser` test type: a scripted, multi-step transaction (a login, a checkout, an [API](glossary.md#api) (application programming interface) call chain) that an agent runs on a schedule and reports as per-step timings, a request waterfall and, on failure, a stored artifact.
> - **Why it exists:** A page can answer `200 OK` while its login is broken. A transaction test proves that a whole user journey works, and a rendered run adds what only a real browser shows: paint timings and Core Web Vitals.
> - **Use it when:** You write a transaction script, choose between the [HTTP](glossary.md#http) (Hypertext Transfer Protocol) and rendered drivers, deploy the `probectl-browser-agent` image, read a failure artifact, or [alert](glossary.md#alert) on a Web Vital.
> - **Read before:** [Active testing](features/active-testing.md), for how any test is defined, scheduled and distributed to agents.
> - **Read after:** [Alerting](alerting.md), to turn a result or a Web Vital into an alert, and [Real-user monitoring](rum.md), for timings that real visitors report.

## What a browser test is

A **[canary](glossary.md#canary)** is probectl's name for one kind of scheduled synthetic test that an
agent runs. The `browser` canary runs a **script**: a JSON (JavaScript Object Notation) list of steps such as
"open the login page, fill two fields, click Sign in, expect the text Welcome".
Each run reports whether it passed, how long each step took, and a
**waterfall**: one row per HTTP request with its [DNS](glossary.md#dns) (Domain Name System) lookup,
[TCP](glossary.md#tcp-and-udp) (Transmission Control Protocol) connect, [TLS](glossary.md#tls) (Transport Layer Security) handshake and time to first byte, like a Gantt
chart of the page load.

Two **drivers** execute a script. A driver is the part that turns a step into
real network or browser activity.

| | HTTP driver | Rendered (Playwright) driver |
| --- | --- | --- |
| Test parameter | `browser_driver: http` (the default) | `browser_driver: browser` |
| Runs in | the ordinary `probectl-agent` | the `probectl-browser-agent` image |
| How it works | Go code sends the requests itself and keeps a cookie jar. Nothing is rendered. | A headless Chromium browser, driven by Playwright, loads the pages. |
| Waterfall | one row per request it sent | one row per response the browser received |
| DOM (Document Object Model, the page's element tree) and paint timings, Web Vitals | none | yes |
| Failure artifact | the last response body, with the response's own `Content-Type` (`text/html` when the response has none) | a full-page PNG (Portable Network Graphics) screenshot |
| Create-test option in the web user interface (UI) | "Several web requests in a row" and "API" | "Page load" and "Login or checkout" |

**Playwright** is a browser-automation framework. **Headless** means the browser
runs without a visible window. The code is in
[`internal/browser`](../internal/browser) (script, fleet, HTTP driver) and
[`browser-worker/`](../browser-worker/worker.mjs) (the Playwright worker).

An agent runs one driver, chosen at startup with `browser.driver` in its YAML (a plain-text configuration format) file.
Each test names the driver it needs in `params.browser_driver`; a test without the
parameter means `http`. If the two differ, the agent refuses to build the test
instead of substituting one for the other, so a green check never hides the fact
that nothing was rendered. The refusal reads
`test requires browser driver but this agent is configured for http`
(or the reverse), from
[`browsercanary.go`](../internal/browsercanary/browsercanary.go);
`TestBrowserFactorySelectsExecDriverWithoutSilentFallback` covers both directions.
An agent with no browser reports `needs_browser` for a rendered test, and the
console shows the test's own status with "Not run by 2 agents: needs browser".

A test belongs to a [tenant](glossary.md#tenant). Both drivers apply the agent's
private-target guard (see [Private targets](#private-targets)).

## How a run works

1. **Definition.** You create a test of type `browser` through the web UI,
   `POST /v1/tests` or `probectl test create`. The [control plane](glossary.md#control-plane) validates the
   script when one is present ([`testspec/spec.go`](../internal/testspec/spec.go))
   and distributes the signed definition to agents. The agent verifies the
   Ed25519 signature before it runs the test
   ([`testsync.go`](../internal/agent/testsync.go)).
   [Active testing](features/active-testing.md) and the
   [central-test decision record](adr/central-test-distribution.md) own that part.
2. **Build.** The agent builds one `Browser` canary per test
   ([`browsercanary.go`](../internal/browsercanary/browsercanary.go)). It
   checks the start URL (uniform resource locator) and every step URL against the target guard, then checks
   that the test's driver matches its own. A failed check stops the test from
   being built.
3. **Run.** At each interval the canary hands the script to a **fleet**
   ([`fleet.go`](../internal/browser/fleet.go)). The fleet validates the script,
   takes a worker slot, runs the driver under a timeout, and uploads a failure
   artifact if one exists.
4. **Map.** The driver's `Result` becomes the shared `canary.Result` of type
   `browser` ([`map.go`](../internal/browser/map.go)). It then follows the same
   path to the time-series store and [incident](glossary.md#incident) engine as every other test.

The fleet's behaviour in the shipped agent is fixed:

| Behaviour | What the agent does | Source |
| --- | --- | --- |
| Concurrency | One slot per test. A run waits for the previous run of the same test. | `MaxConcurrency: 1` in [`browsercanary.go`](../internal/browsercanary/browsercanary.go) |
| Timeout | The test's own `timeout`. A timeout fails the run with `run exceeded <timeout> timeout`. When no timeout is set, the fleet falls back to 60 seconds. | `RunTimeout`, `DefaultRunTimeout` in [`fleet.go`](../internal/browser/fleet.go) |
| Rendered timeout | In single-container mode the agent kills the worker process on timeout (`exec.CommandContext`). | [`execdriver.go`](../internal/browser/execdriver.go) |
| Recycling | After a run that returns an infrastructure error (timeout, worker crash or panic; in the HTTP driver also a DNS, connect or TLS failure, while an API transaction recycles only when its context ends), the fleet closes the driver and builds a new one. A failed assertion is not an infrastructure error and does not recycle. Age-based recycling (`RecycleAfter`) exists in the library and the agent leaves it off. | `fleet.go`, `TestFleetRecyclesWorkers`, `TestFleetRunTimeoutIsolatesAndRecycles` |
| Panics | A panicking driver becomes an error for that run. The fleet keeps running. | `safeRun` in `fleet.go` |
| Success artifacts | Not stored. The agent leaves `StoreOnSuccess` off. | `fleet.go`, `TestFleetNoArtifactOnSuccessByDefault` |

A failed step is a **test failure**: the run reports `success: false`. An
infrastructure error also reports a failed run, and the fleet recycles the worker
as well.

## The transaction script

A script is JSON, parsed with unknown fields rejected and validated by
[`script.go`](../internal/browser/script.go). A script needs a `name`, at least one
step and at most 100 steps.

Running example for this page: a login on `app.example`, owned by the tenant
`11111111-1111-4111-8111-111111111111`.

```json
{
  "name": "login",
  "start_url": "https://app.example/login",
  "steps": [
    {"action": "goto"},
    {"action": "fill",   "selector": "[name=username]", "field": "username", "value": "synthetic-user"},
    {"action": "fill",   "selector": "[name=password]", "field": "password", "value": "synthetic-password"},
    {"action": "click",  "selector": "button[type=submit]"},
    {"action": "assert_text",   "value": "Welcome"},
    {"action": "assert_status", "status": 200}
  ]
}
```

You need not write a script by hand. In Chrome, open the developer tools, choose
**Recorder**, click through your page and export the recording as a JSON file. In
**Targets & Tests → New test**, choose **Login or checkout** and add that file. The
form shows each step, lets you change what is typed, and names what a test cannot
repeat. **Words on the last page** make the test fail when the visit ends anywhere
else ([`chromeRecording.ts`](../web/src/routes/chromeRecording.ts)).

A page test needs an agent with a browser. While you have none, the form and the
test list lead to **Add an agent with a browser**, one command on a computer with
Docker ([Agent enrollment](agent/enrollment.md#the-short-way-one-command)).

The `fill` values are stored as written in the test definition. Use a dedicated
synthetic account, never a real person's credentials. API transactions have their
own credential mechanism (see [API transaction preview](#api-transaction-preview)).

| Action | What it does | Fields it needs |
| --- | --- | --- |
| `goto` | Loads a URL. The first `goto` may rely on `start_url`. | `url`, only when it is the first step and the script has no `start_url` |
| `fill` | Sets a form field. | `field` or `selector` |
| `click` | HTTP driver: posts the accumulated form. Rendered: clicks the element, or presses Enter when no `selector` is given. | none required; `selector` in the rendered driver |
| `submit` | Same as `click`. | none required; `selector` (rendered), `url` (HTTP, optional) |
| `wait_text`, `assert_text` | Passes when the text is present. HTTP: in the last response body. Rendered: waits up to the step timeout for the text on the page. | `value` |
| `assert_status` | HTTP driver: passes when the status of the last response (from a `goto`, `click` or `submit`) equals `status`. Rendered: the status of the last `goto` navigation. | `status`, 100 to 599 |
| `screenshot` | Reports `captured` and does nothing else. The artifact comes only from a failed run. | none |

Each step may also set `name` (shown in results) and `optional: true` (a failure in
that step does not fail the run). The two drivers read different fields from the
same step. The rendered driver uses `selector`, and falls back to
`[name="<field>"]` when only `field` is set. The HTTP driver uses `field`, so a
`fill` for the HTTP driver needs `field`, and `url` names the `submit` target.

The rendered worker sets no custom user agent and exposes no setting for one.

If a test has no `script`, the agent runs `goto <target>` then `assert_status 200`
([`browsercanary.go`](../internal/browsercanary/browsercanary.go)). The
parameters (`browser_driver`, `script`, `allow_private_targets`) are listed in
[Configuration](configuration.md#browser--transaction-tests).

## Create a test

The create-test options in the web UI are under **Targets & Tests**. From the
command line:

```sh
probectl test create \
  --name login-browser \
  --type browser \
  --target https://app.example/login \
  --interval 60 \
  --timeout 60 \
  --param browser_driver=http \
  --param 'script={"name":"login","start_url":"https://app.example/login","steps":[{"action":"goto"},{"action":"assert_status","status":200}]}'
```

Pass `--timeout` for browser tests. The fleet's run timeout is the test's
timeout, and `probectl test create` sends 3 seconds when you omit the flag. The
usage text says so (output of `probectl test create -h`):

```text
  -interval int
    	interval seconds (default 60)
  -timeout int
    	timeout seconds (default 3)
```

A page load rarely finishes inside 3 seconds. The API accepts 1 to 300 seconds
([`testspec/spec.go`](../internal/testspec/spec.go)). For a rendered test, set
`--param browser_driver=browser` and add `allow_private_targets` only when the
tenant has the permission and the audit entry it needs
([Configuration](configuration.md#http-server-tests)).

A rendered test differs only in `browser_driver`. The CLI sends each `--param`
as a key and value, and test validation accepts `browser` for that key
([`browsercanary.go`](../internal/browsercanary/browsercanary.go),
[`spec.go`](../internal/testspec/spec.go)). Only an agent that runs the
`browser` driver, such as the `probectl-browser-agent` image, accepts the test:

```sh
probectl test create \
  --name login-rendered \
  --type browser \
  --target https://app.example/login \
  --interval 60 \
  --timeout 60 \
  --param browser_driver=browser \
  --param 'script={"name":"login","start_url":"https://app.example/login","steps":[{"action":"goto"},{"action":"assert_status","status":200}]}'
```

To see the result, open **Targets & Tests → Results**, or read the newest result
per series from `GET /v1/results/latest`.

## Result fields

Each run produces a `Result` ([`result.go`](../internal/browser/result.go)):

| Field | Meaning |
| --- | --- |
| `success`, `error` | Whether the run passed, and the first failed step's message. |
| `total_ms` | Whole-run duration. |
| `steps[]` | Per step: `name`, `action`, `success`, `duration_ms`, `detail`. |
| `waterfall[]` | Per request: `url`, `method`, `status`, `start_ms`, `dns_ms`, `connect_ms`, `tls_ms`, `ttfb_ms`, `total_ms`. The rendered worker reports `size_bytes` as 0. |
| `dom` | `dom_content_loaded_ms`, `load_ms`, `first_paint_ms`, `first_contentful_paint_ms` and the three Web Vitals. Empty for the HTTP driver. |
| `screenshot` | `key`, `content_type`, `size_bytes` of the stored failure artifact. Present only when the upload succeeded. |

The agent maps the result onto `canary.Result` of type `browser`:

- **Metrics:** `transaction.total_ms`, `transaction.steps`, `transaction.resources`,
  `transaction.failed_steps` (only when above zero), one
  `transaction.step.<n>.duration_ms` per step, and the DOM and paint timings.
  [Configuration](configuration.md#browser--transaction-tests) lists the
  [Prometheus](glossary.md#prometheus) names (`probectl_probe_transaction_*`).
- **Attributes:** `browser.driver`, `browser.script`, `browser.step_count`, and
  per step `browser.step.<n>.name`, `.action`, `.success` and `.detail`. On a failed run with an error message, `browser.error` carries it
  ([`map.go`](../internal/browser/map.go)). When the
  script is an API transaction, `browser.transaction_kind` is `api`. A stored
  artifact adds `browser.screenshot.key` and `browser.screenshot.content_type`.
  Step data rides as attributes, not metric labels, so it does not multiply
  time-series.

## API transaction preview

An **API transaction** chains HTTP requests: it signs in, keeps a token, reads
data and checks the answer. It is a preview: the product contract records the
paired shipped credential and result verification as pending
([`product-contract.json`](contract/product-contract.json), feature F15). It runs
only in the HTTP driver. Rendered agents refuse it (`API transaction actions
require the HTTP driver`), and an agent configured with `browser.api.*` and the
rendered driver refuses to start.

Use **Targets & Tests → Create test → API transaction**, or put the script in
`params.script` with `params.browser_driver` set to `http`. Set the test target
to the app URL. A request may use a literal absolute URL or a path relative to
`start_url`. The agent applies its target checks to every request and keeps
redirects on the request's original origin (scheme, host and port).

```json
{
  "name": "account API",
  "start_url": "https://app.example/",
  "steps": [
    {
      "name": "Sign in",
      "action": "request",
      "url": "/session",
      "request": {"method": "POST", "json_body": {"password": "${secret.login}"}}
    },
    {"action": "assert_status", "status": 200},
    {"action": "capture", "capture": {"name": "bearer", "json_path": "$.token"}},
    {
      "name": "Read account",
      "action": "request",
      "url": "/account",
      "request": {"method": "GET", "headers": {"Authorization": ["Bearer ${capture.bearer}"]}}
    },
    {"action": "assert_json", "assert_json": {"path": "$.status", "operator": "eq", "expected": "active"}},
    {"action": "assert_latency", "assert_latency": {"maximum_ms": 800}},
    {
      "name": "End session",
      "action": "request",
      "url": "/session",
      "request": {"method": "DELETE", "headers": {"Authorization": ["Bearer ${capture.bearer}"]}}
    },
    {"action": "assert_status", "status": 204}
  ]
}
```

The four extra actions are in
[`api_transaction_steps.go`](../internal/browser/api_transaction_steps.go):

| Action | Rules |
| --- | --- |
| `request` | Needs `request.method`. Use `request.body` for text or `request.json_body` for JSON, not both. `headers` maps a name to a list of values. A request must come before any capture or assertion. |
| `capture` | Saves a value under a unique `name`. The selector is exactly one of `json_path`, `header` or `regex` (with an optional zero-based `group`). Later steps read it as `${capture.<name>}`. |
| `assert_json` | `path` plus `operator`: `exists`, `missing` (no `expected`), `eq` or `ne` (with `expected`). Numeric equality keeps exact decimals. |
| `assert_latency` | Fails when the last request took longer than `maximum_ms`. |

An API transaction allows only `request`, `capture`, `assert_json`,
`assert_latency`, `assert_status` and `assert_text`. Any other action fails
validation with `this action is unavailable in an API transaction`
([`api_transaction_steps.go`](../internal/browser/api_transaction_steps.go)).
`assert_status` checks the status of the latest request. The path syntax accepts
object members, array indices and slices, wildcards, selector lists and
descendant selectors. A multi-value capture can fill a whole JSON value. A header
or text substitution needs a scalar.

Credential headers (`Authorization`, `Cookie`, `X-Api-Key`, `X-Auth-Token`) take
only whole `${secret.<alias>}` or `${capture.<name>}` references. `Authorization`
may add a scheme before the reference, and `Cookie` may assign references to
named cookies. Request headers such as `Host` and `Content-Length` belong to the
transport and are rejected.

### Credentials stay on the agent

The agent operator maps an alias to a secret source for one tenant and one HTTPS
origin. A signed script names the alias and cannot supply the backend locator.
Mount the credential through the secret backend, then configure the agent:

```yaml
browser:
  driver: http
  api:
    max_bytes: 31457280
    ca_file: /etc/probectl/certs/app-ca.pem
    secrets:
      - tenant_id: 11111111-1111-4111-8111-111111111111
        origin: https://app.example
        alias: login
        ref: env:APP_SYNTHETIC_PASSWORD
```

- Omit `ca_file` to use the agent's standard trust roots. When set, it is the
  trusted PEM (Privacy-Enhanced Mail text format) certificate bundle for API transactions, and hostname verification stays on.
- `max_bytes` covers requests, responses and saved captures within one run.
  [Configuration](configuration.md#probectl-agent) owns its default. A step
  fails when the agent cannot read and admit a complete response.
- A secret is released only over an `https://` origin.
- Report consumers receive step status and timing. Captures, headers, response
  bodies and failure artifacts stay out of API transaction results. Each origin gets its own
  cookie jar, created for the run, and a capture can be used only for the origin
  that produced it. Both are local to the run and gone when it ends
  ([`api_transaction_transport.go`](../internal/browser/api_transaction_transport.go),
  [`api_transaction_values.go`](../internal/browser/api_transaction_values.go)).

## Synthetic Core Web Vitals

**Core Web Vitals** are three timings that describe how a page feels: loading
(LCP, Largest Contentful Paint), visual stability (CLS, Cumulative Layout Shift)
and responsiveness (INP, Interaction to Next Paint). Only the rendered driver
measures them. Older workers and HTTP tests leave them absent.

The worker observes the final top-level document in the transaction
([`web-vitals.mjs`](../browser-worker/web-vitals.mjs)):

- **LCP** is when the largest eligible element was painted.
- **CLS** is the highest burst of unexpected layout shifts. A burst ends at a gap
  of one second or after five seconds.
- **INP** uses Event Timing for the test's scripted actions. A run without an
  observable interaction leaves INP absent.
- An observed CLS of zero is a sample.

| Metric | Good through | Needs improvement through | Prometheus metric |
| --- | --- | --- | --- |
| Largest Contentful Paint | 2,500 ms | 4,000 ms | `probectl_probe_browser_web_vitals_lcp_ms` |
| Cumulative Layout Shift | 0.10 | 0.25 | `probectl_probe_browser_web_vitals_cls` |
| Interaction to Next Paint | 200 ms | 500 ms | `probectl_probe_browser_web_vitals_inp_ms` |

A value above the second column is poor. The agent writes the band as the
attribute `browser.web_vitals.<name>.band` (`good`, `needs_improvement` or `poor`)
([`map.go`](../internal/browser/map.go)). The thresholds follow Google's published
bands ([Core Web Vitals thresholds](https://web.dev/articles/defining-core-web-vitals-thresholds),
[INP](https://web.dev/articles/inp)).

**Targets & Tests → Results** for a rendered test shows the latest value per
reporting agent and a p75 (75th percentile) over the held results for that exact
test, agent and target in the previous hour, with its sample count
([`BrowserVitals.tsx`](../web/src/routes/BrowserVitals.tsx)). The trend resets
with the result cache. Use the retained time-series metrics for longer views.

To alert, create a threshold rule on one of the metric names with
`match.canary_type: browser` and `match.test_id`. Add `match.agent_id` to alert on
one vantage. The shipped-stack test posts this body to `POST /v1/alerts` and reads
the evaluations back
([`shipped_browser_integration_test.go`](../internal/browsercanary/shipped_browser_integration_test.go)):

```json
{
  "name": "Poor browser interaction",
  "metric": "probectl_probe_browser_web_vitals_inp_ms",
  "type": "threshold", "comparison": "gt", "threshold": 500, "for_n": 1,
  "severity": "warning",
  "match": {"canary_type": "browser", "test_id": "<test id>", "agent_id": "<agent id>"}
}
```

[Alerting](alerting.md) owns rule semantics. A rule and its samples are scoped to
the reporting tenant.

## Failure artifacts

When a run fails and the driver produced an artifact, the fleet stores it in the
**object store**: a key-to-bytes store with `Put`, `Get`, `Stat`, `List` and
`DeletePrefix` ([`internal/objectstore`](../internal/objectstore/objectstore.go)).
The rendered driver's artifact is a PNG. The HTTP driver's artifact is the last
response body, stored with that response's `Content-Type`. The file extension is
`.png` for `image/png`, `.jpg` for `image/jpeg` and `.html` only for exactly
`text/html`. Any other type, including `text/html; charset=utf-8` and
`application/json`, gets `.bin` ([`fleet.go`](../internal/browser/fleet.go)).

The fleet writes through a **tenant-bound handle**. It passes only the relative
path `browser/<script>-<unix-nanoseconds>.<ext>`, and the store prepends the
tenant namespace: `tenant/<tenant-id>/` for a pooled tenant, or
`silo/<tenant-id>/` when the agent's `artifact_store.isolation` is `hybrid` or
`siloed` ([isolation](isolation.md)). If the namespace cannot be resolved, the
agent stores nothing and logs a warning, which is the fail closed behaviour. An
upload failure never produces a reference: the test still reports its result.

Three stores exist: S3 (Amazon's object-storage API) or MinIO (a self-hosted S3-compatible server) for durable deployments, the local filesystem for
single-node use, and in-memory for tests. Remote endpoints use verified HTTPS and
SigV4 (the AWS request-signing scheme) signing. The reasons are in the
[artifact-storage decision record](adr/browser-artifact-storage.md). The
`artifact_store.*` keys and their defaults are in
[Configuration](configuration.md#probectl-agent). Point the agent at the control
plane's backend, bucket and prefix when tenant export and erase must find these
objects.

### Retrieve a failure artifact

Open **Targets & Tests → Results** on the failed test. **Stored failure artifact**
shows the object reference and content type. The reference is a storage key, not
a URL: the console does not fetch it, embed captured HTML or offer a download. If
the section is missing, check the agent's logs for an artifact-storage warning.

Give the reference to your storage operator. They read it from the **producing
agent's** store:

- **Filesystem.** The object sits under `artifact_store.dir`, keeping the whole
  reference. With `dir` set to `/var/lib/probectl/objects`, the reference
  `tenant/<tenant-id>/browser/<artifact>.png` is the file
  `/var/lib/probectl/objects/tenant/<tenant-id>/browser/<artifact>.png`. For a
  container, copy that file from the mounted directory.
- **S3 or MinIO.** Use your authenticated storage client against the configured
  HTTPS endpoint and bucket. The object key is the configured prefix followed by
  the whole reference. Keep certificate validation on and never put credentials
  in a URL.

Check that the reference's tenant matches the authorized request before you read
or share the file. Treat captured HTML as untrusted text; do not open it as an
active page. Retention can remove an object later, so a reference shows that the
agent stored the object at run time and does not promise it is still there.
Sharing a backend with the control plane lets tenant lifecycle export and erase
cover these objects. It does not add a download route.

## Private targets

The agent refuses targets the tenant has not approved. Loopback, RFC 1918 and ULA
private ranges, link-local and cloud-metadata addresses, CGNAT, multicast and
numeric-address tricks are denied by default. The HTTP driver checks each request.
The rendered worker checks the start URL, redirects and every page subresource
after DNS resolution ([`worker.mjs`](../browser-worker/worker.mjs)). The worker
also rejects TLS errors (`ignoreHTTPSErrors: false`), blocks service workers and
closes WebSockets.

`allow_private_targets: true` is a per-test override that needs a permission,
appears in the tenant audit trail, and reaches the worker only after the Go guard
accepts it. [Configuration](configuration.md#http-server-tests) owns the rule.

## Deploy

Pick the driver first. The HTTP driver needs no extra process. The rendered driver
needs the `probectl-browser-agent` image, because Chromium is not in the portable
agent binary ([Deploying agents](deploying-agents.md) covers placement and packages).

### HTTP transactions: the ordinary agent

`probectl-agent` registers `browser` at startup and runs the HTTP driver:

```yaml
browser:
  driver: http
```

When `artifact_store.mode` is `s3` and its S3 fields are set, the agent opens that
store. Otherwise `artifact_store.dir` (or `PROBECTL_AGENT_OBJECTSTORE_DIR`) selects
the filesystem fallback. The agent passes the tenant from its [mTLS](glossary.md#mtls) (mutual TLS) identity to the
fleet, so artifacts land in that tenant's namespace. With no store configured,
artifacts are not kept
([`cmd/probectl-agent/main.go`](../cmd/probectl-agent/main.go)).

### Rendered transactions: the browser agent image

The release publishes `ghcr.io/ctlplne/probectl-browser-agent` as an image and
includes it in the air-gap bundle
([`release.yml`](../.github/workflows/release.yml),
[`airgap-bundle.sh`](../scripts/airgap-bundle.sh)). [Verify artifacts](ops/verify-artifacts.md#images)
shows how to verify it. The image has no `probectl-browser-agent` binary of its
own. It holds the same `probectl-agent` binary plus the worker, built by
[`Dockerfile.browser-agent`](../deploy/docker/Dockerfile.browser-agent):

- The base is Playwright's pinned Ubuntu image with the browser and its OS
  libraries.
- The worker files are `/worker/worker.mjs`, `timings.mjs` and `web-vitals.mjs`,
  copied with explicit world-readable modes, so a restrictive checkout on the
  build host cannot make them unreadable to the container user
  (`TestBrowserAgentImageShipsReadableWorkerFiles`).
- `npm`, `npx`, `corepack` and `yarn` are removed after the worker's dependencies
  install. The worker runs on plain `node`.
- It runs as the non-root user `pwuser` (`USER pwuser`).
- It sets the `browser.driver` and `browser.worker.*` environment variables to
  the rendered driver, `node` and `/worker/worker.mjs`. The names are in
  [Configuration](configuration.md#probectl-agent).

The agent starts only when the worker is usable. In the default single-container
mode it checks that the command resolves, the path is a regular file and
`step_timeout` is positive, and exits with a configuration error otherwise
([`config.go`](../internal/agent/config.go)). `step_timeout` bounds each browser
action; [Configuration](configuration.md#browser--transaction-tests) owns its default. The worker opens no listener: for each
transaction the agent starts one worker process, writes the script as JSON on
stdin, reads the result as JSON on stdout and kills the process on timeout. The
YAML for the single-container mode follows. It is an illustrative excerpt: the
shipped evaluation config
[`eval-browser-agent.yml`](../deploy/compose/eval-browser-agent.yml) uses the same
`browser` keys with an `https://example.com/` canary and a script that expects the
text `Example Domain`.

```yaml
browser:
  driver: browser
  worker:
    command: node
    path: /worker/worker.mjs
    step_timeout: 15s
canaries:
  - type: browser
    target: https://app.example/login
    interval: 60s
    timeout: 60s
    params:
      browser_driver: browser
```

**Compose.** On the trial stack, `./probectl-trial/trial.sh browser` fetches the image,
enrolls the agent and creates a first rendered test. The `browser-synthetic`
profile in [`eval-synthetic.yml`](../deploy/compose/eval-synthetic.yml) does the
same by hand: it runs the image with `shm_size: 1gb`, and it is opt-in, so no
other profile starts it. The image owns both state directories, so its non-root
user can save the agent's identity on a fresh volume.

**[Helm](glossary.md#helm).** The main chart ships an opt-in `browserAgent` [DaemonSet](glossary.md#daemonset)
([`browser-agent.yaml`](../deploy/helm/probectl/templates/browser-agent.yaml),
[`values.yaml`](../deploy/helm/probectl/values.yaml)). It splits the pod in two
containers that share an `emptyDir` volume holding a UNIX socket
(`browser.worker.socket`):

- the **agent** container holds the mTLS identity and runs no browser;
- the **worker** container runs Chromium over untrusted web content and holds no
  identity, so a browser compromise cannot read the agent's key.

Both run as non-root. The chart sets user ID and group ID 1001 (the image's `pwuser`)
unless `assignNumericUIDs` is false with a read-only root filesystem, all capabilities
dropped and the runtime default seccomp profile
(`TestBrowserAgentContainerIsHardened`). The chart renders no Service, because nothing
listens for connections, and its NetworkPolicy allows no ingress. The policy itself adds egress for DNS
and for the control plane's API port
([`browser-agent-networkpolicy.yaml`](../deploy/helm/probectl/templates/browser-agent-networkpolicy.yaml)).
Enabling it
requires `browserAgent.image.digest`, `browserAgent.configSecret` (a Secret with
`agent.yml`, `cert.pem`, `key.pem` and `ca.pem`) and a non-empty
`browserAgent.networkPolicy.egressTo` list of the targets the tenant approved. An
empty list does not produce the chart's friendly error: `helm template` stops with
`YAML parse error ... did not find expected '-' indicator`. The socket and `browser.worker.command` or `path` are mutually exclusive, and
the chart sets the two environment variables for those to empty strings.
Chromium's own sandbox is off in this container shape. The locked-down pod is the
isolation boundary
([comment in `worker.mjs`](../browser-worker/worker.mjs)).

**Socket-mode startup check.** The chart's empty command and path environment
values clear the image config's local worker, and the agent accepts a socket
without a local command or path. `TestBrowserAgentRenderedEnvLoadsSocketOnlyConfig`
renders the chart and loads an agent config with those exact values. The chart
also refuses `extraEnv` overrides of the driver and worker-mode controls, so an
operator cannot accidentally move the renderer into the identity-bearing agent
container through those values. The factory's socket-only contract is covered
by `internal/browsercanary` tests. A live [Kubernetes](glossary.md#kubernetes) pod startup and browser
transaction have not been recorded for this chart.

### Prove the image

`scripts/check_browser_image.sh <image> [platform] [build|reuse]` runs the
shipped image's own worker, timing helper, Node and Chromium with `--network none`
([`check_browser_image.sh`](../scripts/check_browser_image.sh)). It mounts only
the smoke driver, which starts a local login app and checks three things: a
login succeeds with timings, a waterfall and DOM data; a wrong password produces a
failure screenshot; a private target is refused
([`smoke.mjs`](../browser-worker/smoke.mjs)). Run locally, the default `build`
mode builds the image for the platform first. CI passes `reuse`, so it tests the
exact image it has already built and verified
([`ci.yml`](../.github/workflows/ci.yml)).

## Where the proof is

- `TestRenderedBrowserCanariesReachOnlyTheirShippedTenant`
  ([`shipped_browser_integration_test.go`](../internal/browsercanary/shipped_browser_integration_test.go))
  runs signed definitions on two shipped agents with the pinned Playwright
  Chromium. Each tenant reads its rendered success, a failed text assertion and
  its Prometheus samples over the HTTPS API. The test checks the failure PNG in
  the owning tenant's prefix and that the sibling tenant cannot read it.
- The product contract lists the feature as delivered and names the pending
  parts: paired credential and result verification for API transactions, and
  exact runtime qualification for Web Vitals
  ([`product-contract.json`](contract/product-contract.json), F15).

## Limits and what is out of scope

- Real-user monitoring and endpoint browser-session capture are separate features
  ([RUM](rum.md)).
- The worker has no setting for a custom user agent or browser context. Sites
  that block headless browsers may fail the run.
- The agent's fleet is fixed: one slot per test, no age-based recycling and no
  stored success artifacts.
- Web Vitals appear only for rendered tests, and the p75 trend lives in the
  result cache, not in long-term storage.
