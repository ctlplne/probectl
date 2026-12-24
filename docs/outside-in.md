# Owned outside-in monitoring

> - **Kind:** Concept
> - **What it is:** The model for testing a service from places that act like users, partners, branch offices or cloud regions, using probes you own, and for proving which of those places have fresh evidence.
> - **Why it exists:** A hosted outside-in service (as described for other products, unverified here) rents you probe points that its vendor owns. probectl does not operate a global probe fleet, so coverage is only as wide as the places where you run a [sensor](glossary.md#sensor). This page explains how to label those places, how the coverage map reports gaps instead of hiding them, and what leaves your network when you add public data.
> - **Use it when:** You plan vantage points, read the panel **Where your tests look from**, assemble proof of coverage for a review, or ask whether an outside-in feature calls out to the internet.
> - **Read before:** [Active testing](features/active-testing.md) — what a test and a result are, and [Deploying agents](deploying-agents.md) — how a sensor enrolls into a [tenant](glossary.md#tenant).
> - **Read after:** [Internet-outage view](features/open-data-and-outage.md) — how public outage data joins your results, and [Provider plane](provider-plane.md) — how an [MSP](glossary.md#msp) hosts many tenants.

## The idea

Outside-in monitoring tests a service from the outside: from a branch office, a
cloud region or a partner network, not from the server itself. A ThousandEyes-style
service sells those places as a managed fleet. probectl takes a different path
called **owned vantages**. A *vantage* is one place where you run a sensor. You
run the probes, you choose the sites, and the results stay inside your tenant.
*(The sentence about hosted services describes other products and is unverified
here: the repository only records that probectl does not run a fleet, in
[`outageapi.go`](../internal/control/outageapi.go) line 12 and the
[decision record](adr/external-vantage-sources.md).)*

Think of a fire alarm panel with labeled rooms. A probe is a smoke detector, a
vantage is the room where it hangs, and the **coverage map** is the panel that
lists which rooms have a working detector. If you have no detector in Tokyo,
the panel does not say Tokyo is safe. It says nothing about Tokyo.

The left column describes hosted services, which are other products, and is
unverified here. The right column is what probectl does.

| Hosted pattern | Owned-vantage pattern in probectl |
| --- | --- |
| The vendor owns the probe fleet. | You or your [MSP](glossary.md#msp) own the `probectl-agent` fleet. Each sensor enrolls into your tenant and talks to the [control plane](glossary.md#control-plane) over [mTLS](glossary.md#mtls) (mutual [TLS](glossary.md#tls)); the tenant comes from its certificate, not from the payload ([Configuration](configuration.md#probectl-agent)). |
| The vendor chooses the locations. | You name each site and region ([Label the vantages](#label-the-vantages)). |
| The vendor holds the data. | Results stay in the deployment you run ([Guardrails G7-2](guardrails.md#g7-2--no-phone-home-ever)). |
| "Internet weather" is a black box. | `GET /v1/outages` joins your results with opt-in public data and states what it cannot see ([Outside-in plus internet weather](#outside-in-plus-internet-weather)). |

## How it works

Five parts turn labels and tests into a coverage row. Each step names the code
that does it.

| Step | What happens | Code |
| --- | --- | --- |
| 1. Declare | You set `agent.labels` (at least `site` and `region`) in the sensor's YAML (YAML Ain't Markup Language, a text config format), or the [Terraform](glossary.md#terraform) module sets them. The sensor sends them on its mTLS registration; the control plane validates and stores them on the agent's row. | [`agent/config.go`](../internal/agent/config.go) line 606, [`agentlabel/labels.go`](../internal/agentlabel/labels.go), [migration 0063](../migrations/0063_agent_coverage_labels.sql) |
| 2. Define tests | You create tests on the server, or write `canaries:` in the sensor's YAML. | [Active testing](features/active-testing.md#the-test-definition) |
| 3. Collect evidence | An authenticated, agent-bound result with an exact test ID enters a tenant-RLS [PostgreSQL](glossary.md#postgres) projection: up to 5,000 latest test/agent series and 2,048 recent rounds per tenant. The full-detail latest and history routes still have separate process-memory views. | [`coverage_evidence_consumer.go`](../internal/control/coverage_evidence_consumer.go), [`store/coverage_evidence.go`](../internal/store/coverage_evidence.go) |
| 4. Join | A read joins every enabled test of the caller's tenant to every agent of that tenant that can run its probe family. | [`store/coverage.go`](../internal/store/coverage.go) lines 117-162 |
| 5. Classify | The control plane scores each row from the join and durable evidence. | [`coverage.go`](../internal/control/coverage.go) |

The caller's tenant comes from the authenticated principal, never from a
request field ([`coverage.go`](../internal/control/coverage.go) line 487), and
both sides of the join carry an explicit `tenant_id` predicate beside the
database's own tenant isolation ([`store/coverage.go`](../internal/store/coverage.go)
lines 111-115, [Isolation](isolation.md)). The read is local. It does no
geolocation and no network lookup
([`openapi.json`](../internal/control/openapi.json) line 13054).

The coverage projection survives a control-plane restart and is shared across
replicas. The consumer acknowledges a result only after its tenant-scoped
transaction commits; a database outage leaves the broker record pending. The
[API](glossary.md#api) returns 503 if the projection cannot be read, rather than returning an
empty `uncovered` matrix. `evidence_running` means the durable reader is wired;
it is not a last-delivery health signal. A new tenant's cadence history is
incomplete until a full cadence window has elapsed, and pruning the oldest
recent rounds preserves an eviction watermark so truncated history cannot be
reported as complete. If the 5,000-series latest bound evicts a row,
`evidence_truncated: true` makes missing evidence `unknown` until new results
arrive ([`coverage.go`](../internal/control/coverage.go),
[`coverage_evidence.go`](../internal/store/coverage_evidence.go)).
The consumer requires an agent event time for freshness, clamps a small future
clock skew to receive time, and does not refresh the latest row on a replayed
result ID. Older timestamp-free results still reach their other result
consumers but cannot establish this durable coverage claim.

## Label the vantages

Give every vantage a small, consistent label set. The coverage code reads only
`site` and `region`. The other labels are a naming convention for your own
configs, reports and mesh inputs; probectl stores them but does not score them.

| Label | Example | What it tells a reader |
| --- | --- | --- |
| `site` | `iad-branch-07`, `lon-dc-1` | The place this sensor sits. |
| `region` | `us-east`, `eu-west`, `ap-south` | A roll-up for maps and [incident](glossary.md#incident) scope. |
| `network_role` | `branch`, `dc`, `cloud`, `partner`, `customer-edge` | User-path probes versus backbone or partner probes. The Terraform modules set `cloud`. |
| `provider` | `aws`, `azure`, `gcp`, `onprem`, `isp-comcast` | Which underlay owns the path. The Terraform modules set the cloud name. |
| `residency` | `us`, `eu`, `in` | Where the vantage's telemetry originates, for regulated tenants. Your own convention. |

Limits: at most 32 labels per agent, keys up to 63 bytes (lower-cased), values
up to 128 bytes ([`labels.go`](../internal/agentlabel/labels.go) lines 19-21).
An agent with no `site` or `region` label appears under `unlabeled`
([`store/coverage.go`](../internal/store/coverage.go) lines 130-131), so
unlabeled sensors collapse into one row group. A test with no compatible agent
lands under `unlabeled`/`unlabeled` (lines 130-131). probectl never infers a label
from an [IP](glossary.md#ip) address ([Configuration](configuration.md#probectl-agent)).

**Vantage points in other regions.** probectl runs no global agent fleet of
its own: telemetry never leaves your network. You place vantage points where
your users are by running the [canary](glossary.md#canary) in your own cloud accounts, one VM per
region. List each region as a site with environment `aws`, `azure` or `gcp` in
the [install front door](ops/install-front-door.md#cloud-and-rmm-sites), which
mints each region's join token and writes a ready Terraform root, or use the
modules directly. With `cloud.agent_package` (the verified package's HTTPS URL
and [SHA-256](glossary.md#sha-256)) a stock Amazon Linux 2023 or Google image needs no baking: the VM
installs the package at first boot.

For AWS, Azure or GCP, `probectl vantage deploy --dir <terraform-root>` runs
`terraform init` and `terraform plan` from your local Terraform or OpenTofu
binary. With `--apply` it runs `apply` and Terraform asks you to confirm
([`vantage.go`](../internal/cli/vantage.go) lines 57-77). probectl opens no
connection itself and removes every `PROBECTL_*` variable from the child's
environment (lines 82-92). The modules set `site`, `region`, `network_role` and
`provider` ([`vantage-bootstrap/main.tf`](../deploy/terraform/modules/vantage-bootstrap/main.tf) lines 66-71);
they also enroll each agent into the tenant ([line 63](../deploy/terraform/modules/vantage-bootstrap/main.tf)). The setup steps are in [Tenant-owned cloud vantages](../deploy/terraform/README.md#tenant-owned-cloud-vantages).

A sensor refuses loopback, private, link-local, multicast, unspecified,
`0.0.0.0/8`, carrier-grade NAT (`100.64.0.0/10`) and broadcast targets unless the
test carries the param `allow_private_targets` with the string value `true`
([`ssrf.go`](../internal/canary/ssrf.go) lines 40, 51-53, 59-93). Setting it needs the
`test.allow_private` permission and is audited
([`v1.go`](../internal/control/v1.go) line 682, [`auth.go`](../internal/control/auth.go) line 42). A
branch probe of an internal service needs that override.

## Native coverage cockpit

Targets → **Where your tests look from** is the read-only coverage map for owned-vantage monitoring
([`CoveragePanel.tsx`](../web/src/routes/CoveragePanel.tsx) line 291). It is
served by `GET /v1/coverage/vantages` (permissions `test.read` and `agent.read`:
[`v1.go`](../internal/control/v1.go) line 54, [`coverage.go`](../internal/control/coverage.go) line 484)
or by the command below.

```sh
probectl coverage vantages --json
```

The command is a read-only wrapper over the route
([`surfaces.go`](../internal/cli/surfaces.go) line 348). I did not run it
against a live control plane for this page, so no output is shown.

Each row is one enabled test at one `region` and `site`
([`coverage.go`](../internal/control/coverage.go) lines 60-79). A test that no
compatible agent can run still gets a row, with `status` `uncovered`. A region
where you defined no test gets no row, so the [API](glossary.md#api) cannot list the region you
forgot; the review table below is where you record that gap.

### Coverage status

The page says it in words: `uncovered` is **Nobody looks**, `stale` **Answers are old**,
`non_redundant` **From one place only**, `covered` **From two places or more** and `unknown`
**Not known**.

| `status` | Meaning | Rule |
| --- | --- | --- |
| `unknown` | A latest-series row was evicted, so absence cannot be proven for a registered vantage. | `last_evidence_at` is empty, the row has an agent and `evidence_truncated` is true. |
| `uncovered` | No retained exact evidence for any agent in the row. | `last_evidence_at` is empty and the latest partition has not evicted rows. |
| `stale` | The newest evidence is old. | Older than the larger of three test intervals or five minutes (`stale_after_seconds`). |
| `non_redundant` | One fresh independent vantage. | `independent_vantage_count` is 1. |
| `covered` | Two or more fresh independent vantages. | Each counted agent has its own fresh result. |

Source: [`coverage.go`](../internal/control/coverage.go) lines 142, 180, 212-222.
Rules that follow from the code:

- `independent_vantage_count` counts only agents whose own newest result is
  fresh. A fresh result from one agent never refreshes another agent's old one.
  `last_evidence_at` keeps the newest historical timestamp even when every
  vantage is stale (lines 180-186).
- `agent_readiness` is a separate field: `ready` when every counted agent is
  `online` and seen within five minutes, `degraded` when some are, `unavailable`
  when none are (lines 26, 163-165, 204-211). An online agent cannot make
  missing results look green.
- `next_action` links to enrollment (`/admin`) when no agent is ready, to the
  filtered test and result view (`/targets?test_id=<id>#tests`) when evidence is missing, unknown or stale,
  or to test authoring (`/targets?create=test`) for one fresh vantage. It never
  changes the fleet (lines 223-237).
- An agent that changed its advertised capabilities still contributes its exact
  historical results to evidence and cadence. It does not count toward
  `agent_count` or `ready_agent_count` ([`coverage.go`](../internal/control/coverage.go) lines 161-167,
  [`store/coverage.go`](../internal/store/coverage.go) lines 139-153).
- Exact historical results are located by the agent's current registered
  region and site, not by a historical location record
  ([`store/coverage.go`](../internal/store/coverage.go) lines 130-131). The test and agent must both belong to the
  caller's tenant, and the observed test ID, probe family and target must match
  the enabled definition. A legacy result without a test ID cannot recover an
  incompatible vantage ([`store/coverage.go`](../internal/store/coverage.go) lines 139-153;
  [`coverage.go`](../internal/control/coverage.go) lines 169-172). The durable
  projection accepts only exact test IDs; legacy results without them cannot
  establish coverage after a restart.
- Filters in the panel run in your browser and delete nothing
  ([`CoveragePanel.tsx`](../web/src/routes/CoveragePanel.tsx) lines 190-200, 393-394).

### Execution cadence

Each row also carries `execution_cadence`, the column **On time**. It is a separate proof, not another
status color: did the exact test keep producing its configured rounds? To get
one, the result must carry the server's test ID. Central tests stamp it
themselves; for a test in a sensor's local YAML, copy the ID from
`probectl test list` into the [canary](glossary.md#canary)'s optional `test_id`
([Configuration](configuration.md#scheduled-canary-identity-and-cadence-evidence)).

| `state` | Meaning |
| --- | --- |
| `on_cadence` | No missed rounds, history complete, at least 3 rounds seen. |
| `gaps_observed` | At least one missed round. |
| `never_observed` | History is complete and no exact result exists. |
| `unknown` | Evidence is not enough to say. The `reason` field names why. |

The window is six configured intervals, clamped to between 5 minutes and 24
hours. A gap counts as missed after a grace of half an interval (at least 5
seconds). Redelivered results are counted once
([`coverage.go`](../internal/control/coverage.go) lines 28-33, 260-265, 337-340, 361-364, 432-443).
`unknown` carries one of these reasons ([`coverage.go`](../internal/control/coverage.go) lines 269, 311-329, 334, 423-439):
`evidence_unwired`, `future_evidence_timestamp`, `definition_mismatch`,
`legacy_or_unattributed_evidence`, `history_truncated`,
`invalid_configured_interval`, `interval_mismatch`, `legacy_schedule_metadata`
and `insufficient_history`.

The receipt carries the counts (`expected_rounds`, `observed_rounds`,
`missed_rounds`, `observed_agent_count`), `max_gap_seconds`, `window_seconds` and
`history_complete` ([`coverage.go`](../internal/control/coverage.go) lines 45-58).

The receipt always sets `current_assignment_verified: false`
([`coverage.go`](../internal/control/coverage.go) line 273). probectl does not
read or push a sensor's local YAML. The receipt proves what ran, not what is
installed now, and nothing here assigns or rebalances work.

### Cross-plane coverage debt

Targets → **What nothing watches yet** ([`CoveragePanel.tsx`](../web/src/routes/CoveragePanel.tsx)
line 663) is served by `GET /v1/coverage/debt` and `probectl coverage debt --json`. It needs
`test.read`, `agent.read` and `topology.read`
([`coverage_debt.go`](../internal/control/coverage_debt.go) lines 441-446). It
returns one row per site or topology entity and per plane: `synthetic`, `path`,
`flow`, `routing`, `device`. A row is `covered` only when fresh exact evidence
exists (default freshness 15 minutes). A collector registration, a topology node
or an IP address never produces `covered`. A missing correlation, or a producer
that has no running consumer, stays `unknown`. The response lists every reached limit in
`partial_reasons`; the entity limit is 500
([`coverage_debt.go`](../internal/control/coverage_debt.go) lines 24-30, 140-180, 202-223, 502-530).

### Limits and truncation

The join reads at most 5,000 agent-by-test rows, or the lower `limit` you pass
([`coverage.go`](../internal/control/coverage.go) lines 491-494,
[`store/coverage.go`](../internal/store/coverage.go) line 22). `truncated: true`
means more rows existed than `candidate_limit`, and the snapshot is not complete
([`coverage.go`](../internal/control/coverage.go) lines 513-529).
`evidence_truncated: true` is separate: it means the latest evidence partition
reached its per-tenant 5,000-series bound. The recent round partition trims its
oldest 128 rows at the 2,048-row high-water mark and carries the newest evicted
timestamp into the cadence receipt.

### Review table

Assemble a table like this one for a runbook or buyer review. You write it; the
API does not export this shape. Replace `_none_` rows with a note, not a color.

| Region | Site | Agent id | Probe packs | Targets covered | Gap |
| --- | --- | --- | --- | --- | --- |
| `us-east` | `iad-branch-07` | `iad-branch-07` | `edge-http`, `dns-public`, `voice-rtp` | checkout, login, dns, voip | none |
| `eu-west` | `lon-dc-1` | `lon-dc-1` | `edge-http`, `dns-public`, `a2a-mesh` | checkout, login, dns, site mesh | no voice reflector |
| `ap-south` | `_none_` | `_none_` | `_none_` | `_none_` | uncovered; do not claim APAC outside-in coverage |

A `_none_` row is a known blind spot, not a green cell.

## Probe packs

A **probe pack** is a repeatable bundle of tests that every vantage in one class
runs. It is an operating habit, not a new feature: you apply it with the
sensor's `canaries:` config or with `probectl test create`. Parameter meanings
are in [Active testing](features/active-testing.md#test-types); each name below
is checked against the code in [`http.go`](../internal/canary/http.go) lines 128-144, [`dns.go`](../internal/canary/dns.go) lines 91-115,
[`voice.go`](../internal/canary/voice.go) lines 90-97 and [`script.go`](../internal/browser/script.go).

**`edge-http`** proves user-facing availability and phase timing from each site.

```yaml
canaries:
  - type: http
    target: "https://checkout.example.com/health"
    interval: 30s
    timeout: 10s
    params:
      method: "GET"
      expect_status: "2xx,3xx"
      follow_redirects: "true"
  - type: browser
    target: "https://checkout.example.com/login"
    interval: 60s
    timeout: 10s
    params:
      script: '{"name":"login","start_url":"https://checkout.example.com/login","steps":[{"action":"goto"},{"action":"assert_status","status":200}]}'
```

**`dns-public`** separates resolver trouble from service trouble.

```yaml
canaries:
  - type: dns
    target: "checkout.example.com"
    interval: 30s
    timeout: 5s
    params:
      type: "A"
      transport: "udp"
      dnssec: "true"
  - type: dns
    target: "checkout.example.com"
    interval: 60s
    timeout: 5s
    params:
      mode: "trace"
```

**`a2a-mesh`** (the request body is JSON, JavaScript Object Notation) measures path quality between your own sites.

```json
POST /v1/a2a/mesh
{"mode":"udp","count":10,"agents":[
  {"agent_id":"iad-branch-07","site":"iad-branch-07"},
  {"agent_id":"lon-dc-1","site":"lon-dc-1"},
  {"agent_id":"aws-use1-edge","site":"aws-use1"}
]}
```

The mesh needs permission `agent.write`, at least two distinct sites and at most
64. `mode` is `udp` (default) or `tcp`; `count` defaults to 5. One agent cannot
stand for two sites ([`mesh.go`](../internal/a2a/mesh.go) lines 32, 126-176,
[`v1.go`](../internal/control/v1.go) line 245). A sensor takes part only when
its config sets `a2a.enabled: true`, which is off by default
([Active testing](features/active-testing.md#network-tests-and-agent-to-agent)).
The tenant is the authenticated caller's tenant, never a body field. The `site`
value shapes the matrix; it is not a security boundary
([`a2aapi.go`](../internal/control/a2aapi.go) lines 245-247).

**`voice-rtp`** (Real-time Transport Protocol, [RTP](glossary.md#rtp)) catches quality problems that a plain ping hides. The target
must echo the packets ([Voice tests](voice.md)).

```yaml
canaries:
  - type: voice
    target: "voice-echo.example.com:5004"
    interval: 60s
    timeout: 3s
    params:
      codec: "g711"
      duration_seconds: "3"
      dscp: "46"
```

## Outside-in plus internet weather

Your probes show what your users see. Public outage feeds show what public
observatories see. `GET /v1/outages` (permission `metrics.read`,
[`v1.go`](../internal/control/v1.go) line 171) joins the two. The response keeps
them apart:

- `vantage_events` are detections from your own tenant's results. A live one can
  carry `affected_tests`; ended historical episodes never do.
- `events` are shared public events. Each carries the caller's `affected_tests`
  when a test matches; the field is absent otherwise, so the join is per tenant
  ([`engine.go`](../internal/outage/engine.go) lines 49, 464-469).
- `coverage_notes` say when feeds or scope resolution are off, and always state
  that coverage is your vantage points plus public data.

Source: [`outageapi.go`](../internal/control/outageapi.go) lines 120-194. The
fields, degraded modes and detection rules are in [Collective internet-outage
view](outage.md); the feed sources and their terms are in [Open-data
sources](opendata-sources.md). Do not copy them into a review: link them.

### What leaves your network

The coverage routes make no outbound call. These are the other outbound paths
that touch this page, and who starts each one.

| Path | Who triggers it | Default | TLS handling |
| --- | --- | --- | --- |
| A probe to its target | A test you define, run by a sensor in your network. | No test runs until one exists. The guard refuses private targets unless the test overrides ([`ssrf.go`](../internal/canary/ssrf.go) lines 40, 59-93). | Only some probes use TLS. The [HTTP](glossary.md#http) probe over `https` verifies the certificate and fails on a bad chain; `insecure_skip_verify=true` is refused ([`http.go`](../internal/canary/http.go)). A [DNS](glossary.md#dns) test with `transport` `dot` uses TLS 1.2 or later, and `doh` requires HTTPS with certificate validation and rejects redirects ([`dns.go`](../internal/canary/dns.go)). The [TCP](glossary.md#tcp-and-udp), UDP, [ICMP](glossary.md#icmp) and voice probes import no TLS ([`tcp.go`](../internal/canary/tcp.go), [`udp.go`](../internal/canary/udp.go), [`icmp.go`](../internal/canary/icmp.go), [`voice.go`](../internal/canary/voice.go)), and DNS over [UDP](glossary.md#tcp-and-udp) (User Datagram Protocol) is plain. TCP is Transmission Control Protocol. |
| Public outage feeds (IODA, the Internet Outage Detection and Analysis project, and Cloudflare Radar) | The control plane's refresher, once at start and then every refresh interval, only once someone turned them on, in the console or with `PROBECTL_OUTAGE_FEEDS_ENABLED`. Direct Radar needs `PROBECTL_OUTAGE_RADAR_TOKEN`; a mirror can serve Radar without it ([`outageapi.go`](../internal/control/outageapi.go), [`feeds.go`](../internal/outage/feeds.go)). | Off ([`config.go`](../internal/config/config.go)). | The hardened client validates certificates ([`feeds.go`](../internal/outage/feeds.go)). `PROBECTL_OUTAGE_MIRROR` loads feeds from a local directory or your own HTTPS server instead. The Cloudflare token is never forwarded to the mirror; [`outage.md`](outage.md#what-leaves-your-network) owns that detail. |
| [ASN](glossary.md#asn) lookup through Team Cymru | The control plane, once someone turned **Names of networks** on in the console or set `PROBECTL_FLOW_ENRICH_ASN`. | Off ([`config.go`](../internal/config/config.go) line 1311). | Plain [DNS](glossary.md#dns) TXT queries through the host's resolver, so no TLS applies ([`enrichment.go`](../internal/control/enrichment.go) line 85). Two query names: `<reversed-IP>.origin.asn.cymru.com` (`origin6` for IPv6) and `AS<asn>.asn.cymru.com` ([`cymru.go`](../internal/opendata/cymru.go) lines 50-51, 86-98, 133-134). The probe or flow addresses you look up leave in clear DNS. `PROBECTL_FLOW_ENRICH_ASN_FILE` replaces it with a local file and no lookup (`enrichment.go` lines 69-85). |
| `probectl vantage deploy` | You, from your own shell. | Plan only; `--apply` is explicit. | probectl opens no connection; Terraform and your cloud credentials do ([`vantage.go`](../internal/cli/vantage.go) lines 57-77). |

Keys, defaults and the full list live in [Configuration](configuration.md#collective-internet-outage-view).
The outage view needs scope resolution (IP to ASN or country) to correlate your
results with public events. Turn **Internet outages** and **Names of networks** on in
the console, on the Internet outages page. On a server that hosts several
organizations, the operator does it with settings: `PROBECTL_OUTAGE_FEEDS_ENABLED=true`
adds the public feeds, and `PROBECTL_FLOW_ENRICH_ASN=true` the Cymru lookup, or the
local ASN file for no egress:

```sh
export PROBECTL_OUTAGE_FEEDS_ENABLED=true
export PROBECTL_FLOW_ENRICH_ASN=true
```

This keeps the no-phone-home default: telemetry never leaves the network unless
you turn on a path in the table above. A failed feed keeps its last good events
and reports `failed`; core monitoring continues
([`refresher.go`](../internal/outage/refresher.go) lines 70-92,
[`outage.md`](outage.md#how-fetched-data-is-handled)). Open data is shared and
ingested once, then scoped per tenant when you read it
([`outage.go`](../internal/outage/outage.go) lines 75-79).

The accepted external-vantage decision is narrow: public feeds may enrich this
read-only view, but no partner or public active probe may publish tenant results
or turn a coverage cell green. See [`adr/external-vantage-sources.md`](adr/external-vantage-sources.md).

## MSP resale

For an MSP the shape is:

1. The MSP self-hosts and resells the MSP tier. Enterprise and MSP are the commercial tiers ([`license.go`](../internal/license/license.go) lines 52-53, [Editions](editions.md); [Plans and metering](pricing.md#plan-boundary)).
   Customer brands carry fixed **Powered by probectl** attribution
   ([White-label](white-label.md)).
2. Each customer is a tenant with its own enrolled vantages and tests.
3. The local usage meters form the MSP consumption basis and can feed showback or
   the MSP's own invoice ([Provider plane](provider-plane.md#msp-consumption-and-export)).
4. Reporting is an operator-run export: no usage or telemetry phones home
   ([Plans and metering](pricing.md#metering-units)).

The rule is no vendor-managed shared probe pool that mixes customers' data. If an
MSP wants pooled infrastructure, the pool is still MSP-owned and every row is
scoped to one tenant, as the join above shows. `docs/pricing.md` states that no
price list or pricing model is published.

## Proof checklist

Check these before you claim outside-in coverage:

- Every critical target has at least two fresh owned vantages (`covered`), or the
  review table names the gap.
- `GET /v1/results/latest` (permission `test.read`) shows fresh results for each
  probe pack ([`v1.go`](../internal/control/v1.go) line 148).
- `POST /v1/a2a/mesh` succeeds for the sites you mesh-test.
- `GET /v1/outages` returns `coverage_notes`, and you copy them into the review.
- Public outage feeds are off, or you enabled them after reading each source's
  terms ([Open-data provenance](opendata-aup.md)).

## Failure modes

| Symptom | Cause | What to do |
| --- | --- | --- |
| The coverage API returns 503. | The tenant-scoped PostgreSQL evidence projection cannot be read. | Restore the database and retry; no empty matrix is presented as coverage truth. |
| A row says `unknown` with `evidence_truncated: true`. | The 5,000-series tenant bound evicted older evidence. | Narrow or retire unused tests and wait for fresh exact-test results. |
| One row group named `unlabeled`. | Sensors have no `site` or `region` label. | Set `agent.labels` in the sensor's config. |
| A branch probe of an internal host fails to start. | The private-target guard refuses it. | Set `allow_private_targets` to `true` on that test (needs `test.allow_private`). |
| `execution_cadence.state` stays `unknown`. | No `test_id` on the result, or an interval mismatch. | Read `reason`; add `test_id` to the local canary. |
| `truncated: true`. | More than `candidate_limit` agent-by-test rows. | Do not treat the snapshot as complete. |
| `coverage_notes` says that networks have no names. | No IP-to-ASN source is on. | Turn **Names of networks** on, or set an enrichment source above. |

## Source map

- Active and synthetic testing: [`features/active-testing.md`](features/active-testing.md)
- Internet-outage overview: [`features/open-data-and-outage.md`](features/open-data-and-outage.md) and [`outage.md`](outage.md)
- Agent deployment: [`deploying-agents.md`](deploying-agents.md)
- Provider and MSP plane: [`provider-plane.md`](provider-plane.md)
- Editions and metering: [`pricing.md`](pricing.md)
- Buyer memo: [`buyer-memo.md`](buyer-memo.md)
