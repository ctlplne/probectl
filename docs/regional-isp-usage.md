# Regional ISP subscriber usage

> - **Kind:** How-to
> - **What it is:** The recipe for measuring how much traffic one subscriber of a regional internet service provider (ISP) sent and received, from a [tenant](glossary.md#tenant) prefix tag and a saved Flow Explorer view. It also covers the neighbouring tasks an ISP does with the same tag: forecasting a point-of-presence (POP) or tower, preparing carrier service level agreement (SLA) evidence, and exporting a billing CSV (comma-separated values) preview.
> - **Why it exists:** A flow record names addresses, not customers. An ISP bills and plans by subscriber, POP and tower. The tag is the bridge, and this page shows what must be true before the report is trusted.
> - **Use it when:** You run an ISP or serve one as a managed service provider ([MSP](glossary.md#msp)), and you need per-subscriber usage, per-site capacity or upstream SLA evidence.
> - **Read before:** [Tenant-defined tags](tenant-tags.md) for the tag, and [Canonical entity registry](entity-registry.md) for the [routing context](glossary.md#routing-context) and the flow exporter binding.
> - **Read after:** [Flow capacity agreements](flow-capacity-agreements.md) for the carrier terms, and [Dashboards and tenant report delivery](dashboard-reporting.md) for the signed evidence pack.

The report, the forecast and the exchange previews are all in **preview**. The
subscriber route declares lifecycle stage `preview`
([`openapi.json`](../internal/control/openapi.json) lines 6019 to 6021), and so does the
capacity forecast (lines 20412 to 20414).

## How it works

A subscriber is not a record in probectl. A subscriber is one **value** of a
prefix [tag](tenant-tags.md) that you assigned to the subscriber's network
prefixes. The report adds those prefixes to a saved Flow Explorer query and
counts the bytes and packets whose source or destination carries the value.

1. **Pick the inputs.** You choose one saved view at its exact version, one tag
   and one value. The [control plane](glossary.md#control-plane) takes the [tenant](glossary.md#tenant) from
   your login, never from the request
   ([`isp_subscriber_usage.go`](../internal/control/isp_subscriber_usage.go) lines 36 to 38 and 59).
2. **Add the subscriber filter.** `SubscriberUsageRequest.Plan` keeps the
   view's own filter and ANDs a filter that matches the value in
   `tag.src_prefix.<key>` or `tag.dst_prefix.<key>`. It groups by both tags and
   by the source and destination service fields, and reads raw flow rows with a
   limit of 1000 groups ([`subscriber_usage.go`](../internal/flow/subscriber_usage.go) lines 101 to 118).
3. **Refuse a view that is not one clean window.** The view must be one
   observation interval, so a view with a comparison period is refused
   ([`alert_seasonal_flow_periods.go`](../internal/control/alert_seasonal_flow_periods.go) lines 85 to 87).
4. **Refuse incomplete counts.** The projection returns a `409` unless the
   result is raw, covers the whole interval, has no truncated detail, no
   rolled-up "other" group, and every group's bytes and packets add up to the
   query totals ([`isp_subscriber_projection.go`](../internal/control/isp_subscriber_projection.go) lines 50 to 83).
5. **Classify each group.** Source matches only: upload. Destination matches
   only: download. Both match: the record is counted once as **Within
   subscriber** (lines 66 to 77 of the same file; ranking and the top-20 split at lines 108 to 131). Totals use arbitrary-size
   integers, so counters never lose precision.
6. **Check the tag was stable.** Inside a tenant transaction the control plane
   rereads the assignment. It refuses with `409` if the tag revision moved
   during the run, if a tag **rule** for this same tag targets prefixes in these
   contexts, or if
   the tenant's tags, a prefix in these contexts or a flow exporter binding last
   changed after the interval began
   ([`isp_subscriber_usage.go`](../internal/control/isp_subscriber_usage.go) lines 159 to 175 (the 404 is at 169, the 409 at 174 to 175);
   [`isp_subscribers.go`](../internal/store/isp_subscribers.go) lines 29 to 45).

The report records the tag revision, so you can tell which version of the
metadata produced the numbers. A changed assignment needs a new interval that
starts after the change.

## Before you start

Do each step once per routing context.

1. **Define the tag.** Create a tag key such as `subscriber`
   ([Definitions](tenant-tags.md#definitions)).
2. **Give each subscriber's canonical prefixes the tag value.** Use a manual
   assignment ([Rules and assignments](tenant-tags.md#rules-and-assignments)),
   or a reviewed [NetBox](tenant-tags.md#reviewed-netbox-import) preview and apply
   ([Fresh NetBox tag preview](tenant-tags.md#fresh-netbox-tag-preview)). The
   prefix needs an explicit network prefix
   ([Explicit prefix network metadata](tenant-tags.md#explicit-prefix-network-metadata)).
   Use explicit assignments for this tag: a tag **rule** for the same tag that
   targets prefixes in the view's contexts makes the report refuse (step 6
   above). Rules for other tags do not
   ([`isp_subscribers.go`](../internal/store/isp_subscribers.go) line 39).
3. **Bind the flow exporter** to the same routing context
   ([Set up a routing context](entity-registry.md#set-up-a-routing-context)).
4. **Save a Flow Explorer view** whose collectors are the subscriber's
   accounting points, with no comparison period
   ([Explorer](explorer.md#native-flow-explorer-preview)).

Service names in the report (step 5 above) do not come from an outside lookup.
The control plane stamps each flow row with `src_service` and `dst_service`
fields from a local copy of published service ranges at ingest
([Service attribution on stored flows](opendata-sources.md#service-attribution-on-stored-flows)).
The report does not use [ASN](glossary.md#asn) (autonomous system number) enrichment. If you turn
`PROBECTL_FLOW_ENRICH_ASN` on for another reason, probectl sends looked-up
[IP](glossary.md#ip) (Internet Protocol) addresses to Team Cymru in
[DNS](glossary.md#dns) (Domain Name System) queries. The key
`PROBECTL_FLOW_ENRICH_ASN` is documented in [Configuration](configuration.md).

### Permissions

| You need | For | Evidence |
| --- | --- | --- |
| `ai.query` | the route, and the saved view | [`v1.go`](../internal/control/v1.go) line 225; [`explorer_flow_views.go`](../internal/control/explorer_flow_views.go) line 64 |
| `flow.read` | reading flow | [`explorer_flow_views.go`](../internal/control/explorer_flow_views.go) line 64 |
| `tags.read` and `entities.read` | resolving the prefix tags | [`explorer_flow_tags.go`](../internal/control/explorer_flow_tags.go) lines 116 to 125; [`tag_resolution.go`](../internal/control/tag_resolution.go) lines 85 to 86 |
| `metrics.read`, `test.read`, `entities.read` | the latency option | [`client_report_capture.go`](../internal/control/client_report_capture.go) lines 290 to 297 |
| `incident.read`, `alert.read` | the distributed denial of service (DDoS) [incident](glossary.md#incident) option, in that context | [`isp_subscriber_incidents.go`](../internal/control/isp_subscriber_incidents.go) lines 117 to 120 |
| `audit.read` or `remediation.propose` | seeing recorded decisions in the incident evidence | [`ddos_report_pack.go`](../internal/control/ddos_report_pack.go) lines 177 to 190 |

The console shows **Subscriber usage** only when you hold `ai.query`,
`flow.read`, `tags.read` and `entities.read`, and the saved view is unmodified
([`NativeFlowPage.tsx`](../web/src/routes/NativeFlowPage.tsx) lines 684 to 706).
It offers the latency box with `metrics.read` and `test.read`, and the incident
box with `incident.read`, `alert.read` and `events.read`. The route is audited as
a sensitive read ([`audit_policy.go`](../internal/control/audit_policy.go) line 448).

## Run the report

### In the console

1. Open the saved view in Flow Explorer.
2. In the **Subscriber usage** card, choose **Open subscriber usage**.
3. Choose the **Subscriber prefix tag** and type the exact **Subscriber tag
   value** (at most 128 characters).
4. Choose **Run subscriber report**.

You should see **Observed usage for** the value, the interval, then **Total**,
**Download**, **Upload** and **Within subscriber** in bytes and packets, and a
**Remote services** table
([`SubscriberUsageCard.tsx`](../web/src/routes/SubscriberUsageCard.tsx) lines 77 to 250).

### From the command line

`probectl explorer subscriber-usage <view-id>` posts to
`POST /v1/explorer/flow-views/{id}/subscriber-usage`. Its real help text is:

```sh
probectl explorer subscriber-usage -h
```

```text
usage: POST /v1/explorer/flow-views/{id}/subscriber-usage [--query k=v] [--body JSON | --body-file <0600-file|->]
report exact observed usage by current subscriber prefix assignment
```

The request body has these fields. The schema forbids other fields, and the
control plane refuses bodies over 4096 bytes ([`isp_subscriber_usage.go`](../internal/control/isp_subscriber_usage.go) line 41;
[`SubscriberUsageRequest` in `openapi.json`](../internal/control/openapi.json) line 25325).

| Field | Required | Meaning |
| --- | --- | --- |
| `version` | yes | The saved view's exact version, as a decimal string. |
| `tag_id` | yes | The tag definition ID (a universally unique identifier, UUID). |
| `tag_key` | yes | The tag key. It must match `^[a-z][a-z0-9_]{0,63}$`. |
| `subscriber` | yes | The exact tag value: 1 to 128 characters, no leading or trailing space, no control characters. |
| `end` | no | A Request for Comments (RFC) 3339 timestamp, such as `2026-12-01T00:00:00Z`, that pins the clock a relative view is measured from. A future time is refused. |
| `include_latency` | no | `true` adds the latency evidence below. |
| `incident` | no | `context_id`, `incident_id`, `rule_id` and `receipt_fingerprint` of one DDoS observation. |
| `exchange` | no | `target` and `external_id` for a billing CSV preview. |

The identifiers below are placeholders. Replace them with your own. The
command needs a running control plane, so this page shows the command and no
output for it:

```sh
(umask 077; cat > request.json <<'EOF'
{
  "version": "3",
  "tag_id": "11111111-1111-4111-8111-111111111111",
  "tag_key": "subscriber",
  "subscriber": "SUB-1001"
}
EOF
)
probectl explorer subscriber-usage 22222222-2222-4222-8222-222222222222 --body-file request.json
```

The `--body-file` file must be mode `0600`, as the help text says. The response
type is `SubscriberUsageReport`
([`openapi.json`](../internal/control/openapi.json) line 25569). The real-stack
test that runs this route against a live stack is
[`subscriber_usage_realstack_integration_test.go`](../internal/flow/subscriber_usage_realstack_integration_test.go).

## Read the report

| Field | Meaning |
| --- | --- |
| `download` | Destination matched the subscriber. |
| `upload` | Source matched the subscriber. |
| `internal` (**Within subscriber**) | Both ends matched. Counted once. |
| `total` | The sum of the three. |
| `top_services` | At most 20 remote-service rows, ranked by bytes, then packets. |
| `other_services` | The sum of every service group beyond the top 20. |
| `tag_revision`, `tag_as_of` | The tag version and the time the tags were read. |
| `from`, `to` | The observed interval. |

Every counter is a decimal string. A remote-service row has `direction`,
`status` (`known`, `unknown` or `ambiguous`), and, when known, `provider` and
`service`. The control plane takes the service from the opposite endpoint, and
keeps unknown and ambiguous rows visible instead of dropping them
([`isp_subscriber_projection.go`](../internal/control/isp_subscriber_projection.go) lines 84 to 130).

### Failure modes

| You see | Cause |
| --- | --- |
| `400` "subscriber usage requires one exact flow view with a single observation interval" | The saved view has a comparison period. |
| `404` "current subscriber prefix assignment not found" | No prefix in the view's contexts has this value for this tag. |
| `404` "current subscriber prefix tag not found" | The query's tag fields do not resolve to your `tag_id`. |
| `409` "complete subscriber flow groups are unavailable for this interval" | The result was not complete raw groups (step 4 above). |
| `409` "choose an interval covered by the current explicit subscriber assignments" | A rule for this tag targets prefixes in the contexts, the tag revision moved, or something changed after the interval began. |
| `409` "complete subscriber observation and context coverage is unavailable" | The capture did not cover every routing context. |

Sources: [`isp_subscriber_usage.go`](../internal/control/isp_subscriber_usage.go) lines 94 to 96, 120, 169 (404), 174 to 175 (409);
[`alert_seasonal_flow_periods.go`](../internal/control/alert_seasonal_flow_periods.go) line 86;
[`isp_subscriber_projection.go`](../internal/control/isp_subscriber_projection.go) line 132.

## Add latency

To add latency, assign the same tag and value to each enabled [ICMP](glossary.md#icmp)
([Internet Control Message Protocol](glossary.md#icmp)) test, in its routing context.
The test, its measuring agent and its registered path also need current bindings
in one of the view's contexts (the path binding is a `path_agent` source with an
anchor entity)
([`isp_subscriber_tests.go`](../internal/store/isp_subscriber_tests.go) lines 33 to 41).
In the console, check **Include original ICMP latency**. From the command-line
interface (CLI), set
`include_latency` to `true`.

Each row gives the number of samples, the exact sum, the minimum and the maximum
of the original round-trip times in nanoseconds, and their arithmetic mean. A
mean that is not a whole number is an exact fraction, for example `7/2`, never
a rounded decimal
([`change_effects_measurements.go`](../internal/control/change_effects_measurements.go) lines 168 to 184).
`coverage` is one of `no_retained_observations`, `observed_original_round_trips_only`,
`partial_original_round_trip_coverage`, `no_successful_replies` or
`unavailable_original_round_trips` ([`openapi.json`](../internal/control/openapi.json) lines 25454 to 25462). A
partial or unavailable value means the original measurements could not support a
full summary.

## Link a DDoS incident

To link one retained DDoS observation to the
subscriber, check **Include a DDoS incident** in the console, then select the
routing context, the [incident](glossary.md#incident) and the observation. From the CLI, send the
`incident` object with its four fields from the selected observation.

The control plane refuses the link unless all of these hold:

- the context is one of the view's contexts
  ([`isp_subscriber_incidents.go`](../internal/control/isp_subscriber_incidents.go) line 57);
- you hold `incident.read` and `alert.read` for that context (lines 117 to 120);
- one explicit assignment of this subscriber covers the whole protected prefix,
  and no equally or more specific assignment of another value overlaps it
  ([`isp_subscriber_incidents.go`](../internal/store/isp_subscriber_incidents.go) lines 17 to 41);
- complete original exporter bindings exist for the context (lines 134 to 135);
- the usage interval contains the whole incident observation (line 81).

The evidence carries the incident, episode, context, prefix, direction and
interval. It lists recorded decisions only if you hold `audit.read` or
`remediation.propose`. Otherwise `actions_visible` is `false`
([`ddos_report_pack.go`](../internal/control/ddos_report_pack.go) lines 177 to 190).
The control plane rechecks the receipt and the exporter bindings before it
publishes, and refuses with `409` if either changed.

## Billing and operations exchange previews

In the console, choose **Splynx**, **Sonar** or **UISP** under **ISP exchange
preview**, type the **External service or account ID** from your vendor export,
run the report, and choose **Download exchange CSV**. From the application programming interface ([API](glossary.md#api)) or CLI, add
`exchange` with `target` (`splynx`, `sonar` or `uisp`) and `external_id`. The
identifier must match `^[A-Za-z0-9_][A-Za-z0-9_.:@-]{0,127}$`. The response's
`exchange.csv` is the same text the console downloads
([`isp_subscriber_exchange.go`](../internal/flow/isp_subscriber_exchange.go) lines 17 to 50;
[`SubscriberUsageCard.tsx`](../web/src/routes/SubscriberUsageCard.tsx) lines 254 to 270).

probectl builds the CSV locally from the report you ran. It calls no
vendor. The file has one header row and one data row. The first column is
`service_id` for Splynx, `account_id` for Sonar and `subscriber_id` for UISP.

The header row is fixed by the code
([`isp_subscriber_exchange.go`](../internal/flow/isp_subscriber_exchange.go) lines 60 to 68). For
Splynx it is:

```text
service_id,observed_from_utc,observed_to_utc,download_bytes,upload_bytes,within_subscriber_bytes,total_bytes,download_packets,upload_packets,within_subscriber_packets,total_packets,view_version,tag_revision
```

The data row holds your `external_id`, the interval in UTC, the byte and packet
counters for download, upload, within-subscriber and total, the saved view
version and the tag revision, in that order. This page shows no sample data
row, because no committed test or file in the repository records one.

Use the file to check your column and identifier mapping in the vendor's
sandbox before billing. probectl does not describe how Splynx, Sonar or UISP
import a file. Check that in the vendor's own documentation.

## POP and tower capacity

A POP or tower forecast reads the interface counters of every link that carries
one tag value, and flags each link against its own operating threshold.

1. Give the same effective interface tag and value to every link in the POP or
   tower.
2. In **Capacity planning**, open **Measured capacity forecast** and choose
   **Tagged circuit** as the **Forecast target**
   ([`CapacityForecastCheck.tsx`](../web/src/routes/CapacityForecastCheck.tsx) lines 139 to 165).
3. Under **Capacity group**, choose **Point of presence** or **Tower**
   (lines 193 to 200).
4. Enter the circuit tag ID and value, the training window, the horizon and the
   **Forecast threshold** in bits per second (bps). This is the threshold for the
   whole group, applied to the sum of its members.
5. For each current member, enter its routing context ID, interface ID,
   physical bound and its own **operating threshold (bps)** (lines 300 to 320).

The physical bound validates the counter measurements. The operating threshold
sets the level at which the forecast flags that link. The forecast needs
`flow.read`, plus `entities.read` and `metrics.read` in every source context and
`tags.read` for a circuit ([`openapi.json`](../internal/control/openapi.json) line 20415).

From the CLI or API, run `probectl capacity forecast --body-file request.json`
or `POST /v1/flows/capacity/forecast`. Use the regular circuit target and add:

| Field | Meaning |
| --- | --- |
| `group.kind` | `pop` or `tower`. |
| `group.thresholds` | At least one entry, each with `context_id`, `interface_id` and an exact decimal `capacity_bps`. |
| `physical_bounds` | Still required. One entry per member, each with `max_bps`. |

The request is refused unless the target is a circuit, there is one threshold per
bounded member, and no member repeats
([`capacity_forecast_plan.go`](../internal/control/capacity_forecast_plan.go) lines 86 to 105). The
CLI body limit is 64 MiB ([`surfaces.go`](../internal/cli/surfaces.go) line 86).

The result records the tag revision. `first_constraint` names the earliest
projected constraint among members that have a complete trained forecast.
`members_without_complete_forecast` counts the rest, and a member with gaps stays
in the table with its observed and expected sample counts
([`capacity_group_forecast.go`](../internal/flow/capacity_group_forecast.go) lines 94 to 109;
[`CapacityForecastCheck.tsx`](../web/src/routes/CapacityForecastCheck.tsx) lines 447 to 496).
A group run returns two kinds of forecast. The top-level `forecasts` come from
the sum of all members, measured against the request's `capacity_bps`. Its
`last_sample` gives the group's last-interval rate and utilization, which the
console shows as **Last interval rate (bps)** and **Last interval utilization**
([`capacity_forecast_service.go`](../internal/control/capacity_forecast_service.go) lines 95 and 102;
[`capacity_measured_forecast.go`](../internal/flow/capacity_measured_forecast.go) lines 58 and 81;
[`CapacityForecastCheck.tsx`](../web/src/routes/CapacityForecastCheck.tsx) lines 250 and 406 to 409).
`group.members` holds one forecast per member, each against its own operating
threshold, with its own last sample when that member has a measurement for its
final interval
([`capacity_forecast.go`](../internal/flow/capacity_forecast.go) lines 91 to 94).

## Upstream SLA evidence

The agreement and its carrier terms are in
[Flow capacity agreements](flow-capacity-agreements.md). This page only shows how
they connect to the tag.

1. In **Capacity planning**, use **Recorded terms** to pick the upstream
   agreement. Its target is a tagged circuit or an interface, which are the
   two target kinds ([`openapi.json`](../internal/control/openapi.json) line 41408).
2. Choose **Add selected agreement to claim**. The selection holds the agreement
   ID, its exact recorded revision and a time inside the carrier's completed
   billing period
   ([`CapacitySLAClaim.tsx`](../web/src/routes/CapacitySLAClaim.tsx) lines 85 to 93, 134).
3. Choose **Prepare grouped claim draft** in **Carrier claim draft**. The draft
   is unsigned and groups circuits by carrier, currency and billing calendar
   ([`flow-capacity-agreements.md`](flow-capacity-agreements.md#carrier-sla-terms-preview)).

The claim follows the agreement's billing calendar. The capacity forecast keeps
the training window you chose, and the two do not share a window.

To produce a signed evidence pack, give a dashboard the same agreement ID,
revision and billing period in `carrier_claim.selections`. The report path
rechecks current source and financial access and carries the original
measurements. A reviewer can verify the pack offline. The rules are in
[Signed carrier SLA claim reports](dashboard-reporting.md#signed-carrier-sla-claim-reports-preview).
