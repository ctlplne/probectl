# Alerting

> - **Kind:** Reference
> - **What it is:** The home for [alert](glossary.md#alert) rules, the evaluator that runs them, active alerts, silences, acknowledgements, maintenance windows and the active-alert [API](glossary.md#api) (application programming interface).
> - **Why it exists:** An operator needs one place that says what a rule can express, when it fires, what a silence really stops, and which state survives a restart. The page states those rules once, from the code.
> - **Use it when:** You write or debug alert rules, operate active alerts, plan maintenance windows, integrate with the `/v1/alerts` routes, or need to know how a webhook or email notification is produced.
> - **Read before:** [Alerting and incidents](features/alerting-and-incidents.md), for the product overview, and [Glossary](glossary.md), for any term below you do not know.
> - **Read after:** [Alert to root cause](journeys/alert-to-root-cause.md), for the operator journey that follows a fired alert, and [On-call and ticketing connectors](oncall-itsm.md), for incident-level paging.

## How alerting works

An **alert rule** is a saved question about telemetry: "is this value past a line?" probectl asks the question again and again for every [tenant](glossary.md#tenant). When the answer stays "yes" long enough, the rule **fires** and probectl tells a person. An alert is a signal. probectl notifies, and it does not act on the network.

Five parts do the work:

| Part | What it is | Where it lives |
| --- | --- | --- |
| Alert rules | Durable operator intent: what to watch and whom to tell. | `alert_rules` table in [Postgres](glossary.md#postgres). |
| Evaluator | The engine that reads samples, advances each series through its states and decides when to notify. One engine per tenant. | Memory of the leader [control plane](glossary.md#control-plane) replica. |
| Active alerts | What is firing right now, with the operator's silence and acknowledgement. | The leader's engine, plus a published copy in `alert_active_state` and a heartbeat in `alert_evaluator_status`. |
| Operator state | Silences, acknowledgements, maintenance windows and notification bookkeeping. | `alert_ops`, `alert_maintenance_windows`, `alert_notifications`. |
| Evaluation receipts | A small ledger that explains why a series changed state. | `alert_evaluation_receipts`. |

```mermaid
flowchart LR
  R[(alert rules)] --> E[evaluator engine, one per tenant]
  T[(TSDB: metric samples)] --> E
  D[(device_traps: stored SNMP traps)] -- trap rules --> E
  O[(alert_ops, alert_maintenance_windows)] -. read each pass .-> E
  N[(alert_notifications)] -. restored on leader change .-> E
  E -- state transitions --> V[(alert_evaluation_receipts)]
  E -- notify --> C[notification channels]
  I -- "every 15 s" --> C
  E -- sink --> I[incident correlator]
  E -- publish each pass --> S[(alert_active_state + alert_evaluator_status)]
  S --> A["/v1/alerts/active, /v1/alerts/maintenance"]
  A --> W[web: Alerts page]
```

The [TSDB](glossary.md#tsdb) (time-series database) holds metric samples. A webhook is an [HTTP](glossary.md#http) POST to a URL you choose. [SNMP](glossary.md#snmp) is the protocol network devices use to send traps, which are unsolicited event messages.

Rules live in the database because they are operator intent and must survive a restart. "What is firing" is a live computation over the latest samples, so the API and the web UI only render the engine's state and forward operator actions. Nothing about what fires is computed in the browser.

For [incident](glossary.md#incident) response, the alert is only the starting signal. probectl sends the signal into the tenant-scoped [incident](glossary.md#incident) timeline, so the incident view can group it with related signals from other planes ([Incident evidence](incident-evidence.md) lists them). An alert enters the correlator on the `network` plane, a trap rule on `device`, a saved-query rule on `flow` ([`incidents.go`](../internal/control/incidents.go) lines 407-441). The implemented claim stops there: related signals are consolidated into one incident view. Reducing MTTI (mean time to identify) or MTTR (mean time to resolve) is a design intent, not a measured outcome; no customer or proof-of-value receipt in this repository currently measures either one.

### One running example

The rest of the page follows one rule. The tenant is an [MSP](glossary.md#msp) customer. The rule watches an uplink and tells a webhook receiver. You create it with the CLI (command-line interface). The command is shown without output because no recorded output for it exists in the repository.

```sh
probectl alert create --body '{"name":"uplink down","type":"trap","severity":"critical",
  "trap":{"trap_oid":".1.3.6.1.6.3.1.1.5.3","clear_trap_oid":".1.3.6.1.6.3.1.1.5.4",
          "varbind_oid":".1.3.6.1.2.1.2.2.1.1.3","varbind_value":"3","hold_seconds":900},
  "channels":[{"type":"webhook","url":"https://hooks.example/alerts","secret":"example-shared-secret"}]}'
```

The control plane validates the rule, stores it, and returns it with the webhook secret replaced by `***` ([`alerts.go`](../internal/control/alerts.go)). The next sections follow this rule through evaluation, firing, silence and recovery.

## Alert rules

A rule has a type that decides how it reads the world.

| Type | Fires when | Reads |
| --- | --- | --- |
| `threshold` | A value crosses a fixed line: `gt`, `lt`, `gte`, `lte`, `eq` or `neq`. | One metric in the TSDB. |
| `baseline` | A value deviates from its own recent normal. | One metric in the TSDB. |
| `trap` | A matching SNMP trap is held, see [Trap rules](#trap-rules). | The tenant's stored, authenticated SNMP traps. |

Saved-query, owned-interface (path-health) and seasonal rules are variants that attach a source to a rule: see [Saved Explorer query alerts](#saved-explorer-query-alerts-preview), [Owned interface path-health alerts](#owned-interface-path-health-alerts) and [Seasonal baselines](#seasonal-baselines-preview).

A baseline rule keeps a rolling window of the last `window` samples of each series. It fires when a new value is further from the window's mean than `sensitivity` times the window's standard deviation. When the standard deviation is zero, any value other than the mean counts. The rule **warms up** first: it never fires until the window is full, so a fresh deployment does not alarm on its first samples. The window adapts, because each new value joins it after it is judged ([`eval.go`](../internal/alert/eval.go)).

A baseline is two-sided unless you give it a direction. With `comparison` set to `gt` it fires only when the value is **higher than usual**, and with `lt` only when it is **lower than usual**. A one-sided baseline also needs the value to move at least 20% away from the window's mean, so a steady series does not page on a millisecond wobble; a flat series counts the same way. In the form this is **Fires when the value is**. **A test is slower than usual** in the rule chooser builds exactly this for one test, or every test: `probectl_probe_duration_seconds`, higher than usual, a 20-sample window, 3 standard deviations and three failing evaluations in a row, so there is no threshold to guess. The window lives in the evaluator's memory: after a control-plane restart a baseline warms up again before it can fire. A baseline saved before this change with `comparison` `gt` or `lt` is one-sided from now on; any other stored value stays two-sided.

### Default rules

Every tenant starts with seven enabled threshold rules, so a failing test, a
silent agent or a line that loses packets raises an alert and an incident before
anyone writes a rule ([`defaults.go`](../internal/alert/defaults.go)). Each must
breach in two measurements in a row (`for_n` 2) before it fires, and **Slower than
usual** in five, because a delay that is gone after a minute is no reason to look. An agent does not
wait for that: a test that begins to fail is measured again after ten seconds, so a
fault still shows within a minute, and a single slow answer raises nothing.

| Rule | Metric | Fires when | Severity |
| --- | --- | --- | --- |
| Test failing | `probectl_probe_success` | A test run fails (value `lt` 1), per test and agent. | critical |
| Agent offline | `probectl_agent_up` | An agent that has connected stops heartbeating for five minutes. | warning |
| Device unreachable | `probectl_device_reachable` | A polled device stops answering SNMP. | critical |
| Interface errors increasing | `probectl_device_if_errors_increase` | An interface counts new input or output errors since its previous poll (`gt` 0). | warning |
| Packets lost | `probectl_probe_recent_loss_ratio` | A test lost 5% or more of its packets over ten minutes (`gte` 0.05). | warning |
| Poor calls | `probectl_probe_recent_mos` | The last three calls of a test sounded worse than 3.6 of 5 (`lt` 3.6). | warning |
| Slower than usual | `probectl_probe_added_delay_ms` | The way there and back takes 30 ms or more above its usual range (`gte` 30). | warning |

The last three watch a connection that still answers, which no failing test shows.
One round of a test has too few packets to judge a line by: a ping of five that
loses one has lost 20%. So the control plane judges the newest rounds together
every 30 seconds and writes the result ([`connection_quality.go`](../internal/control/connection_quality.go)):

- **Loss** over the last ten minutes, and over five rounds at least. It ends as soon as so many packets in a row arrived that luck does not explain it: at 12% loss that is 31 packets, seven rounds of a ping test or one call.
- **Calls** over the last three rounds.
- **Delay** as the middle of the last three rounds, above what is usual for that
  test and agent. What is usual is learned over half a day, from the ping's round
  trip or the time to connect. A time far above it teaches nothing, so a slow line
  stays slow. If it lasts half a day, it becomes the usual one, for example after a
  move to another provider. A restart of the control plane starts the learning anew.

By the same limits a test in the list reads **Poor** instead of **Passing**.

The rules carry no notification channels: the alert shows on the Alerts page
and its incident on the Incidents page. Add a [channel](#channels) and choose
it in a rule, or let it hear about incidents, to page someone.

A tenant gets the pack once, when it is created. Tenants that existed before
were given it by the migrations `0286_default_alert_rules.sql` and
`0325_connection_alert_rules.sql`. A rule you edit or
delete stays that way, and a rule of your own that already uses one of these
names is left alone.

The control plane writes `probectl_agent_up` every 30 seconds: 1 for an agent
the fleet view shows online, 0 for one it shows offline. An agent that never
connected has no series ([`agent_liveness.go`](../internal/control/agent_liveness.go)).
The device agent writes `probectl_device_reachable` on every poll, including a
failed one, and derives the error increase from the cumulative counters; see
[Device telemetry](device-telemetry.md). That series is named by the device's
address alone: a poll that failed cannot know the device's name, and a good poll
must write to the same series for the alert to end.

<a id="when-an-alert-ends"></a>
**When an alert ends.** An alert ends when its own series says that all is well. That
holds across a restart too: the next evaluator takes over what its predecessor
had fired, and tells the channels if it has recovered meanwhile. Some series never
come back, so the evaluator also ends the alert of a test that was deleted or
switched off, of an agent that was removed, and of anything that has sent nothing
for a day. The message then says that it is no longer measured, and why. A test
that runs once an hour, or an agent that is offline, does not end an alert:
nobody knows yet that all is well ([`engine.go`](../internal/alert/engine.go),
[`alert_describe.go`](../internal/control/alert_describe.go)).

### Rule fields

| Field | Meaning | Rule |
| --- | --- | --- |
| `name` | Label for the rule. | Required, 1 to 200 characters. |
| `enabled` | Whether the evaluator runs the rule. | Defaults to true. |
| `metric`, `match` | The metric name and label equality filters. | A bare metric name; `tenant_id` and `__name__` cannot be match keys. |
| `type` | `threshold`, `baseline` or `trap`. | Required. |
| `comparison`, `threshold` | The line a threshold rule compares against. | `comparison` is one of six values. |
| `window`, `sensitivity` | Baseline history length and band width in standard deviations. | `window` at least 2, `sensitivity` above 0. |
| `comparison` on a baseline | Which side fires: empty for either, `gt` for higher than usual, `lt` for lower than usual. | Empty, `gt` or `lt`. |
| `for_n` | **Debounce**: consecutive breaching measurements before the rule fires. A value that is read at several evaluations counts once. | `0` or unset acts as 1. A negative value is refused ("for_n and renotify_seconds must be non-negative"). |
| `renotify_seconds` | How often a still-firing alert may repeat its notification. | `0` means notify once per episode. A negative value is refused. |
| `severity` | `info`, `warning` or `critical`. | Defaults to `warning`. |
| `channels` | Where to send notifications. | `{"type":"saved","channel_id":"…"}` for a saved channel, or a channel written into the rule itself, see [Channels](#channels). |

The metric name and match keys are checked as bare identifiers, so a rule cannot inject a second selector and escape the tenant pin ([`rule.go`](../internal/alert/rule.go), [`alerts.go`](../internal/control/alerts.go)). Full create, read, update and delete live at `/v1/alerts`, guarded by the `alert.read` and `alert.write` permissions ([RBAC](glossary.md#rbac-and-abac) role grants). A rule that is saved while the evaluator is off still stores, and the response carries a `Warning` header that says it is not evaluated.

### Storm avoidance

State moves `ok`, then `pending`, then `firing`. The `for_n` debounce keeps one noisy sample from paging anyone: it counts measurements, not looks at the same one. While firing, a rule with channels records a notification time after at least one channel succeeds, then repeats only every `renotify_seconds`; a rule with no channels still records its incident-sink action. It sends one `resolved` notification on recovery. Evaluation runs per series (per label set), so one rule covers many targets independently.

**One test, several places.** A website that is down is one thing to know, however many of your agents ask for it. So people and pagers get one message about the test, and not one from each agent:

- If it fails everywhere, the message comes at once: "shop fails at all 3 places".
- If some places still get an answer, the others have a minute to join in. Then the message comes with the places by name: "shop fails at Hamburg, one of 3 places". A hiccup at one place that is over by then sends nothing.
- If it gets wider later, you hear of it again, five minutes after the last message at the earliest. There is one reminder for all the places, and none while somebody [is on it](#semantics-the-operator-contract).
- "shop works again" comes when it works at every place. PagerDuty and Opsgenie get one page for the test, which this closes.

An incident and a webhook still hear of each place, at once: the incident shows where it began, and a program that reads the webhook has the labels of each series. A test with one agent sends its message without delay ([`places.go`](../internal/alert/places.go)).

### Channels

A **notification channel** is a name for one place where people read messages: a Slack or Microsoft Teams channel, PagerDuty, Opsgenie, a group of email addresses, or a webhook of your own. Set it up once under **Alerts → Notification channels**, press **Save and send a test**, and from then on choose it by name in any rule. When the address or its key changes, you change it in one place.

A channel can also hear about [incidents](glossary.md#incident): none, **warning and critical**, or **critical only**. The control plane looks every 15 seconds, and sends one message when an incident opens, another when it gets worse, and one when all has been well for two minutes ([`incident_messages.go`](../internal/control/incident_messages.go)). Worse means a higher severity: a page that was slow and now fails. That message says what the incident began as, and a pager rings again for it. The last one says since when it is over and how long it lasted. The incident itself stays open for eight more minutes. If the trouble comes back in that time, a message says "Again:", and the next "Over:" waits until the incident is closed. So a line that comes and goes does not fill anybody's mailbox. An incident with a [known cause](incident-evidence.md#what-several-failures-have-in-common) is told by that cause: one message for one bad line, not one for each test that suffers from it. An incident that only alert rules raised is left out when one of these rules told this same channel already. Incidents that were open before the channel asked are left out too, unless they get worse. A message that does not arrive is tried again after half a minute, then after longer waits of up to five minutes, for about a day. If the incident ends before anybody could be told, one message says that it happened. While no name server answers, probectl reaches a mail server, a chat or a webhook at the address where it reached it last; the certificate still has to name the receiver ([`last_known_address.go`](../internal/crypto/last_known_address.go)).

| What you want | Console | API and CLI |
| --- | --- | --- |
| See the channels, which rules use each and whether the last message arrived | **Notification channels** on the Alerts page | `GET /v1/notification-channels`, `probectl notification-channel list` |
| Add or change one | **Add a channel**, or **Edit** in its menu | `POST /v1/notification-channels`, `PUT /v1/notification-channels/{id}`, `probectl notification-channel create` and `update` |
| Send a test | **Send a test** in its menu | `POST /v1/notification-channels/{id}/test`, `probectl notification-channel test ID` |
| Get a summary every day, week or month | **Also send it a summary of your network**, in the same dialog; **Send me a summary** on the Dashboards page | `"summary": "weekly"` in the same request |
| Get that summary now | **Send the summary now** in its menu | `probectl notification-channel test ID --body '{"message":"summary"}'` |
| Remove one | **Remove** in its menu. A channel that a rule still uses stays, and the message names the rules | `DELETE /v1/notification-channels/{id}`, `probectl notification-channel remove ID` |

Reading needs `alert.read`, and every change and test needs `alert.write` and leaves an audit record. A secret address or key is sealed at rest and never comes back: an answer names only the host of an address and says whether a key is set. Whoever changes the address must enter the key again, so nobody can send a stored key to an address of their own ([`notification_channels.go`](../internal/control/notification_channels.go)). The channels of one tenant are never visible to another (migration `0318`, forced [RLS](glossary.md#rls)).

<a id="summaries"></a>
**Summaries.** A mailbox, a Slack or Teams channel or a webhook can also get a summary of the network: what went wrong and for how long, which tests failed and how often, how your [SLOs](slo.md) stand and what a missed one costs, how full the lines are in their busiest hours and when they are full, whether the routers answered, what the lines cost so far and how much of that was for bandwidth nobody used, how much traffic there was and whose, and which agents are missing now. A line goes by its name, its speed and its price once you gave them ([What your links cost](finops.md#what-your-links-cost)). It goes out every day, every Monday for the last seven days, or on the first for the last month, at the hour you choose (8 in the morning unless you say another) in the time zone of whoever set it up. A summary is read with the rights that this person has when it is sent, so it never tells more than they may read, and it stops when they leave. Saving the channel makes you that person. An [API token](mcp.md#mint-a-token) can save a channel with a summary only if it may read all that its owner may of a summary (`incident.read`, `test.read`, `metrics.read`, `flow.read`, `agent.read` and `flow.agreements.read`), and one that hears of incidents needs `incident.read`. One that does not arrive is tried again every half hour, and the channel says why. A pager takes alerts only ([`channel_summary.go`](../internal/control/channel_summary.go), [`channel_summary_lines.go`](../internal/control/channel_summary_lines.go), migrations `0320` and `0332`).

A rule can also carry a channel of its own, written into the rule through the API or the CLI: `{"type":"webhook","url":"…"}` instead of `{"type":"saved","channel_id":"…"}`. The console shows such a channel as **Only this rule also sends to**, keeps it when you save the rule, and can remove it.

A rule delivers through zero or more channels. The notifier tries each channel on its own: one failing or misconfigured channel is logged and skipped, and never blocks the others. If **every configured channel fails** on a firing notification, the engine keeps that series eligible and retries at its next evaluation; a seasonal rule needs a fresh cited observation. It persists a zero last-notified time so a new evaluator leader can retry too. If any channel succeeds, the attempt counts as delivered and an individual failed channel is not retried separately. Resolved notifications are still best effort ([`notifier.go`](../internal/alert/notifier.go), [`engine.go`](../internal/alert/engine.go), [`dependency_delivery.go`](../internal/alert/dependency_delivery.go), [`seasonal_evaluation.go`](../internal/alert/seasonal_evaluation.go)).

**Webhook.** An [HTTP](glossary.md#http) POST of the JSON document `probectl.alert.v1` to a URL you choose. With a secret set, the body is signed and the signature goes in the `X-Probectl-Signature` header as `sha256=` plus the hex of an [HMAC](glossary.md#hmac) (hash-based message authentication code) with [SHA-256](glossary.md#sha-256): a keyed hash that only a holder of the shared secret can produce. The signature goes through `internal/crypto`. The payload carries `version`, `state`, `rule` (an object with `id` and `name`), `tenant_id`, `severity`, `metric`, `labels`, `value`, `threshold`, `comparison`, `reason` and `fired_at`. On a branded tenant it also carries `brand`, `powered_by` and `powered_by_url` ([`channel.go`](../internal/alert/channel.go) lines 62-67, [`alert.go`](../internal/alert/alert.go) lines 75-91).

**Email.** Sent through the SMTP (Simple Mail Transfer Protocol) endpoint set by the `PROBECTL_ALERT_SMTP_*` keys, which [Configuration](configuration.md) documents. On a [server of your own](server-install.md#mail), `./server.sh mail` asks for them and sends a message to try it. [TLS](glossary.md#tls) is mandatory: `starttls` refuses a server that does not offer STARTTLS, and `implicit` speaks SMTPS from the first byte. There is no plaintext mail mode ([`channel.go`](../internal/alert/channel.go)). With no SMTP address configured, a rule with an email channel is skipped with a logged warning, and `POST /v1/alerts/test-channel` reports the failure.

**Slack and Microsoft Teams.** A post to the incoming-webhook URL you paste in: what happened, the rule, who measured it and a link ([`channel_integrations.go`](../internal/alert/channel_integrations.go)). On a branded tenant the Powered by probectl line is added.

<a id="what-a-message-says"></a>
**What a message says.** Every channel but the webhook starts with one sentence for a person: *Checkout took 3.01 s, more than 2 s*, or *edge-1 Gi0/1 is up again*. It names the test, agent or device by the name you gave it, and says the value with its unit and the limit of the rule ([`words.go`](../internal/alert/words.go)). A mail repeats that sentence as its subject, after the severity or the word `resolved`, and adds the address, the agent that measured it, the rule, the time and a link to the alert. The names are read inside the alert's own tenant when the message goes out ([`alert_describe.go`](../internal/control/alert_describe.go)). The link uses the tenant's own domain, else the address that single sign-on comes back to (`PROBECTL_SAML_BASE_URL` or `PROBECTL_OIDC_REDIRECT_URL`); without any of them the message has no link. A webhook still gets the metric, the value and the limit as fields, because programs read them.

**PagerDuty and Opsgenie.** A page through the PagerDuty Events API v2 (the secret is the integration, or routing, key) or the Opsgenie Alerts API (the secret is the API key). Each series of a rule gets a stable key, so when the alert resolves the same page is resolved or the same Opsgenie alert is closed. The URL is optional: leave it empty for the public endpoint, or set the EU endpoint. The key is sealed at rest like a webhook secret and redacted in responses.

The rule form starts from **what you want to watch** (a test failing, getting slow or slower than usual, an agent, a device or interface, traffic over a rate, a saved flow query, a path's errors, a seasonal flow baseline, or a custom metric) and fills in the metric and condition; it shows the metric name only under **Use a custom metric**, with a picker of the metrics the control plane writes.

**Webhook safety.** A webhook URL is tenant-supplied, so the control plane applies a server-side request forgery (SSRF) guard twice. It refuses a non-`https://`, private, loopback, link-local or metadata destination when the rule is saved, and again when the connection opens, against the address the name resolves to ([`alerts.go`](../internal/control/alerts.go), [`tls.go`](../internal/crypto/tls.go)). With `HTTPS_PROXY`, a hostname destination fails closed: the proxy could resolve it to a private address even when the control plane resolves it publicly. `NO_PROXY` permits a direct, guarded connection; a public literal-IP destination can use the proxy. Certificates are always validated. A receiver behind an enterprise [CA](glossary.md#ca) is trusted with `PROBECTL_ALERT_WEBHOOK_CA_FILE`, and an SMTP relay with `PROBECTL_ALERT_SMTP_CA_FILE` ([Configuration](configuration.md)).

**Internal receivers.** A webhook, Slack, Teams, PagerDuty or Opsgenie endpoint on your own network (an on-premises chat bridge, an internal paging gateway) is refused until a tenant admin approves it under **Admin → Operations & support → Internal destinations**, or with `probectl egress-allowlist add --body '{"entry":"10.20.30.0/24"}'`. An entry is an exact hostname (no wildcards) or a private address or range: RFC 1918, unique-local IPv6 or carrier-grade NAT, no wider than /16 for IPv4 or /48 for IPv6. Approving needs the `test.allow_private` permission, the same grant that approves private test targets, and every addition and removal is written to the tenant's audit stream. The approval belongs to one tenant and never covers another.

What an approval does not change: the endpoint must still use `https://` with a valid certificate. Loopback, link-local (including the cloud metadata address `169.254.169.254`), multicast and unspecified addresses are refused whatever the list holds. A delivery to an approved destination does not follow redirects. An approved hostname admits the internal addresses it resolves to when the connection opens; a range admits only its own addresses. Removing an entry refuses the next delivery ([`egress_allow.go`](../internal/crypto/egress_allow.go), [`egress_allowlist.go`](../internal/control/egress_allowlist.go)). With `HTTPS_PROXY` set, add the internal destination to `NO_PROXY`: a proxied internal request fails closed.

The same guard covers every URL a channel carries: a Slack or Teams incoming webhook, and a PagerDuty or Opsgenie endpoint override.

Tickets need more than a message: ServiceNow, Jira and [PSA](glossary.md#psa) connectors open a ticket for an incident and follow its status, and whoever runs the deployment configures them. See [On-call and ticketing connectors](oncall-itsm.md).

<a id="alerting-engine"></a>

## Evaluation loop

The control plane runs an `AlertEvaluatorSupervisor` as a cluster singleton named `alert-evaluator`: one leased replica evaluates at a time ([`serve_runtime.go`](../cmd/probectl-control/serve_runtime.go)). It ticks every `PROBECTL_ALERT_EVAL_INTERVAL` (see [Configuration](configuration.md) for the default), syncs the set of active tenants, and keeps one evaluator engine per active tenant. Each tick runs through a worker pool of at most 8 concurrent tenants ([`alerteval.go`](../internal/control/alerteval.go)).

Only tenants whose status is `active` and that are not quarantined get an engine. A quarantined tenant gets none, because its rules and operator state cannot be read, and an engine built then would start without them and page every still-firing alert again after release ([`alerteval.go`](../internal/control/alerteval.go) lines 522-534).

The ordinary tick is not the only lane. When the control plane has the saved-query reader wired, a second lane polls every 2 seconds for fast DDoS rules (5 or 10 second windows) that are due, independent of `PROBECTL_ALERT_EVAL_INTERVAL`. The ordinary lane then skips those rules ([`alerteval.go`](../internal/control/alerteval.go) lines 605-707, `runFastDDoS`). Both lanes publish the same engine's state.

On each ordinary pass an engine:

1. re-reads its tenant's enabled rules through the row-level security ([RLS](glossary.md#rls)) choke point. RLS means the database itself filters every query to one tenant's rows;
2. reads the latest sample per series from the metric source, pinned to that tenant;
3. advances each series and records an evaluation receipt on each state change;
4. delivers notifications and feeds the incident correlator;
5. publishes its active set to `alert_active_state` and a heartbeat to `alert_evaluator_status`, and pulls in operator state that other replicas wrote ([`alertactive.go`](../internal/store/alertactive.go)).

The metric read is tenant-scoped in both supported modes. Lightweight deployments query the in-process TSDB. With `PROBECTL_TSDB_MODE=prometheus`, the evaluator queries the [Prometheus](glossary.md#prometheus)/VictoriaMetrics instant-query backend with a forced `tenant_id` matcher: the tenant label is applied last and cannot be overridden by a rule ([`alerteval.go`](../internal/control/alerteval.go)).

**When evaluation is off.** If neither an in-process TSDB nor a Prometheus/VictoriaMetrics instant-query backend is wired, the evaluator does not start. The condition is persistent and machine-readable:

- `/alerts` shows a page-level warning, and `GET /v1/alerts` returns `alerting_active: false` with a `warning`;
- every `probectl alert ...` command prints a `WARNING: ALERTING INACTIVE` line on stderr, so `--json` output on stdout stays parseable ([`generic.go`](../internal/cli/generic.go));
- the authenticated `/readyz` reports `alerting.status=degraded` with `evaluator_running=false`, and anonymous probes get status only;
- `/v1/diagnostics` includes a degraded `alert_evaluator` check.

Readiness stays HTTP 200, because the API can still serve and keep rule configuration. The explicit degraded field is the signal for automation. The active-alert routes return `evaluator_running: false` instead of an empty list that looks like an all clear.

**Several replicas.** Only the leader evaluates, but every replica serves the API. A non-leader reads the published active set and the persisted operator state, and commits silences and acknowledgements to `alert_ops` together with their audit events. The leader applies committed actions on its next pass, so an action taken on another replica takes effect within one evaluation interval. `evaluator_running` is true on a non-leader when the leader's heartbeat in `alert_evaluator_status` is newer than three intervals ([`alertsshared.go`](../internal/control/alertsshared.go), migration [`0095`](../migrations/0095_alert_shared_state.sql)).

## Trap rules

A rule of `type: "trap"` watches the SNMP traps the tenant's device agents authenticated and the control plane stored (`GET /v1/device/traps`, see [SNMP traps: the read model](device-telemetry.md#snmp-traps--the-read-model)). Its `trap` object says what to match.

| Field | Meaning |
| --- | --- |
| `trap_oid` (required) | The trap that fires the rule, for example `.1.3.6.1.6.3.1.1.5.3` (linkDown). An OID is a dotted-decimal object identifier. |
| `clear_trap_oid` | Optional trap that resolves the alert, for example `.1.3.6.1.6.3.1.1.5.4` (linkUp). It must differ from `trap_oid`, and it matches the same device and varbind. |
| `device` | Optional exact device address. Empty matches every device of the tenant. |
| `varbind_oid` and `varbind_value` | Optional: the trap must carry this varbind with exactly this value. `varbind_value` needs `varbind_oid`. |
| `hold_seconds` | How long a match keeps the alert firing without a newer match or a clear trap: 60 to 604800, default 900. |

One alert series exists per device, with the labels `device`, `trap_oid` and `trap_name`. On each pass the evaluator reads, for each device, the newest stored trap that matches either OID. A firing trap inside the hold means the series is breaching. A newer clear trap, or a hold that ran out, means it is not, and a firing alert resolves with that reason, for example "clear trap linkUp from 192.0.2.10 at ..." or "... the 15m0s hold ran out" ([`alerteval.go`](../internal/control/alerteval.go)).

The rest is the ordinary engine: `for_n`, `renotify_seconds`, silences, acknowledgements, maintenance windows, the receipt ledger, the incident sink and the same channels. The control plane sets a trap rule's `metric` to `probectl_device_trap` and its condition to `gte 1` on the per-device active-trap indicator, and a trap rule rejects `match` labels ([`rule.go`](../internal/alert/rule.go)). The Alerts page offers the same fields under **Type, SNMP trap**.

**Tenancy.** Each tenant's engine reads that tenant's rules and traps through its tenant-scoped transaction ([`alerteval.go`](../internal/control/alerteval.go)). The table `device_traps` has forced row-level security ([`0126_device_traps.sql`](../migrations/0126_device_traps.sql)). One tenant's trap cannot fire another tenant's rule, even when their devices share an address; `TestTrapAlertRulesAreTenantIsolated` proves it against real Postgres.

**After a restart.** The evaluator reads a device's newest match for 24 hours past the hold, so a fired series still resolves after its hold. A fresh evaluator (a restart or a new leader) restores the episodes its predecessor notified as firing. On each trap rule's first pass it resolves every restored episode that is no longer firing, including one whose hold ran out past that 24-hour window while no evaluator ran. It delivers the resolution through the rule's channels and drops the persisted state, so no trap alert stays firing at a receiver because the evaluator was down ([`engine.go`](../internal/alert/engine.go)). Trap rules evaluate on the alert interval, so a trap is noticed within one interval of its arrival, not instantly.

## Active-alert API

Every route below is tenant-scoped through the caller's credential. The permission is checked first, then the tenant's evaluator is selected ([`v1.go`](../internal/control/v1.go)).

| Route | Permission | Meaning |
| --- | --- | --- |
| `GET /v1/alerts/active` | `alert.read` | Every firing series for the caller's tenant, with operator state, the names of its test (`subject`) and agent (`measured_by`), what was measured in words (`sentence`), and the open incident that holds it for a caller who may read incidents. `evaluator_running=false` separates "quiet" from "not evaluating". |
| `GET /v1/alerts/{rule-id}/evaluations` | `alert.read` | Bounded state transitions for one rule. Optional `fingerprint` (the alert's `evaluation_fingerprint`) and `limit=1..100`. |
| `GET /v1/alerts/active/{fingerprint}/workflow` | `alert.read` | Engine truth, immutable ack and silence receipts, an optional `incident_id` (which also needs `incident.read`, checked through ABAC), and persisted connector and ticket receipts. A missing fingerprint answers 404, and a reference to another tenant's data fails closed. |
| `POST /v1/alerts/active/silence` | `alert.write` | `{fingerprint, duration_minutes, reason}`: suppress notifications until the deadline (`0` clears; at most 7 days). Returns the audit receipt. |
| `POST /v1/alerts/active/ack` | `alert.write` | `{fingerprint, reason}`: record the caller as owning the alert. Returns the audit receipt. |
| `GET /v1/alerts/maintenance` | `alert.read` | Planned windows for the caller's tenant. |
| `POST /v1/alerts/maintenance` | `alert.write` | Create or update a window: `{name, starts_at, ends_at, recurrence, match, rule_ids}`. |
| `POST /v1/alerts/maintenance/preview` | `alert.read` | Preview matching saved or draft windows over a range of at most 90 days. |
| `DELETE /v1/alerts/maintenance/{id}` | `alert.write` | Remove a window. |
| `POST /v1/alerts/test-channel` | `alert.write` | Test a channel that is written into a rule, with the same guard as saving the rule. A saved channel has its own test, see [Channels](#channels). |
| `GET`, `POST /v1/alerts`; `GET`, `PUT`, `DELETE /v1/alerts/{id}` | read or write | Rule CRUD. |

Whoever writes a rule learns from it when a measurement passes a value. So `alert.write` is for people and tokens that may see the measurements, too.

Rule extensions use `GET`, `PUT` and `DELETE /v1/alerts/rules/{id}/<source>` for `seasonal-source`, `tag-filter`, `query-source`, `path-health-source` and `dependency-policy`, and `GET` for `query-group`, `field-receipt` and `ddos-receipt`. Reads need `alert.read`, and writes and clears need `alert.write`.

Each firing series carries an opaque `fingerprint`: the identity of the pair (rule, label set), and the handle for actions. The two action routes behave the same way:

- **Tenant-scoped.** The caller's tenant selects its own engine. If no evaluator serves that tenant, the route answers 503, and an unknown fingerprint answers 404. They never reach another tenant's engine.
- **Audited.** `alert.silence` and `alert.acknowledge` append to the tenant's audit stream, which is hash-chained and tamper-evident ([Audit](audit.md)).
- **Persisted with the audit event.** The firing-series check, stored operator row, and audit event run in one tenant transaction. If the write or audit fails, the route returns 503, leaves the evaluator unchanged, and returns no receipt.
- **Receipts.** The response carries the committed operator view plus actor, reason, start, expiry and an `audit_ref`, so the UI can show the write at once while the leader's next pass picks up a replica's action.

The leader applies a committed action to its local evaluator after the transaction commits. If that local apply races with an episode resolving, the committed row remains authoritative until the next evaluation pass reconciles the evaluator (`ApplyOps`, [`engine.go`](../internal/alert/engine.go)). Maintenance windows likewise roll back on a failed write ([`alertsmaintenance.go`](../internal/control/alertsmaintenance.go)).

### Alert identity upgrade

Current action fingerprints encode each label's byte length. Older builds joined
labels with `=` and `;`, so two different label sets could share an identity.
The evaluator uses the new identity for firing, debounce, silences, notification
deduplication and evaluation receipts. It does not attach an old `alert_ops`
silence or acknowledgement to a new identity: the old row has no original
labels, so doing so could silence the wrong series. Old rows stay in PostgreSQL
for operator review. At startup the evaluator logs `legacy_ops` per tenant.
Review the affected tenant's old `alert_ops` rows under that tenant's database
scope, inspect the current active alerts and reapply any still-needed silence or
acknowledgement through the normal audited API using the **current** fingerprint.
Do not infer the original label set from the old fingerprint. Remove reviewed
legacy rows only through an approved tenant-scoped maintenance procedure.
Saved links containing an old action fingerprint can return 404, and the
evaluation fingerprint changes with the identity; earlier receipts remain in
their bounded history under the old handle.

Old `alert_notifications` rows are counted in the `legacy_notifications`
startup warning. Unmatched rows remain for review; a legacy trap row may still
produce its pending clear event and then be removed. These rows cannot suppress
a new identity's notification, so a still-firing series may notify once after
the upgrade. Normal notification state then uses the new identity. Roll the singleton
evaluator to the new version before interpreting alert state during an upgrade.

## Evaluation receipts: why the alert changed state

Every active alert also carries an `evaluation_fingerprint`, the handle for its evaluation ledger. It is separate from the action fingerprint, so silence and acknowledgement restart compatibility does not depend on the explanation API. Fetch the ledger with:

```sh
probectl alert evaluations <rule-id> \
  --query fingerprint='<evaluation_fingerprint>' \
  --query limit=64
```

The response records state changes only: `no_data`, baseline `warming`, `normal`, debounce `pending`, first `firing`, renotify `steady` and `resolved`. Each receipt includes the observed value, the fixed threshold or learned baseline band, current and required breach counts, baseline sample progress, rule revision, reason and sanitized series labels. It holds no SQL, no query plan and no data from another series. Think of it as the smoke detector showing the exact [sensor](glossary.md#sensor) reading and the trip line, not a general log database.

The ledger is deliberately small:

- at most 64 receipts per series;
- at most 256 receipts per rule;
- seven-day expiry; and
- at most 100 rows in one API read.

Migration [`0065_alert_evaluation_receipts.sql`](../migrations/0065_alert_evaluation_receipts.sql) puts `tenant_id` on the table from its first version and forces PostgreSQL row-level security. Deleting a rule deletes its receipts in the same tenant transaction (`handleDeleteAlert`). A receipt write failure is logged and never stops the evaluator or notifications. The response fields `persistence_running`, `evaluator_running`, `freshness` (`current`, `stale` or `unavailable`) and `truncated` keep missing, stale and partial history explicit.

For a rule that selects tests by tag, `tag_selection` records the snapshot the evaluator used: `target_kind`, an exact decimal-string `tag_revision` and `as_of`. A metadata or rule revision change produces a new receipt even when the threshold state stays the same. Migration `0167_alert_evaluation_tag_selection.sql` added this clock as an optional column, so older receipts have none. Without current `tags.read`, `test.read` and `metrics.read` grants, `tag_selection_access` is `withheld` and the clock is removed, while ordinary receipts stay readable with `alert.read`.

## Semantics (the operator contract)

Silence and acknowledge are the two things an operator does to a firing alert, and they differ. **Silence is the smoke alarm's hush button**: the detector keeps detecting and the light stays on, but it stops sounding for a while. **Acknowledge is signing the station logbook**: it says "this one is mine", and nobody has to remind you of it.

- **Silence** stops both channel notifications and the incident sink for one series until the deadline. While a series is silenced, the engine's `transition()` returns "no alert" ([`engine.go`](../internal/alert/engine.go) lines 989-994). The `deliver` function is what calls the notifier and the sink (lines 374-383), and it never runs, so neither the webhook and email channels nor the incident correlator hear about the series. The series keeps evaluating and stays visibly firing, badged as silenced.
- **After a silence ends,** notification resumes when the series has never notified in this episode, or when `renotify_seconds` is above 0 and has elapsed since the last notification (lines 923-934). With `renotify_seconds` at 0 and a notification already sent, the series stays quiet until it resolves, because `lastNotified` is already set.
- **Recovery** is still sent after a silence. When a series resolves, the engine clears its silence and acknowledgement, and the `resolved` alert reaches the channels and the incident sink (`engine.go` lines 936-963; `TestSilenceSuppressesNotificationsNotState`).
- **Acknowledge** says who is on it. The alert is not repeated (`renotify_seconds`) while somebody is, its end is told as always, and the acknowledgement clears on resolve. It holds for the whole [incident](incident-evidence.md#who-is-on-it) of that alert and its other alerts: if nobody has taken it yet, you have it now. The other way round, whoever takes an incident is on all its firing alerts, and giving it back sets the reminders going again.
- **A maintenance window** is a calendar hush rule. While a window is active it suppresses matching firing notifications the same way, and the alert still shows in the active list with `silenced_until` set to the end of the occurrence. When the window ends, a series that is still breaching and never notified can notify at once, because its firing notification was suppressed ([`engine.go`](../internal/alert/engine.go) lines 978-987).
- **A new episode starts clean.** A new firing episode never inherits the last episode's silence or acknowledgement.

### Maintenance windows

A maintenance window is a reusable planned hush rule for known work, for example "we patch the database every Thursday at 02:00, so matching alerts stay visible but do not page". A window has a name, a start and end, an optional `recurrence` (`daily` or `weekly`), `match` labels and `rule_ids`. A window with both filters matches a rule that is in the list and whose series carries all the labels. Validation ([`maintenance.go`](../internal/alert/maintenance.go)):

- the end is after the start, and the window is at most 30 days long;
- a recurring window is shorter than its period;
- the `id`, if you supply one, uses only letters, digits, `-` and `_` (1 to 128 characters).

Windows belong to one tenant, survive restarts and create `alert.maintenance_upsert` and `alert.maintenance_delete` audit events. A failed database write rolls the engine change back ([`alertsmaintenance.go`](../internal/control/alertsmaintenance.go)).

### Operator intent survives a restart

Firing state is engine-derived. It re-computes on the first evaluation after a restart, so the engine does not persist it as truth. The leader publishes a copy of the active set to `alert_active_state` and a heartbeat to `alert_evaluator_status` (migration `0095`, forced tenant RLS) so any replica can answer reads, but a new engine rebuilds its state from samples and never reads that copy back as its own.

A **silence or acknowledgement is operator input** that no stream can re-derive: losing it on restart would page someone who had quieted an alert on purpose. So these are persisted in `alert_ops` (migration `0043`, forced RLS), the sanctioned exception to "alerting state is volatile" ([Volatile stores](adr/volatile-stores.md)).

- **On boot,** the API layer loads each tenant's persisted operator state into the engine (`Engine.RestoreOps`). A restored silence or acknowledgement is re-applied the first time its fingerprint fires again, and an expired silence is skipped, so it never revives an episode that already ended.
- **On resolve,** the resolve hook (`Engine.SetResolveHook`) deletes the persisted row, so the next episode of the same series starts clean. The engine skips the hook for rules with a seasonal source or a dependency policy ([`engine.go`](../internal/alert/engine.go) line 954).
- **On leader failover,** notification bookkeeping survives when its database write succeeds. The leader is a singleton, and a different replica builds fresh engines after failover. The per-series firing-since and last-notified times are persisted in `alert_notifications` (migration `0115`, forced RLS) after each firing attempt (`Engine.SetNotifyHook`), and the new leader restores them (`Engine.RestoreNotifications`). A successfully persisted "notify once" alert is not re-sent after the lease moves; an all-channel failure retains a zero last-notified time so it can retry. A `renotify_seconds` cadence resumes from the stored successful timestamp. A failed bookkeeping write is logged and may lead to a duplicate send after failover.
- **Planned maintenance** is stored in `alert_maintenance_windows` (migration `0058`, forced RLS) and loaded into each tenant's evaluator.

### Explainable grouping and reversible false-positive overrides

Incident grouping is deterministic. Signals group when their time window, target and network-prefix facts match the versioned rule `time_target_prefix_v1`, or when one cause explains them, by the rule `common_cause_v1` ([how a common cause is found](incident-evidence.md#what-several-failures-have-in-common)). Each signal carries a flat explanation: grouping state, parent incident, rule, reason, window, freshness and match confidence. `match_confidence=1.00` means only that the declared rule matched exactly. It is not a claim that probectl proved the root cause ([`correlator.go`](../internal/incident/correlator.go)).

An in-tenant principal with `incident.write` can mark a signal as a false grouping from the incident room. The reason is required, 1 to 500 bytes. The control plane keeps the original signal, creates a new incident for the detached signal, and writes a correlation override (table with forced RLS, migration `0091`) plus an audit event. The override survives a restart because Postgres holds it. Reversal also needs a reason, deactivates the rule and records who reversed it, and keeps the override history. It affects future correlation only.

| Route | Permission | Meaning |
| --- | --- | --- |
| `POST /v1/incidents/{id}/correlation-overrides` | `incident.write` | Detach one signal with `{signal_id, reason}`. Returns the override and the new incident ID. |
| `POST /v1/incidents/{id}/correlation-overrides/{override_id}/reverse` | `incident.write` | Deactivate an override with `{reason}`. |

Only a tenant-authorized `incident.write` caller can create or reverse an override. The [provider plane](glossary.md#provider-plane) has no mutation path for these decisions. An active maintenance window stops a matching alert before it reaches the incident sink, so an override cannot revive a signal that maintenance suppressed.

## The web surface

`/alerts` shows the active-alert table (state and severity filters) over the durable rules and maintenance windows. **Details** on an alert starts with what happened, for how long and who measured it, and leads on: **Open the incident**, **Ask why** (the assistant answers at once), **Acknowledge** and **Mute**. Below come every change of state with its reason, what people and connected ticketing tools did about it, and the technical details: the metric, its labels, the value and the evaluation reference ([`AlertDetail.tsx`](../web/src/routes/AlertDetail.tsx)). *Mute* is the console's word for a silence. The open detail is keyed in the page URL and looked up in the unfiltered active list, so it stays open when a filter would hide the row ([`AlertsPage.tsx`](../web/src/routes/AlertsPage.tsx)). The active list polls every 15 seconds ([`alerts.ts`](../web/src/api/alerts.ts)).

**What** says in a sentence what was measured on which test, agent, device or interface, and the menu of a row mutes the alert for an hour or a day. The rules table says in words when each rule fires and which channels it tells. A maintenance window picks its rules by name; label filters sit under **Only for some targets**.

Without `alert.write` the console disables rule, channel and maintenance controls and says so, and silence and acknowledge need the same permission ([`AlertsPage.tsx`](../web/src/routes/AlertsPage.tsx)). Connector tests need `incident.write`. The rule form has no label-match field: it shows label matchers that came through the API or CLI, and keeps them when it saves.

## Owned interface path-health alerts

A path-health rule watches an interface counter on a device that sits on one of your tests' paths, for example input errors climbing. Create it with `POST /v1/alerts` and a `path_health_source` object, then inspect or rebind it with `GET`, `PUT` and `DELETE /v1/alerts/rules/{id}/path-health-source` ([`v1.go`](../internal/control/v1.go) lines 378-380; [`alerts.go`](../internal/control/alerts.go) line 237). The source holds a `test_id`, an `interface_id`, a `metric`, a `lookback_seconds` (default 86400) and a `poll_gap_seconds` (default 300). The metric must be one of `probectl.device.if.in.errors`, `probectl.device.if.out.errors`, `probectl.device.if.in.discards`, `probectl.device.if.out.discards`, `probectl.device.if.in.fcs.errors` or `probectl.device.if.in.alignment.errors`, and it defaults to `probectl.device.if.in.errors` ([`path_health_source.go`](../internal/alert/path_health_source.go) lines 46-84).

Clearing the source with `DELETE /v1/alerts/rules/{id}/path-health-source` also disables the rule: the store sets `enabled` to false when the new source is null ([`alert_path_health_source.go`](../internal/store/alert_path_health_source.go) line 99, [`alert_path_health_configuration.go`](../internal/control/alert_path_health_configuration.go) lines 367-395).

The rule's own condition is fixed: metric `probectl_device_path_error_climb`, threshold type, `gte 1`, with no match labels, window or tag filter ([`rule.go`](../internal/alert/rule.go) line 204). It uses the normal debounce, severity and channels, and a firing alert enters the incident correlator on the `device` plane ([`incidents.go`](../internal/control/incidents.go) lines 423-425). CLI: `probectl alert path-health-source`, `path-health-source-set` and `path-health-source-clear`. [MCP](glossary.md#mcp): `alert_path_health_create`, `alert_path_health_get`, `alert_path_health_set` and `alert_path_health_clear`. The source keeps a read-only credential ceiling and no bearer token ([`path_health_source.go`](../internal/alert/path_health_source.go) lines 87-93).

## Seasonal baselines (preview)

A seasonal baseline compares a value with the same local hour (or minute) on earlier days, so a Monday-morning peak is not an anomaly. Open **Seasonal baseline** on a metric baseline rule to set an IANA time zone, an absolute minimum change in the metric's unit and optional local holiday dates. A direction field picks `above`, `below` or `both`. To follow one test's results, enter an owned test ID; the selection is pinned to that test's current revision.

The cadence decides which original observations can train the band ([`civil_seasonal_calendar.go`](../internal/anomaly/civil_seasonal_calendar.go)).

| Cadence | Training samples |
| --- | --- |
| `weekly` (default) | Same local weekday and hour. At least three original dates, looking back up to six weeks. |
| `weekly_early` | Same local hour among recent workdays or weekend days within 15 days, with at least one actual same-weekday date and two dates in total. It switches to weekly training once three matching weekdays have data. |
| `daily` | Same local hour across dates over the retained six weeks. Two dates can form a provisional band. |
| `hourly` | Same local minute across at least three retained hours. |

One median stands for each calendar period. The band uses the larger of the configured minimum change or the rule's sensitivity times the robust spread. Holiday dates are excluded. A holiday or an unavailable observation leaves a firing episode in place until a comparable reading arrives. The evaluation receipt records the trained periods and marks provisional bands.

Use `GET`, `PUT` and `DELETE /v1/alerts/rules/{id}/seasonal-source`. Clearing an active source disables the rule.

```sh
probectl alert seasonal-source-set "$RULE_ID" --body '{"timezone":"America/New_York","minimum_change":5,"holidays":["2026-12-25"]}'
probectl alert seasonal-source "$RULE_ID"
probectl alert seasonal-source-clear "$RULE_ID"
```

For a saved flow measure, choose **Create seasonal flow alert**, or create the rule atomically with `POST /v1/alerts` and `seasonal_source.flow` holding `view_id`, `view_version` and `measure` (for example `bytes:total`). The rule pins the saved view's revision, and a changed view needs an explicit rebind before the rule resumes. Flow bands keep original decimal precision. Viewing exact values needs current access to the same saved view. See [Explorer](explorer.md).

Native [MCP](glossary.md#mcp) tools: `alert_seasonal_source_get`, `alert_seasonal_source_set`, `alert_seasonal_source_clear` and `alert_seasonal_flow_create` ([MCP](mcp.md) lists them).

## Test tag filters

A threshold or baseline rule can select its tests by current tenant tag criteria. The read uses current annotations over retained series: changing a tag changes the next selection without relabeling the original metrics. Use `GET`, `PUT` or `DELETE /v1/alerts/rules/{id}/tag-filter`, or `probectl --json alert tag-filter RULE_ID`, `alert tag-filter-set RULE_ID --body-file criteria.json` and `alert tag-filter-clear RULE_ID`. A body is:

```json
{"target_kind":"test","filter":{"match":"all","conditions":[{"field":"tag.customer","op":"eq","values":["Acme"]}]}}
```

Ordinary rule reads expose `has_tag_filter` only. Full criteria are read separately. Setting a filter needs `alert.write` plus the tag, test and metric read grants ([`alert_tag_filter.go`](../internal/control/alert_tag_filter.go)). A missing or invalid source never becomes an unfiltered or healthy result; an authorized empty selection is `no_data`. Criteria are part of subject export and verified erasure. Trap rules have no tag filter. MCP tools: `alert_tag_filter_get`, `alert_tag_filter_set` and `alert_tag_filter_clear` (the clear takes `confirmed: true`). Tags are described in [Tenant tags](tenant-tags.md).

## Traffic over a rate

"Tell me when a site carries more than 500 Mbps." Choose **Create rule → Traffic goes over a rate** and say what to add up, how much is too much, and whether to average over one or five minutes:

| Traffic of | What is added up |
| --- | --- |
| a network or address | everything to it, from it, or both ways |
| a router | what that router reports |
| a site | what every router of the site reports |
| a service | both ways on one port |

The rule sums bytes over whole minutes, checks once a minute, and compares with your rate in megabits a second. Behind it are an ordinary saved Explorer view and a [saved-query rule](#saved-explorer-query-alerts-preview); the console makes both together, and takes the view back when the rule is refused ([`trafficRules.ts`](../web/src/api/trafficRules.ts)). It needs `alert.write`, `flow.read` and `ai.query`. A site or a router is counted by the routers' addresses at the time you save, so save the rule again after you add a router to the site. Two routers that report the same flow count it twice, as on every flow page: for traffic between sites, name one router.

When it fires, the alert says how much the traffic is now and how much the rule allows, to people who may read flows; to everybody else it says only that the limit is passed. **See the traffic**, on the alert and on its incident, opens the traffic page on exactly what the rule adds up: one line for all of it, a flat line for the limit, and below them who makes it ([`FlowTraffic.tsx`](../web/src/routes/FlowTraffic.tsx)). Over the last hour the line has a point for every minute, so a short peak stays a peak.

To hear about an attack instead of a busy link, use **Security → Attack detection**, see [Scheduled DDoS pressure](#scheduled-ddos-pressure).

## Saved Explorer query alerts (preview)

Choose **Create query alert** in Alerts, select a saved Explorer query and its exact revision, then choose a per-group threshold or a **new group** condition. The threshold is an exact decimal string, so wide counters never round through a floating-point value. In the API and CLI the metric key must exist in the saved plan, for example `bytes:total`. New-group mode warms on the first complete selected top set without firing, and a newly selected group stays breaching while it remains in that set.

The rule uses the normal debounce, severity, delivery, acknowledgement and incident path. `every_seconds` is a minimum separation in seconds. Its default is 86400 for a `complete_week` field comparison, the comparison's `period_seconds` for other field comparisons, the `ddos` `period_seconds` for a DDoS rule, and 60 otherwise ([`query_source.go`](../internal/alert/query_source.go) lines 63-75, 101-107). For ordinary rules the evaluator's tick (`PROBECTL_ALERT_EVAL_INTERVAL`) sets the actual read opportunities. Fast DDoS rules run on their own lane, see [The evaluation loop](#evaluation-loop). The whole plan must pass Explorer cost admission before the rule is saved, and every scheduled read repeats admission and checks the configuring user's current grants. No bearer token, session, attribute grant or [MFA](glossary.md#mfa) assertion is stored ([`query_source.go`](../internal/alert/query_source.go) lines 114-116).

A revised, deleted or private source, a revoked owner, incomplete coverage, a timeout or a cost refusal withholds evaluation, and none of them resolves a firing group. Use **Bind current revision** and save to resume. A changed view, condition, owner or credential ceiling starts a new baseline.

Create with `POST /v1/alerts` using `name` and `query_source`. Inspect or rebind with `GET`, `PUT` and `DELETE /v1/alerts/rules/{id}/query-source`. CLI: `probectl alert query-source`, `query-source-set` and `query-source-clear`. MCP: `alert_query_create`, `alert_query_source_get`, `alert_query_source_set` and `alert_query_source_clear`. **Ask now** in alert details runs a fresh query for the opaque group handle with `GET /v1/alerts/rules/{id}/query-group?group=HANDLE`, `probectl alert query-group ID --query group=HANDLE` or `alert_query_group_get`. It is labelled a fresh query, never a historical firing receipt.

This extension is labelled preview in the Alerts page and in the product contract.

### Scheduled field comparisons

Choose **Change across completed flow windows** in the query-alert editor. Pick a grouped table with a 60, 120 or 300 second lookback, a one-hour lookback or a seven-day lookback. The read interval must be a whole multiple of the comparison window ([`query_source.go`](../internal/alert/query_source.go)). The condition uses `mode: "field_change"` and a `field` settings object whose `version` equals the enclosing `view_version`. A qualifying episode creates an incident signal and commits its source receipt in the same transaction as the rule's next evaluation time. Consecutive qualifying windows keep one episode, a complete normal window ends it, and an unavailable source leaves the episode state alone.

Read a cited receipt with `GET /v1/alerts/rules/{id}/field-receipt`, `probectl alert field-receipt ID --query fingerprint=HANDLE` or `alert_field_receipt_get`. The reader needs `alert.read`, the saved view and its current source grants. The comparison settings are the ones of **Compare fields** in [Explorer](explorer.md).

### Scheduled DDoS pressure

DDoS means distributed denial of service: traffic from many sources that overwhelms a target.

**The short way.** Open **Security → Attack detection → Protect a network**, name one of your networks and the rate that is too much for it, and choose who is told. The form shows the network's busiest five minutes of the last day to choose by. The card then shows each protected network with the traffic that comes in now and whether it is normal, above the limit or under attack. Two full minutes above the limit are an attack, so you hear after two to three minutes, and one minute below ends it. **Block it on your router** gives you the lines to run yourself, see [DDoS response runbook](ddos-response-runbook.md#stop-it-on-your-own-router). Behind the card is the rule that the rest of this section describes, with `reference_mode` `fixed_limit` and a 60-second window ([`AttackDetection.tsx`](../web/src/routes/AttackDetection.tsx)).

**Every setting.** In the query-alert editor, pick a flow view with a moving lookback of at least 60 seconds and choose **Sustained DDoS pressure**. **Observation window** can be 5 or 10 seconds for fast evaluation, and views with 60, 120 or 300 second lookbacks also offer their full window ([`ddos.go`](../internal/anomaly/ddos.go)). The saved filters and the protected prefix define the traffic. Enter byte and packet floors for one window, and set the minimum seconds between reads to the window width, or a whole multiple.

The evaluator reads two adjacent completed windows and the same two UTC windows of the reference week, so a rule needs that week of flow. **Traffic reference: none** (`reference_mode` `fixed_limit`) needs none: two adjacent windows above a minimum are an attack, whatever kind of traffic each held, and a window without a flow of the protected prefix is quiet. A persistent qualifying vector opens one incident and writes its measurements and next clock in one tenant transaction. A single qualifying window opens nothing, and a complete normal read ends a sustained episode. Unavailable source coverage keeps the episode. The incident's DDoS report ranks up to 20 observed source addresses by bytes ([`incident_ddos_report.go`](../internal/control/incident_ddos_report.go) line 167). Detection here is a signal: probectl does not block traffic. The method and timing are in [DDoS detection benchmark](ddos-detection-benchmark.md), and the response steps are in [DDoS response runbook](ddos-response-runbook.md).

Set `query_source.condition.mode` to `ddos_assessment` and include the `ddos` settings object from the [Explorer assessment](explorer.md). Read the evidence with `GET /v1/alerts/rules/{id}/ddos-receipt`, `probectl alert ddos-receipt ID --query fingerprint=HANDLE` or `alert_ddos_receipt_get`. The incident's **DDoS incident report** is `probectl incident ddos-report ID --query rule_id=RULE --query fingerprint=HANDLE`.

## Notification dependency configuration (preview)

A rule can name the upstream device that must be reachable before its downstream alerts should page. `GET`, `PUT` and `DELETE /v1/alerts/rules/{id}/dependency-policy` manages a rule's operator-owned `context_id` and `freshness_seconds` (default 300). An optional `graph.nodes` array names, for each node, a canonical device `entity_id`, an assigned `agent_id`, a current [ICMP](glossary.md#icmp) (Internet Control Message Protocol) `test_id` and an explicit `parents` array. An empty array marks a root. Every parent must be present, and cycles, duplicate entities and probes from different agent vantages are refused ([`dependency_policy.go`](../internal/alert/dependency_policy.go)).

When a complete current graph and sender-bound ICMP echo loss prove that failed upstream elements cover every dependency path, the engine holds the downstream notifications and keeps the signals attached to the upstream incidents. A working alternative, an independent symptom, an unknown or stale source or unavailable authority keeps ordinary delivery. When the upstream recovers, persistent downstream firings resume delivery, and the incident timeline records the release. A context without a graph does not enable holding. Hold state survives a leader restart, and a stored marker never replaces fresh evidence or current authorization.

Setting needs `alert.write`. The publication step then checks `topology.read`, `entities.read`, `test.read` and `metrics.read` for the context, and the earlier per-node check repeats that list for every graph node only when the policy carries a graph (lines 53-76, 125-145 of [`alert_dependency_configuration.go`](../internal/control/alert_dependency_configuration.go)). Reading a context-only policy needs `alert.read`, `topology.read` and `entities.read`; reading a policy with a graph adds `test.read` and `metrics.read` (line 227). Clearing needs `alert.write`. Explicit incident ungrouping overrides win over dependency grouping.

The active alert's **Notification dependency** panel and `probectl alert workflow FINGERPRINT` read the same workflow response. `held` means the persisted hold still matches complete current evidence. `pending` is a decision awaiting publication. `recheck_required` never certifies a hold from old bookkeeping. `ordinary` means delivery is not held. `withheld` omits source identities after permission withdrawal. CLI: `probectl alert dependency-policy`, `dependency-policy-set` and `dependency-policy-clear`. MCP: `alert_dependency_get`, `alert_dependency_set`, `alert_dependency_clear` (clear takes `confirmed:true`) and `alert_dependency_workflow`. Notification dependency routing stays preview.

## Tests

| Test | What it proves |
| --- | --- |
| `TestSilenceSuppressesNotificationsNotState` | A silence holds the notifier and the sink, keeps the series firing, and resolves with a recovery notification ([`active_test.go`](../internal/alert/active_test.go)). |
| `TestTrapAlertRulesAreTenantIsolated` (`-tags isolation`, real Postgres) | A trap stored for one tenant never fires another tenant's rule. |
| `TestTrapEpisodeResolvesAfterEvaluatorDowntime` and `TestTrapAlertResolvesAfterEvaluatorDownPastTheReadWindow` | A restart resolves trap episodes, including ones past the read window. |
| `TestAlertEvaluatorDocsMatchSupervisorAndPromQuery` | This page keeps the evaluator wording the code implements ([`contract_test.go`](contract_test.go)). |

`go test ./internal/alert ./internal/control` covers the engine state machine, restart restore and cleanup, maintenance windows and the handlers. `cd web && npx vitest run` covers the Alerts page.
