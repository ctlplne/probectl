# Upgrade notes by release

> - **Kind:** Reference
> - **What it is:** The list of probectl releases that need an operator step during an upgrade, newest first, with the step, who it affects and the repository file that requires it.
> - **Why it exists:** Most releases upgrade by the rules in [Zero-downtime lifecycle](lifecycle.md) and nothing else. A few add a startup check that refuses to start without a new credential or setting. This page lists those, so you read only the releases you cross.
> - **Use it when:** You upgrade from one release to another and need to know what to prepare before the new pods start.
> - **Read before:** [Zero-downtime lifecycle](lifecycle.md), for the rolling upgrade, the migration rules and rollback, and [Backup and restore](ops/backup-restore.md), because you back up before you upgrade.
> - **Read after:** [Configuration](configuration.md), for every key named below, and [Verifying release artifacts](ops/verify-artifacts.md), for which releases exist.

## Release upgrade notes

Read every entry between the release you run and the release you install. An entry applies to you only if its **Who this affects** line does.

**What changed in a release.** The repository keeps no hand-written changelog: the commit history, written as Conventional Commits, is the record. Each release's page under [Releases](https://github.com/ctlplne/probectl/releases) lists its changes, generated from those commits when the release is tagged ([`release.yml`](../.github/workflows/release.yml)). For any two versions, `make release-notes FROM=v0.7.6 TO=v0.7.7` prints the same list grouped into features, fixes, security, tests and documentation, and `make release-notes` with no arguments shows what is on `main` since the newest tag ([`release_notes.sh`](../scripts/release_notes.sh)). This page is the short list of changes that need a step from you.

The release for each entry below comes from the git history: the tag in which the entry's code first appears. The only dates the history gives are tag dates: the commit that tag `v0.7.0` points at is dated 2026-12-02, and the one for `v0.5.0` is dated 2026-06-14.

v0.6.6 was never published ([Verifying release artifacts](ops/verify-artifacts.md#what-each-published-release-carries)). Its version bump (commit `28dd7b0`) came before some of the work below and after the rest. Every entry that mentions 0.6.6 was developed under the 0.6.6 version string and first published in v0.7.0. An install that goes from v0.6.5 to v0.7.0 meets all of them in one upgrade.

| First published in | Entry | Applies when | Required by |
| --- | --- | --- | --- |
| v0.7.16 | [The audit trail counts what a page repeats](#0716-the-audit-trail-counts-what-a-page-repeats) | You count `access.read.*` records, in probectl or in a [SIEM](glossary.md#siem) | [`audit_reads.go`](../internal/control/audit_reads.go) |
| v0.7.16 | [A token gives a channel no more than it may read](#0716-a-token-gives-a-channel-no-more-than-it-may-read) | A script saves notification channels with an [API](glossary.md#api) token that has chosen rights | [`notification_channels.go`](../internal/control/notification_channels.go) |
| v0.7.16 | [Siloed customers get the checks and links of all others](#0716-siloed-customers-get-the-checks-and-links-of-all-others) | You have siloed [tenants](glossary.md#tenant) (Enterprise or [MSP](glossary.md#msp)) | [`constraint_plan.go`](../ee/silo/constraint_plan.go) |
| v0.7.16 | [One message for one test](#0716-one-message-for-one-test) | An [alert](glossary.md#alert) rule about tests has a mail, chat or pager channel, and more than one agent runs such a test | [`places.go`](../internal/alert/places.go) |
| v0.7.16 | [Acknowledging ends the reminders](#0716-acknowledging-ends-the-reminders) | A rule of yours has `renotify_seconds`, and somebody or a script acknowledges alerts | [`engine.go`](../internal/alert/engine.go), [`0331`](../migrations/0331_incident_taken.sql) |
| v0.7.16 | [Alert rules keep a threshold with a fraction](#0716-alert-rules-keep-a-threshold-with-a-fraction) | Somebody edited an [alert](glossary.md#alert) rule since v0.7.0 whose threshold is no whole number, such as 0.05 | [`alertrules.go`](../internal/store/alertrules.go), [`0330`](../migrations/0330_lost_packets_threshold.sql) |
| v0.7.16 | [An edit of a test or a rule keeps what it leaves out](#0716-an-edit-of-a-test-or-a-rule-keeps-what-it-leaves-out) | A script of yours changes tests or alert rules through the [API](glossary.md#api) or the CLI, and relies on a missing field being reset | [`edit.go`](../internal/control/edit.go) |
| v0.7.16 | [Terraform changes and destroys what it made](#0716-terraform-changes-and-destroys-what-it-made) | You use `probectl_api_resource` of the [Terraform](glossary.md#terraform) provider, or the Go client for tests and [alert](glossary.md#alert) rules | [`provider.go`](../internal/terraformprovider/provider.go) |
| v0.7.16 | [A routing alarm says when it is over](#0716-a-routing-alarm-says-when-it-is-over) | You watch prefixes, or a script of yours reads routing signals or AS-path history | [`router_watch.go`](../internal/control/router_watch.go), [`0328`](../migrations/0328_router_routes.sql) |
| v0.7.16 | [The all-clear comes after two minutes](#0716-the-all-clear-comes-after-two-minutes) | A notification channel of yours hears about [incidents](glossary.md#incident), and a script or a pager waits for its last message | [`incident_messages.go`](../internal/store/incident_messages.go), [`0329`](../migrations/0329_incident_all_clear.sql) |
| v0.7.16 | [A test is judged by what it measures now](#0716-a-test-is-judged-by-what-it-measures-now) | A script or a release gate reads `health.state` of a test, or `GET /v1/results/latest` | [`test_health.go`](../internal/control/test_health.go), [`resultview.go`](../internal/control/resultview.go) |
| v0.7.16 | [A busy computer no longer restarts the database](#0716-a-busy-computer-no-longer-restarts-the-database) | You run probectl with Docker Compose or `server.sh`, or [Postgres](glossary.md#postgres) in a container of your own | [`probectl.yml`](../deploy/compose/probectl.yml) |
| v0.7.16 | [Only a new connection counts as a call](#0716-only-a-new-connection-counts-as-a-call) | You rely on the detection of periodic beaconing | [`ndr.go`](../internal/threat/ndr.go) |
| v0.7.15 | [An agent that has joined starts again](#0715-an-agent-that-has-joined-starts-again) | You installed agents with the console's one command, `probectl-agent join`, since v0.7.11 | [`config.go`](../internal/agent/config.go) |
| v0.7.15 | [One cause is one incident, and three more rules watch every tenant](#0715-one-cause-is-one-incident-and-three-more-rules-watch-every-tenant) | You have notification channels, tickets or scripts that follow [incidents](glossary.md#incident), or rules of your own for lost packets and slow answers | [`common_cause.go`](../internal/incident/common_cause.go), [`0325`](../migrations/0325_connection_alert_rules.sql) |
| v0.7.15 | [A channel that asks for incidents hears of all of them](#0715-a-channel-that-asks-for-incidents-hears-of-all-of-them) | A notification channel of yours hears about [incidents](glossary.md#incident) | [`incident_messages.go`](../internal/store/incident_messages.go) |
| v0.7.15 | [A rule counts measurements, not looks](#0715-a-rule-counts-measurements-not-looks) | You rely on when an [alert](glossary.md#alert) rule with `for_n` fires, also a default one | [`engine.go`](../internal/alert/engine.go) |
| v0.7.15 | [Traffic that passes several routers counts once](#0715-traffic-that-passes-several-routers-counts-once) | More than one router sends you flow records, and you have rules, budgets or reports about traffic | [`once.go`](../internal/store/flowstore/once.go) |
| v0.7.15 | [Agents stay connected when the control plane gets another certificate](#0715-agents-stay-connected-when-the-control-plane-gets-another-certificate) | Your agents joined with `--ca-pin`, or you plan to give the [control plane](glossary.md#control-plane) a certificate from another authority | [`agentdoor.go`](../internal/crypto/agentdoor.go) |
| v0.7.15 | [Your own certificate only needs the server's name](#0715-your-own-certificate-only-needs-the-servers-name) | You run the Compose stack with `PROBECTL_TLS_DIR` set, or a script of yours copies `/certs/ca.crt` out of the [control plane](glossary.md#control-plane) | [`probectl.yml`](../deploy/compose/probectl.yml) |
| v0.7.15 | [The durable Compose stack starts, and keeps its measurements in a backup](#0715-the-durable-compose-stack-starts-and-keeps-its-measurements-in-a-backup) | You run `probectl.prod.yml`, or tried to and gave up | [`probectl.prod.yml`](../deploy/compose/probectl.prod.yml) |
| v0.7.13 | [Consented TLS capture starts on nodes with several CPUs](#0713-consented-tls-capture-starts-on-nodes-with-several-cpus) | You switched consented [TLS](glossary.md#tls) capture on for the [eBPF](glossary.md#ebpf) agent, and it never started | [`uprobe_tracefs_attach_linux.go`](../internal/ebpf/uprobe_tracefs_attach_linux.go) |
| v0.7.12 | [A path change names the host it leads to](#0712-a-path-change-names-the-host-it-leads-to) | A script, a notification or a [SIEM](glossary.md#siem) rule of yours reads the target of a path-change signal or of its [incident](glossary.md#incident) | [`path_changes.go`](../internal/control/path_changes.go) |
| v0.7.11 | [Flow collectors installed by a playbook name their exporters](#0711-ansible-flow-collectors-name-their-exporters) | You install flow collectors with the `probectl_agents` [Ansible](glossary.md#ansible) role and never set its `allowed_sources` variables | [`main.yml`](../deploy/ansible/roles/probectl_agents/tasks/main.yml) |
| v0.7.11 | [A collector without a bus refuses to start](#0711-a-collector-without-a-bus-refuses-to-start) | You run a flow, device, [eBPF](glossary.md#ebpf) or endpoint collector, or the [BMP](glossary.md#bmp) listener, and never set its bus mode | [`bus.go`](../internal/bus/bus.go) |
| v0.7.11 | [A governance edit keeps what it leaves out](#0711-a-governance-edit-keeps-what-it-leaves-out) | You change the governance policy through the [API](glossary.md#api), the CLI or the provider console's API, and rely on a missing field being reset | [`edit.go`](../internal/govern/edit.go) |
| v0.7.11 | [A fairness edit keeps what it leaves out](#0711-a-fairness-edit-keeps-what-it-leaves-out) | Your scripts set per-tenant fairness bounds through the provider API and rely on a missing bound being reset | [`fairness.go`](../ee/provider/fairness.go) |
| v0.7.11 | [Viewer and Editor read the same in every tenant](#0711-viewer-and-editor-read-the-same-in-every-tenant) | You have [tenants](glossary.md#tenant) besides the default one, or people who hold the Viewer or Editor role in them | [`0300`](../migrations/0300_system_roles_match_in_every_tenant.sql) |
| v0.7.11 | [Flow tables change their engine once](#0711-flow-tables-change-their-engine-once) | You store flows in [ClickHouse](glossary.md#clickhouse) | [`first_write.go`](../internal/store/flowstore/first_write.go) |
| v0.7.11 | [The audit clean-up login needs one role](#0711-the-audit-clean-up-login-needs-one-role) | You provisioned the `probectl_audit_maintenance` database login yourself, as the [Helm](glossary.md#helm) chart asks | [`0303`](../migrations/0303_audit_maintenance_role_reach.sql) |
| v0.7.11 | [Incidents that are over close by themselves](#0711-incidents-that-are-over-close-by-themselves) | You have open [incidents](glossary.md#incident), and pages or tickets that follow them | [`incident_endings.go`](../internal/control/incident_endings.go) |
| v0.7.11 | [Alert messages are written for people](#0711-alert-messages-are-written-for-people) | A script reads the subject or the text of an [alert](glossary.md#alert) message, or a rule of yours matches `probectl_device_reachable` by `device_name` | [`words.go`](../internal/alert/words.go) |
| v0.7.11 | [A detection override keeps what it leaves out](#0711-a-detection-override-keeps-what-it-leaves-out) | You have rule files in `PROBECTL_NDR_RULES_DIR` that change a shipped rule | [`rules.go`](../internal/threat/rules.go) |
| v0.7.11 | [URLhaus is read from a mirror only](#0711-urlhaus-is-read-from-a-mirror-only) | You turned the public threat lists on, or named `urlhaus` in `PROBECTL_THREATINTEL_FEEDS` | [`feeds.go`](../internal/opendata/feeds.go) |
| v0.7.0 | [Historical audit records](#historical-audit-records-during-upgrade) | Upgrading from v0.6.5 | [`audit.go`](../internal/audit/audit.go) |
| v0.7.0 | [Per-tenant quarantine by default](#070-per-tenant-quarantine-by-default) | `siloed_isolation` license with a siloed or hybrid [tenant](glossary.md#tenant) | [`config.go`](../internal/config/config.go), [`0130_tenant_quarantine.sql`](../migrations/0130_tenant_quarantine.sql) |
| v0.7.0 | [Per-tenant ClickHouse databases](#066-first-published-in-070-per-tenant-clickhouse-databases-are-read-as-the-reader-too) | Scoping on, and a siloed or hybrid tenant | [`config.go`](../internal/config/config.go), [`siloscope.go`](../internal/store/chclient/siloscope.go) |
| v0.7.0 | [ClickHouse reader credential](#066-first-published-in-070-the-clickhouse-reader-credential) | A [ClickHouse](glossary.md#clickhouse) lane has `*_TENANT_SCOPING=true` | [`config.go`](../internal/config/config.go) |
| v0.7.0 | [Central test distribution](#central-test-distribution) | You set a test-bundle signing key | [`testsync.go`](../internal/agent/testsync.go) |
| v0.5.0 | [Path-discovery history](#path-discovery-history) | You cross the path-store v1 to v2 boundary | [`clickhouse.go`](../internal/store/pathstore/clickhouse.go) |

Four terms recur below. A **siloed** or **hybrid** tenant keeps its data in its own database rather than in the shared pooled one ([Isolation](isolation.md#how-you-choose-a-model)). A **residency plane** is a ClickHouse server that holds data in one region ([Isolation](isolation.md#residency)). The **control login** is the ClickHouse account the [control plane](glossary.md#control-plane) uses to write and to manage schema. The **reader login** is a second, SELECT-only account. A **row policy** is a ClickHouse rule that filters every query by the tenant named in the session setting, so the reader sees only that tenant's rows.

### 0.7.16: the audit trail counts what a page repeats

**Release:** v0.7.16.

**Who this affects:** You count or alert on `access.read.*` records.

**What changed:** An open page refreshes itself twice a minute, and each refresh wrote a record for every route. A board alone wrote some 20,000 a day. When the same person or token now reads the same route from the same place again within ten minutes, the read is counted, and the count is written as `reads_since_last_record` with the next record or as soon as the ten minutes are over. Changes, exports and actions are recorded every time, as before.

**After the upgrade:** Where you count records of reads, add `reads_since_last_record`. There is nothing to set.

### 0.7.16: a token gives a channel no more than it may read

**Release:** v0.7.16.

**Who this affects:** A script, or Terraform, saves notification channels with a token that has chosen rights.

**What changed:** A channel with a summary can be saved only with a token that may read all that its owner may of a summary: `incident.read`, `test.read`, `metrics.read`, `flow.read`, `agent.read` and `flow.agreements.read`. One that hears of incidents needs `incident.read`. Otherwise the answer is `403` and names what is missing.

**After the upgrade:** If such a script is refused, make a token with these rights beside `alert.read` and `alert.write`, or save these channels in the console.

### 0.7.16: siloed customers get the checks and links of all others

**Release:** v0.7.16.

**Who this affects:** You have siloed tenants, which keep their settings in a schema of their own.

**What changed:** The first start after the upgrade gives each such schema the checks that later releases changed, and the links between its tables that it never had. From then on, what belongs to a deleted incident, user or router goes with it, as it always did for other tenants.

**After the upgrade:** Nothing to do. The start takes a few seconds longer for each siloed tenant. Rows that were left behind before the upgrade stay; nothing is deleted.

### 0.7.16: one message for one test

**Release:** v0.7.16. Evidence: [`places.go`](../internal/alert/places.go) (`tellTest`).

**Who this affects:** an alert rule about tests has a mail, chat or pager channel, and more than one agent runs such a test.

**What changed:** each agent sent its own message: a website that was down gave three mails with three agents, and three more when it worked again. People and pagers now get one message for the test, with the places by name. If the test still works at some places, it comes a minute later than before, because the others may join in. The all-clear comes when the test works everywhere ([One test, several places](alerting.md#storm-avoidance)). Incidents and webhooks still hear of each agent at once.

**After the upgrade:** nothing, in most cases. A page at PagerDuty or Opsgenie that is open during the upgrade was opened for one agent and has another key, so close it by hand. A script that reads the mails finds "at 2 of 3 places" in the subject, and "Seen at" in place of "Measured by".

### 0.7.16: acknowledging ends the reminders

**Release:** v0.7.16. Evidence: [`engine.go`](../internal/alert/engine.go) (`transition`) and [`incident_taken.go`](../internal/control/incident_taken.go).

**Who this affects:** a rule of yours has `renotify_seconds`, and somebody or a script acknowledges alerts.

**What changed:** an acknowledged alert was still repeated, so whoever worked on it was reminded of it. It is not repeated any more while somebody is on it, and its end is told as always. Acknowledging an alert also takes its incident and the other alerts of that, and taking an incident acknowledges its alerts ([Who is on it](incident-evidence.md#who-is-on-it)).

**After the upgrade:** if a script acknowledges alerts only to mark them as seen, and you rely on the reminders, let it stop doing that.

### 0.7.16: alert rules keep a threshold with a fraction

**Release:** v0.7.16. Evidence: [`alertrules.go`](../internal/store/alertrules.go) (`Update`) and [`0330`](../migrations/0330_lost_packets_threshold.sql).

**Who this affects:** somebody edited an alert rule in the console, through the API or with [Terraform](glossary.md#terraform), and its threshold is no whole number.

**What changed:** each edit cut the threshold down to a whole number, without a word: 0.05 became 0, and 3.6 became 3. It did not matter what was edited. A rule that got a channel lost its fraction too. Now it stays. The upgrade gives the default rule **Packets lost** its 0.05 back where it had become 0, because nothing else makes such a rule.

**After the upgrade:** open **Alerts**, look at the thresholds of the rules that you edited, and correct those that lost a part. With Terraform, `terraform plan` shows them. The default of **Poor calls** is 3.6.

### 0.7.16: an edit of a test or a rule keeps what it leaves out

**Release:** v0.7.16. Evidence: [`edit.go`](../internal/control/edit.go) and [`test_edit_integration_test.go`](../internal/control/test_edit_integration_test.go).

**Who this affects:** a script of yours calls `PUT /v1/tests/{id}` or `PUT /v1/alerts/{id}`, or `probectl test update` and `probectl alert update`, and relies on a missing field being reset.

**What changed:** a body that named only some fields reset all others. A test lost its interval and the leave to ask addresses inside a network, one that was switched off ran again, and a rule lost its channels. Now a field that the body leaves out stays as it is. One that it names is replaced as a whole, `params`, `match` and `channels` too. `probectl test update` also takes flags, such as `--interval 30`.

**Before the upgrade:** if a script empties a field by leaving it out, let it send the field empty: `"params": {}`.

### 0.7.16: Terraform changes and destroys what it made

**Release:** v0.7.16. Evidence: [`provider.go`](../internal/terraformprovider/provider.go), [`channels.go`](../internal/terraformprovider/channels.go) and [`openapi.json`](../internal/control/openapi.json) (`TestEdit`, `AlertEdit`).

**Who this affects:** a configuration of yours has a `probectl_api_resource`, or a Go program of yours changes tests or alert rules through [`pkg/sdk`](../pkg/sdk).

**What changed:** a changed `body` was sent as a second `POST` and made a second object, and `terraform destroy` left on the server whatever had no `delete_path`, without a word. Now what a `POST` made is changed with `PUT` and destroyed with `DELETE` at its own path. Where nothing can be destroyed, a warning says so. Channels, silences and the [tags](tenant-tags.md) of a test have resources and attributes of their own. A test keeps its tags when its target changes. Tagging a test needs `test.write` and no longer `agent.write`. In the Go client, `UpdateTestRequest` takes a `TestEdit` and `UpdateAlertRequest` an `AlertEdit`, in which nothing is required.

**Before the upgrade:** if an object should outlive its resource, take the resource out of the state with `terraform state rm`, and not with destroy. Look for objects that an earlier change made twice.

### 0.7.16: a routing alarm says when it is over

**Release:** v0.7.16. Evidence: [`router_watch.go`](../internal/control/router_watch.go), [`bgp_origin_findings.go`](../internal/control/bgp_origin_findings.go) and [`0328`](../migrations/0328_router_routes.sql).

**Who this affects:** you watch prefixes, or a script of yours reads routing signals, or the history of AS paths.

**What changed:** when nobody else announces your network any more, the [incident](glossary.md#incident) says so, and it closes by itself like every other one. The signal for that has the kind `bgp.over`. `GET /v1/bgp/events` does not list it as an event of its own: each event has `lasting` and `over_at` instead. The history of AS paths leaves out a record that it cannot confirm any more, and counts it in `withheld`. It used to refuse the whole answer with 404. Your own [BGP](glossary.md#bgp) routers can now tell their routes to an agent beside them, and then you hear of a hijack within seconds: see [Your own BGP routers](bgp-own-routers.md). Changed routes of one place are one incident, "Several routes from probe-a changed", and no longer one for each destination. The export of your own [RPKI](glossary.md#rpki) validator (`PROBECTL_FLOW_ENRICH_RPKI_FILE`) is read again when it changes. Until now the server read it at its start only, and two hours later nothing was compared any more.

**Before the upgrade:** if a script counts routing signals, let it leave out `bgp.over`. If it waits for a 404 of the path history, let it read `withheld`.

**After the upgrade:** update the server before the agents. An agent with `--routes` needs a server from v0.7.16 on. If a timer of yours restarts the server so that it reads a new validator export, remove it.

### 0.7.16: the all-clear comes after two minutes

**Release:** v0.7.16. Evidence: [`incident_messages.go`](../internal/store/incident_messages.go) (`incidentClearAfter`) and [`0329`](../migrations/0329_incident_all_clear.sql).

**Who this affects:** a notification channel of yours hears about incidents, and a script or a pager waits for the message that begins with "Over:".

**What changed:** that message came when the incident was closed, which is ten minutes after the trouble ended. Now it comes when all has been well for two minutes. The incident stays open meanwhile, as before. If the trouble comes back, the channel hears "Again:", and the next "Over:" waits until the incident is closed.

**Before the upgrade:** if a script takes "Over:" for the end of the incident, let it read the `status` of the incident.

### 0.7.16: a test is judged by what it measures now

**Release:** v0.7.16. Evidence: [`resultview.go`](../internal/control/resultview.go) (`seriesOf`), [`test_health.go`](../internal/control/test_health.go) (`silentAfter`) and [`alert_describe.go`](../internal/control/alert_describe.go) (`alertSubjectGone`).

**Who this affects:** a script, a dashboard or a release gate of yours reads the `health` of a test, or `GET /v1/results/latest`.

**What changed:** the last result of an address that a test had before still counted. A test that was corrected stayed "Failing on 3 of 6" until the server restarted, and an agent that was off or removed counted for good. Now the newest result of each agent counts, for as long as three rounds of the test, and for five minutes at least. After that the state is `no_data`, the console says "No new results", and `last_run_at` says when the last one came. The newest results leave out tests that were deleted. An alert ends about a minute after its test was deleted, and late results of such a test raise none.

**Before the upgrade:** if a release gate waits for `passing`, let it treat `no_data` as unknown and not as good.

### 0.7.16: a busy computer no longer restarts the database

**Release:** v0.7.16. Evidence: [`probectl.yml`](../deploy/compose/probectl.yml) (`init: true`) and [`compose_init_test.go`](../internal/cipolicy/compose_init_test.go).

**Who this affects:** you run probectl with Docker Compose or `server.sh`, or Postgres in a container of your own.

**What changed:** on a computer without processor time to spare, Postgres restarted with all its connections, and its log said `server process (PID ...) exited with exit code 2`. Docker ends a health check that runs out of time, but what the check had started went on, as a child of process 1. That was Postgres itself, and it took the strange exit code for a crash of its own. A small init process stands before Postgres, ClickHouse and [NATS](glossary.md#nats) now.

**What to do:** nothing with `server.sh` and with the Compose files: the update brings it. If you start Postgres in a container yourself, add `--init`, or `init: true` in Compose.

### 0.7.16: only a new connection counts as a call

**Release:** v0.7.16. Evidence: [`ndr.go`](../internal/threat/ndr.go) (`goesOn`).

**Who this affects:** you rely on the detection of periodic beaconing.

**What changed:** a [TCP](glossary.md#tcp-and-udp) connection that stays open was reported as a callback, because routers tell of it once a minute. A login, a tunnel or a session between two routers looked like malware. Now only a new connection counts, unless a threat list names the destination.

**After the upgrade:** expect fewer of these signals. A callback inside one long connection is not seen ([NDR-lite](ndr.md)).

### 0.7.15: an agent that has joined starts again

**Release:** v0.7.15. Evidence: [`config.go`](../internal/agent/config.go) (`JoinToken`) and [`join_test.go`](../cmd/probectl-agent/join_test.go).

**Who this affects:** you installed agents with the console's one command, `probectl-agent join`, with v0.7.11 to v0.7.14.

**What changed:** such an agent did not start a second time. After a restart of the computer or of the service it stopped with `read enroll.token_file: open /var/lib/probectl-agent/join-token: no such file or directory`, as it asked for the one-time token that it had used already. Now an agent that has its identity needs no token.

**What to do:** update the agents before their computers restart. An agent that is off comes back with the new package, or with this on its computer:

```sh
sudo sed -i '/token_file:/d' /etc/probectl/agent.yaml && sudo systemctl restart probectl-agent
```

### 0.7.15: one cause is one incident, and three more rules watch every tenant

**Release:** v0.7.15. Evidence: [`common_cause.go`](../internal/incident/common_cause.go), [`defaults.go`](../internal/alert/defaults.go), [`0324`](../migrations/0324_incident_cause.sql) and [`0325`](../migrations/0325_connection_alert_rules.sql).

**Who this affects:** channels, tickets or scripts of yours follow incidents, or you have rules of your own that watch lost packets, calls or slow answers.

**What changed:** failures that have one cause are one incident now, with a title such as "Connection trouble at probe-b", and the [API](glossary.md#api) returns the reason as `cause`. They used to be one incident for each target. Every tenant also gets three more default rules: **Packets lost**, **Poor calls** and **Slower than usual**. They have no channel, so they show in the console and open incidents. A test that answers badly has the state `degraded` instead of `passing`.

**Before the upgrade:** if a script matches the title or the target of an incident, let it read `cause` too. If you do not want the new rules, switch them off after the upgrade. A rule of yours with one of these names is left as it is.

**After the upgrade:** incidents that are open keep the title and target they have.

### 0.7.15: a channel that asks for incidents hears of all of them

**Release:** v0.7.15. Evidence: [`incident_messages.go`](../internal/store/incident_messages.go), [`incident_endings.go`](../internal/store/incident_endings.go).

**Who this affects:** you have a notification channel that asks for incidents, or a script that reads incidents.

**What changed:** such a channel stayed silent about an incident that only alert rules had raised, although the default rules have no channel of their own. Now it hears of each one, unless a rule already told this same channel, and it gets the cause in words. It hears again when an incident gets worse, such as a slow page that begins to fail, and a message that did not arrive is tried for about a day instead of a quarter of an hour. The last message begins with "Over:" and says since when. An incident waits ten minutes whether its trouble comes back before it ends. During that time the API returns `recovered_at`, the time since when everything in it is well. `probectl ai ask "a question"` now also takes a question in plain words and prints the answer as text.

**Before the upgrade:** expect more messages. If a channel should hear of rules only, set its incidents to **none** ([Channels](alerting.md#channels)).

### 0.7.15: a rule counts measurements, not looks

**Release:** v0.7.15. Evidence: [`engine.go`](../internal/alert/engine.go), [`host.go`](../internal/agent/host.go).

**Who this affects:** you have [alert](glossary.md#alert) rules with a debounce (`for_n`), or you use the default rules.

**What changed:** the control plane looks at every rule twice a minute, and `for_n` counted those looks. One slow answer of a test that runs once a minute was seen twice, and raised a critical incident. Now one measurement counts once, however often it is read. So that a real fault is still reported within a minute, an agent measures a test that begins to fail once more after ten seconds.

**Before the upgrade:** a rule of yours on a metric that is written less often than twice a minute now waits for `for_n` new values. If it should fire at the first bad one, set `for_n` to 1.

**After the upgrade:** update the agents too. An older agent does not repeat a failed test, so with a long interval the alert comes one interval later. A new web test now waits 10 seconds for its page, and a new browser test 60, unless you say otherwise. Tests that you have keep their timeout: raise it if a web test of yours waits 3 seconds and fails now and then.

### 0.7.15: traffic that passes several routers counts once

**Release:** v0.7.15. Evidence: [`once.go`](../internal/store/flowstore/once.go), [`line_speeds.go`](../internal/control/line_speeds.go).

**Who this affects:** more than one router sends you flow records, and the same traffic passes several of them on its way.

**What changed:** every total added up the reports of all routers, so a copy between two offices counted once for each router on the way. Now it counts once ([Traffic that passes several routers](flow.md#traffic-that-passes-several-routers)). Your traffic, its costs and its emissions can therefore be lower than before, without any change in the network. A line can also have its real speed now, for a provider that hands over 20 Mbps on a port of 10 Gbps ([Cost](finops.md)).

**Before the upgrade:** write down the totals that you compare from month to month.

**After the upgrade:** look at your own rules about traffic and at your monthly budgets. One that was set by the old totals may be too high now, so that it never tells you anything. To see what a single router reported, choose that router, or rank by router. Rankings and charts read older records by the new rule, too, so they show no step at the day of the upgrade. Costs and emissions are added up as traffic arrives, so they are lower from that day on.

### 0.7.15: agents stay connected when the control plane gets another certificate

**Release:** v0.7.15. Evidence: [`agentdoor.go`](../internal/crypto/agentdoor.go), [`door.go`](../internal/agent/door.go), [`anchor.go`](../internal/crypto/anchor.go).

**Who this affects:** your agents joined with `--ca-pin`, or you plan to move the control plane to a certificate from another authority.

**What changed:** a pinned agent could save the certificate of the server alone, and lost the server when that one was renewed. Now it saves the authority behind it, and an agent that has only the certificate gets the authority at its next daily rotation. The control plane also holds a second certificate, issued by the authority of the agents themselves, and an agent that does not trust the first one asks for that ([Trust in the server](agent/enrollment.md)).

**Before the upgrade:** change nothing about the certificate yet.

**After the upgrade:** update the agents too, and let one day pass before you change the authority of the certificate. An agent from before v0.7.15 knows only what it saved: it needs the new authority in its `ca_file`, as before.

### 0.7.15: your own certificate only needs the server's name

**Release:** v0.7.15. Evidence: [`probectl.yml`](../deploy/compose/probectl.yml) (the volume `/front` of `control`).

**Who this affects:** you run the Compose stack and set `PROBECTL_TLS_DIR` to a folder with your company's certificate, or a script of yours copies `/certs/ca.crt` out of the control plane to trust the console.

**What changed:** the folder used to serve every part of the stack, so your certificate also had to name `postgres`, `nats` and `clickhouse`. Company authorities refuse such names. Now the folder is for the console alone. The parts keep certificates of their own, made by the stack, which nobody outside sees.

**Before the upgrade:** nothing to prepare. A certificate that names the parts keeps working.

**During the upgrade:** the first start makes the inner certificates, so the database, the bus and the stores restart once with them.

**After the upgrade:** read the console's authority from `/front/ca.crt`, for example `docker compose -f deploy/compose/probectl.yml cp control:/front/ca.crt ./ca.crt`. A certificate that you renew in the folder is served within a minute, without a restart.

### 0.7.15: the durable Compose stack starts, and keeps its measurements in a backup

**Release:** v0.7.15. Evidence: [`probectl.prod.yml`](../deploy/compose/probectl.prod.yml) (`audit-key-init`, `prometheus`).

**Who this affects:** you run the stack with `probectl.prod.yml`, or tried to and it did not come up.

**What changed:** two faults kept a new installation from starting: Docker refused the temporary folders of some parts, and the worker that keeps the audit log waited for a public key that nobody had written. Both are fixed. [Prometheus](glossary.md#prometheus) now also accepts the request for a snapshot, so that a backup can hold the measurements. The same request interface can delete measurements. It stays inside the stack's network and asks for the same certificate and password as before.

**Before the upgrade:** nothing to prepare. If you want one server and no files to edit, use [the server install](server-install.md) instead: it uses the same parts.

### 0.7.13: consented TLS capture starts on nodes with several CPUs

**Release:** v0.7.13. Evidence: [`uprobe_tracefs_attach_linux.go`](../internal/ebpf/uprobe_tracefs_attach_linux.go) (`activatePerfEvents`).

**Who this affects:** you run the agent chart with `l7Capture.enabled: true`, and its nodes report the posture `attach_failed`. If you never switched capture on, nothing changes: it stays off, as it always was by default.

**What changed:** with the chart's own privileges the agent could not attach on a node with more than one CPU, so it captured nothing although consent, scope and the tenant's floor allowed it. Now it attaches.

**Before the upgrade:** decide whether you still want what you once switched on. If not, set `l7Capture.enabled: false` first. If yes, look at the scope: only the programs named there are read, in the redaction mode that the tenant's floor allows ([the guide on capture](ebpf-l7-capture.md)). On a node that is a container itself, such as `kind` or `k3d`, the scope takes `cgroup:` entries only: the agent now refuses `exe:` and `pid:` there, because they could have meant another program.

**After the upgrade:** **Admin → Fleet**, the agent's row for [L7](glossary.md#l4-and-l7) capture, and the metric `probectl_ebpf_l7_capture_active` say whether a node captures. The audit log has an entry for each change of that posture.

### 0.7.12: a path change names the host it leads to

**Release:** v0.7.12. Evidence: [`path_changes.go`](../internal/control/path_changes.go) (`pathChangeTarget`).

**Who this affects:** a script, a notification or a SIEM rule of yours reads the `target` of a signal of the kind `path.change`, or of the incident that it opened. It used to be `test:<test id>:<vantage>`.

**What changed:** the target is now the host that the path leads to, such as `shop.example`, as for every other signal. So a new route and the slow answers that it causes are one incident. The title says what happened, such as "The route to shop.example changed", and the summary names the place it was traced from.

**After the upgrade:** match on the host, or on the attribute `probectl.test.id`, which still names the test. Incidents from before keep the target they were opened with.

### 0.7.11: Ansible flow collectors name their exporters

**Release:** v0.7.11. Evidence: [`tasks/main.yml`](../deploy/ansible/roles/probectl_agents/tasks/main.yml) (the assertion that every flow listener names its exporters).

**Who this affects:** you install flow collectors with the `probectl_agents` Ansible role and rely on its default `allowed_sources`, which used to be every private address (`10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16`).

**What changed:** [NetFlow](glossary.md#netflow), IPFIX and sFlow have no sign-in, so the exporter list is the only thing between a listener and a stranger on the same network. The role now has no default list. A play that names no exporters stops before it changes the host, and the collector already running there keeps running with the configuration it has.

**Before the next run:** set `probectl_flow_netflow_allowed_sources`, `probectl_flow_ipfix_allowed_sources` and `probectl_flow_sflow_allowed_sources` to your routers' addresses, or set `probectl_flow_<protocol>_enabled: false` for a listener you do not use. To keep the old behaviour, set the three private ranges yourself.

**After the upgrade:** a sender you did not list shows as **Refused** under Planes > Flow and in the collector's log, with the address to add ([Flow](flow.md#failure-modes)). The packaged deb and rpm configuration files name one example address for a new install; a file you already edited is not touched.

### 0.7.11: a collector without a bus refuses to start

**Release:** v0.7.11. Evidence: [`bus.go`](../internal/bus/bus.go) (`CheckStandalone`).

**Who this affects:** a flow, device, eBPF or endpoint collector, or the BMP listener, whose configuration names no bus mode. The packages, the [Helm](glossary.md#helm) chart and the Ansible role all name one.

**What changed:** such a collector used to start on an in-process bus, report itself ready and deliver nothing. It now stops with a message that says what to set.

**Before upgrading:** set `bus.mode` to `nats` or `kafka` and list `bus.brokers`. To try a collector without sending anything, set `bus.mode: memory`.

### 0.7.11: a governance edit keeps what it leaves out

**Release:** v0.7.11. Evidence: [`edit.go`](../internal/govern/edit.go) (`PolicyEdit`).

**Who this affects:** scripts that call `PUT /v1/governance/policy`, `probectl governance set-policy` or the provider's `PUT /provider/v1/tenants/{id}/governance` with only some of the fields.

**What changed:** a missing field used to be reset, so `{"ai_remote_egress": true}` also turned export redaction off. A missing field now stays as it is, a field you send replaces that field, and an empty object clears `classifications` or `strategies`. A category probectl does not know is refused instead of stored and ignored.

**Before upgrading:** if a script withdraws AI consent by leaving `ai_remote_egress` out, send `false`. Scripts that send every field behave as before.

### 0.7.11: a fairness edit keeps what it leaves out

**Release:** v0.7.11. Evidence: [`fairness.go`](../ee/provider/fairness.go) (`handlePutFairness`).

**Who this affects:** scripts that call `PUT /provider/v1/tenants/{id}/fairness` with only some of the bounds.

**What changed:** a missing bound used to go back to the deployment default. It now keeps the value it has, and `0` goes back to the default.

**Before upgrading:** if a script resets a bound by leaving it out, send `0`.

### 0.7.11: Viewer and Editor read the same in every tenant

**Release:** v0.7.11. Evidence: [`0300_system_roles_match_in_every_tenant.sql`](../migrations/0300_system_roles_match_in_every_tenant.sql).

**Who this affects:** deployments with more than the default tenant. The built-in roles had drifted: outside the default tenant, a Viewer or an Editor could not use the assistant or the traffic explorer (`ai.query`), an Editor could not change metric settings (`metrics.write`), and an administrator could not change the governance policy (`governance.write`).

**What changed:** the upgrade gives each built-in role the same permissions in every tenant. It takes nothing away and does not touch roles you made yourself. [Admin](admin.md) lists what each role holds.

**Before upgrading:** if someone in another tenant must not use the assistant or the explorer, give them a role of your own instead of Viewer or Editor. Sending data to a remote AI model still needs that tenant's own consent ([AI egress](ai-egress.md)).

### 0.7.11: flow tables change their engine once

**Release:** v0.7.11. Evidence: [`first_write.go`](../internal/store/flowstore/first_write.go) (`keepFirstWrites`).

**Who this affects:** every install that stores flows in ClickHouse.

**What changed:** a flow that is delivered a second time used to replace the stored copy, and could lose the service label the first copy had. The first copy now wins. ClickHouse cannot change a table's engine in place, so the first start of v0.7.11 creates the raw and the hourly table anew and moves each day of each tenant into them. A move copies no data and needs no extra disk.

**What you see:** the first start takes longer, by a few seconds for a small install and up to minutes with thousands of tenant-days. Until the moves are done, flow views show only what arrived since. A start that is interrupted is finished by the next one, and no flow is lost or counted twice.

**Before upgrading:** let one control-plane replica start first, as a rolling upgrade does.

### 0.7.11: the audit clean-up login needs one role

**Release:** v0.7.11. Evidence: [`0303_audit_maintenance_role_reach.sql`](../migrations/0303_audit_maintenance_role_reach.sql).

**Who this affects:** installs that provisioned the `probectl_audit_maintenance` database login by hand. The production Compose file updates its own login on the next `up`.

**What changed:** the clean-up worker now does everything as `probectl_audit_pruner`, which reaches audit records and nothing else. Its login no longer needs `probectl_app` or `probectl_provider`. The worker also prunes siloed tenants, whose records are in their own schema and were never pruned before.

**After the upgrade**, once every worker runs v0.7.11, take the two extra roles away. Until then the worker runs and logs a warning:

```sql
REVOKE probectl_app, probectl_provider FROM probectl_audit_maintenance;
```

### 0.7.11: incidents that are over close by themselves

**Release:** v0.7.11. Evidence: [`incident_endings.go`](../internal/control/incident_endings.go), `PROBECTL_INCIDENT_QUIET_AFTER` in [Configuration](configuration.md).

**Who this affects:** every install with open incidents, most of all one that mirrors them to PagerDuty, Opsgenie or a ticket tool.

**What changed:** only a person or a ticket could close an incident, so after some weeks the list held everything that had ever happened. An incident now ends when every [alert](glossary.md#alert) in it has recovered, or after 24 hours without anything new when it holds something whose end nobody reports, such as a detection or a route change.

**After the upgrade:** the old incidents that are over close within the first minutes, up to 500 a minute for each [tenant](glossary.md#tenant), and the pages and tickets that follow them close too. The timeline of each incident stays.

**To keep the old behavior,** set `PROBECTL_INCIDENT_QUIET_AFTER=0` before you upgrade.

### 0.7.11: alert messages are written for people

**Release:** v0.7.11. Evidence: [`words.go`](../internal/alert/words.go), [`device.go`](../internal/pipeline/device.go).

**Who this affects:** everyone who is told of alerts, and most of all a script that reads the messages.

**What changed:** a message used to be the rule's name and a line such as `probectl_result_rtt_ms = 3010 gt 2000`. It now says what happened to what, as in "checkout took 3.01 s, more than 2 s", with the address, the agent that measured it, the severity and a link to the console. The `reason` of the webhook and of `/v1/alerts/active` is that sentence too. The other fields of the webhook keep their names and values, and so does its signature.

An alert also ends when its test is deleted or switched off, when its agent is removed, and when nothing was measured for 24 hours. The message about it says so.

**Before upgrading:** let a script read `rule`, `state`, `metric`, `value` and `threshold` of the webhook instead of the text of `reason`. The metric `probectl_device_reachable` no longer carries the label `device_name`, because a device that does not answer cannot say its name: a rule that matches on it must match on `device`, the address.

### 0.7.11: a detection override keeps what it leaves out

**Release:** v0.7.11. Evidence: [`rules.go`](../internal/threat/rules.go) (`overlayRule`).

**Who this affects:** installs with rule files in `PROBECTL_NDR_RULES_DIR` that reuse the `id` of a shipped rule and leave some keys out.

**What changed:** a key you left out used to be reset. A missing `suppress` became zero, so the rule raised a signal for every observation, and a missing `ports` list made `ndr-lateral-default` watch every port. A key you leave out now keeps the shipped value. Two rules of one kind also keep separate histories; they used to count each observation twice.

**Before upgrading:** if you left `ports` out so that every port is watched, write `ports: []`. If you left `suppress` out on purpose, write `suppress: 0s`. `GET /v1/threat/rules` shows the values in force.

### 0.7.11: URLhaus is read from a mirror only

**Release:** v0.7.11. Evidence: [`feeds.go`](../internal/opendata/feeds.go) (`OnlyFromMirror`).

**Who this affects:** installs with the public threat lists on.

**What changed:** since 21 October 2026, abuse.ch gives the URLhaus files only to holders of a personal key, which is a part of the address. The list has failed since then for every install. probectl no longer asks for it, and the other six lists load as before.

**If you want the list:** download it with your own key and serve it from your mirror ([Threat intelligence](threat-intel.md#urlhaus-needs-a-mirror)).

### Historical audit records during upgrade

**Release:** commit `c9caaa1` (2026-10-26) landed after the 0.6.6 version bump and is first in tag v0.7.0. It concerns records written by v0.6.5. Evidence: [`audit.go`](../internal/audit/audit.go) (the comment on historical hashing) and `TestV065ProviderEventSurvivesUpgrade` in [`audit_upgrade_v065_test.go`](../internal/audit/audit_upgrade_v065_test.go).

The verifier preserves hashes written by v0.6.5 rather than rewriting audit history. Records without durable canonical bytes can verify using the exact historical format, provided their headers contain neither newlines nor backslashes. Ambiguous historical headers fail closed and require operator investigation; the upgrade does not silently reinterpret them. Current records always use the timestamp-bound, escaped-header format, including in mixed old/new chains. Removing a current record's canonical-data marker does not make a changed timestamp valid.

Historical timestamps were **not hash-bound** by v0.6.5. Compatibility does not retroactively attest them. Payload, stream identity, sequence and chain links still verify against the original hashes, with the existing signed head and [WORM](glossary.md#worm) (write-once-read-many storage) anchors checked independently. Preserve the original database and signed artifacts when rehearsing an upgrade.

### 0.7.0: per-tenant quarantine by default

**Release:** v0.7.0. The quarantine commit (`defa843`) is first in tag v0.7.0. Evidence: [`config.go`](../internal/config/config.go) (`DefaultSiloFailureMode`), [`0130_tenant_quarantine.sql`](../migrations/0130_tenant_quarantine.sql).

**Who this affects:** an install with the `siloed_isolation` license and at least one siloed or hybrid [tenant](glossary.md#tenant). After the upgrade an unprovable tenant is quarantined by default.

**What changed:** the startup checks in the two entries below (residency plane configured, reader credential, reader-scope proof, [Postgres](glossary.md#postgres) silo catch-up) used to refuse startup for every tenant when one tenant failed them. The default `PROBECTL_SILO_FAILURE_MODE=quarantine` quarantines only the affected tenant instead. Its reads and writes are refused with [HTTP](glossary.md#http) 503 `tenant_quarantined`, and every other tenant starts. Set `PROBECTL_SILO_FAILURE_MODE=stop` to keep the earlier all-tenant refusal. [Isolation](isolation.md#quarantine-one-tenant-fails-the-rest-run) owns how quarantine works, and [Configuration](configuration.md) owns the keys.

Migration `0130_tenant_quarantine` adds the provider-domain table behind the provider console's quarantine list. It only adds a table, so release N−1 never reads it and the rolling upgrade rules hold.

**Before upgrading:**

1. Turn on the [alert](glossary.md#alert) rule. Set `metrics.prometheusRule.enabled` in the [Helm](glossary.md#helm) chart (off by default), or add the `ProbectlTenantQuarantined` rule to your own [Prometheus](glossary.md#prometheus). In quarantine mode a broken plane no longer stops the rollout, so the alert is how you learn of it ([`values.yaml`](../deploy/helm/probectl/values.yaml), [`prometheusrule.yaml`](../deploy/helm/probectl/templates/prometheusrule.yaml)).
2. Keep the [Kafka](glossary.md#kafka) broker's `offsets.retention.minutes` well above how long a quarantine may last. A quarantined tenant's lanes wait unconsumed, and their committed offsets expire after that window. The runbook gives the broker default as 7 days ([`probectl-self-alerts.md`](runbooks/probectl-self-alerts.md#probectltenantquarantined)).
3. Know how each cause clears. A configuration cause (a plane removed from `PROBECTL_DATAPLANES`, a missing `PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES` entry) clears when you roll out the fixed configuration. A runtime cause (an unreachable plane, a missing `GRANT`, a schema catch-up precondition) clears without a restart after the recheck interval ([`PROBECTL_SILO_FAILURE_MODE`](configuration.md#clickhouse-credentials-and-silo-failure-handling) and `PROBECTL_SILO_QUARANTINE_RECHECK_INTERVAL` hold the interval).

### 0.6.6 (first published in 0.7.0): per-tenant ClickHouse databases are read as the reader too

**Release:** commit `ed7f2b3` landed after the 0.6.6 version bump and is first in tag v0.7.0. Evidence: [`config.go`](../internal/config/config.go), [`siloscope.go`](../internal/store/chclient/siloscope.go).

**Who this affects:** an install with the `siloed_isolation` license, tenant scoping on (see the next entry) and at least one siloed or hybrid tenant, or that will provision one. A pooled-only install is unaffected.

**What changed:** a siloed or hybrid tenant's own ClickHouse database used to be read as the control login, so the database name the router chose was the only boundary. Those reads now run as the reader login with the tenant's setting, and every per-tenant table carries the same row policy as the pooled tables. A read the router sends to the wrong tenant's database finds nothing.

**What happens if you skip it:**

- If the control login cannot grant the reader its per-tenant tables, startup refuses at the silo reader-scope catch-up and the error names `SELECT ON *.* WITH GRANT OPTION`. New siloed or hybrid provisioning is refused the same way. It never falls back to reading as the control login ([`siloscope.go`](../internal/store/chclient/siloscope.go)).
- If a siloed or hybrid tenant lives on a residency plane off the pooled ClickHouse origin and `PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES` has no entry for that plane, startup refuses at the reader-scope catch-up and names the entry. Provisioning onto that plane is refused the same way. A plane that hosts no siloed or hybrid tenant needs nothing new ([`config.go`](../internal/config/config.go)).

Since v0.7.0 the default is to quarantine the affected tenant instead of refusing startup (see the entry above).

**Before upgrading:**

1. On every ClickHouse server that hosts per-tenant databases (the default server and each residency plane), let the control login grant `SELECT`: `GRANT SELECT ON *.* TO <control login> WITH GRANT OPTION`. The durable Compose profile's `clickhouse-init` does this on the next `up` ([`clickhouse-init.sh`](../deploy/compose/prod/clickhouse-init.sh)).
2. On each residency plane, create the same reader user as on the default server: same name, with `SQL_probectl_tenant` defaulting to `''`, as in [`users.xml`](../deploy/compose/prod/clickhouse/users.xml). It needs no grant of its own, because the control plane grants it each per-tenant table. Create the reader with SQL (`CREATE USER`), not in `users.xml`. ClickHouse treats a user defined in `users.xml` as read-only to SQL such as `ALTER USER` ([`completeness-audit.yml`](../deploy/compose/completeness-audit.yml), comment on the `probectl` user; [`run_completeness_audit.sh`](../scripts/run_completeness_audit.sh)).
3. For each plane that hosts a siloed or hybrid tenant, stage that plane reader's owner-only credential file and list it in `PROBECTL_DATAPLANE_READER_BASIC_AUTH_FILES` (`eu=/etc/probectl/credentials/ch-eu-reader.json`). A plane on the pooled ClickHouse origin, or one with no such tenant, needs no entry.

At boot, before the silo router is published, the control plane installs the reader scope on every existing siloed and hybrid tenant's database and proves it per plane. A scope that fails the proof is withdrawn and startup is refused (or the tenant is quarantined; see above). [Tenant isolation](security/tenant-isolation.md) owns the checks.

### 0.6.6 (first published in 0.7.0): the ClickHouse reader credential

**Release:** commit `96aba55` (2026-10-22) landed before the 0.6.6 version bump, and v0.6.5 has no reader setting. It is first in tag v0.7.0. Evidence: [`config.go`](../internal/config/config.go).

**Who this affects:** any install where a ClickHouse lane has `PROBECTL_*STORE_TENANT_SCOPING=true`. That is the default under `PROBECTL_DEPLOYMENT_PROFILE=multi-tenant` or `regulated`, and so under the Helm `values-multitenant.yaml` and `values-strict.yaml` profiles ([`config.go`](../internal/config/config.go), `chScopeDefault`). A `single` profile install without tenant scoping is unaffected.

**What changed:** before this change every ClickHouse read authenticated as the control login, which no row policy filtered, so only the application's `WHERE tenant_id = …` kept tenants apart. Every tenant-scoped read now runs as a SELECT-only reader login that a row policy binds, so the database refuses another tenant's rows.

**What happens if you skip it:** the control plane fails configuration validation at start and never becomes ready. It does not fall back to reading as the control login. The error has this shape, where `<VARIABLE>` is one concrete name such as `PROBECTL_FLOWSTORE_TENANT_SCOPING` ([`config.go`](../internal/config/config.go)):

```text
<VARIABLE>=true requires PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE: tenant-scoped ClickHouse reads run only as the reader login the row policy binds, never as the control login (…)
```

The Helm README states that under its default rolling update the old pods keep serving until you supply the credential ([`deploy/helm/README.md`](../deploy/helm/README.md), "Upgrading a tenant-scoped install").

**Before upgrading:**

1. Create the reader in ClickHouse and grant it `SELECT` on the control login's default database only: `CREATE USER probectl_reader IDENTIFIED WITH sha256_password BY '…' SETTINGS readonly = 2`, then `GRANT SELECT ON <database>.* TO probectl_reader`.
2. Stage its owner-only (`0600`) credential file, `{"username":"probectl_reader","password":"…"}`. In Helm, add it to the `control.credentialFiles` Secret.
3. Set `PROBECTL_CLICKHOUSE_READER_BASIC_AUTH_FILE` to that file's path. Its username must equal every scoped lane's `PROBECTL_*STORE_READER_USER`.

At boot the control plane refuses to start if the reader holds more than `SELECT` on that database and on individual tables, or if it can write. The checks are in [`reader.go`](../internal/store/chclient/reader.go), and [Tenant isolation](security/tenant-isolation.md#clickhouse) owns the explanation. The Helm commands are in [`deploy/helm/README.md`](../deploy/helm/README.md). The durable Compose profile provisions the reader from `CLICKHOUSE_READER_PASSWORD` in `.env`, so a fresh Compose install needs no extra step ([`probectl.prod.yml`](../deploy/compose/probectl.prod.yml), [`clickhouse-init.sh`](../deploy/compose/prod/clickhouse-init.sh)).

### Central test distribution

**Release:** commit `1d10ebb` (2026-10-22) landed before the 0.6.6 version bump and v0.6.5 has no `testsync.go`. It is first in tag v0.7.0. The decision record is dated 2026-10-21 ([`central-test-distribution.md`](adr/central-test-distribution.md)). Evidence: [`testsync.go`](../internal/agent/testsync.go), [`config.go`](../internal/agent/config.go) and [`identity.go`](../internal/agent/identity.go).

**Who this affects:** an install that sets `PROBECTL_TESTSYNC_SIGNING_KEY_FILE` or `PROBECTL_TESTSYNC_SIGNING_KEY`. Central test distribution needs agents of v0.7.0 or later. An older agent never calls `FetchTestBundle`, keeps running its local tests, and the fleet view shows its tests as `none applied` ([`output.go`](../internal/cli/output.go)).

**What to do:** an agent enrolled before the key existed receives the public key at its next identity rotation. The agent writes it as `testsync.pub` beside `cert.pem` ([`identity.go`](../internal/agent/identity.go)), and starts pulling on its test-sync interval. Run `probectl-agent rotate --server <control-plane URL> --dir <identity directory>` to rotate now ([`enroll.go`](../cmd/probectl-agent/enroll.go)). For an agent that never rotates, copy the output of `probectl-control testsync public-key` into its identity directory ([`testsync_cmd.go`](../cmd/probectl-control/testsync_cmd.go)). The pull interval default is in [Configuration](configuration.md#central-tests-test_sync).

### Path-discovery history

**Release:** the path-store v2 migration (`path_tables_day_partitioned`) first appears in tag v0.5.0 and not in v0.4.0. Evidence: [`clickhouse.go`](../internal/store/pathstore/clickhouse.go) and [`migrations/README.md`](../migrations/README.md) ("Upgrade note").

**Who this affects:** an install that crosses the path-store v1 to v2 boundary, which means an upgrade from before v0.5.0.

**What changes:** ClickHouse cannot change a table's partitioning in place, so v2 creates new tables and drops the v1 path tables. The code calls path snapshots a re-discoverable cache that probes rebuild, so path-discovery history is recreated as probectl re-probes. The migration is annotated `Destructive: true` with that justification, which is how the ClickHouse migration gate allows it ([lifecycle](lifecycle.md#what-the-migration-gate-rejects)). Nothing needs configuring.
