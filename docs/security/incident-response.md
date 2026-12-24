# Incident response plan

> - **Kind:** Operations
> - **What it is:** The plan for a security [incident](../glossary.md#incident) in probectl: how the maintainer rates, contains, evidences, announces and reviews a flaw in the product, and the steps an operator takes inside one deployment when a credential, an agent or an account is compromised.
> - **Why it exists:** A security incident needs decisions made before the night it happens: how bad it is, who acts, what to preserve before a fix changes it, and who must be told. The plan also lists, command by command, what probectl gives an operator to contain and prove a break-in in their own [tenant](../glossary.md#tenant) or deployment.
> - **Use it when:** You triage a vulnerability report, plan a response to a compromised agent or credential, preserve audit evidence, or prepare a tabletop (paper) drill.
> - **Read before:** [Security policy](../../SECURITY.md), for how to report a vulnerability and what is in scope, and [Threat model](threat-model.md), for the attacks the severity ratings assume.
> - **Read after:** [Audit](../audit.md), for the audit streams and their verification, and [Provider plane](../provider-plane.md), for [break-glass](../glossary.md#break-glass) access.

## Two scopes

Two kinds of incident need two kinds of response, and this page keeps them apart.

- A **product incident** is a vulnerability or compromise in probectl code, releases or build infrastructure. The maintainer leads. It affects every deployment that runs the affected version.
- A **deployment incident** is a compromise inside one operator's installation. The operator leads, under their own incident process. probectl supplies the controls and evidence in [Deployment response](#deployment-response).

A product incident is a manufacturer's recall: one defect, every car on the road. A deployment incident is a break-in at one owner's garage: their site, their locks, their report.

The severity matrix, roles, the review and release-lane steps in [Product response](#product-response), notification, disclosure timing and the drill are commitments the maintainer sets. No code enforces them, and this page is their only home. The [Deployment response](#deployment-response) section describes behaviour the code implements; the pages it links own the detail.

Reporting rules live in [SECURITY.md](../../SECURITY.md). This page does not repeat them.

## Severity matrix

Severity sets the response speed: judge the impact, then read off the clock. Cross-tenant exposure sits alone at the top because [tenant isolation](../guardrails.md#g7-1--tenant-isolation-is-the-outermost-boundary) is the product's outermost security boundary.

These are best-effort targets, not service-level agreements: probectl is free and has no support hours.

| Sev | Definition | Examples | Acknowledge | Mitigation target |
|---|---|---|---|---|
| **SEV-1** | Cross-tenant data exposure; RCE (remote code execution: an attacker running code on your machines) in an agent or the [control plane](../glossary.md#control-plane); a compromised release artifact or signing path | Tenant A reads tenant B; a malicious artifact is signed | 4h | Fix or kill-switch within 24h; advisory within 72h |
| **SEV-2** | Authentication or role bypass within a tenant; an audit-chain integrity break; secret exposure; a bypass of the AI egress gate | A consent gate is skipped; [WORM](../glossary.md#worm) verification fails | 24h | Within 7 days |
| **SEV-3** | A vulnerability with significant mitigating factors; denial of service of one plane; a dependency CVE (a publicly catalogued vulnerability) in a reachable code path | A fairness bypass; an exploitable parser crash | 72h | The next patch release |
| **SEV-4** | A hardening gap, a defence-in-depth finding, or a dependency CVE in code that no path reaches | Scanner findings | 7 days | Scheduled |

Cross-tenant anything starts at SEV-1 until proven otherwise. When in doubt, rate it higher.

## Roles

The maintainer is Incident Commander, investigator and fixer. That is a solo-founder fact, and the plan compensates in three ways:

- this written plan;
- named outside deputies: counsel for notification-duty questions, and the affected operator's security team for deployment incidents, because that team holds the infrastructure;
- an audit trail that nobody can quietly rewrite after the fact: the signed [WORM](../audit.md#the-signed-copy-of-the-provider-stream) (write once, read many) export of the provider audit stream, which [Hardening](../hardening.md#0b-audit-worm-export) explains.

The role table will be re-cut at the first security hire.

| Role | Holder today | Duties |
|---|---|---|
| Incident Commander | Maintainer | Declare the severity, run the timeline, own communication |
| Investigator and fixer | Maintainer, plus the operator's team for a deployment incident | Root cause, patch, verification |
| Counsel | External, engaged per incident | Notification duties, advisory wording |

## Product response

1. **Intake.** A report through the channels in [SECURITY.md](../../SECURITY.md) (the private advisory, or the contact that each deployment serves at `/.well-known/security.txt`, [`wellknown.go`](../../internal/control/wellknown.go) lines 19-34), a failing scheduled scan ([`security-scan.yml`](../../.github/workflows/security-scan.yml): weekly on Mondays at 05:17 UTC, failing on High or Critical findings that have a fix, because the Trivy step sets `ignore-unfixed: true`, lines 14 and 168-170), the `audit_worm` degraded check or the WORM failure counters ([below](#preserve-evidence-before-you-remediate)), or an operator report.
2. **Declare and log.** Assign a severity, open a private timeline document, and record a UTC timestamp for every action.
3. **Contain.** Pull or revoke the affected artifacts and hold the release lane. Every release image is signed with [cosign](../glossary.md#sigstore) and self-verified in the workflow ([`release.yml`](../../.github/workflows/release.yml) lines 316-326), so the signing identity proves which artifact is genuine ([Verify release artifacts](../ops/verify-artifacts.md)).
4. **Preserve evidence before the fix changes state.** Hash the artifacts in question and compare them with the signed checksum list ([Verify release artifacts](../ops/verify-artifacts.md#step-2-check-the-checksum-list)). Keep the continuous integration (CI) logs and scanner artifacts.
5. **Fix and release.** Release through the normal lane. The release workflow refuses a tag whose commit has no green CI run ([`release.yml`](../../.github/workflows/release.yml) lines 80-90). Upgrade the fleet in waves that halt on the first failure ([Fleet rollout](../ops/fleet-rollout.md#step-4-halt-on-error)). An emergency changes the wave sizes. It does not change the verification: for a target that carries the expected executable digests, a wave completes only when each agent's measured digest matches, not a version label alone ([`rollout.go`](../../internal/agent/rollout.go) lines 26-40; [Fleet rollout](../ops/fleet-rollout.md)).
6. **Notify and disclose** ([below](#customer-notification)).
7. **Review within 7 days.** Write the timeline and root cause, open a tracked follow-up for every systemic gap, and re-review the [threat model](threat-model.md) if a trust boundary was involved.

## Deployment response

This section is for the operator. A person runs every step below.

### Contain

The commands below use one example: tenant `$TENANT_ID` and agent `$AGENT_ID` (set them to your own values).

| Situation | Action | What happens inside |
|---|---|---|
| An agent or a collector is compromised | `probectl agent revoke "$AGENT_ID"` or `POST /v1/agents/$AGENT_ID/revoke` (permission `agent.write`); or `probectl-control revoke-agent -tenant "$TENANT_ID" -agent "$AGENT_ID"`, which talks to the database directly | The database marks every identity of that agent revoked (its certificate serials and its [SPIFFE](../glossary.md#spiffe) (Secure Production Identity Framework for Everyone) name) and writes `agent.revoked` to the tenant's audit stream. The [API](../glossary.md#api) (application programming interface) call updates the live deny-list on the replica that handled it ([`enrollapi.go`](../../internal/control/enrollapi.go) lines 84-86). Every other replica, and every command-line revocation, waits for the 30-second reload ([`builders.go`](../../cmd/probectl-control/builders.go) lines 1133-1134). |
| An [enrollment token](../glossary.md#enrollment-token) leaked before use | `probectl-control revoke-enroll-token -id <token-id>` | The token stops working. A redeemed token cannot be revoked, so revoke its agent instead. |
| An API or directory-sync token leaked | `DELETE /v1/api-tokens/{id}` (permission `security.keys`), `DELETE /v1/directory/scim-tokens/{id}` (permission `directory.write`) | Each revokes one token ([`v1.go`](../../internal/control/v1.go) lines 190 and 236). |
| A user lost or abused a role | `probectl directory revoke <user-id> <role>` (permission `directory.write`) | Removes the role binding. The last administrator cannot be removed ([`directoryapi.go`](../../internal/control/directoryapi.go) line 416). |
| A provider operator holds break-glass access you no longer approve | `POST /provider/v1/consent/{id}/revoke`, or the Revoke button in the tenant app ([`ConsentCard.tsx`](../../ee/web/provider/ConsentCard.tsx) lines 112-118) | The tenant ends the grant. [Provider plane](../provider-plane.md#break-glass-the-only-path-to-tenant-telemetry) owns break-glass. |
| A secret or key is exposed | Rotate it | [Secrets](../secrets.md) and [Bring your own key](../byok.md#rotation) own rotation. |

What you should see after the database command:

```text
revoked <agent> (<spiffe-id>): <n> live serial(s) denied; a running control plane refuses its handshakes within 30s; re-enrollment/rotation refused immediately
```

([`enroll.go`](../../cmd/probectl-control/enroll.go) lines 398-401.) [Revoking an agent](../agent/enrollment.md#revoking-an-agent) owns the mechanics. One limit matters during an incident: after the deny-list refresh, the agent's next handshake, `Attest`, `Heartbeat` or new results stream is refused, but a results stream that is already open is not cut. It authenticates once when it opens and then only reads ([`service.go`](../../internal/agenttransport/service.go) lines 452 and 481-482; [`peer.go`](../../internal/agenttransport/peer.go) lines 74-130). No probectl command closes it. Stop the agent process or isolate its host outside probectl. No command un-revokes an identity; the host re-enrolls with a new token and gets a new agent ID ([Revoking an agent](../agent/enrollment.md#revoking-an-agent)).

### Preserve evidence before you remediate

Do this before a fix, a restore or a restart changes state.

1. **Verify the tenant audit chain.** `probectl audit verify` calls `GET /v1/audit/verify`. You should see `{"ok":true}`; when a row was altered or deleted, `ok` is `false` and `detail` names the sequence number, for example `audit chain broken at seq N: hash mismatch (record tampered)` ([`audit.go`](../../internal/control/audit.go) lines 179-181; [Audit](../audit.md#what-verification-checks)). The request still answers [HTTP](../glossary.md#http) (Hypertext Transfer Protocol) 200. Page the stream with `probectl audit list` (permission `audit.read`). [Audit](../audit.md#read-and-verify-the-log) owns the fields and the failure messages. The signed head of a tenant chain lives in [Postgres](../glossary.md#postgres), not in the WORM volume ([Audit](../audit.md#audit-log)), so copy the rows to your own [SIEM](../glossary.md#siem) (security information and event management) system or store as you read them.
2. **Check the WORM copy of the provider stream.** `GET /v1/diagnostics` (permission `diagnostics.read`) carries an `audit_worm` check, present only when a WORM directory is set ([`diagnostics.go`](../../internal/control/diagnostics.go) line 122). It turns `degraded` when verification fails and tells the operator to preserve the volume and not restart ([`diagnostics.go`](../../internal/control/diagnostics.go) lines 123-158). The counters `probectl_audit_worm_chain_failures_total` and `probectl_audit_worm_signature_failures_total` carry the same signal to your monitoring ([`worm.go`](../../internal/audit/worm.go) lines 234-240).
3. **Take a support bundle.** `probectl diagnostics bundle` (permission `diagnostics.read`, `GET /v1/diagnostics/bundle`) returns the live bundle. `probectl-control support-bundle -o <file>` writes an offline one ([`support.go`](../../cmd/probectl-control/support.go) lines 28-73). Both carry redacted configuration, not secrets.
4. **Back up the stores.** `scripts/backup_postgres.sh` and `scripts/backup_clickhouse.sh` each write a `.sha256` file beside the artifact ([`backup_postgres.sh`](../../scripts/backup_postgres.sh) line 66, [`backup_clickhouse.sh`](../../scripts/backup_clickhouse.sh) line 103). [Backup and restore](../ops/backup-restore.md) owns the procedure and the sealing.
5. **Keep the agent binaries.** The agent reports the [SHA-256](../glossary.md#sha-256) of the executable it runs at every registration and heartbeat, and the registry stores it ([Fleet rollout](../ops/fleet-rollout.md)). Compare that digest with the signed checksum list in [Verify release artifacts](../ops/verify-artifacts.md#step-2-check-the-checksum-list).
6. **Keep the incident record.** If the event raised a probectl [incident](../glossary.md#incident), [Incident evidence](../incident-evidence.md) explains the journal and the signed package.

### Identify a break-glass operator: the `ir-investigator` role

When a provider operator read tenant telemetry through break-glass, the signed WORM copy of the provider stream holds no operator identity. A second, encrypted record does. Only the `ir.investigate` permission opens it, on a session with multi-factor authentication ([MFA](../glossary.md#mfa)). [Audit](../audit.md#reveal-an-attribution) owns the check order, the rate limits and the receipts.

What the role can do, and how to grant it:

- **What it holds.** Migration 0081 seeds the system role `ir-investigator` in every existing tenant with the single permission `ir.investigate` ([`0081_ir_investigator_permission.sql`](../../migrations/0081_ir_investigator_permission.sql) lines 8-30). Migration 0103 removed that permission from `admin` ([`0103_system_role_operator_key_exclusions.sql`](../../migrations/0103_system_role_operator_key_exclusions.sql) lines 17-22), and the code that seeds new tenants excludes it from `admin`, `editor` and `viewer` ([`rbac.go`](../../internal/store/rbac.go) lines 462-502). The permission opens one route: `POST /v1/audit/ir/{event_ref}/reveal` ([`v1.go`](../../internal/control/v1.go) line 205). It reads no other tenant data.
- **How to grant it.** Create a [SCIM](../glossary.md#scim) (System for Cross-domain Identity Management) group named `ir-investigator` in your identity provider, then add the investigators to it. The SCIM group-create code adds `ir.investigate` to a role with that exact slug ([`scim.go`](../../internal/control/scim.go) lines 399-410). A trigger on the shared `roles` table does the same, but migration 0081 does not copy it into siloed tenants' schemas ([`0081`](../../migrations/0081_ir_investigator_permission.sql) lines 42-44 and 83-100). The directory API refuses the role: `POST /v1/directory/users/{id}/roles` with `{"role":"ir-investigator"}` answers `403`, so a tenant administrator cannot bind it to themselves ([`directoryapi.go`](../../internal/control/directoryapi.go) lines 216-222 and 323-330).
- **Create the group before an incident.** Migration 0081 seeded the role only for tenants that existed when it ran (lines 23-30), and the seeding for new tenants creates only `admin`, `editor` and `viewer` ([`rbac.go`](../../internal/store/rbac.go) lines 454-502). A tenant created later has no `ir-investigator` role until the SCIM group exists, so nobody in it can reveal anything.
- **Where it works.** The control plane attaches the investigator only when the licence has the provider-plane feature, in a build that is not core-only ([`ee_attach.go`](../../cmd/probectl-control/ee_attach.go) lines 271-298; [`ir_investigator.go`](../../cmd/probectl-control/ir_investigator.go) line 7). Without it the route answers `404` ([`irattribution.go`](../../internal/control/irattribution.go) lines 99-100). [Editions](../editions.md) owns the tiers. Reveal also needs the tenant's IR key installed ([Audit](../audit.md#install-the-keys)).

### Recover

Fix forward, restore from the verified backup, and rotate every credential the attacker could have read. Ordinary tenant exports never include the encrypted attribution ([Audit](../audit.md#reveal-an-attribution)). [Backup and restore](../ops/backup-restore.md#restoring) and [Disaster recovery](../ops/dr.md) own the restore procedures.

## Customer notification

The vendor cannot see a self-hosted deployment, so notification means telling operators what to check and what to ship.

- **Channels:** the GitHub Security Advisory is the canonical record, plus the release notes. Known enterprise and [MSP](../glossary.md#msp) (managed service provider) operators also get direct contact.
- **SEV-1:** an initial notice within 72 hours of confirmation, even if incomplete. It lists the affected versions, the severity, interim mitigations, and the indicators of compromise: the concrete signs an operator looks for in their own audit chains and agent registry. Updates follow at least every 72 hours until resolved.
- **SEV-2:** notice with the fix release.
- **Content:** facts only. Name the affected versions, the upgrade path ([Fleet rollout](../ops/fleet-rollout.md)) and the verification steps ([Verify release artifacts](../ops/verify-artifacts.md)). An MSP re-notifies its own tenants under its own obligations, and each tenant's audit stream gives it the evidence.

## Disclosure

Disclosure follows [SECURITY.md](../../SECURITY.md). The plan adds these commitments: an advisory is published when a fix is available; a CVE is requested through GitHub for qualifying issues; the embargo (the agreed quiet period before details go public) targets at most 90 days, shorter when exploitation is observed.

## Drill

Run a tabletop twice a year: a paper walk-through of this plan with no production system touched. One drill covers a product incident and one covers a deployment incident, using the backup and failover drills as the recovery steps ([Backup and restore](../ops/backup-restore.md#the-drill-executed-not-aspirational)). Also run one after any SEV-1 or SEV-2. The repository holds no recorded tabletop outcome; record each one in the log below.

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-06-07 | Initial plan |
