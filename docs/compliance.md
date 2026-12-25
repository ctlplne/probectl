# Compliance / segmentation validation

> - **Kind:** Concept
> - **What it is:** The segmentation validator and the signed evidence it produces. You declare which network zones must not talk to each other, probectl compares that declaration with the traffic it observed, and it exports signed documents an auditor can verify offline.
> - **Why it exists:** A firewall configuration says what traffic should be blocked. An auditor asks what the network did. probectl answers from observed flow and [eBPF](glossary.md#ebpf) records, and it states what it could not see, so a quiet path is never reported as a blocked one.
> - **Use it when:** You declare segmentation policy, read the verdicts, hand an auditor the signed evidence or the auditor bundle, or schedule Cybersecurity Maturity Model Certification (CMMC) and Payment Card Industry Data Security Standard (PCI DSS) evidence reports. The two `Scheduled ... evidence` sections are the page's how-to steps.
> - **Read before:** [Tenant isolation models](isolation.md), for the [tenant](glossary.md#tenant) boundary that every verdict on this page sits inside, and [Audit log](audit.md), for the audit chain that one bundle section re-verifies.
> - **Read after:** [Control evidence map](compliance/control-evidence.md), for the System and Organization Controls 2 (SOC 2) and International Organization for Standardization (ISO) 27001 control-to-code map, and [FIPS evidence (record)](compliance/fips-evidence.md), for the dated record of the cryptographic module.

## What the validator proves, and what it does not

**Segmentation** splits a network into zones that must not talk to each other.
The classic example is a card-payment zone that corporate laptops must never
reach. A firewall configuration states the intent. This feature checks the
result.

You **declare** the intended segmentation. probectl validates the declaration
against **observed** traffic: the eBPF records that each
host's kernel reports, and the flow records that network devices export (see
[NetFlow](glossary.md#netflow)). It flags violations with the flow evidence that
shows them, and it exports signed evidence.

The code is in [`internal/compliance/`](../internal/compliance/doc.go). The
policy model is `policy.go`, the validator is `validator.go`, the evidence
export is `evidence.go`, and the auditor bundle is `auditor.go`. The control
plane wires it in [`internal/control/complianceapi.go`](../internal/control/complianceapi.go).

### The honesty contract

> **Observed is not intended.** A zone pair with no observed traffic is not
> proven blocked. It may be quiet. probectl therefore never reports a verdict
> named `compliant`. The strongest statement it makes is "no violations
> observed, with the stated coverage". probectl validates and never enforces:
> it does not block anything. See the
> [non-negotiables](../CONTRIBUTING.md#non-negotiables).

Picture security cameras. A camera that watched a door all week and saw nobody
force it is evidence. A door that no camera covers is nothing: it is not
evidence that the door held. The validator separates "we watched and it was
clean" from "we saw nothing here", and it says so in every response.

The test [`TestCoverageGapReporting`](../internal/compliance/compliance_test.go)
asserts that no `"compliant"` value appears in the verdicts or the coverage.

## How it works

| Step | What happens inside | Where |
| --- | --- | --- |
| 1. Declare | A tenant declares its policies on the **Compliance** page, through the [API](glossary.md#api) or with `probectl compliance create-policy`. A one-tenant deployment can also hold policy files in the directory named by `PROBECTL_COMPLIANCE_POLICY_DIR`. Both pass the same strict parser. | [`compliance_authoring.go`](../internal/control/compliance_authoring.go), [`policy.go`](../internal/compliance/policy.go) `ParsePolicy` |
| 2. Consume | The [control plane](glossary.md#control-plane) subscribes to the flow and eBPF lanes of the [message bus](glossary.md#message-bus). It verifies each batch's claimed tenant against the registry and the lane, drops a batch that fails, and skips any record with no tenant ID. | [`complianceapi.go:244-354`](../internal/control/complianceapi.go) |
| 3. Observe | For each record, the engine resolves the source and destination address to zones. It counts the record against every rule that covers that zone pair, and it counts a violation when the destination port is in the rule's scope. | [`validator.go:208-308`](../internal/compliance/validator.go) |
| 4. Signal | A violation raises one `compliance.segmentation_violation` signal per rule per re-alert window, into the [incident](glossary.md#incident) pipeline and the [SIEM](glossary.md#siem) (security information and event management) forwarder. | [`validator.go:221-231`](../internal/compliance/validator.go), [`validator.go:310-332`](../internal/compliance/validator.go), [`complianceapi.go:356-387`](../internal/control/complianceapi.go) |
| 5. Report | `GET /v1/compliance` returns the per-rule verdicts and the coverage. `GET /v1/compliance/evidence` returns the signed evidence. | [`complianceapi.go:90-145`](../internal/control/complianceapi.go) |

All validator state is per tenant (`tenantState` in
[`validator.go:144`](../internal/compliance/validator.go)). The state lives in
the memory of the control-plane process. After a restart, or when a tenant
changes a policy, the control plane rebuilds that tenant's verdicts,
violation evidence and coverage from up to 30 days of the flows the flow store
kept, read back as conversations through the tenant-scoped flow store
([`compliance_restore.go`](../internal/control/compliance_restore.go);
[`TestShippedSegmentationVerdictSurvivesARestart`](../internal/flow/segmentation_restart_realstack_integration_test.go)).
At startup, before the consumer counts its first record, it fixes a handover
time: flow records dated before it come from the store and later ones from the
live stream, so no record counts twice. Passes one minute and ten minutes
later replace it, for flows that reached the store late, and the rebuild
raises no signal ([`restore.go`](../internal/compliance/restore.go);
[`TestRestoreKeepsAViolationAcrossARestart`](../internal/compliance/restore_test.go)).
eBPF records count from the restart only, because no store keeps their
addresses. A rebuilt sample carries `flows`, the number of flow records of the
conversation it stands for; its `bytes` is their total and `at` the first one's
time. The coverage notes say what was rebuilt. The decision record
[volatile stores](adr/volatile-stores.md) describes how other in-memory views
handle a restart. The shared re-alert gate keeps a violation exported before
the restart from filing again. Its mechanics are in
[Security and threat](features/security-and-threat.md#segmentation-validation).

## One running example

The example uses the policy below and one tenant, `tenant-a`. The policy is the fixture `pciPolicy` in
[`compliance_test.go`](../internal/compliance/compliance_test.go).

```yaml
name: pci-segmentation
zones:
  - name: cde
    cidrs: ["10.10.0.0/16"]
  - name: corp
    cidrs: ["10.20.0.0/16"]
  - name: dmz
    cidrs: ["192.0.2.0/24"]
rules:
  - id: corp-to-cde
    description: Corporate systems must never reach the cardholder data environment.
    from: corp
    to: cde
    bidirectional: true
    frameworks:
      pci-dss: "Req 1.3 — network segmentation of the CDE"
      nist-800-207: "ZT tenet 3 — per-session least-privilege access"
  - id: dmz-to-cde-db
    description: DMZ may never reach CDE database ports.
    from: dmz
    to: cde
    ports: [5432, 3306]
    frameworks:
      pci-dss: "Req 1.3.6 — no untrusted access to CHD storage"
```

The block below is **illustrative**. It shows the shapes the engine produces
when it applies the policy to the four observations in the table, with
`tenant-a`. It is not captured output. The committed tests
[`TestValidationVerdicts`](../internal/compliance/compliance_test.go),
[`TestSegmentationReAlertAfterQuietWindow`](../internal/compliance/compliance_test.go)
and [`TestCoverageGapReporting`](../internal/compliance/compliance_test.go)
assert the same behaviour on the same fixture.

| Time (UTC) | Plane | Source | Destination | Port |
| --- | --- | --- | --- | --- |
| 2026-06-04 12:00 | flow | 10.20.1.5 | 10.10.2.9 | 443 |
| 2026-06-04 13:00 | flow | 10.20.1.6 | 10.10.2.9 | 443 |
| 2026-06-05 13:00 | flow | 10.20.1.6 | 10.10.2.9 | 443 |
| 2026-06-04 12:00 | eBPF | 192.0.2.7 | 10.10.2.9 | 443 |

The signal for the first observation has this title and summary format
([`validator.go:272-274`](../internal/compliance/validator.go)), plane
`compliance` and severity `critical`:

```text
Segmentation violation: corp → cde (corp-to-cde)
policy pci-segmentation rule corp-to-cde: observed flow traffic 10.20.1.5 → 10.10.2.9 (port 443, all ports), declared forbidden
```

The verdicts and the coverage block follow from the rules in this page. The
coverage keys appear in the order of the `Coverage` struct
([`validator.go:81-90`](../internal/compliance/validator.go)).

| Rule | Verdict | Violations | Observed pairs |
| --- | --- | --- | --- |
| `corp-to-cde` | `violation` | 3 | 3 |
| `dmz-to-cde-db` | `observed_clean` | 0 | 1 |

```json
{
  "flow_observed": true,
  "ebpf_observed": true,
  "observations": 4,
  "zones_seen": 3,
  "zones_total": 3,
  "first_sample": "2026-06-04T12:00:00Z",
  "last_sample": "2026-06-05T13:00:00Z",
  "notes": [
    "verdicts cover OBSERVED traffic only; absence of traffic is not proof of blocking"
  ]
}
```

Applying the rules:

- The first observation raises a critical signal at once.
- The second, one hour later, raises none. It fell inside the 24-hour window, but the rule counted it.
- The third, 25 hours after the signal, raises a second signal. The window had passed.
- `corp-to-cde` shows `violation` with three violations. The `dmz-to-cde-db` rule shows `observed_clean`: the eBPF record from the DMZ to the card zone used port 443, and the rule forbids only ports 3306 and 5432.
- The coverage block lists the planes seen and reports 3 of 3 zones seen, so only the closing caveat appears.

## Declaring policy

There are two ways to declare a policy, and a deployment can use both.

| Way | Whose traffic it judges | Where it works | When it takes effect |
| --- | --- | --- | --- |
| [The tenant's own policy](#a-tenants-own-policies) | that tenant's | every deployment profile | at once |
| [A file on the server](#policy-files-on-the-server) | every tenant's | the `single` profile only | at startup |

### A tenant's own policies

On the **Compliance** page choose **Declare a policy**. Name at least two zones by address range, then say which must not reach which, on which ports. The first rule already runs from the first zone to the second.

The same from the command line. `zones` and `rules` hold what the [policy file](#the-policy-rules) holds:

```sh
probectl compliance create-policy --body '{"policy": {
  "name": "payment-systems",
  "zones": [{"name": "office", "cidrs": ["10.20.0.0/16"]}, {"name": "vault", "cidrs": ["10.10.0.0/16"]}],
  "rules": [{"id": "office-to-vault", "from": "office", "to": "vault", "ports": [443, 5432]}]}}'
probectl compliance summary
```

- Reading policies needs `threat.read`, like the verdicts. Changing them needs `alert.write`, because a violation raises a signal.
- The policy judges live traffic at once. It also judges up to 30 days of the tenant's stored flows, within a minute, so an old violation shows without waiting for a new one.
- To change a policy, send the revision you read. An older one is refused, so two edits never overwrite each other. Any change starts the tenant's verdicts anew from the stored flows. Traffic that only host agents saw counts from the change, because no store keeps its addresses.
- A tenant holds at most 50 policies, each with at most 100 zones and 200 rules. A policy file's name cannot be reused.
- Policies live in the `segmentation_policies` table under row-level security. Every change is audited with the policy as it was stored (`segmentation.create`, `segmentation.update`, `segmentation.delete`). The replica that takes a change applies it at once, and every other within 30 seconds ([`ComplianceRefresher`](../internal/control/compliance_restore.go)).

[`TestSegmentationPoliciesAreDeclaredAuditedAndStayInTheirTenant`](../internal/control/compliance_authoring_integration_test.go) covers this with two tenants that use the same addresses.

### Policy files on the server

The policy directory is deployment-wide. The control plane builds the validator
in [`BuildCompliance`](../internal/control/complianceapi.go).

- **`single` profile.** The directory loads, and its zones and rules apply to
  every tenant the deployment holds.
- **`multi-tenant` and `regulated` profiles.** The control plane refuses to
  start when `PROBECTL_COMPLIANCE_POLICY_DIR` is set, because the directory has
  no tenant binding. Leave the key unset and let each tenant declare its own.
- **`PROBECTL_COMPLIANCE_ENABLED` off.** `BuildCompliance` returns no engine.
  `GET /v1/compliance` answers `compliance_running: false`.

A tenant with no policy of either kind gets no verdicts and the coverage note
`no segmentation policy is declared for this tenant`. An empty verdict list is
not evidence of compliant segmentation.

[`TestBuildComplianceRefusesUntenantedPolicyDirInMultiTenant`](../internal/control/complianceapi_test.go)
covers the first two cases and
[`TestBuildComplianceDisabledAndFailClosed`](../internal/control/complianceapi_test.go)
covers the disabled case. The keys are listed under [Configuration](#configuration).

### The policy rules

A tenant's policy and a policy file follow the same rules. The API refuses a
broken policy; a broken file stops startup, so a boundary you believe is
validated is never skipped silently. The loader reads every `*.yaml` and `*.yml`
file directly in the directory and does not descend into subdirectories. A file
may hold several YAML documents separated by `---`.

| Rule | What the parser does |
| --- | --- |
| Unknown field | Refused (`KnownFields(true)`). A typo such as `birdirectional` is an error. |
| File size | At most 1 MiB. A larger file stops startup before the YAML decodes. |
| Policy | Needs a `name`, at least one rule, and exactly one YAML document per `---` section. Policy names must be unique across files. |
| Zone | Needs a `name` and at least one entry in `cidrs`. Zone names must be unique in a policy. Every entry must parse as a [CIDR](glossary.md#prefix) (Classless Inter-Domain Routing) prefix. |
| Rule | Needs a unique `id`. `from` and `to` must name declared zones and must differ. |
| Missing directory | An unreadable directory stops startup. An empty `PROBECTL_COMPLIANCE_POLICY_DIR` loads nothing. |

The pieces of a policy:

- **Zones** are named address spaces: sets of CIDR prefixes. A prefix such as
  `10.10.0.0/16` names a block of addresses. The engine resolves an address to
  the zone with the longest matching prefix (`zoneOf`), so a `/24` wins over a
  `/16`.
- **Rules are forbidden intents.** A rule says traffic from zone A to zone B
  must not happen. It is directional. Set `bidirectional: true` to forbid both
  directions. Set `ports` to limit the prohibition to destination ports. An
  empty `ports` list means all ports.
- **`frameworks`** maps a rule to audit language, such as a PCI DSS
  requirement or a National Institute of Standards and Technology (NIST)
  SP 800-207 zero-trust tenet. The value is free text that you write. The text
  travels into every result and every evidence record. probectl does not check
  it against any standard.

The engine only compares conversations whose two endpoints fall in two
different declared zones. A conversation inside one zone, or with an endpoint in
no zone, counts for nothing.

## Verdict semantics

For each rule the validator returns one verdict
([`Results`](../internal/compliance/validator.go)).

| Verdict | Meaning |
| --- | --- |
| `violation` | Forbidden traffic was observed. The result carries the count, the first and last time, and the first 20 flow samples. |
| `observed_clean` | Traffic between the two zones was observed in the rule's direction, and none of it matched the forbidden scope. |
| `not_observed` | No traffic between the zones was observed. This is not proof of isolation. |

The difference between `observed_clean` and `not_observed` is the honesty
contract at work. `observed_clean` says the path was watched and carried only
allowed traffic. `not_observed` says nothing was seen, which is a different
statement from "blocked". A pass or fail answer would merge the two.

A `violation` raises a signal with plane `compliance`, kind
`compliance.segmentation_violation` and severity `critical`
([`validator.go:267-287`](../internal/compliance/validator.go)).

### The re-alert window

A persistent breach must not raise a new [alert](glossary.md#alert) for every packet. The engine
latches each rule: the first violation signals, further violations inside the
window do not, and the first violation at least one window after the last signal
signals again ([`validator.go:105`](../internal/compliance/validator.go)). The
window is `PROBECTL_COMPLIANCE_REALERT`, 24 hours by default. The clock is the
observed traffic's own time, not the wall clock. The violation count and the
samples keep growing either way.
[`TestSegmentationReAlertAfterQuietWindow`](../internal/compliance/compliance_test.go)
covers it.

The control plane adds a second gate, shared by all replicas, so one violation
becomes one incident and one SIEM event. It exists only when a database is
present. With no database, each replica exports its violations locally
([`complianceapi.go:189-192,358`](../internal/control/complianceapi.go)). The
gate's window is a calendar bucket: the observation time truncated to the
window length in UTC, not a sliding window
([`complianceapi.go:221-229`](../internal/control/complianceapi.go)).
The same setting gives its length. If the gate's database call
fails, the replica exports the violation anyway: a duplicate incident is the
lesser harm ([`complianceapi.go:362-365`](../internal/control/complianceapi.go)).
The gate's mechanics are in
[Security and threat](features/security-and-threat.md#segmentation-validation).

## Coverage: never claim beyond what was observed

Every response and every evidence export carries a **coverage block**
(`coverageLocked` in
[`validator.go:365-401`](../internal/compliance/validator.go)). It is the map of
where the cameras pointed.

| Field | Meaning |
| --- | --- |
| `flow_observed`, `ebpf_observed` | Whether the engine saw any flow records, and any eBPF records, for this tenant. |
| `observations` | How many records the engine counted for the tenant. |
| `first_sample`, `last_sample` | The earliest and latest observation time. |
| `zones_seen`, `zones_total` | Declared zones that had at least one observed endpoint, against all declared zones. |
| `notes` | Plain-language caveats. |

The notes are generated, not optional. The engine adds a note when no policy is
bound to the tenant, when no flow records were seen, when no eBPF records were
seen, and when `zones_seen` is below `zones_total` (`quiet zones are NOT proven
isolated`). It always adds the closing note, `verdicts cover OBSERVED traffic
only; absence of traffic is not proof of blocking`.

The coverage covers the engine's lifetime in this process, plus up to 30 days
of stored flows that a restart or a policy change rebuilt. It is not a window you choose. An auditor
who reads the output sees what probectl confirmed and what it could not see.

## Audit-grade evidence

`GET /v1/compliance/evidence` needs the `audit.read` permission and returns a
signed document in the envelope `probectl-compliance-evidence-signed/v1`. Inside
is a `probectl-compliance-evidence/v1` document with the tenant, the policy
names, the coverage block and one record per rule. Each record holds a sequence
number, the rule's result with its framework mappings and samples, the previous
record's hash and its own hash.

The records form a hash-chained list. A record's hash is the
[SHA-256](glossary.md#sha-256) of its canonical JSON, which includes the
previous record's hash. The first record chains to the fixed word `genesis`. The
last record's hash is the `chain_head`. The hashing goes through the `crypto`
provider in [`internal/crypto`](../internal/crypto/crypto.go), never a raw
primitive ([`evidence.go:109-119`](../internal/compliance/evidence.go)).

### Why the signature, not the chain, is the protection

The chain alone is not tamper-evident, because anyone can recompute it. Picture
a notebook where each page carries a seal derived from the previous page's seal.
The seals catch a torn-out page. A forger who rewrites a page can recompute
every later seal, and the notebook reads as intact. The chain holds no secret.

The signature closes that gap. The control plane signs the exact exported bytes
with the deployment's Ed25519 evidence-signing key (`SignEvidence`). Ed25519 is a public-key signature scheme: the holder of the private key signs bytes, and anyone with the public key can check the signature. The same
key signs the auditor bundle and the incident-evidence exports. A forger who
edits a field and recomputes the chain still fails `VerifySignedEvidence`,
because the detached signature no longer covers the edited bytes.
[`TestSignedEvidenceRejectsEditedAndRechainedDocument`](../internal/compliance/evidence_signing_test.go)
flips a violation count, rechains the document and shows the verification fails.

A deployment without an evidence signing key gets [HTTP](glossary.md#http) 409 and no document
([`complianceapi.go:125-131`](../internal/control/complianceapi.go)). Set
`PROBECTL_EVIDENCE_SIGNING_KEY` or `PROBECTL_EVIDENCE_SIGNING_KEY_FILE`; see
[Configuration](#configuration). The route is audited as an export
([`audit_policy.go:160`](../internal/control/audit_policy.go)).

### What the signature does not prove

The signed envelope carries the public key it was signed with. A checker that
trusts that key proves the document is internally consistent, and it does not
prove who signed it. An attacker can sign a forged document with their own key.
Obtain the signer fingerprint from the operator through a separate trusted
channel. The verifier's source cites [guardrail G7-7](guardrails.md#g7-7--audit-everything)
for this rule ([`auditorbundle.go:34-37`](../internal/cli/auditorbundle.go)).

Check a saved export offline with `probectl verify-bundle`, the same command and
the same exit codes as [for the auditor bundle](#the-auditor-bundle-one-signed-document-instead-of-seven-downloads). It
lists the rules that were violated.

## The auditor bundle: one signed document instead of seven downloads

`GET /v1/compliance/auditor-bundle` needs `audit.read` and returns one signed
document in the format `probectl-auditor-bundle/v1`. It holds seven sections.
The bundle is signed with the same Ed25519 key, and the route is audited as an
export. A deployment without the signing key gets HTTP 409
([`auditorapi.go:41-46`](../internal/control/auditorapi.go)).

| Section | Statuses it can take | What it carries |
| --- | --- | --- |
| `isolation-posture` | `verified`, `failed`, `unavailable` | The result of `AssertIsolationPosture`, run again at export time against the database, with the four properties it checks. This assertion covers the deployment, not one tenant. See [Tenant isolation models](isolation.md). |
| `segmentation-evidence` | `failed`, `observed`, `unavailable` | The hash-chained evidence document above, with the tenant field cleared. Never `verified`. |
| `audit-chain-verification` | `verified`, `failed`, `unavailable` | The tenant's audit chain, checked again at export time, with `head_sequence`, `pruned_through` and `retained_events`. See [Audit log](audit.md). |
| `retention-receipts` | `verified`, `unavailable` | The tenant's retention policy values, isolation model and residency. It does not carry the results of any prune. |
| `deletion-proofs` | `verified`, `unavailable` | The tenant's subject-erasure receipts: up to 1,000, newest first, each a hashed subject and a time. The hash is a tenant-scoped SHA-256 with a fixed domain prefix and no secret key. |
| `build-provenance` | `verified`, `failed` | The version, the commit and the name of the release artifact that holds the software bill of materials ([SBOM](glossary.md#sbom)). |
| `crypto-self-test` | `verified`, `failed` | The cryptographic module status the process recorded. |

What each status means in this bundle:

- **`verified`** means the section was gathered and the control it evidences
  passed.
- **`failed`** means it was gathered and the control did not pass. The section
  is present with its evidence.
- **`observed`** means measurement evidence, bounded by the recorded coverage.
- **`unavailable`** means it could not be gathered. A reason is required.

How each section reaches its status:

- **Segmentation.** `failed` when any rule's verdict is `violation`.
  `unavailable` when no rule reached `observed_clean`. Otherwise `observed`
  ([`auditorapi.go:116-140`](../internal/control/auditorapi.go)). The signed
  manifest binds the attachment to the tenant by digest.
- **Audit chain.** `unavailable` when the tenant has no audit events, or when
  only a retention anchor remains and no events are available locally. The
  check covers the retained chain from the retention anchor to the durable head
  (see [What verification checks](audit.md#what-verification-checks)).
  Pruned events lie outside it. The export route writes its own audit event
  before the handler runs, so that event can be inside the checked range
  ([`audit_policy.go:119-149`](../internal/control/audit_policy.go)).
- **Retention.** `verified` means the policy was read, not that pruning ran.
  See [Data retention](data-retention.md) for what each retention clock does.
- **Deletion.** `unavailable` with the reason that no erasure has been
  requested, because no deletion exists to prove. A subject appears only as a
  tenant-scoped SHA-256 hash with a fixed domain prefix and no secret key
  ([`privacy.go:135-141`](../internal/audit/privacy.go)). See [the offboarding runbook](runbooks/tenant-offboarding.md).
- **Provenance.** `failed` when the binary was built from a modified tree
  (commit ends in `-dirty`) or carries no usable commit, because that commit
  identifies no published source. The bundle names the SBOM artifact, and the
  running process does not generate it
  ([`auditorapi.go:231-265`](../internal/control/auditorapi.go)).
- **Cryptographic self-test.** `failed` only when the Go [FIPS](glossary.md#fips) module is active
  and its power-on self-test has not passed. The section reads the status the
  process holds. It does not run the self-test again. In a build where the FIPS
  module is not active the section is still `verified`, and the `module_active`
  field in its content says `false`. Read that field. See
  [Hardening and FIPS 140-3 guide](hardening.md#power-on-self-test-post).

Two properties are stated in the route's source
([`auditorapi.go:9-18`](../internal/control/auditorapi.go)):

- **Gathered live.** The isolation assertion runs again and the audit chain is
  checked again when you ask. An auditor's question is whether the control holds
  now.
- **Gaps are visible.** A section that could not be gathered is present and
  marked `unavailable` with its reason. A control that failed is present with
  its evidence. A missing section would read as a passing one. The caveats sit
  inside the signed bytes, and a builder that forgets a section gets an
  `unavailable` entry ([`TestAuditorBundleAccountsForEverySectionEvenIfTheCallerForgets`](../internal/compliance/auditor_test.go)).

A third property, offline verification, comes from the builder and the command.
`probectl verify-bundle` talks to nothing. It checks the signature, the
fingerprint against the embedded key, every attachment digest and the presence
of all seven sections
([`auditor.go:326-380`](../internal/compliance/auditor.go),
[`auditorbundle.go:9-15`](../internal/cli/auditorbundle.go)).

```sh
probectl verify-bundle --expected-fingerprint 'sha256:<operator-published-fingerprint>' \
  probectl-auditor-bundle.json
```

Without `--expected-fingerprint` the command prints `INTEGRITY-ONLY`, says the
signer is not authenticated, and exits with status 3. With a matching
fingerprint it prints `VERIFIED` and exits 0. `VERIFIED` means the signer is
authenticated and the bytes are intact. When a section reports `failed`, the
first line says how many, as in `VERIFIED, 1 FAILED`, and the command exits 4
([`auditorbundle.go:128-139,149-156`](../internal/cli/auditorbundle.go)). A mismatch or a failed check
prints `NOT VERIFIED` and exits 1
([`auditorbundle.go:75-212`](../internal/cli/auditorbundle.go)).

The bundle binds the tenant by digest in the manifest, and no configured secret
or private key travels in it
([`TestAuditorBundleCarriesNoConfiguredSecret`](../internal/control/auditorapi_test.go)).
That test runs on a server with no database.
`TestAuditorBundleAuditChainStatesTheVerifiedTenantSuffix` reads a bundle with
live sections and finds no tenant identifier in it.

### Scheduled CMMC audit evidence

The Cybersecurity Maturity Model Certification (CMMC) Level 2 audit control
`AU.L2-3.3.1` has a scheduled evidence report. In **Dashboards → Saved views and
report delivery**, select **Build CMMC audit evidence (AU.L2-3.3.1)** and save
the view. Choose **Generate** for an immediate report or **Schedule delivery**
for a daily, weekly or monthly run. The saved dashboard definition sets
`compliance_control` to `AU.L2-3.3.1`.

The permissions come from several places.

- Saving a definition or a schedule, and generating a report
  (`POST /v1/dashboard-reports`), need `metrics.write`
  ([`v1.go:256-267`](../internal/control/v1.go)).
- Listing and downloading report artifacts need `metrics.read`.
- The control re-checks the caller's current `audit.read` grant when it collects
  the evidence
  ([`compliance_control_report.go:98-111`](../internal/control/compliance_control_report.go)).
- The scheduler loads the schedule owner's current grants at each delivery and
  requires `metrics.read` and `audit.read`
  ([`dashboard_report_source_scheduler.go:28-36,51-62`](../internal/control/dashboard_report_source_scheduler.go)).

The signed package records the collection time, the tenant scope digest, the
CMMC assessment guide version (`2.13`) and the retained audit sequence bounds.
Its status reports the result of probectl's check of the audit stream. The
caveat inside the package says the assessor uses this evidence alongside the
required assessments to determine compliance
([`control_evidence.go:115-118`](../internal/compliance/control_evidence.go)).

To check a package, extract the attached `compliance-control-*.json` from the
Portable Document Format (PDF) report. For a comma-separated values (CSV) file, base64-decode the `signed_package_base64_chunk` cells and join
them in ascending `ordinal` order. Verify the JSON with
`probectl verify-bundle --expected-fingerprint` and the operator's separately
published fingerprint. The same dashboard definition, schedule and report inbox
exist in the Representational State Transfer (REST) [API](glossary.md#api), in `probectl dashboard` and `dashboard-report`, and in
the native report tools. See [Dashboards and tenant report delivery](dashboard-reporting.md).

### Scheduled boundary and network monitoring evidence

Select **Build flow control evidence** in the same card. Choose one control and
enter the canonical device or interface IDs with their [routing context](glossary.md#routing-context) IDs. Set
an observation lookback such as `24h`. For boundary evidence, supply segmentation
policy YAML. This policy belongs to the report, not to
`PROBECTL_COMPLIANCE_POLICY_DIR`, so it works in every deployment profile.

| Control | Evidence collected |
| --- | --- |
| CMMC Level 2 `SC.L2-3.13.1` | Traffic evaluated against declared boundary rules |
| CMMC Level 2 `SI.L2-3.14.6` | Network monitoring coverage from the selected flow sources |
| PCI DSS v4.0.1 `11.4.5` | Supporting flow evidence for declared segmentation rules |
| PCI DSS v4.0.1 `1.3.1` | Measured inbound violations for the selected cardholder-data zone |
| PCI DSS v4.0.1 `1.3.2` | Measured outbound violations for the selected cardholder-data zone |

Source: [`control_evidence.go:18-27`](../internal/compliance/control_evidence.go).
The control `AU.L2-3.3.1` is the audit control above. The two directional PCI
controls need the exact cardholder-data zone from the policy. The report keeps
only the rules that enter that zone (`1.3.1`) or leave it (`1.3.2`), and it flips
a bidirectional rule into the selected direction
([`cde_direction.go:32-56`](../internal/compliance/cde_direction.go)).

Each run records its exact observation window, a past interval
that ends no later than the collection time. The report counts the retained flows
and how many were backed by original source receipts that are still verifiable
(`attested`). Only attested flows feed the verdicts. The status follows these
rules ([`compliance_flow_projection.go:36-88`](../internal/control/compliance_flow_projection.go)):

| Condition | Status |
| --- | --- |
| Raw flow retention cannot cover the whole window | `unavailable` |
| No retained flow has a current original-source receipt | `unavailable` |
| A boundary control and an attested flow broke a declared rule | `failed` |
| A boundary control and the attested flows touched none of the declared zone pairs | `unavailable` |
| Otherwise | `observed` |

Quiet zone pairs and unavailable originals leave coverage gaps. A finding shows
traffic that broke a declared rule.

Scheduling, PDF or CSV extraction and offline verification work as for the audit
report. Flow reports need current `audit.read`, `flow.read` and `entities.read`
for the selected measurement points, on top of report access
([`compliance_flow_sources.go:81-88`](../internal/control/compliance_flow_sources.go)).
Prior receipts are available only while their retained source evidence is.
A portable dashboard manifest exports slots for the destination measurement
points and policy. Bind each slot explicitly in the web import form, with
`probectl dashboard import --compliance-bindings-file`, in REST, or in the
native report tools.

### MSP provider operations

In an [MSP](glossary.md#msp) deployment, a tenant owner can authorize
provider-triggered runs of a compliance evidence schedule. The consent, the
counts the provider sees and the retry rules are in
[Provider console](provider-console.md#tenant-consented-monthly-and-compliance-reports).

## Frameworks: what is mapped and what is not claimed

The repository maps controls to frameworks in the places below. Each one states
evidence and never a certificate.

| Framework | What the repository contains | Where |
| --- | --- | --- |
| PCI DSS, NIST SP 800-207 and any custom tag | Free-text tags you write on each segmentation rule. They travel into the results and evidence. probectl does not validate them. | `frameworks` in the policy ([`policy.go:52-54`](../internal/compliance/policy.go)) |
| CMMC Level 2 and PCI DSS v4.0.1 | Six named controls with signed evidence packages. They are listed above. | [`control_evidence.go:18-27`](../internal/compliance/control_evidence.go) |
| Network and Information Security 2 (NIS2, EU Directive 2022/2555), Digital Operational Resilience Act (DORA, EU Regulation 2022/2554) and GAIA-X | Twelve requirement-area mappings from the seven bundle sections. They state themes, not article numbers. No mapping ships a reference. | [`auditor_frameworks.go:25-95`](../internal/compliance/auditor_frameworks.go), [`TestFrameworkMappingsShipNoInventedCitations`](../internal/compliance/auditor_test.go) |
| SOC 2 and ISO 27001 | An engineering map from control to code and test, and no report or certificate. | [Control evidence map](compliance/control-evidence.md) |
| FIPS 140-3 | A dated record of the validated module that probectl builds against. | [FIPS evidence (record)](compliance/fips-evidence.md), [Hardening](hardening.md#1-fips-140-3-mode) |

The NIS2, DORA and GAIA-X mappings are an interpretation. An article citation
is a legal interpretation, and probectl does not assert one for you. The bundle
says so in its own signed caveat: the mappings are "not a legal opinion". Take
the reference from counsel or from your auditor's workpapers.

The caveat also calls the mappings "operator-editable", and they are: set
`PROBECTL_COMPLIANCE_FRAMEWORKS_FILE` to a JSON array of mappings, and every
auditor bundle carries yours, signed, instead of the defaults
([`auditor_frameworks_file.go`](../internal/compliance/auditor_frameworks_file.go)).
Each entry is `{"id", "framework", "area", "ref", "sections"}`: `ref` is where
you record the article or control your counsel or auditor gave, and `sections`
must name the bundle's sections (`isolation-posture`, `segmentation-evidence`,
`audit-chain-verification`, `retention-receipts`, `deletion-proofs`,
`build-provenance`, `crypto-self-test`). An unknown field or section, a duplicate
id, or a file over 256 KiB stops startup, so a bundle never carries a mapping
you did not mean. The control evidence package carries an empty list
([`control_evidence.go:114`](../internal/compliance/control_evidence.go)).

The repository holds no SOC 2 report, no ISO 27001 certificate, no Federal Risk
and Authorization Management Program (FedRAMP) authorization and no Health
Insurance Portability and Accountability Act (HIPAA) attestation. No other file
in the repository mentions HIPAA. The only other FedRAMP mention
lists it as out of scope in [Multi-region](multi-region.md#out-of-scope).

## Out of scope by design

- **Enforcement or blocking.** probectl validates and never sits inline.
- **Analysis of intended segmentation from configuration.** probectl judges
  observed traffic. Predicting what firewall configuration would block is a
  different product.
- **Certification claims.** probectl produces evidence: verdicts, coverage and
  signed exports. It does not make you PCI certified or SOC 2 compliant. Only
  your assessor can. Use the exports as input to an audit and not as its
  conclusion.

## Related compliance rights

Three obligations that auditors ask about are core features that live elsewhere.

- **Per-tenant data export.** `GET /v1/lifecycle/export` needs
  `lifecycle.export`. Add `?redact=true` for a masked bundle; see
  [Advanced data governance](governance.md#redacted-export).
- **Data-subject export and erasure.** `POST /v1/lifecycle/subjects/export` and
  `POST /v1/lifecycle/subjects/erase` handle one person or identifier inside the
  caller's tenant. The receipt stores a tenant-scoped subject hash, never a
  global subject index.
- **Verifiable deletion and offboarding.** Erasure across stores, with a
  recomputable attestation.

The [tenant offboarding runbook](runbooks/tenant-offboarding.md) walks all three
end to end.

## Reference

### API and command line

| What | Route | Permission | Command |
| --- | --- | --- | --- |
| Verdicts and coverage | `GET /v1/compliance` | `threat.read` | `probectl compliance summary` |
| Signed segmentation evidence | `GET /v1/compliance/evidence` | `audit.read` | `probectl compliance evidence` |
| Signed auditor bundle | `GET /v1/compliance/auditor-bundle` | `audit.read` | `probectl compliance auditor-bundle` |
| Offline verification | none | none | `probectl verify-bundle` |

Sources: [`v1.go:166-170`](../internal/control/v1.go),
[`surfaces.go:326-334`](../internal/cli/surfaces.go). The **Compliance** page of
the web console at `/compliance` offers both downloads. `GET /v1/compliance`
also returns `compliance_running`, so a caller can tell "no verdicts from a
running validator" from "no verdicts because nothing is watching". When the
validator is off, `GET /v1/compliance/evidence` answers 200 with
`compliance_running: false` and no document, and the bundle marks its
`segmentation-evidence` section `unavailable`
([`complianceapi.go:121-124`](../internal/control/complianceapi.go),
[`auditorapi.go:117-119`](../internal/control/auditorapi.go)).

### Configuration

Each key's default and detail are in [Configuration](configuration.md).

- `PROBECTL_COMPLIANCE_ENABLED` and `PROBECTL_COMPLIANCE_POLICY_DIR`:
  [Compliance / segmentation validation](configuration.md#compliance--segmentation-validation).
- `PROBECTL_COMPLIANCE_REALERT`: the shared gate's window length, in
  [Control plane](configuration.md#control-plane-probectl-control).
- `PROBECTL_EVIDENCE_SIGNING_KEY` and `PROBECTL_EVIDENCE_SIGNING_KEY_FILE`: the
  Ed25519 key that signs every export on this page, in
  [Control plane](configuration.md#control-plane-probectl-control).

### Limits and failure modes

| You see | Cause | What to do |
| --- | --- | --- |
| Control plane exits at startup naming `PROBECTL_COMPLIANCE_POLICY_DIR` | A malformed policy file, or the key is set in a `multi-tenant` or `regulated` profile | Fix the file, or unset the key |
| `GET /v1/compliance` returns `items: []` | No policy for this tenant, or the validator is off | Read `compliance_running` and the coverage notes |
| Every rule is `not_observed` right after a restart | The rebuild from the flow store has not run yet, or the store kept no flows for the rule's zones in the last 30 days | Wait about 30 seconds for the rebuild. Read the coverage notes, or the incidents for earlier violations |
| HTTP 409 on the evidence or bundle route | No evidence signing key | Configure the key |
| A bundle section is `unavailable` | The reason string says why | Treat it as not verified |
| `INTEGRITY-ONLY` and exit 3 from `verify-bundle` | No `--expected-fingerprint` | Pass the fingerprint the operator published |
| `VERIFIED, N FAILED` and exit 4 from `verify-bundle` | The document is genuine, and it reports a control that failed or a rule that was violated | Read the lines it prints below. `build-provenance` fails for a binary built from a modified tree |

Other limits:

- A violation count is a count of flow records, not of distinct hosts or
  sessions.
- Verdicts reflect the observation planes the tenant has. If no [sensor](glossary.md#sensor)
  reports flow or eBPF records for a path, the path reads `not_observed`.
- The validator reads destination ports only. It does not inspect payloads.
- A deletion receipt holds a hash with no secret key. Someone who can guess a
  subject, such as an email address, can confirm it by hashing candidates.
