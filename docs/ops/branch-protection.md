# Branch protection for `main` and release gating

> - **Kind:** Operations
> - **What it is:** The procedure that makes the checks in `ci.yml` block a merge into `main`, the list of check names to require, and the second lock in `release.yml` that blocks a release.
> - **Why it exists:** CI (continuous integration, the automated checks that run on every change) only reports. A report that nobody has to obey does not stop a red pull request (PR, a proposed change that is reviewed before it lands) from merging. Branch protection is the GitHub setting that makes the reports binding, and the repository cannot switch it on for you.
> - **Use it when:** You set up a new repository or fork, you audit who can merge to `main`, you add or rename a CI job, or you need to know what stops a release.
> - **Read before:** [CI pipeline](../ci-pipeline.md), for what each CI job proves.
> - **Read after:** [Releasing](../releasing.md), for the tag and publish procedure that the release gate protects.

## The two layers

A **required status check** is a check whose green result the GitHub merge
button demands before it merges. A **workflow** is a YAML file under
`.github/workflows/` that GitHub Actions runs. A **job** is one unit of work
in a workflow. Its **job key** is its identifier in the file (for example
`verify-all:`), and its `name:` field is the label GitHub shows. A **check
context** is the name under which a job's result is reported to the merge
button. CI is an inspector who files reports.
Branch protection is the rule that a red report locks the door. The
repository has two independent locks:

1. **Branch protection on `main`.** This is a setting in GitHub's server
   configuration, set once in the web console by a repository admin. It is meant
   to make the merge button refuse a red or out-of-date PR *(unverified: the
   repository cannot show that GitHub enforces it)*. The repository holds no
   file that declares it: `.github/` contains workflows, `CODEOWNERS` (a file
   that maps paths to the people GitHub asks to review them), `dependabot.yml`
   (the configuration for Dependabot, GitHub's dependency-update bot), `renovate.json` and a PR template, and no settings or
   ruleset file. What GitHub enforces today is therefore *(unverified here:
   the setting lives outside the repository)*.
2. **`require-green-ci` in `release.yml`.** This job runs first when you push
   a `v*` tag. It refuses to build or publish anything unless the `ci`
   workflow's latest `main` push run concluded green on that exact commit. A
   green PR or manual run for the same commit does not qualify. It also holds
   for a tag cut by an admin who bypassed layer 1
   ([`release.yml`](../../.github/workflows/release.yml)). A test pins it:
   `TestReleaseRequiresGreenCI` requires the four publishing jobs (`images`,
   `binaries`, `publish-chart`, `packages`) to depend on it, directly or
   through another job ([`cipolicy_test.go`](../../internal/cipolicy/cipolicy_test.go)).

Layer 1 guards the merge. Layer 2 guards the release. Neither depends on the
other.

No CI job verifies layer 1, because a workflow cannot read GitHub's server
settings from inside the tree. Two things in the repository come close:

- `scripts/export-receipts.sh` reads the live setting with an authenticated
  `gh` and refuses to produce its bundle unless the displayed `verify-all`
  context, `commitlint` and `dco` are structured checks bound to the GitHub
  Actions app. A bare legacy context or a different producer is insufficient.
  It also requires a pull-request rule and requires `enforce_admins` (the field
  in GitHub's branch-protection [API](../glossary.md#api) that says whether admins
  are bound by the rule) to be on
  ([`export-receipts.sh`](../../scripts/export-receipts.sh)). You run it by
  hand. It binds the CI receipt to the current main SHA and a successful push
  run. Its `SELFTEST=1` mode runs against a stub `gh` and needs no network.
- `TestVerifyAllIsTheUmbrella` checks the workflow side: that `verify-all`
  needs every gate, and that this page names `verify-all`, `commitlint` and
  `dco`.

## Turn on branch protection

These are one-time console steps. They describe GitHub's own screens, which
the repository cannot prove *(unverified: GitHub's current labels)*. Go to
the repository, then **Settings**, **Branches**, **Add branch protection
rule**, and set the rows below. The last column says which rows the
repository can check:

| Setting | Value | What it does | Checked by the repository? |
| --- | --- | --- | --- |
| Branch name pattern | `main` | Selects the branch. | No. |
| **Require status checks to pass before merging** | on | Makes the listed checks block the merge. | Yes: `export-receipts.sh` needs the three contexts below. |
| Require branches to be up to date before merging | on | Forces a PR to re-run CI against the current tip of `main`. It catches a change that passed alone and breaks after someone else's merge. | No. |
| Required checks | the three in [Which checks to require](#which-checks-to-require); select GitHub Actions as the expected source for the umbrella | A check not listed here stays advisory; an unrestricted source can impersonate its name. | Yes, as above. |
| Require a pull request before merging | on | Sends every change through a PR. Set the approval count to fit your team. A solo maintainer can leave it at 0, and the required checks still block the merge. | No. |
| Do not allow bypassing the above settings | on | Is meant to include administrators, so that no gate is advisory for them *(unverified: the label-to-field mapping is GitHub's, not the repository's)*. | Partly: `export-receipts.sh` fails when `enforce_admins` is off. |
| Block force pushes, block deletions | on (the rule's defaults) | Stops history from being rewritten under the gates. | No. |

`.github/CODEOWNERS` names one owner for every path, including `/.github/`
([`CODEOWNERS`](../../.github/CODEOWNERS)). If you also turn on GitHub's
code-owner review requirement, that owner must approve changes to the
workflows themselves. The repository does not say whether that requirement is
on *(unverified)*.

For release tags, use a **ruleset** (a GitHub rule set that can target tags as
well as branches). Open **Settings**, **Rules**, **Rulesets**, **New ruleset**,
**New tag ruleset**. Set enforcement to **Active**, include the pattern `v*`,
and restrict creation, updates and deletion to your release maintainers
([GitHub tag rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/creating-rulesets-for-a-repository);
this repository cannot verify that external page).
`release.yml` mentions a tag ruleset as one of the things between a tag and
publication, but no file in the repository defines it *(unverified)*.

## Which checks to require

The lowest-maintenance set is `verify-all` plus the two PR-only
commit-policy jobs.

`verify-all` is the **umbrella** job in `ci.yml`. It runs no tests itself. It
lists every always-running gate under `needs:` (a dependency list), then reads
each one's result and fails red unless every result is `success`
([`ci.yml`](../../.github/workflows/ci.yml), job `verify-all`). A skipped gate
counts as red. That is deliberate fail-closed behavior: a gate that quietly
did not run looks exactly like a gate that passed unless something forces the
difference. One narrow exception exists: for an advisory Dependabot PR,
`action-pins` can narrow the run to one area, and `verify-all` then checks
only that area. [CI pipeline](../ci-pipeline.md#when-it-runs) explains the
scoping.

Three jobs run outside the umbrella because they run only on pull requests
(`if: github.event_name == 'pull_request'` on `commitlint` and `dco`).
`coverage-comment` uses a slightly different condition,
`${{ !cancelled() && github.event_name == 'pull_request' }}`
([`ci.yml`](../../.github/workflows/ci.yml), job `coverage-comment`), so it
also runs after an upstream failure. On a push to `main` all three are
skipped, and `verify-all` would correctly read that skip as red.
`TestVerifyAllIsTheUmbrella` allows exactly these three to sit outside it.

| Check | Where it runs | Require it? |
| --- | --- | --- |
| `verify-all` | every run | Yes. It stands for every gate in its `needs:` list. |
| `commitlint` | PRs only | Yes. Checks the PR's commit messages against the Conventional Commits format (`type(scope): subject`). |
| `dco` | PRs only | Yes. Checks for a DCO (Developer Certificate of Origin) sign-off line on the PR's commits. |
| `coverage-comment` | PRs only | No. It posts a best-effort coverage comment, has `continue-on-error: true` and never gates a merge. |

### Check names are job names, not job keys

GitHub lists a check under the job's `name:` field when the job has one. The
key in `ci.yml` and the `name:` differ for these jobs *(unverified: GitHub's
naming rule is not provable from the repository, but the `name:` values are in
[`ci.yml`](../../.github/workflows/ci.yml))*:

| Job key | `name:` value, the string to require |
| --- | --- |
| `verify-all` | `verify-all (executed-verification umbrella)` |
| `device-live` | `device-live (SNMP integration)` |
| `path-raw-live` | `path-raw-live (CAP_NET_RAW)` |
| `rca-eval` | `rca-eval (BLOCKING — floors 0.85/0.85)` |
| `report-pdf` | `report-pdf (offline Unicode and complete output)` |
| `kyverno-admission` | `kyverno-admission (RTO-12)` |
| `ebpf-kernel-matrix` | `ebpf-kernel-matrix (<kernel>)`, one per entry of its `matrix` (a list that makes GitHub run the job once per value): `5.15`, `6.6`, `6.6-lockdown` |
| `ebpf-image-live` | `ebpf-image-live (EBPF-004)` |
| `e2e` | `e2e (release image, production auth, two tenants)` |
| `first-data` | `first-data (evaluation stack from a clean checkout)` |
| `nms-vendor-live` | `nms-vendor-live (LibreNMS and Zabbix)` |
| `netbox-live` | `netbox-live (NetBox tenant mapping)` |
| `integration` | `integration (<lane>)`, one per lane: `control-a`, `control-b`, `flow`, `bgp`, `device-flowstore`, `canary-silo`, `rest`, `test-module` |
| `web-build` | `web-build (typecheck, production bundle and control compile)` |
| `image-scan` | `image-scan (<component>)`, one per scanned image |
| `compose-render` | `compose-render (OPS-006)` |

Every other job has `name:` equal to its key. `commitlint`, `dco` and
`coverage-comment` are among them.

This matters for the umbrella. If GitHub reports the umbrella as
`verify-all (executed-verification umbrella)`, a required context spelled
`verify-all` never matches a running check, and the merge button waits for a
check that never reports. Copy the exact name that GitHub shows on a recent
PR into the required-checks box. The
[receipt exporter](#receipt-exporter-checks-the-displayed-name) checks this
same display name.

### Listing every job instead

Some auditors want every job named. `ci.yml` has 54 top-level jobs: 53
specialist jobs and `verify-all`. Each job's gate is described in
[CI pipeline](../ci-pipeline.md#the-jobs-by-stage), which is the home for that
list. If you list jobs yourself, expand the matrix entries in the table above
and keep the list in sync with the workflow. A job you forget to list is
advisory again. With `verify-all` required you do not need to list the jobs
it already covers, but you still need `commitlint` and `dco`, because they
sit outside it.

The manual `ci-speed-prefix-qualification.yml` workflow is outside `ci.yml`,
is not required, and never replaces `ci.yml` or `verify-all` (its own header
says so: [`ci-speed-prefix-qualification.yml`](../../.github/workflows/ci-speed-prefix-qualification.yml)).
The prefix proof that earlier ran there now runs in the parallel
`integration-prefix` job, which `verify-all` requires.

### Receipt exporter checks the displayed name

`export-receipts.sh` requires
`verify-all (executed-verification umbrella)` together with `commitlint`
and `dco` ([`export-receipts.sh`](../../scripts/export-receipts.sh)). Its
offline self-test accepts the displayed name and rejects the short job key
`verify-all`. The receipt remains a record of the live GitHub setting; run
the exporter with authenticated `gh` before treating that setting as verified.

## How the release gate works

A **tag** is a named pointer to one exact commit: `v1.2.3` names the source a
release is built from. Pushing a `v*` tag does not trigger `ci`, because
`ci.yml` runs only on pushes to `main`, pull requests and manual dispatch. The
release workflow cannot wait for its own CI, so `require-green-ci` looks up the
`ci` run for the tagged commit through the GitHub Actions [API](../glossary.md#api)
(`ci.yml/runs?head_sha=<the tag's commit>&event=push&branch=main`), then checks
the latest matching main-push run. A green PR, branch or manual run for the
same commit cannot authorize a release.

| What it finds | What `require-green-ci` does |
| --- | --- |
| A run that completed with `success` | Passes, then checks the stored built-in [RCA](../glossary.md#rca) (root-cause analysis) evaluation report from that run. |
| A run that completed with any other result | Fails before any release artifact is built. |
| A run still in progress | Waits 30 seconds and asks again, up to 60 times (about 30 minutes). If it is still not finished, it fails with a timeout. |
| No main-push run for that commit | Fails and tells you to push the commit to `main` before tagging it. |

It also refuses a manual dispatch against a branch: the ref must be a tag.

The next job, `completeness-release-gate`, runs only after `require-green-ci`
passes. It applies the **capability ledger** (the repository's record of which
shipped capabilities have proof) to the tag through
[`release_completeness_verdict.sh`](../../scripts/release_completeness_verdict.sh).
For branch protection you need two facts: a `v0.x` tag with acknowledged gaps
still publishes, and every other tag with gaps is refused. The `images`,
`binaries`, `publish-chart` and `packages` jobs all depend on this chain. The
full tag rules, pre-release handling and the tag and publish commands are in
[Releasing](../releasing.md); this page does not repeat them.

## Failure modes

| You see | Why | What to do |
| --- | --- | --- |
| A red PR merges | Branch protection is off, `verify-all` is not required, or the required name does not match a running check. | Check the rule against [Which checks to require](#which-checks-to-require). |
| The merge button waits forever on a required check | The required string is a job key where a `name:` exists, or the job was renamed. | Copy the name GitHub shows on a recent PR. |
| `verify-all is RED — non-green gates: ...` in the job log | A gate failed or was skipped. | Fix the named gate. |
| Release fails with "no ci run exists" | The tagged commit never ran `ci`. | Push the commit to `main` first, then tag it. |
| Release fails with "timed out waiting for ci" | `ci` was still running after about 30 minutes. | Wait for it to finish, then re-run the release. |
| Release refused on the ledger | A non-`v0.x` tag has acknowledged gaps, or the ledger is invalid. | Read the blocking rows in the job log. |
