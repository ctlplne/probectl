# Main Ruleset and release gating

> - **Kind:** Operations
> - **What it is:** The live GitHub Ruleset for direct commits to `main`, the post-push CI receipt, and the exact-SHA release gate.
> - **Why it exists:** A direct push lands before CI finishes, so publication needs an exact-commit green receipt and operators need an honest account of the live GitHub rule.
> - **Use it when:** Auditing a main push, qualifying a release, or changing GitHub repository rules.
> - **Read before:** [CI pipeline](../ci-pipeline.md).
> - **Read after:** [Releasing](../releasing.md).

## The approved direct-main path

The design-partner program commits directly to `main`. A maintainer signs the
commit and adds a DCO sign-off, then pushes. The GitHub Ruleset on `main`
requires signed commits and disallows deletion and non-fast-forward pushes.
The active Ruleset was read from GitHub on 2026-12-07; its branch rule had no
bypass actors. `scripts/export-receipts.sh` rereads that live setting, rather
than trusting this dated observation. It rejects an inactive, bypassable, or
non-main rule. The receipt fails closed if the rule or current green CI is
missing. The classic branch-protection endpoint can return 404 even
when a Ruleset is active.

A direct push lands **before** its CI run finishes. The Ruleset cannot require
that same run to pass before accepting the push. A red commit can therefore
sit on `main` until it is fixed. Watch the exact commit's `ci` run and do not
qualify or tag it while red. `main-commit-policy` checks the pushed commit
range for DCO trailers and Conventional Commit headers. It is a dependency
of `verify-all`, which goes red if any required job fails or is skipped.
The PR-only `commitlint` and `dco` jobs still check PR contributions, but
they are not the direct-main gate.

The repo can test its workflow and read GitHub's Ruleset; it cannot make CI
pre-block a direct push. To require pre-merge CI, change the operating model
to PRs with required checks and reviews, then update this runbook, the receipt
exporter, and the CI policy tests together. The approved program currently
uses direct `main` commits.

## Verify the live rule and CI receipt

Run `SELFTEST=1 bash scripts/export-receipts.sh` to exercise rejection cases
without network access. With authenticated `gh`, run
`REPO=OWNER/probectl OUT=/secure/output bash scripts/export-receipts.sh` after
the current main-push `ci` run concludes green. The exporter reads the default
branch and all active branch Rulesets, stores `main-ruleset.json`, and requires
an explicit empty bypass list, a main selector, signatures, no deletion, and
no force pushes. It then downloads `verify-all-summary.json` and the
coverage receipt from a successful `ci` push run for the **exact current
main SHA**. It refuses an older, PR, manual, incomplete, or non-green run.
The bundle is a post-push receipt, not proof that CI blocked the push.

`TestVerifyAllIsTheUmbrella` checks that `main-commit-policy` and the
verification jobs remain dependencies of `verify-all`. The receipt exporter
checks the external GitHub setting; the Go test cannot read that setting.

## Release gate

`require-green-ci` in `release.yml` looks up the latest `ci` main-push run for
the exact tag commit. It accepts only a completed successful run, waits up to
about 30 minutes for an in-progress run, and rejects a missing or red run.
It also checks the saved [RCA](../glossary.md#rca) report. The publishing jobs depend on this job
and `completeness-release-gate`. This gate protects publication even if a
bad commit already landed on `main`. A green PR or manual run does not count.

Release tags also have a GitHub tag Ruleset. The live tag rule read on
2026-12-07 has a RepositoryRole bypass actor (`actor_id: 5`). That limits
what the tag rule alone proves. The release workflow's exact-SHA green CI
gate remains mandatory for its publishing path; separately audit any manual
tag or release privileges.

## Failure modes

| You see | Cause | Action |
| --- | --- | --- |
| Main push CI is red | A verification or commit-policy job failed | Fix on `main`, push a new signed and signed-off commit, wait for its exact-SHA green run. |
| Exporter rejects the Ruleset | The main rule is inactive, bypassable, missing a required rule, or cannot be read | Inspect GitHub Settings → Rules → Rulesets and rerun the exporter. |
| Exporter rejects the CI receipt | The run is old, not a main push, red, missing artifacts, or has skipped gates | Inspect the exact-SHA `ci` run and repair the named job. |
| Release says no CI run or red CI | The tag points at an unqualified commit | Wait for or repair main-push CI before publishing. |
