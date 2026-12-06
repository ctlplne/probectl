# Complete CI qualification

> - **Kind:** Operations
> - **What it is:** The procedure for running the whole `ci.yml` workflow on one exact commit of `main`, the rules that pin that run to the commit, and how CI hands built container images from the jobs that build them to the jobs that scan and test them.
> - **Why it exists:** A push to `main` can be replaced by a newer push before its run finishes. A feature checkpoint or a release needs proof that the complete workflow passed on one named commit, with nothing cancelled, skipped or rebuilt differently along the way.
> - **Use it when:** You close a feature checkpoint, qualify a commit for release, or debug an image artifact that a scan or end-to-end job refused.
> - **Read before:** [CI pipeline](../ci-pipeline.md), for what the jobs are and what `verify-all` proves.
> - **Read after:** [Releasing](../releasing.md), for the tag procedure whose first gate requires a green `ci.yml` run on the tagged commit.

## What qualification means

A normal push to `main` runs `ci.yml` in its **development** mode. A newer
push can take the single pending slot, so a given commit may never get its own
run. A **qualification** run is the same workflow, started by hand, pinned to
one commit, with a lane no later push can replace. A job that was cancelled,
skipped or never executed counts as unverified, and a compile or image-build
pass alone is not enough.

The workflow keeps three modes, and `scripts/ci_qualification.py` computes
which one a run is in
([`qualification()`](../../scripts/ci_qualification.py)):

| Event | Mode | Rule |
| --- | --- | --- |
| `workflow_dispatch` on `refs/heads/main` | `full` | The input `qualification_sha` must equal the commit GitHub checked out. |
| push to `main` | `development` | The run must not carry a `qualification_sha`. |
| pull request | `pull-request` | The run must not carry a `qualification_sha`. |

Any other event or ref raises an error, so the job goes red and no
qualification is recorded. In every mode the checked-out commit must equal the
event's own SHA.

## Run a qualification

Dispatch the workflow on the exact current `main` commit:

```sh
git fetch origin main
candidate=$(git rev-parse origin/main)
gh workflow run ci.yml --ref main -f qualification_sha="$candidate"
gh run list --workflow ci.yml --event workflow_dispatch --commit "$candidate"
```

The second `gh` command lists the run so you can follow it. This page shows no
output for these commands: they call GitHub, and the repository holds no
recorded sample.

What happens inside, in order:

1. GitHub starts `ci.yml` on `main` with your `qualification_sha` input. The
   input is required (`required: true` in the workflow).
2. The `action-pins` job runs `scripts/ci_qualification.py --selftest`,
   `scripts/ci_image.py --selftest`, and then `scripts/ci_qualification.py`.
   The last one compares your input with the event SHA and the checked-out
   `HEAD`.
3. If `main` moved between your `git fetch` and the dispatch, GitHub checks
   out the new tip. Your input no longer equals it, the pin check fails, and
   the run does not qualify a different commit. Fetch again, capture the new
   candidate and dispatch again.
4. After the pin check, every job in the run checks out that run's event SHA
   (`ref: ${{ github.sha }}`), not a branch name.
5. Every other `ci.yml` job runs, and `verify-all` still requires every
   verification job on its list. See [CI pipeline](../ci-pipeline.md#the-jobs-by-stage).

A manual run has its own concurrency group, named after its run ID, from the
moment it is queued. Later pushes cannot replace it. Let the whole
qualification finish before you rely on its result.

What you should see: a green `verify-all` and an artifact named
`ci-qualification-<run-id>-<attempt>` (kept 90 days). Its `run.json` holds
`schema_version`, `mode` (`full`), `sha`, `event`, `ref`, `repository`,
`run_id`, `run_attempt` and `validated_at`.

This workflow publishes no image, release or tag. [Releasing](../releasing.md)
is the separate procedure for those. Its first job, `require-green-ci` in
[`release.yml`](../../.github/workflows/release.yml), requires a successful
`ci.yml` run on the exact tagged commit.

## How concurrency works on `main`

[`ci.yml`](../../.github/workflows/ci.yml) sets `cancel-in-progress: false` and
`queue: single`. A push to `main` uses one fixed lane identifier, so there is
one running run and one pending slot. A newer push replaces only the pending
slot. The running run always finishes. Pull requests use one lane per ref. A
manual, scheduled or tag run uses `protected-<run id>`, so it never shares a
lane. The workflow's own comment says the lane identifier is a constant
concurrency name, not a checkout pin, and that it was kept so an existing run
drained before the next began. A unit test in `scripts/ci_qualification.py`
asserts these lines.

Keep pushing while a full run finishes. The newest pending push then runs every
check. The previous cancellation controller (`ci-development.yml` and
`scripts/ci_development.py`) is gone, and the same test asserts both files stay
absent. How GitHub applies `queue: single` is GitHub's behaviour, described in
[its concurrency documentation](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#concurrency)
*(unverified here: GitHub's behaviour is outside this repository)*.

`codeql.yml` and `security-scan.yml` are separate workflows. They run on every
push to `main` and are not part of the `ci.yml` lane. `codeql.yml` gives each
run its own group, so none of its runs replaces another. `release.yml` is
unchanged by any of this.

## Early web build

The `web-build` job runs the typecheck, the production bundle, the bundle size
budget and a compile of the [control plane](../glossary.md#control-plane) with the real bundle embedded. It runs
early, so the image jobs can wait on it: `build-images` needs `web-build` and
`no-devauth-in-release`, and the release-image `e2e` job needs `build-images`.
The frontend audits, lint, full coverage and the both-theme rendered
accessibility job stay required, and they run independently of the early build.
The untagged control binary that `web-build` compiles only proves the bundle
embeds. It is never used as a core, `ee` or [FIPS](../glossary.md#fips) image.

## Image producers and consumers

`build-images` is a matrix with 13 components. Each producer builds the image
once and exports it two ways:

1. a complete linux/amd64 and linux/arm64 build as an Open Container Initiative (OCI) archive
   (`multiarch.tar`), with minimal provenance (`provenance: mode=min`);
2. the cached amd64 result as a single-platform Docker archive (`image.tar`).

Both exports use the exact commit, the edition (`core` or `ee`) and one source
build clock. The second export reuses that job's builder cache, so scanners and
the end-to-end job do not build another image.

`scripts/ci_image.py produce` then checks the OCI archive. It refuses unless
both platform configs and every layer descriptor match their digests, the
declared platform matches the config, the image carries this commit, component
and edition, and the OCI index holds exactly amd64 and arm64. It keeps the OCI
index and the provenance attestations in a receipt. It requires the Docker
archive's config digest to equal the multiarch amd64 config digest.

| Artifact | Contents | Retention |
| --- | --- | --- |
| `image-<component>-<sha>` | the amd64 Docker archive and its `image-proof.json` receipt | 7 days |
| `image-proof-<component>-<attempt>` | the platform and provenance receipt | 90 days |
| consumer receipts (for example `image-e2e-receipt-<attempt>`) | what a scan or end-to-end job verified | 90 days |

The consumers are the `image-scan` matrix and the production-auth `e2e` job.
Before `docker load`, each one runs `ci_image.py download` and `load`, which
verify the full archive hash, the source, the edition, the component and the
run. After the load they check the loaded image's ID and platform and tag that
exact ID. The download tries again only on [HTTP](../glossary.md#http) 429, 500, 502, 503 and 504, and
the script prints only the status code, never the signed artifact URL. All
image scan rows and their blocking severities stay, and so does the browser
worker's functional smoke proof.

A Docker archive alone never qualifies multiarch support: only the producer's
OCI receipt does. If the 7-day transfer artifact has expired, rerun the
producer job. A consumer never falls back to a registry image.

## Failure modes

| You see | Cause | What to do |
| --- | --- | --- |
| `full qualification requires the exact dispatched main SHA` in `action-pins` | `main` moved before dispatch, or you dispatched from another ref | Fetch, capture the new candidate, dispatch again from `main`. |
| `CI checkout must equal its exact GitHub event SHA` | The checkout is not the event commit | Re-run the workflow. A fresh checkout uses `github.sha`. |
| `development push cannot carry a manual qualification pin` (push) or `pull request cannot carry a manual qualification pin` (pull request) | A push or pull-request run received a `qualification_sha` | Do not pass `qualification_sha` outside a manual dispatch. |
| A scan or end-to-end job fails in `ci_image.py download` | The 7-day artifact expired, or the run was rerun without its producer | Rerun the `build-images` job for that component. |
| `transfer is not the exact multiarch amd64 image` | The Docker archive and the OCI build disagree | Rerun the producer. Do not edit the archive. |
| A required job shows cancelled or skipped | The run did not execute every check | Treat the commit as unqualified and dispatch again. |
