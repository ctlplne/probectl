# Exact-source evidence receipts

> - **Kind:** Reference
> - **What it is:** The reference for `scripts/evidence_receipt.py`, the tool that seals a release proof into one JSON file (a receipt), checks it later, and rolls receipts up into a status for each claim ID. A worked example follows the mechanism.
> - **Why it exists:** A passing test only shows that it passed on some machine at some time. A release claim is only current if the proof names the exact Git commit, was made from a clean checkout, and still has its original artifacts.
> - **Use it when:** You record the result of a release proof, you check whether a claim still holds at the current commit, or you read a status such as `STALE_SHA`.
> - **Read before:** [Claims register guide](claims/register-guide.md) — the register decides which sentences in the docs need a claim.
> - **Read after:** [Makefile](../Makefile) — the `evidence-receipt-gate` and `release-claim-gate` targets, which `lint` and `journey-e2e` depend on.

## How it works

A **receipt** is one JSON file that binds a run to the source it ran against. A **claim ID** is the identifier of one release claim, such as a feature (`F50`), a strategic need (`N1`) or a work item (`BL-001`). A **Git SHA** is the 40-character hash that names one commit. `HEAD` is the commit your checkout is on now. The tool has four commands and one self-test:

| Command | What it does |
| --- | --- |
| `seal` | Reads a draft JSON file and your artifact files. Reads the Git state of the repository. Writes the receipt. |
| `verify` | Re-checks a receipt and prints its strict status. By default it exits non-zero unless the status is `VERIFIED_LIVE_CURRENT_HEAD`. Use `--inspect` to print a non-current status without failing. |
| `query` | Lists every valid receipt under a directory that names one claim ID, with each receipt's strict status. |
| `index` | Gives each claim ID one strict status and writes the result as JSON. With `--catalog`, it covers every claim in the catalog. Without it, it covers only the claim IDs that valid receipts name. |
| `selftest` | Builds a throwaway Git repository. It seals one passing receipt, proves a clean receipt is promoted, `query` finds it, and `index` marks an unreceipted catalog claim `UNVERIFIED` while keeping `kind` and `owner`. Contradictory current receipts raise an error. It checks default `verify` fails for `FAILED`, `CURRENT_CHECKOUT_DIRTY` and `STALE_SHA`, while explicit `--inspect` prints them successfully. A dirty checkout blocks promotable `seal`, and a changed artifact is refused. It does not exercise `--record-dirty` or `NON_PROMOTABLE_DIRTY`. |

### What `seal` does

1. It refuses to overwrite an existing output file. A receipt is immutable.
2. It checks the draft: `receipt_id`, `profile`, `started_at`, `completed_at` and `result` must be non-empty strings. `result` must be `pass`, `fail` or `error`. `claims` must be a non-empty list with no duplicates. `thresholds` and `dependencies` must be non-empty objects.
3. It reads the Git state of `--repo` (default `.`): the commit SHA, the tree SHA, the branch, and whether the checkout has uncommitted or untracked files.
4. It refuses a dirty checkout unless you pass `--record-dirty`. A receipt recorded with that flag keeps `dirty: true` and can never be promoted.
5. It hashes every `--artifact` with [SHA-256](glossary.md#sha-256). Each artifact must be a file that sits in the same directory as the output receipt, and no two artifacts may share a file name. The receipt stores each artifact by its file name only, so `verify` looks for it beside the receipt.
6. It computes a SHA-256 over the canonical form of the whole envelope (its JSON with keys sorted and no extra spaces, so equal content always gives equal bytes) and stores it as `integrity.canonical_payload_sha256`.

The envelope has these top-level fields: `schema` (`probectl.evidence-receipt/v1`), `receipt_id`, `claims` (sorted), `source`, `run`, `environment`, `dependencies`, `thresholds`, `artifacts` (path, byte size and SHA-256 of each), `notes` and `integrity`. If the draft has no `environment`, `seal` records the host platform and Python version.

### What `verify` does

`verify` loads the receipt and refuses it if the schema, the claims, the source block, the run block or the integrity hash is wrong. It then re-reads each named artifact and refuses the receipt if a file is missing or its size or SHA-256 changed. Last, it compares the receipt with the current checkout and prints one strict status.

The command succeeds only for `VERIFIED_LIVE_CURRENT_HEAD` unless `--inspect` is set. `--require-current` remains an accepted synonym for the strict default, so existing scripts continue to work. `--inspect` is for reading status, not for CI gates.

### The strict statuses

The first row that matches wins.

| Status | It means |
| --- | --- |
| `FAILED` | The recorded run result is `fail` or `error`. |
| `NON_PROMOTABLE_DIRTY` | The run was recorded from a dirty checkout with `--record-dirty`. |
| `CURRENT_CHECKOUT_DIRTY` | The receipt is clean, but your checkout now has uncommitted or untracked files. |
| `STALE_SHA` | The receipt is clean, but `HEAD` is a different commit now. |
| `VERIFIED_LIVE_CURRENT_HEAD` | A passing, clean receipt names the current `HEAD`, and the checkout is clean. |

`index` adds one more status, `UNVERIFIED`, for a catalog claim that no valid receipt names. When a claim has several receipts, `index` reports the first of these that any receipt has: `VERIFIED_LIVE_CURRENT_HEAD`, `CURRENT_CHECKOUT_DIRTY`, `NON_PROMOTABLE_DIRTY`, `FAILED`, `STALE_SHA`. If clean receipts at the current commit disagree about the result, `index` stops with an error instead of ranking them.

`query` and `index` skip files that are not valid receipts, so they are safe to point at a directory that holds other JSON.

## A running example

The commands below ran at this commit in a scratch directory. The scratch directory held a one-file Git repository (`repo/`) and a bundle directory (`receipts/e2e/`). Output that contains a 40-character Git SHA shows `<git-sha>` in its place.

Write the artifact and the draft. Place both in the same directory as the receipt:

```sh
echo PASS > receipts/e2e/e2e.log
```

```json
{
  "receipt_id": "e2e-example",
  "claims": ["F50", "BL-001"],
  "profile": "real-store-e2e",
  "started_at": "2026-12-01T12:00:00Z",
  "completed_at": "2026-12-01T12:08:00Z",
  "result": "pass",
  "dependencies": {"postgres": "16", "kafka": "3.9.0"},
  "thresholds": {"cross_tenant_records": 0, "correlated_incidents": 1}
}
```

Seal it. A second seal to the same path is refused:

```sh
python3 scripts/evidence_receipt.py seal --repo repo \
  --draft receipts/e2e/draft.json \
  --artifact receipts/e2e/e2e.log \
  --output receipts/e2e/receipt.json
```

```text
{"path": "receipts/e2e/receipt.json", "receipt_id": "e2e-example"}
```

```text
evidence-receipt: refusing to overwrite immutable receipt: receipts/e2e/receipt.json
```

Verify and query it:

```sh
python3 scripts/evidence_receipt.py verify --repo repo --require-current receipts/e2e/receipt.json
python3 scripts/evidence_receipt.py query --repo repo --root receipts --claim F50
```

```text
{"receipt_id": "e2e-example", "status": "VERIFIED_LIVE_CURRENT_HEAD"}
[
  {
    "git_sha": "<git-sha>",
    "path": "receipts/e2e/receipt.json",
    "receipt_id": "e2e-example",
    "status": "VERIFIED_LIVE_CURRENT_HEAD"
  }
]
```

Index the receipts against the repository's release catalog:

```sh
python3 scripts/evidence_receipt.py index --repo repo --root receipts \
  --catalog docs/claims/release-catalog.json \
  --output receipts/claim-status-index.json
```

The catalog holds 167 claims. The index gave 2 of them `VERIFIED_LIVE_CURRENT_HEAD` (`F50` and `BL-001`) and the other 165 `UNVERIFIED`.

The index file has the schema `probectl.claim-status-index/v1`, a `source` block (the Git state when `index` ran) and a `claims` list. Each row holds the `claim` ID, its `status`, an `evidence` list and, when the catalog gives them, `kind`, `owner` and `title`. Each `evidence` entry points to one receipt: `receipt_id`, `path`, `git_sha` and that receipt's own `status`. A claim ID that a valid receipt names but the catalog lacks still gets a row.

Now change the checkout, then commit, then tamper with the artifact. Each step demotes the same receipt:

| Step | Command | Result |
| --- | --- | --- |
| Edit a tracked file | `verify --require-current` | `receipt is not current strict proof: CURRENT_CHECKOUT_DIRTY`, exit 1 |
| Commit the edit | `verify --require-current` | `receipt is not current strict proof: STALE_SHA`, exit 1 |
| Inspect a stale receipt | `verify --inspect` | `{"receipt_id": "e2e-example", "status": "STALE_SHA"}`, exit 0 |
| Append a line to `e2e.log` | `verify` | `receipts/e2e/receipt.json: artifact changed: e2e.log`, exit 1 |

## Reference

### Seal flags

| Flag | Meaning |
| --- | --- |
| `--draft` | The draft JSON file. Required. |
| `--artifact` | An evidence file. Repeat it. At least one is required. |
| `--output` | The receipt path. Required. It must not exist. |
| `--repo` | The Git repository to bind the receipt to. Default `.`. |
| `--record-dirty` | Seal a receipt from a dirty checkout. It is reported as `NON_PROMOTABLE_DIRTY`. |

`verify` takes `--repo`, `--inspect` and the compatibility flag `--require-current`. The two mode flags are mutually exclusive. `query` takes `--root`, `--claim` and `--repo`. `index` takes `--root`, `--catalog`, `--output` and `--repo`. Without `--output`, `index` prints to standard output.

### The release catalog

[`docs/claims/release-catalog.json`](claims/release-catalog.json) lists every claim that must have an owner and a status: the features in the [product contract](contract/product-contract.json) (F1 to F58 today), the strategic needs N1 to N13, the work items BL-001 to BL-048, and every claim in the [claims register](claims/register.json). Each row has an `id`, an `owner` and a `kind`, and may have a `title`; `index` copies `kind`, `owner` and `title` into its output. The script fails when the catalog and those sources disagree, or when an id appears twice.

### The two gates

| Make target | Proves |
| --- | --- |
| `make evidence-receipt-gate` | The `selftest` command above passes. |
| `make release-claim-gate` | [`scripts/check_release_claim_catalog.py`](../scripts/check_release_claim_catalog.py) passes: the catalog covers every required claim once. |

Both are prerequisites of `make lint` and `make journey-e2e`. Read the recipes in the [Makefile](../Makefile).

## Limits

- The gates run only `selftest` and the catalog check. Nothing in the repository calls `seal`, so the repository produces no release receipt, and it holds no sealed `probectl.evidence-receipt/v1` file.
- `receipts/` is git-ignored ([`.gitignore`](../.gitignore)), so a clone does not have it. Continuous integration (CI) writes files there, such as `receipts/web-ux/rendered-a11y.json`, and uploads them. `evidence_receipt.py` did not seal those files.
- A receipt proves that artifacts and a commit match. It does not prove the artifacts are true. A reader still opens the artifact.
- The hash is not a signature. It is a plain SHA-256 without a key, so whoever can change a receipt and its artifacts can compute a new one that verifies. A receipt does not say who made it.
- `verify` exits non-zero for a stale, dirty or failed receipt by default. `--inspect` exits zero after printing those statuses; do not use it as a release gate.
