# Claims register

> - **Kind:** Reference
> - **What it is:** The guide to the claims register: the JavaScript Object Notation (JSON) file [`register.json`](register.json), the checker that reads it, the rule codes the checker prints, the one comment that exempts a line, and the 20 older honest-claim properties that the same gate still runs.
> - **Why it exists:** Documentation can promise things the code does not do. The register is a list of the promises the docs may make, each tied to the code that implements it and the test or gate that keeps it true. Without the list, nobody has to decide whether a new promise is true before it ships.
> - **Use it when:** The claims gate reports a `REG-*` or `DOCS-S*` code, you are writing a sentence that the gate flags, or you are adding or changing a registered claim.
> - **Read before:** [Docs style guide](../style-guide.md) — the rules for every page, including the governed words.
> - **Read after:** [CI pipeline](../ci-pipeline.md) — where the gate runs on every change, and [Evidence receipts](../evidence-receipts.md) — the sibling gate for release evidence.

## What the register is

The register is one JSON file, [`docs/claims/register.json`](register.json).
It records every **capability claim** that a governed page makes. A capability
claim is a sentence that says what probectl does or never does, for example a
sentence about outbound traffic or about how audit records are protected. The
register binds each claim to code that exists and to a proof that runs.
This page does not copy the claims. Open the register for them.

The file has five top-level keys (`register.json:2-15`):

| Key | What it holds |
| --- | --- |
| `version` | The schema number, `1`. |
| `purpose` | One sentence that names the checker and points here. |
| `governed` | The **governed surfaces**: file paths and glob patterns of the pages the gate reads. |
| `grammar` | One regular expression (regex) that matches claim-shaped language. |
| `claims` | The list of registered claims. |

The `governed` list holds `README.md`, `SECURITY.md`, `LICENSING.md`,
`CONTRIBUTING.md`, `docs/**/*.md`, `web/src/i18n/messages.ts`,
`analyzer/README.md` and `docs/guardrails.md` (`register.json:4-13`). The
checker expands each entry as a recursive glob from the repository root and
keeps only files (`claims_register_check.py:95-105`). This page is under
`docs/`, so it is governed too.

Each entry in `claims` has these fields:

| Field | Meaning | Required by the checker |
| --- | --- | --- |
| `id` | A unique name, such as `CLM-…` or `DOCS-S…`. | Yes, and unique (`claims_register_check.py:84-89`) |
| `kind` | `capability` or `legacy-property`. | No. Only `legacy-property` is read (`:182-186`) |
| `statement` | The claim in one sentence. | Yes (`:87-89`) |
| `pattern` | A regex for the sanctioned phrasing. Case is ignored. | No. An entry without one never covers a line (`:205-212`) |
| `surfaces` | The files allowed to assert the claim. | No, but a file outside this list is never covered by the claim (`:231-234`) |
| `code` | Paths that must exist, files or directories. | No (`:193-196`) |
| `proof` | The proofs that keep the claim true. | Yes, at least one (`:90-91`) |

## How the gate works

Two scripts make up the gate. [`scripts/check_docs_claims.sh`](../../scripts/check_docs_claims.sh)
is the driver. It first runs 20 fixed property checks (see
[The 20 older properties](#the-20-older-properties)), then runs
[`scripts/claims_register_check.py`](../../scripts/claims_register_check.py),
which reads the register (`check_docs_claims.sh:278-287`).

The checker applies one rule in three directions, plus a floor on the grammar.

**Direction A: every registered claim is real.** For each claim, every `code`
path must exist (`REG-STALE-CODE`), every `surfaces` entry must be a file
(`REG-STALE-SURFACE`), and every `proof` must resolve (`REG-BAD-PROOF`)
(`claims_register_check.py:191-201`). A proof has one of four kinds, written
`kind:target`:

| Proof | Resolves when | Code |
| --- | --- | --- |
| `make:<target>` | the `Makefile` has a line that starts `<target>:` | `:132-136` |
| `script:<path>` | the file exists | `:137-139` |
| `test:<path>[#Func]` | the path exists, and with `#Func` the text `func Func` appears in that file, or in the `*_test.go` files directly inside that directory | `:140-153` |
| `selftest-label:<label>` | the driver script has a line that starts with `<label>)`, which is a planted-failure case in its self-test | `:121-131` |

Any other kind is a `REG-BAD-PROOF` (`:154-155`). A proof shows that the
named artifact exists and is wired. It does not show that the artifact tests
the right thing. The bound test or gate carries that meaning.

**Direction B: every claim-shaped line is registered.** The checker reads
each line of each governed file. If the line matches `grammar`, it must have
either an exemption or a covering claim, or it is a `REG-UNCOVERED` error
(`:214-238`). A claim **covers** a line when two things are true: the file's
path is in the claim's `surfaces`, and the claim's `pattern` matches the line
(`:231-234`). Matching is per line and ignores case (`:115`, `:210`), so a
claim that spans two lines is not seen.

**Direction C: every registered claim is still asserted.** For each claim
with a `pattern`, the pattern must match somewhere in each surface file. If it
does not, the checker prints `REG-STALE-SURFACE` for that file. If the claim
lists surfaces and the pattern matches in none of them, the checker also prints `REG-STALE-PATTERN`
(`:240-255`). This stops the register from describing pages that no longer
say what it sanctions.

**The grammar floor.** `grammar` may be extended and may not be narrowed. The
checker holds a list of 12 token families that must still appear in the
register's grammar text (`claims_register_check.py:53-68`). A missing family
is a `REG-GRAMMAR-FLOOR` error (`:108-113`).

### Exempting a line

A line that matches the grammar but makes no product claim can carry an
inline marker:

```text
<!-- claim-exempt: reason text -->
```

The reason must contain at least one non-space character
(`claims_register_check.py:70`). The marker works only on a line that matches
the grammar, and it exempts that whole line (`:225-230`). The checker counts
exempt lines and prints the count, but only when the run passes (`:261-262`).
It does not judge the reason. Review is the only check on whether an exempt
line is honest.

### Rule codes

| Code | Raised when | Planted in the self-test |
| --- | --- | --- |
| `REG-UNCOVERED` | A grammar-matching line has no exemption and no covering claim. | Yes (`check_docs_claims.sh:611-615`) |
| `REG-STALE-CODE` | A claim's `code` path does not exist. | Yes (`:616-626`) |
| `REG-STALE-PATTERN` | A claim's pattern matches nothing in any of its surfaces. | Yes (`:627-638`) |
| `REG-BAD-PROOF` | A claim has no proof, an unknown proof kind, or a proof that does not resolve. | Yes (`:639-649`) |
| `REG-GRAMMAR-FLOOR` | The grammar lost one of the floor families. | Yes (`:650-658`) |
| `REG-STALE-SURFACE` | A surface is not a file, or a surface file no longer matches the claim's pattern. | No label of its own |
| `REG-BAD-REGISTER` | The register does not parse, has duplicate ids, lacks an `id` or `statement`, has a regex that does not compile, or a governed file cannot be read. | No label of its own |

The self-test (`./scripts/check_docs_claims.sh SELFTEST`) first builds a good
fixture tree that must pass, so a gate that fails on everything cannot pass
the test. It then plants each failure and requires the run to fail with an
output line that starts with that label (`check_docs_claims.sh:666-712`). The
labels are the 20 `legacy-property` ids read from the register by
`claims_register_check.py --list-legacy`, plus the five `REG-*` labels in the
table above (`:705-707`). Dropping a property from the register therefore
drops its planted failure from the self-test too.

## The 20 older properties

Entries of kind `legacy-property` carry the ids `DOCS-S01` to `DOCS-S19` and
`SEC-004`. They have no `pattern` and an empty `surfaces` list, so directions
B and C never use them. Their `code` paths must still exist, and their proof is
the `selftest-label` of the same id (`register.json`, the entries with that
kind). The shell driver checks each one by searching for exact strings or
patterns in named files, so a removal shows up as a failure with that id. The
table says what each checks. Line numbers are in
[`check_docs_claims.sh`](../../scripts/check_docs_claims.sh).

| Id | What fails the gate | Lines |
| --- | --- | --- |
| `DOCS-S01` | `internal/control/ai.go` loses `NewBuiltinModel` or `AIModelEnabled`. | 41-45 |
| `DOCS-S02` | Non-test Go under `internal`, `cmd` or `pkg` names an analytics or beacon SDK (software development kit), or a hardcoded vendor [API](../glossary.md#api) (application programming interface) address. | 47-55 |
| `DOCS-S03` | The README loses its two AI wording anchors, or the AI docs, the builtin model, the evaluation code or the egress gate lose the strings that back them. | 57-69 |
| `DOCS-S04` | Non-test Go under `internal`, `ee` or `cmd` defines an apply, enact or push remediation function, dials [SSH](../glossary.md#ssh) (Secure Shell), or edits or commits over NETCONF (a protocol for changing device configuration). | 71-78 |
| `DOCS-S05` | `internal/ebpf/bench_test.go` loses its 20,000 events-per-second floor. | 80-83 |
| `DOCS-S06` | The overhead, performance, capacity or cost pages lose the wording that labels their numbers as illustrative, reference or estimates. | 85-95 |
| `DOCS-S07` | The detection docs or code lose the confidence-scored signal wording, the `detector.confidence` attribute or the `Confidence` field. | 97-102 |
| `DOCS-S08` | The limitations page loses a non-goal phrase, `features.md` loses its F49 line, or a `/v1/marketplace` or `/v1/plugins` route appears in `internal/control`. | 104-114 |
| `DOCS-S09` | The [OTLP](../glossary.md#otlp) ([OpenTelemetry](../glossary.md#opentelemetry) Protocol) exporter loses `ExporterConfig` or the text `requires an endpoint URL`, or hardcodes an `api.`, `otel.` or `telemetry.` address. | 116-122 |
| `DOCS-S10` | `internal/control/devauth.go` loses `//go:build devauth`. | 124-128 |
| `DOCS-S11` | `ci.yml` or `ci-pipeline.md` loses the `no-devauth-in-release` guard strings. | 130-137 |
| `DOCS-S12` | The claims gate is no longer wired into the `Makefile`, `ci.yml` and `ci-pipeline.md`. | 139-145 |
| `DOCS-S13` | The README gains a customer count, an uptime promise or a battle-tested boast. | 147-153 |
| `DOCS-S14` | The README loses its "What probectl is not" section. | 155-158 |
| `DOCS-S15` | `limitations.md` loses its table of built but not yet served edges, a feature page loses its link to the table, or a docs page that discloses a built but unserved edge lacks that link. | 160-199 |
| `DOCS-S16` | `LICENSE`, `LICENSING.md` or the named docs lose the licence wording, or a stale pending-licence claim appears. | 201-214 |
| `DOCS-S17` | The quickstart pages gain a stopwatch promise, or the evaluation compose file stops gating success on readiness and non-empty sample topology. | 216-234 |
| `DOCS-S18` | The README, alerting or [RCA](../glossary.md#rca) (root cause analysis) docs state an unmeasured incident-time improvement, or lose the "design intent, not a measured outcome" wording. | 236-247 |
| `DOCS-S19` | The proof-of-value script loses its list of default and operator-enabled outbound paths, gains an unqualified claim of no outbound traffic or a competitor-absence claim, or names a competitor without a source link. | 249-267 |
| `SEC-004` | `SECURITY.md` stops naming the break-glass-gate bypass as in scope. | 269-276 |

## Worked example: register one claim

The example uses a scratch directory, a one-line page and a register that
holds only the real `governed` pattern and `grammar`, so the checker runs
against `/tmp/claims-demo` and never touches the repository. The output below
is the real output of `claims_register_check.py` at this commit. Run it from
the repository root. The sentence has a hidden exemption marker, because this
page is itself governed.

First create the scratch register.

```sh
REPO=$PWD
mkdir -p /tmp/claims-demo/docs && cd /tmp/claims-demo
python3 - "$REPO" <<'PY'
import json, sys
real = json.load(open(sys.argv[1] + "/docs/claims/register.json"))
json.dump({"version": 1, "governed": ["docs/**/*.md"],
           "grammar": real["grammar"], "claims": []},
          open("register.json", "w"))
PY
check() { python3 "$REPO/scripts/claims_register_check.py" --root . --register register.json; }
```

**Step 1: a claim-shaped line with no claim.** Save this one line as
`docs/new-page.md`:

> `This build adds phone-home telemetry to the collector.` <!-- claim-exempt: example sentence for the gate demonstration, no product claim -->

Run `check`. The checker prints the rule code, the file, the line number, the
sentence and a summary. The listing below cuts the output after the line
number so the sentence is not repeated here:

```sh
check 2>&1 | cut -d: -f1-3
```

```text
docs-claims-register: FAIL (1 violation(s))
REG-UNCOVERED: docs/new-page.md:1
```

The exit status is `1`. The phrase is in the grammar, the page is in
`governed`, and the register has no claim for it.

**Step 2: exempt the line, because it is not a claim.** Append the marker
`<!-- claim-exempt: example sentence, no product claim -->` to the sentence,
then run `check`:

```text
docs-claims-register OK (0 claims bound; 1 exempt line(s))
```

**Step 3: register the claim, with bad bindings.** Remove the marker. Add one
entry to `claims` in `register.json`: `id` `CLM-EXAMPLE`, `kind`
`capability`, `statement` `Example claim.`, `pattern` the governed word in the
sentence, `surfaces` `["docs/new-page.md"]`, `code`
`["internal/demo/missing.go"]` and `proof` `["make:no-such-target"]`. The page
is now covered, but the bindings point at nothing:

```text
docs-claims-register: FAIL (2 violation(s))
REG-STALE-CODE: CLM-EXAMPLE: bound code path 'internal/demo/missing.go' does not exist — the claim lost its implementation
REG-BAD-PROOF: CLM-EXAMPLE: make target 'no-such-target' not defined
```

**Step 4: make the bindings real.** Create an empty
`internal/demo/missing.go` and a `Makefile` that has a `no-such-target:`
line. Now `check` passes:

```text
docs-claims-register OK (1 claims bound; 0 exempt line(s))
```

**Step 5: the page stops saying it.** Replace the sentence in
`docs/new-page.md` with `Nothing here.` and run `check` again:

```text
docs-claims-register: FAIL (2 violation(s))
REG-STALE-SURFACE: CLM-EXAMPLE: surface 'docs/new-page.md' no longer contains this claim — remove the surface or restore the claim
REG-STALE-PATTERN: CLM-EXAMPLE: pattern matches nothing in any surface — the registered claim is no longer asserted anywhere
```

Delete `/tmp/claims-demo` when you are done. To run the real gate and its
self-test, from the repository root:

```sh
./scripts/check_docs_claims.sh SELFTEST && ./scripts/check_docs_claims.sh
```

The second command ends with
`check_docs_claims: honest-claim properties + claim register hold (see docs/claims/register.json)`
(`check_docs_claims.sh:717`).

## Adding or changing a claim

1. Write the docs sentence.
2. Run `./scripts/check_docs_claims.sh`. If it prints `REG-UNCOVERED`, the
   sentence is a capability claim. Decide whether it is true.
3. If it is true, add the page to the `surfaces` of an existing claim whose
   `pattern` matches it, or add a new entry. Give it a `pattern`, the `code`
   paths that implement it and a `proof` that keeps it true. A new entry also
   needs a row in [`release-catalog.json`](release-catalog.json), or the
   release gate below fails.
4. If it is not true, do not write the sentence.
5. If the line only uses a governed word and makes no product claim, such as
   a page that lists the governed words, add a `claim-exempt` marker with a
   reason.

Do not change `grammar` to make a line pass. The floor keeps the detector from
being narrowed, and extending it is a data change in the register.

## Where the gate runs

| Where | What runs |
| --- | --- |
| `make docs-claims-gate` | the self-test, then the real gate, then the docs link check and its self-test (`Makefile:517-520`) |
| `make lint` | the same pair, inside `lint-go` (`Makefile:451`, `:481`, `:491`) |
| Continuous integration (CI) | the same pair, in the step whose name begins "Docs/claims drift gate" (`.github/workflows/ci.yml:184-185`) |
| `make release-claim-gate` | [`scripts/check_release_claim_catalog.py`](../../scripts/check_release_claim_catalog.py), part of `make lint` (`Makefile:451`, `:457-459`) |

The release gate reads [`release-catalog.json`](release-catalog.json), the
product contract and the register. It requires that every id in the contract's
feature list, `N1` to `N13`, `BL-001` to `BL-048` and every register claim id
appears once in the catalog, that each catalog row has a non-empty `id`,
`owner` and `kind`, and that no catalog id is extra. For register claims, the
gate also checks the catalog kind against
[`completeness-denominator.json`](completeness-denominator.json): a claim in
that independent denominator is `capability` in the catalog; any other
register `capability` is `governed-claim` there; `legacy-property` keeps the
same kind. The release gate plants all three types of kind drift before
checking the live files (`scripts/test_release_claim_catalog.py`). The
completeness validator reads the catalog and two sibling policy files in this
folder, not the register (`internal/completeness/registry.go:21-31`).

## Reach limits

These limits are deliberate and known.

- **Phrasing inside a sanctioned file rides the existing claim.** Coverage is
  a path match plus a pattern match. A new line in a sanctioned file that
  reuses the pattern's phrasing is covered without a new review
  (`claims_register_check.py:36-40`, `:231-234`). New files and new phrasing
  families are always caught.
- **The grammar is a floor.** A capability claim worded entirely outside the
  grammar is not seen by direction B until the grammar is extended.
- **Bindings prove existence and wiring.** They do not prove meaning. The
  semantic proof lives in the bound tests and gates.
- **Exemptions are unreviewed by the checker.** It requires a reason and
  counts exempt lines, and it does not judge either.
- **One line at a time.** Direction B reads single lines. A sentence that
  wraps over two source lines is checked only on the line that carries the
  grammar word.
