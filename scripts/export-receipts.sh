#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# export-receipts.sh — TEST-011 (receipts half) / data-room receipts bundle.
#
# Exports the evidence for main's live ruleset and post-push CI into a dated
# data-room bundle: the active direct-main ruleset, the current-main green
# verify-all summary, and the coverage report. It reads from GitHub
# (needs `gh` authenticated) — it does not invent receipts; it captures the
# actual current state.
#
#   REPO=owner/probectl ./scripts/export-receipts.sh
set -euo pipefail

die() {
  echo "export-receipts: $*" >&2
  exit 1
}

download_required_artifact() {
  local run_id="$1"
  local name="$2"
  local out="$3"
  gh run download "$run_id" --repo "$REPO" --name "$name" --dir "$out" ||
    die "required artifact ${name} was not downloadable from run ${run_id}"
}

require_file() {
  local path="$1"
  [ -s "$path" ] || die "required receipt file is missing or empty: ${path}"
}

validate_main_ruleset() {
  local path="$1"
  python3 - "$path" <<'PY'
import json
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as f:
    data = json.load(f)

if data.get("target") != "branch" or data.get("enforcement") != "active":
    raise SystemExit("main ruleset must target branches with active enforcement")
if data.get("bypass_actors") != []:
    raise SystemExit("main ruleset must have an explicit empty bypass list")
refs = (data.get("conditions") or {}).get("ref_name") or {}
main_refs = {"~DEFAULT_BRANCH", "refs/heads/main", "main"}
if not main_refs.intersection(refs.get("include") or []) or main_refs.intersection(refs.get("exclude") or []):
    raise SystemExit("main ruleset must include and not exclude main")
rules = {rule.get("type") for rule in data.get("rules") or [] if isinstance(rule, dict)}
required = {"deletion", "non_fast_forward", "required_signatures"}
missing = sorted(required - rules)
if missing:
    raise SystemExit("main ruleset is missing required protections: " + ", ".join(missing))
if "pull_request" in rules:
    raise SystemExit("main ruleset requires PRs, contrary to the approved direct-main workflow")
PY
}

validate_verify_summary() {
  python3 - "$1" <<'PY'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as f:
    jobs = json.load(f)
if not isinstance(jobs, dict) or len(jobs) < 51:
    raise SystemExit("verify-all receipt does not contain the required gate results")
required = {"action-pins", "main-commit-policy", "secret-scan", "dependency-scan",
            "integration", "cross-tenant-isolation", "image-scan", "sbom",
            "coverage", "e2e"}
if not required.issubset(jobs):
    raise SystemExit("verify-all receipt is missing critical gates: " +
                     ", ".join(sorted(required - jobs.keys())))
bad = sorted(name for name, job in jobs.items()
             if not isinstance(job, dict) or job.get("result") != "success")
if bad:
    raise SystemExit("verify-all receipt has non-green gates: " + ", ".join(bad))
PY
}

export_receipts() {
  REPO="${REPO:-ctlplne/probectl}"
  OUT="${OUT:-dataroom-receipts-$(date -u +%Y%m%d)}"
  mkdir -p "$OUT"

  echo "exporting receipts for $REPO -> $OUT/" >&2

  local default_branch
  default_branch="$(gh api "repos/${REPO}" --jq .default_branch)"
  [ "$default_branch" = main ] || die "repository default branch is not main"

  # 1. Read the actual active Rulesets. Classic branch protection can be 404
  #    while a Ruleset protects main. This direct-main policy enforces signed,
  #    non-rewritten history; CI is checked after push, not before it lands.
  gh api --paginate --slurp "repos/${REPO}/rulesets?includes_parents=true&per_page=100" > "$OUT/rulesets-index.json"
  require_file "$OUT/rulesets-index.json"
  local ruleset_ids id found
  ruleset_ids="$(python3 - "$OUT/rulesets-index.json" <<'PY'
import json
import sys
pages = json.load(open(sys.argv[1], encoding="utf-8"))
if not isinstance(pages, list) or any(not isinstance(page, list) for page in pages):
    raise SystemExit("invalid paginated ruleset response")
for page in pages:
    for rule in page:
        if isinstance(rule, dict) and rule.get("target") == "branch" and rule.get("enforcement") == "active":
            ident = rule.get("id")
            if type(ident) is int and ident > 0:
                print(ident)
PY
)"
  found=false
  for id in $ruleset_ids; do
    gh api "repos/${REPO}/rulesets/${id}?includes_parents=true" > "$OUT/ruleset-${id}.json" ||
      die "cannot read active branch ruleset ${id}"
    if validate_main_ruleset "$OUT/ruleset-${id}.json"; then
      cp "$OUT/ruleset-${id}.json" "$OUT/main-ruleset.json"
      found=true
      break
    fi
  done
  [ "$found" = true ] || die "no active no-bypass signed/non-rewritten Ruleset covers main"

  # 2. Bind the green receipt to the exact current main commit and a push run.
  #    An older green run or a PR run cannot certify a newer red main head.
  local main_sha run_id run_json
  main_sha="$(gh api "repos/${REPO}/git/ref/heads/main" --jq .object.sha)"
  [[ "$main_sha" =~ ^[0-9a-f]{40}$ ]] || die "invalid main commit SHA"
  run_json="$(gh run list --repo "$REPO" --workflow ci.yml --branch main \
    --commit "$main_sha" --event push --limit 1 \
    --json databaseId,status,conclusion --jq '.[0]')"
  run_id="$(python3 - "$run_json" <<'PY'
import json
import sys
run = json.loads(sys.argv[1])
if not isinstance(run, dict) or run.get("status") != "completed" or run.get("conclusion") != "success":
    raise SystemExit("latest exact-SHA main-push ci run is not completed and green")
ident = run.get("databaseId")
if type(ident) is not int or ident <= 0:
    raise SystemExit("latest exact-SHA main-push ci run has no valid ID")
print(ident)
PY
)" || die "latest exact-SHA main-push ci run is not completed and green"
  [ -n "${run_id:-}" ] && [ "$run_id" != null ] ||
    die "no green main-push ci.yml run found for ${main_sha}"

  # 3. Required receipts from that run. These names mirror ci.yml upload-artifact
  #    declarations; do not silently skip them.
  download_required_artifact "$run_id" verify-all-receipt "$OUT"
  require_file "$OUT/verify-all-summary.json"
  validate_verify_summary "$OUT/verify-all-summary.json"

  download_required_artifact "$run_id" coverage-receipt "$OUT"
  require_file "$OUT/coverage.out"
  require_file "$OUT/coverage-summary.txt"

  # Do not label a completed bundle "current main" if main moved during the
  # downloads. Re-running will bind the receipt to the new head.
  [ "$(gh api "repos/${REPO}/git/ref/heads/main" --jq .object.sha)" = "$main_sha" ] ||
    die "main moved while exporting receipts; retry"

  cat > "$OUT/README.md" <<EOF
# Data-room receipts bundle ($(date -u +%Y-%m-%d))

- main-ruleset.json — an active no-bypass main Ruleset requiring signatures,
  no deletion and no force pushes — TEST-001. Direct pushes are allowed; this
  receipt does not claim CI blocked the push.
- verify-all-summary.json — the per-gate receipt from a successful main-push
  ci run for ${main_sha} (run ${run_id}) — TEST-006/009. This is a post-push
  check; release.yml gates publication on an exact-SHA green main-push run.
- coverage.out and coverage-summary.txt — the declared-floor coverage report —
  TEST-003/004.

Generated by scripts/export-receipts.sh against ${REPO}.
EOF

  echo "done: $OUT/" >&2
}

selftest() {
  local tmp bin log
  tmp="$(mktemp -d)"
  bin="$tmp/bin"
  log="$tmp/gh.log"
  mkdir -p "$bin"
  SELFTEST_TMP="$tmp"
  trap 'rm -rf "$SELFTEST_TMP"' EXIT

  cat > "$bin/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "${GH_LOG:?}"
if [ "$1" = "api" ]; then
  if [ "$2" = "--paginate" ] && [ "$3" = "--slurp" ]; then
    printf '[[{"id":7,"target":"branch","enforcement":"active"}]]\n'
  elif [ "$2" = "repos/example/probectl" ]; then
    printf '%s\n' "${GH_DEFAULT_BRANCH:-main}"
  elif [ "$2" = "repos/example/probectl/rulesets/7?includes_parents=true" ]; then
    case "${GH_BAD_RULESET:-}" in
      bypass)
        printf '{"target":"branch","enforcement":"active","bypass_actors":[{"actor_id":5}],"conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_signatures"}]}\n' ;;
      missing-signatures)
        printf '{"target":"branch","enforcement":"active","bypass_actors":[],"conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"}]}\n' ;;
      wrong-branch)
        printf '{"target":"branch","enforcement":"active","bypass_actors":[],"conditions":{"ref_name":{"include":["other"],"exclude":[]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_signatures"}]}\n' ;;
      require-pr)
        printf '{"target":"branch","enforcement":"active","bypass_actors":[],"conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_signatures"},{"type":"pull_request"}]}\n' ;;
      inactive)
        printf '{"target":"branch","enforcement":"evaluate","bypass_actors":[],"conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_signatures"}]}\n' ;;
      *)
        printf '{"target":"branch","enforcement":"active","bypass_actors":[],"conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_signatures"}]}\n' ;;
    esac
  elif [ "$2" = "repos/example/probectl/git/ref/heads/main" ]; then
    if [ "${GH_MOVED_MAIN:-}" = "1" ] &&
      [ "$(grep -c '^api repos/example/probectl/git/ref/heads/main ' "$GH_LOG")" -gt 1 ]; then
      printf 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n'
    else
      printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n'
    fi
  else
    exit 67
  fi
  exit 0
fi
if [ "$1" = "run" ] && [ "$2" = "list" ]; then
  if [ "${GH_STALE_RUN:-}" = "1" ] && [[ " $* " == *" --commit aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa "* ]]; then
    printf 'null\n'
    exit 0
  fi
  if [ "${GH_PR_ONLY:-}" = "1" ] && [[ " $* " == *" --event push "* ]]; then
    printf 'null\n'
    exit 0
  fi
  if [ "${GH_RED_LATEST:-}" = 1 ]; then
    printf '{"databaseId":123456,"status":"completed","conclusion":"failure"}\n'
  elif [ "${GH_PENDING_LATEST:-}" = 1 ]; then
    printf '{"databaseId":123456,"status":"in_progress","conclusion":""}\n'
  else
    printf '{"databaseId":123456,"status":"completed","conclusion":"success"}\n'
  fi
  exit 0
fi
if [ "$1" = "run" ] && [ "$2" = "download" ]; then
  name=""
  dir=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --name)
        name="$2"
        shift 2
        ;;
      --dir)
        dir="$2"
        shift 2
        ;;
      *)
        shift
        ;;
    esac
  done
  [ -n "$name" ] && [ -n "$dir" ] || exit 64
  if [ "${GH_FAIL_ARTIFACT:-}" = "$name" ]; then
    exit 42
  fi
  case "$name" in
    verify-all-receipt)
      if [ "${GH_BAD_SUMMARY:-}" = 1 ]; then
        printf '{"action-pins":{"result":"success"},"lint-go":{"result":"failure"}}\n' > "$dir/verify-all-summary.json"
      else
        python3 - "$dir/verify-all-summary.json" <<'PY'
import json
import sys
names = ["action-pins", "main-commit-policy", "secret-scan", "dependency-scan",
         "integration", "cross-tenant-isolation", "image-scan", "sbom",
         "coverage", "e2e"] + [f"other-gate-{i}" for i in range(41)]
with open(sys.argv[1], "w", encoding="utf-8") as handle:
    json.dump({name: {"result": "success"} for name in names}, handle)
PY
      fi
      ;;
    coverage-receipt)
      printf 'mode: set\n' > "$dir/coverage.out"
      printf 'total: 80.0%%\n' > "$dir/coverage-summary.txt"
      ;;
    *)
      exit 65
      ;;
  esac
  exit 0
fi
exit 66
EOF
  chmod +x "$bin/gh"

  GH_LOG="$log" PATH="$bin:$PATH" REPO=example/probectl OUT="$tmp/out" SELFTEST= "$0" >/dev/null
  require_file "$tmp/out/main-ruleset.json"
  require_file "$tmp/out/verify-all-summary.json"
  require_file "$tmp/out/coverage.out"
  require_file "$tmp/out/coverage-summary.txt"
  grep -q -- "--name coverage-receipt" "$log" ||
    die "selftest did not request coverage-receipt"
  if grep -q -- "--name coverage --" "$log"; then
    die "selftest saw stale coverage artifact name"
  fi

  if GH_LOG="$tmp/fail.log" PATH="$bin:$PATH" REPO=example/probectl OUT="$tmp/fail" \
    GH_FAIL_ARTIFACT=coverage-receipt SELFTEST= "$0" >/dev/null 2>&1; then
    die "selftest expected missing coverage-receipt download to fail"
  fi
  for bad in bypass missing-signatures wrong-branch require-pr inactive; do
    if GH_LOG="$tmp/${bad}.log" PATH="$bin:$PATH" REPO=example/probectl OUT="$tmp/${bad}" \
      GH_BAD_RULESET="$bad" SELFTEST= "$0" >/dev/null 2>&1; then
      die "selftest expected ${bad} main ruleset to fail"
    fi
  done
  for bad in GH_STALE_RUN GH_PR_ONLY GH_MOVED_MAIN GH_BAD_SUMMARY GH_DEFAULT_BRANCH GH_RED_LATEST GH_PENDING_LATEST; do
    if env GH_LOG="$tmp/${bad}.log" PATH="$bin:$PATH" REPO=example/probectl OUT="$tmp/${bad}" \
      "$bad=1" SELFTEST= "$0" >/dev/null 2>&1; then
      die "selftest expected ${bad} to refuse a stale or PR-only CI receipt"
    fi
  done
  echo "export-receipts selftest: OK" >&2
}

if [ "${SELFTEST:-}" = "1" ]; then
  selftest
else
  export_receipts
fi
