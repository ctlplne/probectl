#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# SUPPLY-009 + G-bc21fbb0: prove every declared shipped data/font asset
# exists, remains byte-identical to its recorded provenance digest, and
# appears in both generated attribution surfaces — and discover assets by
# CONTENT CLASS across the whole tracked tree, not by directory glob. An
# asset vendored anywhere is either declared third-party
# (third_party/vendored-assets.json) or declared first-party with an origin
# (third_party/first-party-assets.json) with a checked digest and source.
# Fonts and vendored geodata must be third-party-declared; synthetic MMDB and
# historical wire fixtures may be first-party. Undeclared assets, stale
# declarations, and incomplete provenance all fail.
#
# Self-tests (always run, plus available via the SELFTEST argument):
#  - a synthetic file list plants a font OUTSIDE the historically-globbed
#    directories and asserts the classifier refuses it undeclared;
#  - a planted missing-file manifest exercises the generator's fail-closed
#    path without moving or editing a real runtime asset.
set -euo pipefail

cd "$(dirname "$0")/.."

manifest="third_party/vendored-assets.json"
firstparty="third_party/first-party-assets.json"

# classify_and_check <files-list-file> <manifest> <first-party>
# The rule: font/vendored geodata classes must be third-party-declared;
# binary media, MMDB and wire fixtures must be declared in exactly one
# register with a checked digest and source. Declarations must exist in the
# tracked file list (both directions).
classify_and_check() {
  python3 - "$1" "$2" "$3" <<'PY'
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

files = [l.strip() for l in Path(sys.argv[1]).read_text().splitlines() if l.strip()]
fileset = set(files)
repo = Path.cwd().resolve()
manifest = json.loads(Path(sys.argv[2]).read_text())
firstparty = json.loads(Path(sys.argv[3]).read_text())

third = {a["path"] for a in manifest.get("assets", [])}
if not third:
    raise SystemExit("vendored asset gate: manifest has no assets")
first = {}
errors = []
shallow = subprocess.run(["git", "rev-parse", "--is-shallow-repository"],
                         capture_output=True, text=True, check=True).stdout.strip() == "true"
for a in firstparty.get("assets", []):
    path = a.get("path", "")
    pure = PurePosixPath(path)
    if not path or pure.is_absolute() or str(pure) != path or ".." in pure.parts or "\\" in path:
        errors.append(f"first-party path must stay normalized and repo-relative: {path}")
        continue
    if path in first:
        errors.append(f"duplicate first-party asset declaration: {path}")
    first[path] = a
    asset_path = Path(path)
    if asset_path.is_symlink() or not asset_path.resolve().is_relative_to(repo):
        errors.append(f"first-party asset must not be a symlink or leave the repository: {path}")
    if not a.get("origin", "").strip() or not a.get("reproduction", "").strip():
        errors.append(f"first-party entry without an origin/reproduction receipt: {path}")
    sources = a.get("source_paths")
    if not isinstance(sources, list) or not sources:
        errors.append(f"first-party entry without source paths: {path}")
    else:
        for source in sources:
            if not isinstance(source, str) or not source or str(PurePosixPath(source)) != source or \
                    PurePosixPath(source).is_absolute() or ".." in PurePosixPath(source).parts or \
                    "\\" in source or not Path(source).is_file() or Path(source).is_symlink():
                errors.append(f"first-party source path missing or unsafe: {path}: {source}")
    commit = a.get("source_commit", "")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        errors.append(f"first-party entry without a source commit: {path}")
    expected = a.get("sha256", "")
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        errors.append(f"first-party entry without a valid sha256: {path}")
    elif path in fileset and asset_path.is_file() and not asset_path.is_symlink():
        actual = hashlib.sha256(asset_path.read_bytes()).hexdigest()
        if actual != expected:
            errors.append(f"first-party sha256 mismatch: {path}: expected {expected}, got {actual}")
        if shallow:
            errors.append("first-party source commit verification needs full Git history; fetch --unshallow")
        elif re.fullmatch(r"[0-9a-f]{40}", commit):
            ancestor = subprocess.run(["git", "merge-base", "--is-ancestor", commit, "HEAD"])
            if ancestor.returncode != 0:
                errors.append(f"first-party source commit is missing or not an ancestor: {path}: {commit}")
            else:
                source_blob = subprocess.run(["git", "cat-file", "blob", f"{commit}:{path}"],
                                             capture_output=True)
                if source_blob.returncode != 0 or hashlib.sha256(source_blob.stdout).hexdigest() != expected:
                    errors.append(f"first-party source commit bytes differ from manifest sha256: {path}")

FONT = re.compile(r"\.(woff2?|ttf|otf|eot)$", re.I)
GEO = re.compile(r"(\.(topojson|geojson)$)|(/geo/.*\.json$)", re.I)
MEDIA = re.compile(r"\.(png|jpe?g|gif|webp|ico|wasm|mmdb|pb)$", re.I)

discovered = set()
for f in files:
    if FONT.search(f) or GEO.search(f):
        discovered.add(f)
        if f not in third:
            errors.append(f"undeclared third-party-class asset (font/geodata): {f}")
    elif MEDIA.search(f):
        discovered.add(f)
        if f not in third and f not in first:
            errors.append(f"undeclared binary asset (declare third-party or first-party with origin): {f}")
        if f in third and f in first:
            errors.append(f"asset declared in BOTH registers: {f}")

for p in sorted(third):
    if p not in fileset:
        errors.append(f"declared third-party asset no longer shipped: {p}")
for p in sorted(first):
    if p not in fileset:
        errors.append(f"declared first-party asset no longer shipped: {p}")

if errors:
    raise SystemExit("vendored asset gate (content-class discovery):\n  " + "\n  ".join(errors))
print(f"vendored asset discovery: {len(discovered)} class-discovered assets all declared "
      f"({len(third)} third-party, {len(first)} first-party)")
PY
}

selftest_classifier() {
  local tmp
  tmp="$(mktemp -d)"
  # (a) planted font OUTSIDE the historically-globbed directories → refuse
  printf '%s\n' \
    "web/src/styles/fonts/inter-latin-wght.woff2" \
    "internal/webui/planted-sneaky-font.woff2" \
    > "$tmp/files"
  if classify_and_check "$tmp/files" "$manifest" "$firstparty" >"$tmp/out" 2>&1; then
    echo "vendored asset gate SELFTEST FAILED: planted outside-glob font was not refused" >&2
    cat "$tmp/out" >&2
    rm -rf "$tmp"
    exit 1
  fi
  grep -q 'planted-sneaky-font.woff2' "$tmp/out" || {
    echo "vendored asset gate SELFTEST FAILED: refusal did not name the planted font" >&2
    cat "$tmp/out" >&2
    rm -rf "$tmp"
    exit 1
  }
  # (b) a first-party screenshot with a planted digest must fail by name.
  git ls-files > "$tmp/real-files"
  python3 - "$firstparty" "$tmp/bad-digest.json" <<'PY'
import json
import sys
from pathlib import Path
source = json.loads(Path(sys.argv[1]).read_text())
source["assets"][0]["sha256"] = "0" * 64
Path(sys.argv[2]).write_text(json.dumps(source))
PY
  if classify_and_check "$tmp/real-files" "$manifest" "$tmp/bad-digest.json" >"$tmp/out" 2>&1; then
    echo "vendored asset gate SELFTEST FAILED: planted first-party digest mismatch was accepted" >&2
    rm -rf "$tmp"
    exit 1
  fi
  grep -q 'first-party sha256 mismatch: docs/ops/images/fleet-rollout-console.jpg' "$tmp/out" || {
    echo "vendored asset gate SELFTEST FAILED: digest refusal did not name the screenshot" >&2
    cat "$tmp/out" >&2
    rm -rf "$tmp"
    exit 1
  }
  # (c) synthetic geodata must be discovered even though it is first-party.
  python3 - "$firstparty" "$tmp/missing-mmdb.json" <<'PY'
import json
import sys
from pathlib import Path
source = json.loads(Path(sys.argv[1]).read_text())
source["assets"] = [a for a in source["assets"] if a["path"] != "internal/opendata/testdata/geoip-test.mmdb"]
Path(sys.argv[2]).write_text(json.dumps(source))
PY
  if classify_and_check "$tmp/real-files" "$manifest" "$tmp/missing-mmdb.json" >"$tmp/out" 2>&1; then
    echo "vendored asset gate SELFTEST FAILED: undeclared synthetic MMDB was accepted" >&2
    rm -rf "$tmp"
    exit 1
  fi
  grep -q 'undeclared binary asset.*geoip-test.mmdb' "$tmp/out" || {
    echo "vendored asset gate SELFTEST FAILED: MMDB refusal did not name the asset" >&2
    cat "$tmp/out" >&2
    rm -rf "$tmp"
    exit 1
  }
  # (d) a syntactically valid but absent origin commit must be refused.
  python3 - "$firstparty" "$tmp/bad-origin.json" <<'PY'
import json
import sys
from pathlib import Path
source = json.loads(Path(sys.argv[1]).read_text())
source["assets"][0]["source_commit"] = "0" * 40
Path(sys.argv[2]).write_text(json.dumps(source))
PY
  if classify_and_check "$tmp/real-files" "$manifest" "$tmp/bad-origin.json" >"$tmp/out" 2>&1; then
    echo "vendored asset gate SELFTEST FAILED: absent origin commit was accepted" >&2
    rm -rf "$tmp"
    exit 1
  fi
  grep -q 'first-party source commit is missing or not an ancestor: docs/ops/images/fleet-rollout-console.jpg' "$tmp/out" || {
    echo "vendored asset gate SELFTEST FAILED: origin refusal did not name the screenshot" >&2
    cat "$tmp/out" >&2
    rm -rf "$tmp"
    exit 1
  }
  # (e) an unsafe path must be rejected before file reads.
  python3 - "$firstparty" "$tmp/unsafe-path.json" <<'PY'
import json
import sys
from pathlib import Path
source = json.loads(Path(sys.argv[1]).read_text())
source["assets"][0]["path"] = "../outside.jpg"
Path(sys.argv[2]).write_text(json.dumps(source))
PY
  if classify_and_check "$tmp/real-files" "$manifest" "$tmp/unsafe-path.json" >"$tmp/out" 2>&1; then
    echo "vendored asset gate SELFTEST FAILED: unsafe origin path was accepted" >&2
    rm -rf "$tmp"
    exit 1
  fi
  grep -q 'first-party path must stay normalized and repo-relative: ../outside.jpg' "$tmp/out" || {
    echo "vendored asset gate SELFTEST FAILED: unsafe path refusal was not explicit" >&2
    cat "$tmp/out" >&2
    rm -rf "$tmp"
    exit 1
  }
  # (f) the real tracked tree must pass
  classify_and_check "$tmp/real-files" "$manifest" "$firstparty" >/dev/null || {
    echo "vendored asset gate SELFTEST FAILED: real tree does not pass discovery" >&2
    rm -rf "$tmp"
    exit 1
  }
  rm -rf "$tmp"
  echo "vendored asset discovery selftest OK (planted font, digest, undeclared MMDB, origin and path refused; real tree passes)"
}

selftest_classifier
if [ "${1:-}" = "SELFTEST" ]; then
  # Classifier planted-shape proven. The generator fail-closed planted
  # manifest (below) needs the Go toolchain and runs in the full gate.
  exit 0
fi

tmpfiles="$(mktemp)"
git ls-files > "$tmpfiles"
classify_and_check "$tmpfiles" "$manifest" "$firstparty"
rm -f "$tmpfiles"

python3 - "$manifest" NOTICE docs/third-party-licenses.md <<'PY'
import json
import sys
from pathlib import Path

manifest_path = Path(sys.argv[1])
notice = Path(sys.argv[2]).read_text()
inventory = Path(sys.argv[3]).read_text()
assets = json.loads(manifest_path.read_text()).get("assets", [])
if not assets:
    raise SystemExit("vendored asset gate: manifest has no assets")

for asset in assets:
    path = asset["path"]
    if notice.count(path) != 1:
        raise SystemExit(
            f"vendored asset gate: {path} appears {notice.count(path)} times in NOTICE; want exactly 1"
        )
    if inventory.count(path) != 1:
        raise SystemExit(
            f"vendored asset gate: {path} appears {inventory.count(path)} times in inventory; want exactly 1"
        )
print(f"vendored asset coverage: {len(assets)} declared assets appear exactly once in both outputs")
PY

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cp NOTICE "$tmp/NOTICE.before"
cp docs/third-party-licenses.md "$tmp/inventory.before"

python3 - "$manifest" "$tmp/missing-asset.json" <<'PY'
import json
import sys
from pathlib import Path

source = Path(sys.argv[1])
destination = Path(sys.argv[2])
manifest = json.loads(source.read_text())
manifest["assets"][0]["path"] = "web/src/viz/geo/planted-missing-land-110m.json"
destination.write_text(json.dumps(manifest, indent=2) + "\n")
PY

if PROBECTL_VENDORED_ASSET_MANIFEST="$tmp/missing-asset.json" \
  ./scripts/gen_third_party.sh >"$tmp/missing.log" 2>&1; then
  echo "vendored asset gate: generator accepted a declared missing asset" >&2
  exit 1
fi
grep -q 'vendored asset file missing: web/src/viz/geo/planted-missing-land-110m.json' "$tmp/missing.log" || {
  echo "vendored asset gate: planted manifest failed for the wrong reason" >&2
  cat "$tmp/missing.log" >&2
  exit 1
}
cmp -s NOTICE "$tmp/NOTICE.before" || {
  echo "vendored asset gate: failing validation rewrote NOTICE" >&2
  exit 1
}
cmp -s docs/third-party-licenses.md "$tmp/inventory.before" || {
  echo "vendored asset gate: failing validation rewrote the inventory" >&2
  exit 1
}

echo "vendored asset inventory gate: OK (coverage + planted missing-file refusal)"
