#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Use of this source code is governed by the Business Source License 1.1
# in the LICENSE file at the root of this repository; on its Change Date
# each version converts to the Mozilla Public License 2.0.

# release_ebpf_integrity.sh (CLM-EBPF-INTEGRITY) — the release-lane proof that
# the eBPF agent a release is about to publish is, all at once:
#
#   (a) SIGNED: every probectl-ebpf-agent binary and the eBPF toolchain receipt
#       verify with the `cosign verify-blob` invocation customers are told to
#       run (docs/ops/verify-artifacts.md), pinned to release.yml on this tag.
#   (b) FRESH: regenerating the BPF objects from the tagged source, with the
#       pinned toolchain the signed receipt names and the kernel BTF it
#       records, reproduces byte for byte the objects embedded in each signed
#       binary, and the digest manifest the native binary prints
#       (`probectl-ebpf-agent bpf-manifest`) is exactly those digests.
#   (c) LOADED: the signed native binary, holding only the unit's capabilities
#       (CAP_BPF + CAP_PERFMON, not root), loads and attaches on this host's
#       kernel, and the digest of the object it handed to the kernel is its
#       manifest's digest.
#
#   scripts/release_ebpf_integrity.sh <dist-dir> [<pristine-source-dir>]
#   scripts/release_ebpf_integrity.sh SELFTEST
#
# <dist-dir> holds probectl-ebpf-agent_<version>_linux_<arch> with its .sig and
# .pem for every arch, and probectl_<version>_ebpf-toolchain.txt with its own.
# Without <pristine-source-dir> the source is `git archive HEAD` of this
# checkout, so objects a build left in the working tree are never reused.
#
# Every missing piece is a failure, never a skip. Each part reports PASS or
# FAIL and one FAIL fails the script. A binary whose signature does not verify
# is never executed: (b) and (c) then fail without running.
#
# What (c) covers: the flow object (l4flow). The TLS object (sslsniff) loads
# only with per-tenant consent, a workload scope and a control-plane channel,
# none of which a release job has; (b) covers its bytes and its manifest row.
#
# Env:
#   VERSION            the release tag (default: GITHUB_REF_NAME)
#   ARCHES             arches the release ships (default: "amd64 arm64"); the
#                      host's own arch must be one of them
#   GITHUB_REPOSITORY  owner/repo of the signing workflow (default ctlplne/probectl)
#   PROBECTL_RELEASE_EBPF_LIVE_TMPDIR  where the binary is staged for (c); it
#                      must be a filesystem that keeps file capabilities
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Fixed inputs. They are assignments, not environment reads: only SELFTEST,
# below in this file, points them at fixtures.
ISSUER="https://token.actions.githubusercontent.com"
UNIT_CAPS="cap_bpf,cap_perfmon+ep" # deploy/packaging/systemd/probectl-ebpf-agent.service
LOADED_MESSAGE="ebpf BPF object matched the build manifest and was handed to the kernel"
BTF_PATH="/sys/kernel/btf/vmlinux"
READY_TIMEOUT=90
ALLOW_ROOT=0
TOOLCHAIN_NOTE=".release-ebpf-integrity-toolchain.txt"

say() { echo "release-ebpf-integrity: $*"; }
problem() { echo "::error::release-ebpf-integrity: $*" >&2; }

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

native_arch() {
  case "$(uname -m)" in
  x86_64 | amd64) echo amd64 ;;
  aarch64 | arm64) echo arm64 ;;
  *) return 1 ;;
  esac
}

tls_object() {
  case "$1" in
  amd64) echo sslsniff_x86 ;;
  arm64) echo sslsniff_arm64 ;;
  *) return 1 ;;
  esac
}

write_helper() {
  cat >"$1" <<'PY'
import hashlib, json, os, re, stat, struct, sys

HEX = re.compile(r"^[0-9a-f]{64}$")


def embedded(path):
    """Every BPF ELF object inside a binary: digest and size, one per line."""
    data = open(path, "rb").read()
    at = 0
    while True:
        at = data.find(b"\x7fELF\x02\x01\x01", at)
        if at < 0:
            return
        if at + 64 <= len(data) and struct.unpack_from("<H", data, at + 18)[0] == 247:
            shoff = struct.unpack_from("<Q", data, at + 0x28)[0]
            shentsize, shnum = struct.unpack_from("<HH", data, at + 0x3A)
            size = shoff + shentsize * shnum
            if size > 64 and at + size <= len(data):
                print(hashlib.sha256(data[at : at + size]).hexdigest(), size)
        at += 4


def contains(path, text):
    sys.exit(0 if open(path, "rb").read().find(text.encode()) >= 0 else 1)


def manifest(path):
    """name, manifest digest, embedded digest ("-" when not linked)."""
    rows = json.load(open(path))["objects"]
    if not rows:
        sys.exit("the manifest has no rows")
    for row in rows:
        name, want, got = row["name"], row["manifest_sha256"], row["embedded_sha256"]
        if not re.match(r"^[a-z0-9_]+$", name) or (want and not HEX.match(want)) or (got and not HEX.match(got)):
            sys.exit("malformed manifest row: %r" % (row,))
        print(name, want or "-", got or "-")


def loaded(path, message, name):
    """Digests the agent logged for the object it handed to the kernel."""
    for line in open(path, errors="replace"):
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict) and record.get("msg") == message and record.get("object") == name:
            print(record.get("sha256", ""))


def probe(path):
    """Exit 0 when the capability probe says the live, compiled-in source."""
    for line in open(path, errors="replace"):
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict) and record.get("mode") == "live" and record.get("compiled") is True:
            sys.exit(0)
    sys.exit(1)


def fake_object(label):
    payload = ("selftest BPF object " + label).encode() * 4
    header = bytearray(64)
    header[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<H", header, 18, 247)
    struct.pack_into("<Q", header, 0x28, 64 + len(payload))
    struct.pack_into("<HH", header, 0x3A, 64, 1)
    return bytes(header) + payload + bytes(64)


def executable(path, text, tail=b""):
    with open(path, "wb") as handle:
        handle.write(text.encode() + tail)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def fixture(root, variant, message, version, identity, issuer):
    """A stand-in release: signed-looking binaries, a source tree whose
    toolchain runner regenerates fixed objects, and stand-in tools. variant
    plants one violation."""
    digest = lambda blob: hashlib.sha256(blob).hexdigest()
    objects = {name: fake_object(name) for name in ("l4flow", "sslsniff_x86", "sslsniff_arm64")}
    dist, source, tools = (os.path.join(root, part) for part in ("dist", "source", "bin"))
    for path in (dist, tools, os.path.join(source, "scripts"), os.path.join(source, "fixture-objects")):
        os.makedirs(path)
    os.makedirs(os.path.join(source, "internal", "ebpf"))
    toolchain = "base=selftest\nclang-14=selftest\n"
    btf = os.path.join(root, "btf")
    open(btf, "wb").write(b"selftest kernel BTF")
    receipt_btf = digest(b"another kernel BTF") if variant == "other-kernel" else digest(open(btf, "rb").read())
    regenerated = dict(objects)
    if variant == "stale-generator":
        regenerated["l4flow"] = fake_object("l4flow from edited source")
    for name, blob in regenerated.items():
        open(os.path.join(source, "fixture-objects", name + "_bpfel.o"), "wb").write(blob)
    executable(
        os.path.join(source, "scripts", "run-ebpf-toolchain.sh"),
        "#!/usr/bin/env bash\nset -euo pipefail\ncd \"$(dirname \"$0\")/..\"\n"
        "cp fixture-objects/*_bpfel.o internal/ebpf/\nprintf '%s' '" + toolchain + "' > " + sys.argv[8] + "\n",
    )
    for arch, tls in (("amd64", "sslsniff_x86"), ("arm64", "sslsniff_arm64")):
        rows = [
            {"name": "l4flow", "manifest_sha256": digest(objects["l4flow"]), "embedded_sha256": digest(objects["l4flow"])},
            {"name": tls, "manifest_sha256": digest(objects[tls]), "embedded_sha256": digest(objects[tls])},
        ]
        if variant == "manifest-mismatch":
            rows[0]["manifest_sha256"] = digest(b"a manifest row from another build")
        logged = digest(b"an object the manifest does not name") if variant == "loaded-mismatch" else digest(objects["l4flow"])
        ready = "" if variant == "never-ready" else 'mkdir -p "$health"; : > "$health/ready"\n'
        script = (
            "#!/usr/bin/env bash\n"
            'case "${1:-}" in\n'
            "bpf-manifest) echo '" + json.dumps({"objects": rows}) + "'; exit 0 ;;\n"
            'healthcheck) [ -f "$4/ready" ]; exit $? ;;\n'
            "esac\n"
            "health=\"$(sed -n 's/^health_state_dir: \"\\(.*\\)\"$/\\1/p' \"$2\")\"\n"
            "echo '" + json.dumps({"msg": "ebpf capability probe", "mode": "live", "compiled": True}) + "'\n"
            "echo '" + json.dumps({"msg": message, "object": "l4flow", "sha256": logged}) + "'\n"
            + ready
            + "trap 'exit 0' TERM INT\nwhile :; do sleep 1; done\nexit 0\n"
        )
        # The manifest digests sit in the script text; the objects follow it.
        binary = os.path.join(dist, "probectl-ebpf-agent_%s_linux_%s" % (version, arch))
        executable(binary, script, b"\n" + objects["l4flow"] + b"\n" + objects[tls])
    receipt = os.path.join(dist, "probectl_%s_ebpf-toolchain.txt" % version)
    open(receipt, "w").write(toolchain + "btf_kernel=selftest\nbtf_sha256=" + receipt_btf + "\n")
    for name in sorted(os.listdir(dist)):
        path = os.path.join(dist, name)
        open(path + ".sig", "w").write(digest(open(path, "rb").read()) + "\n")
        open(path + ".pem", "w").write("selftest certificate\n")
    if variant == "tampered-binary":
        for name in os.listdir(dist):
            if name.startswith("probectl-ebpf-agent_") and not name.endswith((".sig", ".pem")):
                open(os.path.join(dist, name), "ab").write(b"\n# one byte the signer never saw\n")
    if variant == "missing-certificate":
        os.remove(receipt + ".pem")
    # Stand-ins for the tools SELFTEST cannot have: a verifier that accepts only
    # the pinned identity and a signature that is the blob's digest, and the
    # privilege tools.
    executable(
        os.path.join(tools, "cosign"),
        "#!/usr/bin/env bash\nset -euo pipefail\n"
        '[ "$#" -eq 10 ] && [ "$1" = verify-blob ] && [ "$2" = --certificate ] && [ "$4" = --signature ] || exit 2\n'
        '[ "$6" = --certificate-oidc-issuer ] && [ "$7" = "' + issuer + '" ] || exit 1\n'
        '[ "$8" = --certificate-identity ] && [ "$9" = "' + identity + '" ] || exit 1\n'
        '[ -s "$3" ] || exit 1\n'
        'python3 -I -c \'import hashlib,sys; sys.exit(0 if open(sys.argv[1]).read().strip() == hashlib.sha256(open(sys.argv[2],"rb").read()).hexdigest() else 1)\' "$5" "${10}"\n'
        "echo 'Verified OK'\n",
    )
    executable(os.path.join(tools, "sudo"), '#!/usr/bin/env bash\n[ "${1:-}" = -n ] && shift\nexec "$@"\n')
    executable(os.path.join(tools, "setcap"), "#!/usr/bin/env bash\nexit 0\n")
    executable(os.path.join(tools, "docker"), "#!/usr/bin/env bash\nexit 0\n")


if __name__ == "__main__":
    {"embedded": embedded, "contains": contains, "manifest": manifest, "loaded": loaded, "probe": probe, "fixture": fixture}[
        sys.argv[1]
    ](*sys.argv[2:8])
PY
}

helper() { python3 -I "$WORK/helper.py" "$@"; }

# (a) — the verification customers run, fail closed on a missing signature.
verify_signature() {
  local file="$1"
  for piece in "$file" "$file.sig" "$file.pem"; do
    [ -s "$piece" ] || { problem "missing or empty release piece: $piece"; return 1; }
  done
  cosign verify-blob \
    --certificate "$file.pem" \
    --signature "$file.sig" \
    --certificate-oidc-issuer "$ISSUER" \
    --certificate-identity "$IDENTITY" \
    "$file" >/dev/null 2>"$WORK/cosign.err" || {
    problem "signature of $(basename "$file") does not verify against $IDENTITY: $(tr '\n' ' ' <"$WORK/cosign.err")"
    return 1
  }
}

part_signatures() {
  local arch failed=0
  for arch in $ARCHES; do
    verify_signature "$DIST/probectl-ebpf-agent_${VERSION}_linux_${arch}" || failed=1
  done
  verify_signature "$RECEIPT" || failed=1
  return "$failed"
}

# (b) — regenerate from pristine tagged source and compare with the signed binaries.
prepare_source() {
  mkdir "$WORK/source"
  if [ -n "$SOURCE" ]; then
    [ -f "$SOURCE/scripts/run-ebpf-toolchain.sh" ] || { problem "$SOURCE is not a probectl source tree"; return 1; }
    cp -R "$SOURCE/." "$WORK/source/"
  else
    if [ -n "${GITHUB_SHA:-}" ] && [ "$(git -C "$repo_root" rev-parse HEAD)" != "$GITHUB_SHA" ]; then
      problem "this checkout is not the tagged commit ${GITHUB_SHA}"
      return 1
    fi
    git -C "$repo_root" archive --format=tar HEAD | tar -x -C "$WORK/source"
  fi
  if [ -n "$(find "$WORK/source/internal/ebpf" -name '*_bpfel.o' -print -quit)" ]; then
    problem "the source tree already holds generated BPF objects; freshness needs pristine source"
    return 1
  fi
}

regenerate() {
  # shellcheck disable=SC2016,SC2086 # the body runs in the toolchain container; ARCHES is a word list
  bash "$WORK/source/scripts/run-ebpf-toolchain.sh" bash -c '
    set -euo pipefail
    note="$1"
    shift
    command -v clang-14 >/dev/null
    cat /usr/local/share/probectl/ebpf-toolchain.txt > "$note"
    bpftool btf dump file /sys/kernel/btf/vmlinux format c > internal/ebpf/bpf/vmlinux.h
    for arch in "$@"; do
      (cd internal/ebpf && bash gen_bpf.sh all "$arch")
    done
  ' _ "$TOOLCHAIN_NOTE" $ARCHES >"$WORK/regenerate.log" 2>&1 || {
    problem "regenerating the BPF objects in the pinned toolchain failed:"
    tail -n 40 "$WORK/regenerate.log" >&2
    return 1
  }
}

regenerated_digest() {
  local object="$WORK/source/internal/ebpf/${1}_bpfel.o"
  [ -s "$object" ] || { problem "the toolchain produced no ${1}_bpfel.o"; return 1; }
  sha256_file "$object"
}

part_freshness() {
  local recorded host arch binary tls flow want got failed=0 name row_manifest row_embedded linked
  [ -r "$BTF_PATH" ] || { problem "no readable kernel BTF at $BTF_PATH"; return 1; }
  recorded="$(sed -n 's/^btf_sha256=//p' "$RECEIPT")"
  host="$(sha256_file "$BTF_PATH")"
  if [ -z "$recorded" ]; then
    problem "the toolchain receipt records no btf_sha256, so the kernel BTF the objects were generated against is unknown and they cannot be regenerated"
    return 1
  fi
  if [ "$recorded" != "$host" ]; then
    problem "this host's kernel BTF ($host) is not the one the release was generated against ($recorded); regenerate on the build host's kernel"
    return 1
  fi
  prepare_source || return 1
  regenerate || return 1
  grep -v '^btf_' "$RECEIPT" >"$WORK/receipt-toolchain.txt" || true
  if ! cmp -s "$WORK/receipt-toolchain.txt" "$WORK/source/$TOOLCHAIN_NOTE"; then
    problem "the toolchain that regenerated the objects is not the one the signed receipt names"
    return 1
  fi
  flow="$(regenerated_digest l4flow)" || return 1
  for arch in $ARCHES; do
    binary="$DIST/probectl-ebpf-agent_${VERSION}_linux_${arch}"
    tls="$(regenerated_digest "$(tls_object "$arch")")" || return 1
    want="$(printf '%s\n%s\n' "$flow" "$tls" | sort)"
    got="$(helper embedded "$binary" | cut -d' ' -f1 | sort)"
    if [ "$want" != "$got" ]; then
      problem "linux/${arch}: the embedded BPF objects are not what the tagged source regenerates (embedded: $(echo "$got" | tr '\n' ' '); regenerated: $(echo "$want" | tr '\n' ' ')) — stale generator or edited object"
      failed=1
      continue
    fi
    for want in "$flow" "$tls"; do
      helper contains "$binary" "$want" || {
        problem "linux/${arch}: the binary does not carry the manifest digest $want"
        failed=1
        continue 2
      }
    done
    say "linux/${arch}: embedded objects are the regenerated ones (l4flow $flow, $(tls_object "$arch") $tls)"
  done
  [ "$failed" -eq 0 ] || return 1

  # The manifest the native binary prints is exactly the regenerated digests.
  printed_manifest || return 1
  linked=""
  while read -r name row_manifest row_embedded; do
    want="$(regenerated_digest "$name" 2>/dev/null)" || {
      problem "the manifest names ${name}, which the tagged source does not generate"
      return 1
    }
    [ "$row_manifest" = "$want" ] || {
      problem "manifest row ${name} is ${row_manifest}; the tagged source regenerates ${want}"
      return 1
    }
    if [ "$row_embedded" != "-" ]; then
      [ "$row_embedded" = "$row_manifest" ] || { problem "embedded ${name} does not match its manifest row"; return 1; }
      linked="${linked}${name} "
    fi
  done <"$WORK/manifest.rows"
  want="$(printf '%s\n' l4flow "$(tls_object "$NATIVE")" | sort | tr '\n' ' ')"
  got="$(printf '%s' "$linked" | tr ' ' '\n' | sed '/^$/d' | sort | tr '\n' ' ')"
  [ "$want" = "$got" ] || { problem "the native binary links [${got}], want [${want}]"; return 1; }
  say "linux/${NATIVE}: the printed manifest is exactly the regenerated digests"
}

# The signed native binary, staged where it can be run; the copy is the signed bytes.
stage_native() {
  [ -x "$STAGE/probectl-ebpf-agent" ] && return 0
  local signed="$DIST/probectl-ebpf-agent_${VERSION}_linux_${NATIVE}"
  [ -s "$signed" ] || { problem "missing $signed"; return 1; }
  cp "$signed" "$STAGE/probectl-ebpf-agent.staging"
  [ "$(sha256_file "$signed")" = "$(sha256_file "$STAGE/probectl-ebpf-agent.staging")" ] || {
    problem "the staged binary is not the signed bytes"
    return 1
  }
  chmod 0755 "$STAGE/probectl-ebpf-agent.staging"
  mv "$STAGE/probectl-ebpf-agent.staging" "$STAGE/probectl-ebpf-agent"
}

printed_manifest() {
  [ -s "$WORK/manifest.rows" ] && return 0
  stage_native || return 1
  "$STAGE/probectl-ebpf-agent" bpf-manifest >"$WORK/manifest.json" 2>"$WORK/manifest.err" || {
    problem "the signed binary cannot print a consistent BPF manifest (probectl-ebpf-agent bpf-manifest): $(tr '\n' ' ' <"$WORK/manifest.err")"
    return 1
  }
  helper manifest "$WORK/manifest.json" >"$WORK/manifest.rows" || {
    rm -f "$WORK/manifest.rows"
    problem "the printed BPF manifest is malformed"
    return 1
  }
}

# (c) — run the signed bytes on this kernel under the unit's capabilities.
part_live() {
  local agent log health waited=0 want got
  if [ "$(id -u)" -eq 0 ] && [ "$ALLOW_ROOT" -ne 1 ]; then
    problem "run as an unprivileged user with passwordless sudo: the proof is that the unit's capabilities suffice, and root would hide a missing one"
    return 1
  fi
  [ -r "$BTF_PATH" ] || { problem "no readable kernel BTF at $BTF_PATH"; return 1; }
  stage_native || return 1
  printed_manifest || return 1
  agent="$STAGE/probectl-ebpf-agent"
  sudo -n setcap "$UNIT_CAPS" "$agent" || { problem "cannot grant $UNIT_CAPS to the staged binary"; return 1; }
  [ "$(sha256_file "$agent")" = "$(sha256_file "$DIST/probectl-ebpf-agent_${VERSION}_linux_${NATIVE}")" ] || {
    problem "the staged binary changed after it was verified"
    return 1
  }
  health="$STAGE/health"
  log="$WORK/agent.log"
  mkdir -p "$health"
  cat >"$STAGE/agent.yaml" <<YAML
apiVersion: probectl.io/ebpf-agent/v1
tenant_id: "00000000-0000-4000-8000-00000000e1f0"
agent_id: "release-integrity"
host: "release-integrity"
bus:
  mode: memory
flush_interval: 1s
health_state_dir: "$health"
YAML
  # A clean environment: no PROBECTL_EBPF_* setting (a fixture path, say) can
  # turn this into anything but the live kernel source. No metrics setting
  # either: like the shipped unit, the agent then opens no metrics socket
  # (every metrics listener needs TLS, and this proof has no certificate).
  # cmd/probectl-ebpf-agent/release_launch_test.go runs this launch's
  # environment and config through the agent's startup checks on every commit.
  env -i PATH="$PATH" HOME="$STAGE" PROBECTL_EBPF_LOG_FORMAT=json \
    "$agent" -config "$STAGE/agent.yaml" >"$log" 2>&1 &
  AGENT_PID=$!
  until "$agent" healthcheck --ready --state-dir "$health" >/dev/null 2>&1; do
    if ! kill -0 "$AGENT_PID" 2>/dev/null || [ "$waited" -ge "$READY_TIMEOUT" ]; then
      problem "the signed agent did not load and attach on $(uname -r) within ${READY_TIMEOUT}s:"
      tail -n 20 "$log" >&2
      return 1
    fi
    sleep 1
    waited=$((waited + 1))
  done
  helper probe "$log" || { problem "the agent came up, but not on the live compiled-in kernel source"; tail -n 20 "$log" >&2; return 1; }
  want="$(awk '$1 == "l4flow" {print $2}' "$WORK/manifest.rows")"
  got="$(helper loaded "$log" "$LOADED_MESSAGE" l4flow | sort -u)"
  if [ -z "$got" ]; then
    problem "the agent attached but did not report the digest of the object it handed to the kernel"
    return 1
  fi
  if [ "$got" != "$want" ]; then
    problem "the agent handed the kernel l4flow $(echo "$got" | tr '\n' ' '); its manifest says ${want}"
    return 1
  fi
  say "linux/${NATIVE}: loaded and attached on $(uname -r) with ${UNIT_CAPS}; the kernel was handed l4flow ${got}, the manifest's digest"
}

stop_agent() {
  if [ -n "${AGENT_PID:-}" ] && kill -0 "$AGENT_PID" 2>/dev/null; then
    kill -TERM "$AGENT_PID" 2>/dev/null || true
    wait "$AGENT_PID" 2>/dev/null || true
  fi
  AGENT_PID=""
}

cleanup() {
  stop_agent
  rm -rf "${WORK:-}" "${STAGE:-}"
}

# gate <dist-dir> [<source-dir>] — run all three parts, report each.
gate() {
  DIST="${1:-}"
  SOURCE="${2:-}"
  VERSION="${VERSION:-${GITHUB_REF_NAME:-}}"
  ARCHES="${ARCHES:-amd64 arm64}"
  if [ -z "$DIST" ] || [ ! -d "$DIST" ]; then
    problem "usage: release_ebpf_integrity.sh <dist-dir> [<pristine-source-dir>] | SELFTEST"
    return 2
  fi
  [ -n "$VERSION" ] || { problem "VERSION (the release tag) is not set"; return 2; }
  for tool in cosign docker python3 sudo setcap git tar cmp; do
    command -v "$tool" >/dev/null 2>&1 || { problem "$tool is not on PATH"; return 2; }
  done
  NATIVE="$(native_arch)" || { problem "unsupported host architecture $(uname -m)"; return 2; }
  case " $ARCHES " in
  *" $NATIVE "*) ;;
  *) problem "ARCHES ($ARCHES) leaves out this host's ${NATIVE}, so nothing could be loaded"; return 2 ;;
  esac
  DIST="$(cd "$DIST" && pwd)"
  [ -z "$SOURCE" ] || SOURCE="$(cd "$SOURCE" && pwd)"
  RECEIPT="$DIST/probectl_${VERSION}_ebpf-toolchain.txt"
  IDENTITY="https://github.com/${GITHUB_REPOSITORY:-ctlplne/probectl}/.github/workflows/release.yml@refs/tags/${VERSION}"
  WORK="$(mktemp -d)"
  STAGE="$(mktemp -d "${PROBECTL_RELEASE_EBPF_LIVE_TMPDIR:-${TMPDIR:-/tmp}}/probectl-release-ebpf.XXXXXX")"
  AGENT_PID=""
  trap cleanup EXIT
  write_helper "$WORK/helper.py"

  local failed=0 verdict
  # Each part reports on its own, so one release run shows every part's verdict.
  verdict=PASS
  part_signatures || { verdict=FAIL; failed=1; }
  say "(a) signatures: $verdict"
  if [ "$failed" -ne 0 ]; then
    # Bytes that did not verify are never executed, here or anywhere.
    say "(b) generator freshness: FAIL (not run: the signatures did not verify)"
    say "(c) live load: FAIL (not run: the signatures did not verify)"
  else
    verdict=PASS
    part_freshness || { verdict=FAIL; failed=1; }
    say "(b) generator freshness: $verdict"
    verdict=PASS
    part_live || { verdict=FAIL; failed=1; }
    stop_agent
    say "(c) live load: $verdict"
  fi
  if [ "$failed" -ne 0 ]; then
    problem "FAILED for ${VERSION}: this eBPF agent must not be published"
    return 1
  fi
  say "OK for ${VERSION}: signed, regenerated byte for byte from the tagged source, and loaded on $(uname -r)"
}

# SELFTEST — plant each violation in a stand-in release and require the named
# part, and the script, to fail. The verifier, the toolchain runner and the
# agent are stand-ins (a signature is the blob's digest; the agent is a script
# carrying fixture objects); the comparisons are the real ones above.
selftest() {
  local root variant expect out status
  command -v python3 >/dev/null 2>&1 || { echo "selftest: python3 is required" >&2; exit 2; }
  root="$(mktemp -d)"
  # shellcheck disable=SC2064 # expand now: the local is gone when EXIT fires
  trap "rm -rf '$root'" EXIT
  write_helper "$root/helper.py"
  for entry in \
    "clean|" \
    "tampered-binary|(a) signatures: FAIL" \
    "missing-certificate|(a) signatures: FAIL" \
    "stale-generator|(b) generator freshness: FAIL" \
    "other-kernel|(b) generator freshness: FAIL" \
    "manifest-mismatch|(b) generator freshness: FAIL" \
    "loaded-mismatch|(c) live load: FAIL" \
    "never-ready|(c) live load: FAIL"; do
    variant="${entry%%|*}"
    expect="${entry#*|}"
    mkdir "$root/$variant"
    python3 -I "$root/helper.py" fixture "$root/$variant" "$variant" "$LOADED_MESSAGE" v0.0.0-selftest \
      "https://github.com/ctlplne/probectl/.github/workflows/release.yml@refs/tags/v0.0.0-selftest" "$ISSUER" "$TOOLCHAIN_NOTE"
    out="$root/$variant.out"
    status=0
    (
      trap - EXIT
      unset GITHUB_REPOSITORY GITHUB_REF_NAME GITHUB_SHA ARCHES PROBECTL_RELEASE_EBPF_LIVE_TMPDIR
      VERSION=v0.0.0-selftest
      PATH="$root/$variant/bin:$PATH"
      TMPDIR="$root/$variant"
      export TMPDIR
      BTF_PATH="$root/$variant/btf"
      READY_TIMEOUT=3
      ALLOW_ROOT=1
      gate "$root/$variant/dist" "$root/$variant/source"
    ) >"$out" 2>&1 || status=$?
    if [ -z "$expect" ]; then
      if [ "$status" -ne 0 ] || [ "$(grep -c ': PASS$' "$out")" -ne 3 ]; then
        echo "selftest: a clean release must pass all three parts" >&2
        cat "$out" >&2
        exit 1
      fi
      continue
    fi
    if [ "$status" -eq 0 ] || ! grep -Fq "$expect" "$out"; then
      echo "selftest: planted ${variant} must fail with \"${expect}\" (exit ${status})" >&2
      cat "$out" >&2
      exit 1
    fi
    # A planted violation fails only what it breaks.
    case "$variant" in
    tampered-binary | missing-certificate)
      [ "$(grep -c 'FAIL (not run: the signatures did not verify)$' "$out")" -eq 2 ] ||
        { echo "selftest: ${variant} must stop before the unverified binary is executed" >&2; cat "$out" >&2; exit 1; } ;;
    esac
    case "$variant" in
    stale-generator | other-kernel)
      grep -Fq "(c) live load: PASS" "$out" || { echo "selftest: ${variant} must not fail the live load" >&2; cat "$out" >&2; exit 1; } ;;
    esac
    case "$variant" in
    stale-generator | other-kernel | manifest-mismatch | loaded-mismatch | never-ready)
      grep -Fq "(a) signatures: PASS" "$out" || { echo "selftest: ${variant} must not fail the signatures" >&2; cat "$out" >&2; exit 1; } ;;
    esac
    case "$variant" in
    loaded-mismatch | never-ready)
      grep -Fq "(b) generator freshness: PASS" "$out" || { echo "selftest: ${variant} must not fail freshness" >&2; cat "$out" >&2; exit 1; } ;;
    esac
  done
  echo "release-ebpf-integrity selftest: OK (a clean release passes; 7 planted violations each fail their part)"
}

if [ "${1:-}" = "SELFTEST" ]; then
  selftest
  exit 0
fi
gate "$@"
