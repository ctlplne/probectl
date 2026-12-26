#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Build the downloadable release binaries. The eBPF agent is special: a plain
# `go build ./cmd/probectl-ebpf-agent` links the fixture/stub source, so the
# release path must generate BPF objects and compile with `-tags ebpf` before
# the binary can be signed or packaged.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

GO="${GO:-go}"
VERSION="${VERSION:-${GITHUB_REF_NAME:-v0.0.0-dev}}"
COMMIT="${COMMIT:-${GITHUB_SHA:-$(git rev-parse --short=12 HEAD)}}"
DATE="${DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
DIST_DIR="${DIST_DIR:-dist}"
ARCHES="${ARCHES:-amd64 arm64}"
BINARIES="${BINARIES:-probectl-control probectl-agent probectl-ebpf-agent probectl-endpoint probectl-flow-agent probectl-device-agent probectl-cloud-metrics terraform-provider-probectl probectl probectl-bmp-listener probectl-license}"
BTF_PATH="${BTF_PATH:-/sys/kernel/btf/vmlinux}"
CLANG="${CLANG:-clang-14}"
TOOLCHAIN_RECEIPT="${TOOLCHAIN_RECEIPT:-/usr/local/share/probectl/ebpf-toolchain.txt}"

ldflags="-s -w -X github.com/ctlplne/probectl/internal/version.Version=${VERSION} -X github.com/ctlplne/probectl/internal/version.Commit=${COMMIT} -X github.com/ctlplne/probectl/internal/version.Date=${DATE}"

# DPR-001: link-time license trust anchors on top of the committed
# internal/license/trusted_keys/*.pub anchors. Empty is legal for a dev build;
# the release workflow's license-trust-anchor job refuses a keyless release.
LICENSE_PUBKEYS_B64="${PROBECTL_LICENSE_PUBKEYS_B64:-}"
if [ -n "$LICENSE_PUBKEYS_B64" ]; then
	ldflags="$ldflags -X github.com/ctlplne/probectl/internal/license.builtinPubKeysB64=${LICENSE_PUBKEYS_B64}"
fi

assert_license_anchor() {
	# When a link-time anchor was requested, the binary must carry it: the -X
	# payload is stored verbatim as string data, so grep the (cross-compiled)
	# binary instead of running it.
	local bin="$1"
	[ -n "$LICENSE_PUBKEYS_B64" ] || return 0
	if ! grep -qaF -- "$LICENSE_PUBKEYS_B64" "$bin"; then
		echo "::error::${bin} did not link the requested license trust anchor (DPR-001)"
		exit 1
	fi
}

assert_control_ui_bundled() {
	# SUP-06/WEB-18: a downloadable control-plane binary MUST embed the built web
	# UI, never the honest "ARCH-004 placeholder" that keeps a from-source build
	# green. The release workflow (and the docker `web` stage) builds the Vite
	# bundle and overlays it onto internal/webui/dist BEFORE this script compiles;
	# if that did not happen the embed carries the placeholder, which must never
	# ship. Grep the (cross-compiled) binary rather than running it.
	local bin="$1"
	if grep -qaF 'ARCH-004 placeholder' "$bin"; then
		echo "::error::${bin} embeds the web-UI placeholder, not the built SPA — run 'npm --prefix web ci && npm --prefix web run build' and copy web/dist/* into internal/webui/dist before compiling (SUP-06/WEB-18)"
		exit 1
	fi
	if ! grep -qaE '/ui/assets/index-' "$bin"; then
		echo "::error::${bin} references no hashed /ui/assets bundle — the embedded UI is not a real Vite build (SUP-06)"
		exit 1
	fi
}

find_bpftool() {
	local tool
	tool="$(find /usr/lib -path '*linux-tools*' -name bpftool -type f 2>/dev/null | sort -V | tail -n1)"
	if [ -n "$tool" ]; then
		printf '%s\n' "$tool"
		return
	fi
	if command -v bpftool >/dev/null 2>&1; then
		command -v bpftool
	fi
}

assert_ebpf_buildinfo() {
	local bin="$1"
	local info
	info="$("$GO" version -m "$bin")"
	printf '%s\n' "$info"
	if ! grep -Eq '\bbuild[[:space:]]+-tags=.*\bebpf\b' <<<"$info"; then
		echo "::error::${bin} was not built with -tags ebpf; refusing to release a fixture-only eBPF agent"
		exit 1
	fi
}

build_plain_binary() {
	local component="$1"
	local arch="$2"
	local out="$3"
	echo ">> ${component} linux/${arch}"
	GOOS=linux GOARCH="$arch" CGO_ENABLED=0 "$GO" build -trimpath \
		-ldflags "$ldflags" \
		-o "$out" "./cmd/${component}"
	if [ "$component" = "probectl-control" ]; then
		assert_license_anchor "$out"
		assert_control_ui_bundled "$out"
	fi
}

build_ebpf_binary() {
	local arch="$1"
	local out="$2"
	local bpftool
	echo ">> probectl-ebpf-agent linux/${arch} (-tags ebpf)"

	if ! command -v "$CLANG" >/dev/null 2>&1; then
		echo "::error::release eBPF binary build requires ${CLANG}; install the pinned toolchain before signing downloads"
		exit 1
	fi
	bpftool="$(find_bpftool)"
	if [ -z "$bpftool" ]; then
		echo "::error::release eBPF binary build requires bpftool (or linux-tools-generic)"
		exit 1
	fi
	if [ ! -s "$BTF_PATH" ]; then
		echo "::error::release eBPF binary build requires readable BTF at ${BTF_PATH}"
		exit 1
	fi

	"$bpftool" btf dump file "$BTF_PATH" format c > internal/ebpf/bpf/vmlinux.h
	(cd internal/ebpf && GO="$GO" CLANG="$CLANG" bash gen_bpf.sh all "$arch")
	(cd internal/ebpf && "$GO" run ./gendigests .)
	GOOS=linux GOARCH="$arch" CGO_ENABLED=0 "$GO" build -trimpath -tags ebpf \
		-ldflags "$ldflags" \
		-o "$out" ./cmd/probectl-ebpf-agent
	assert_ebpf_buildinfo "$out"
}

mkdir -p "$DIST_DIR"
rm -f "$DIST_DIR/checksums.txt"
if [ -f "$TOOLCHAIN_RECEIPT" ]; then
	cp "$TOOLCHAIN_RECEIPT" "$DIST_DIR/probectl_${VERSION}_ebpf-toolchain.txt"
	# The build host's kernel BTF is an input of the BPF objects: vmlinux.h is
	# dumped from it, and another kernel's BTF yields other object bytes from
	# the same source and compiler. Record it in the signed receipt so
	# scripts/release_ebpf_integrity.sh can tell "stale generator" apart from
	# "regenerated against another kernel".
	case " $BINARIES " in
	*" probectl-ebpf-agent "*)
		if [ -s "$BTF_PATH" ]; then
			printf 'btf_kernel=%s\nbtf_sha256=%s\n' "$(uname -r)" "$(sha256sum "$BTF_PATH" | cut -d' ' -f1)" \
				>> "$DIST_DIR/probectl_${VERSION}_ebpf-toolchain.txt"
		fi
		;;
	esac
fi

for arch in $ARCHES; do
	for component in $BINARIES; do
		out="${DIST_DIR}/${component}_${VERSION}_linux_${arch}"
		if [ "$component" = "probectl-ebpf-agent" ]; then
			build_ebpf_binary "$arch" "$out"
		else
			build_plain_binary "$component" "$arch" "$out"
		fi
	done
done

# The endpoint agent also runs on laptops. For Windows it needs nothing but Go. Reading the
# Wi-Fi on macOS takes Apple's own toolchain, so a Mac builds that one for itself
# (docs/endpoint-deploy.md).
case " $BINARIES " in
*" probectl-endpoint "*)
	for arch in $ARCHES; do
		echo ">> probectl-endpoint windows/${arch}"
		GOOS=windows GOARCH="$arch" CGO_ENABLED=0 "$GO" build -trimpath -ldflags "$ldflags" \
			-o "${DIST_DIR}/probectl-endpoint_${VERSION}_windows_${arch}.exe" ./cmd/probectl-endpoint
	done
	;;
esac

# Whoever runs the command line or Terraform sits at a Mac or at Windows as often as at Linux.
for component in probectl terraform-provider-probectl; do
	case " $BINARIES " in
	*" $component "*)
		for platform in darwin_arm64 darwin_amd64 windows_amd64 windows_arm64; do
			echo ">> ${component} ${platform}"
			suffix=""
			[ "${platform%_*}" != windows ] || suffix=.exe
			GOOS="${platform%_*}" GOARCH="${platform#*_}" CGO_ENABLED=0 "$GO" build -trimpath -ldflags "$ldflags" \
				-o "${DIST_DIR}/${component}_${VERSION}_${platform}${suffix}" "./cmd/${component}"
		done
		;;
	esac
done

# Every shipped binary is in checksums.txt, not only the probectl* ones: the
# terraform-provider-probectl binaries fell outside the old `probectl*` glob (G1).
(cd "$DIST_DIR" && sha256sum probectl* terraform-provider-probectl_* > checksums.txt)
for arch in $ARCHES; do
	for component in $BINARIES; do
		grep -q "  ${component}_${VERSION}_linux_${arch}\$" "$DIST_DIR/checksums.txt" || {
			echo "checksums.txt is missing ${component}_${VERSION}_linux_${arch}" >&2
			exit 1
		}
	done
done
ls -la "$DIST_DIR"
