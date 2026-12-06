// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cipolicy

import (
	"strings"
	"testing"
)

// The CI image scan covers a different build. A release must scan both
// architectures of the actual candidate before publishing public tags, and
// signature/SBOM steps must consume the preserved published digest.
func TestReleasePublishesOnlyScannedImageArchive(t *testing.T) {
	images := jobBlock(t, readWorkflow(t, "release.yml"), "images")
	build := strings.Index(images, "outputs: type=oci,dest=${{ runner.temp }}/release.oci.tar")
	amd64 := strings.Index(images, "name: Scan exact release archive (amd64)")
	arm64 := strings.Index(images, "name: Scan exact release archive (arm64)")
	publish := strings.Index(images, "name: Publish only the scanned OCI archive")
	sign := strings.Index(images, "name: Sign and self-verify image digest")
	if build < 0 || amd64 < build || arm64 < amd64 || publish < arm64 || sign < publish {
		t.Fatal("release image must be built to OCI, scanned on both platforms, published, then signed")
	}
	for _, want := range []string{
		"TRIVY_PLATFORM: linux/amd64", "TRIVY_PLATFORM: linux/arm64",
		"input: ${{ runner.temp }}/release-oci-layout",
		"skopeo copy --all --preserve-digests",
		"quay.io/skopeo/stable@sha256:47853bb9fb24202af9110531ebd6e43c5f97701254ca290596640290d17942f4",
		`"$(cat "$RUNNER_TEMP/published.digest")" == "$expected"`,
		"steps.publish.outputs.digest",
	} {
		if !strings.Contains(images, want) {
			t.Errorf("release image scan/publish contract missing %q", want)
		}
	}
	if strings.Contains(images, "push: true") || strings.Contains(images, "steps.build.outputs.digest") ||
		strings.Contains(images, "apt-get install -y skopeo") {
		t.Fatal("release image must not publish from an unscanned build or sign its unverified digest")
	}
}
