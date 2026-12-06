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

// A valid signature from an older tag must not authenticate an asset fetched
// under the current release tag, even when the repository and workflow match.
func TestReleaseVerifiersPinExactTag(t *testing.T) {
	rel := readWorkflow(t, "release.yml")
	exact := `--certificate-identity "https://github.com/${GITHUB_REPOSITORY}/.github/workflows/release.yml@refs/tags/${GITHUB_REF_NAME}"`
	if got := strings.Count(rel, "--certificate-identity-regexp"); got != 0 {
		t.Errorf("release workflow retains %d regex verifiers that can accept another tag", got)
	}
	if got := strings.Count(rel, exact); got != 10 {
		t.Errorf("release workflow has %d exact-tag cosign verifiers, want 10", got)
	}
	if got := strings.Count(rel, `PROBECTL_COSIGN_IDENTITY="https://github.com/${GITHUB_REPOSITORY}/.github/workflows/release.yml@refs/tags/${GITHUB_REF_NAME}"`); got != 2 {
		t.Errorf("air-gap constituent verification has %d exact-tag overrides, want 2", got)
	}
	smoke := readRepoFile(t, "scripts", "release_anonymous_pull_smoke.sh")
	if !strings.Contains(smoke, `--certificate-identity https://github.com/${repo}/.github/workflows/release.yml@refs/tags/v${version#v}`) {
		t.Error("anonymous pull smoke does not pin the exact release tag")
	}
}
