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

// TestReleasePublishJobsAreEnvironmentGated is the SUP-03 (code-side) gate.
// Every job with a PUBLISH side effect (push images to GHCR, create the GitHub
// release, push the Helm chart, sign+attach deb/rpm packages) runs under the
// `release` GitHub Environment. That Environment accepts deployments from `v*`
// tags only, so a publishing job cannot run from a branch or a pull request.
// It has no required reviewer (product-owner decision, 2026-12-04): a tag on a
// green commit publishes without a human pause, and re-adding a reviewer in
// repo settings needs no change here. This test pins the declaration so the
// tag restriction cannot be silently dropped; the Environment's own rules are
// a server-side setting this cannot assert.
func TestReleasePublishJobsAreEnvironmentGated(t *testing.T) {
	release := readWorkflow(t, "release.yml")
	publishers := []string{"images", "binaries", "publish-chart", "packages", "airgap-bundle", "publish-release"}
	for _, job := range publishers {
		block := jobBlock(t, release, job)
		if !strings.Contains(block, "environment: release") {
			t.Errorf("SUP-03: release.yml publishing job %q must declare `environment: release` so it can "+
				"only run from a v* tag; without it the job could publish from any ref", job)
		}
	}
}
