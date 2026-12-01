// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package testsupport

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

// FRRoutingImage is the stock router shared by the BGP and verdict test labs.
const FRRoutingImage = "quay.io/frrouting/frr:10.7.1@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2"

// EnsureFRRoutingImage makes the pinned router image present for a lab that
// creates its containers with --pull=never. A required run fetches the pinned
// digest itself rather than depending on another package, an earlier test or
// a CI step having pulled it first; an optional run skips when it is absent.
func EnsureFRRoutingImage(t testing.TB) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	if exec.CommandContext(ctx, "docker", "image", "inspect", FRRoutingImage).Run() == nil {
		return
	}
	if !RequireServices() {
		SkipOrFatal(t, "the pinned FRRouting fixture %s is not present locally", FRRoutingImage)
		return
	}
	if out, err := exec.CommandContext(ctx, "docker", "pull", FRRoutingImage).CombinedOutput(); err != nil {
		t.Fatalf("pull the pinned FRRouting fixture: %v %s", err, out)
	}
}
