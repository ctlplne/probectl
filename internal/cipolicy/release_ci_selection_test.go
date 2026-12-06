// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cipolicy

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// TestReleaseSelectsMainPushCI runs the selector embedded in the release job
// against mixed API results. A green PR or manual run for the same SHA must
// never authorize a release when the main-push run is red or still pending.
func TestReleaseSelectsMainPushCI(t *testing.T) {
	gate := jobBlock(t, readWorkflow(t, "release.yml"), "require-green-ci")
	for _, required := range []string{"head_sha=${GITHUB_SHA}", "event=push", "branch=main", "per_page=100"} {
		if !strings.Contains(gate, required) {
			t.Fatalf("release CI lookup must request %q", required)
		}
	}
	selector := regexp.MustCompile(`(?m)\| jq -r --arg sha "\$\{GITHUB_SHA\}" '([^']+)'`).FindStringSubmatch(gate)
	if len(selector) != 2 {
		t.Fatal("release CI lookup must use a testable jq selector with the exact tagged SHA")
	}
	const sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const other = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	const runs = `{"workflow_runs":[
		{"id":401,"head_sha":"` + sha + `","head_branch":"main","event":"pull_request","status":"completed","conclusion":"success","created_at":"2026-12-06T12:00:00Z"},
		{"id":402,"head_sha":"` + sha + `","head_branch":"main","event":"workflow_dispatch","status":"completed","conclusion":"success","created_at":"2026-12-06T11:00:00Z"},
		{"id":403,"head_sha":"` + sha + `","head_branch":"feature","event":"push","status":"completed","conclusion":"success","created_at":"2026-12-06T10:00:00Z"},
		{"id":404,"head_sha":"` + other + `","head_branch":"main","event":"push","status":"completed","conclusion":"success","created_at":"2026-12-06T09:00:00Z"},
		{"id":101,"head_sha":"` + sha + `","head_branch":"main","event":"push","status":"completed","conclusion":"failure","created_at":"2026-12-06T08:00:00Z"}
	]}`
	pending := strings.Replace(runs, `]}`, `,{"id":102,"head_sha":"`+sha+`","head_branch":"main","event":"push","status":"in_progress","conclusion":null,"created_at":"2026-12-06T13:00:00Z"}]}`, 1)
	for _, tc := range []struct {
		name, input, want string
	}{
		{"mixed red main push", runs, "completed failure 101"},
		{"no main push", strings.Replace(runs, `"event":"push","status":"completed","conclusion":"failure"`, `"event":"workflow_dispatch","status":"completed","conclusion":"failure"`, 1), "none none none"},
		{"latest main push pending", pending, "in_progress pending 102"},
		{"main push green", strings.Replace(runs, `"conclusion":"failure"`, `"conclusion":"success"`, 1), "completed success 101"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("jq", "-r", "--arg", "sha", sha, selector[1])
			cmd.Stdin = strings.NewReader(tc.input)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("jq selector: %v: %s", err, output)
			}
			if got := strings.TrimSpace(string(output)); got != tc.want {
				t.Fatalf("selector returned %q, want %q", got, tc.want)
			}
		})
	}
}
