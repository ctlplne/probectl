// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cipolicy

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The release page used to go public with the binaries, before the charts, the
// packages and the offline bundles existed, and the images moved `latest`
// before that. A job that failed late left both behind: v0.7.9 has no release,
// yet `latest` named it. Now the page is a draft until publish-release, which
// needs every other job.
func TestReleaseIsADraftUntilEveryJobHasPassed(t *testing.T) {
	rel := readWorkflow(t, "release.yml")
	needs := jobNeeds(t, rel)
	const last = "publish-release"
	for _, job := range jobNames(t, rel) {
		block := jobBlock(t, rel, job)
		if job == last {
			if regexp.MustCompile(`(?m)^    if:`).MatchString(block) || strings.Contains(block, "continue-on-error") {
				t.Error("publish-release is conditional, so it could publish after a failed job")
			}
			continue
		}
		if !gatesOn(last, job, needs, map[string]bool{}) {
			t.Errorf("publish-release does not wait for %q, so a release could go public without it", job)
		}
		if strings.Contains(block, "--draft=false") || strings.Contains(block, "release_publish.sh") {
			t.Errorf("job %q publishes the release; only publish-release may", job)
		}
		if strings.Contains(block, "gh release create") {
			t.Errorf("job %q creates a release outside the reviewed draft step", job)
		}
		if at := strings.Index(block, "uses: softprops/action-gh-release@"); at >= 0 {
			if job != "binaries" {
				t.Errorf("job %q uses action-gh-release, which cannot find a draft and would create a second one; attach with `gh release upload`", job)
			}
			if !strings.Contains(block[at:], "draft: true") {
				t.Errorf("job %q creates a release that is not a draft", job)
			}
		}
	}
}

// The workflow runs only on a tag, so the script it ends with is run here
// against stand-ins for gh and crane that write down what they are asked.
func TestReleasePublishMovesLatestOnlyAfterThePageIsPublic(t *testing.T) {
	root := filepath.Join("..", "..")
	listed, err := exec.Command("bash", filepath.Join(root, "scripts", "release_images.sh")).Output()
	if err != nil {
		t.Fatal(err)
	}
	images := strings.Fields(string(listed))
	if !slices.Contains(images, "probectl-control") || !slices.Contains(images, "probectl-ebpf-agent") {
		t.Fatalf("the images matrix reads as %v", images)
	}
	for _, tc := range []struct {
		name, prerelease, ghFails string
		want                      func(calls []string) bool
		fails                     bool
	}{
		{"a release", "false", "", func(calls []string) bool {
			return len(calls) == 1+len(images) &&
				calls[0] == "gh release edit v9.8.7 --repo ctlplne/probectl --draft=false --latest" &&
				slices.Contains(calls, "crane tag registry.test/acme/probectl-control:9.8.7 latest")
		}, false},
		{"a pre-release", "true", "", func(calls []string) bool {
			return len(calls) == 1 && calls[0] == "gh release edit v9.8.7 --repo ctlplne/probectl --draft=false"
		}, false},
		{"the page cannot be published", "false", "1", func(calls []string) bool { return len(calls) == 1 }, true},
		{"the gate's verdict is missing", "", "", func(calls []string) bool { return len(calls) == 0 }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := t.TempDir()
			log := filepath.Join(bin, "calls")
			for _, tool := range []string{"gh", "crane"} {
				body := "#!/bin/sh\necho \"" + tool + " $*\" >> \"$CALLS\"\n"
				if tool == "gh" {
					body += "exit ${GH_FAILS:-0}\n"
				}
				if err := os.WriteFile(filepath.Join(bin, tool), []byte(body), 0o755); err != nil { // #nosec G306 -- a stand-in on this test's PATH
					t.Fatal(err)
				}
			}
			cmd := exec.Command("bash", "scripts/release_publish.sh", "registry.test/acme", "v9.8.7")
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "CALLS="+log,
				"GITHUB_REPOSITORY=ctlplne/probectl", "PRERELEASE="+tc.prerelease, "GH_FAILS="+tc.ghFails)
			out, err := cmd.CombinedOutput()
			if (err != nil) != tc.fails {
				t.Fatalf("error %v, want failure %t: %s", err, tc.fails, out)
			}
			var calls []string
			if raw, err := os.ReadFile(log); err == nil {
				calls = strings.Split(strings.TrimSpace(string(raw)), "\n")
			}
			if !tc.want(calls) {
				t.Errorf("the script asked for:\n%s", strings.Join(calls, "\n"))
			}
		})
	}
}
