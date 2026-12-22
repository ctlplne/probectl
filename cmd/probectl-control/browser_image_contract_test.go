// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestBrowserAgentImageShipsReadableWorkerFiles (DPR-062): the rendered-browser
// image inherited the build host's file modes, so a 0600 checkout produced a
// worker the DaemonSet's uid could not open and every rendered transaction
// failed with EACCES. The Dockerfile must pin the modes of what it copies and
// prove the worker is readable; the chart must run as the image's own user.
func TestBrowserAgentImageShipsReadableWorkerFiles(t *testing.T) {
	root := repoRoot(t)
	df, err := os.ReadFile(filepath.Join(root, "deploy/docker/Dockerfile.browser-agent"))
	if err != nil {
		t.Fatal(err)
	}
	copies := regexp.MustCompile(`(?m)^COPY .*browser-worker/`).FindAllString(string(df), -1)
	if len(copies) < 2 {
		t.Fatalf("expected the worker COPY lines, got %v", copies)
	}
	for _, line := range copies {
		if !strings.Contains(line, "--chmod=0644") {
			t.Errorf("worker COPY without an explicit readable mode: %q", line)
		}
	}
	if !strings.Contains(string(df), "test -r /worker/worker.mjs") {
		t.Error("the image build does not prove the worker is readable")
	}
	ds, err := os.ReadFile(filepath.Join(root, "deploy/helm/probectl/templates/browser-agent.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"runAsUser: 1001", "runAsGroup: 1001", "fsGroup: 1001"} {
		if !strings.Contains(string(ds), want) {
			t.Errorf("browser DaemonSet must run as the image's pwuser (uid 1001): missing %q", want)
		}
	}
}

// Every module the worker imports from its own folder must be in the images
// that run it, or the worker dies at its first line.
func TestBrowserImagesShipEveryWorkerModule(t *testing.T) {
	root := repoRoot(t)
	read := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	local := regexp.MustCompile(`(?m)^import .* from "\./([^"]+)"`)
	need := map[string]bool{"worker.mjs": true}
	for queue := []string{"worker.mjs"}; len(queue) > 0; queue = queue[1:] {
		for _, m := range local.FindAllStringSubmatch(read("browser-worker/"+queue[0]), -1) {
			if !need[m[1]] {
				need[m[1]] = true
				queue = append(queue, m[1])
			}
		}
	}
	if len(need) < 4 {
		t.Fatalf("found only %v; the import search is broken", need)
	}
	for file, prefix := range map[string]string{"browser-worker/Dockerfile": "", "deploy/docker/Dockerfile.browser-agent": "browser-worker/"} {
		copies := strings.Join(regexp.MustCompile(`(?m)^COPY .*$`).FindAllString(read(file), -1), "\n")
		for module := range need {
			if !regexp.MustCompile(`(^|\s)` + regexp.QuoteMeta(prefix+module) + `(\s|$)`).MatchString(copies) {
				t.Errorf("%s does not copy %s", file, module)
			}
		}
	}
}
