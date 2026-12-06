// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package docs

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// TQ-08: docs/development.md presents its CI-jobs table as "the full list;
// ci.yml is the source of truth" and "every pull request runs them". It listed
// four names (journey-e2e, test-integration-isolated, evidence-receipt-gate,
// release-claim-gate) that are Makefile targets, not ci.yml jobs — so the
// contract was a fiction. This test keeps the documented set EXACTLY equal to
// ci.yml's actual job keys, both directions, so the table can never drift from
// what CI runs again. The list now lives in docs/ci-pipeline.md (ciJobsDoc).
func TestDevelopmentDocCIJobsMatchWorkflow(t *testing.T) {
	actual := ciWorkflowJobs(t)
	documented := documentedCIJobs(t)

	var missing, extra []string
	for j := range documented {
		if !actual[j] {
			extra = append(extra, j) // documented but not a real ci.yml job
		}
	}
	for j := range actual {
		if !documented[j] {
			missing = append(missing, j) // a real job the docs omit
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(extra) > 0 {
		t.Errorf("docs/%s job tables list names that are not ci.yml jobs (TQ-08): %v", ciJobsDoc, extra)
	}
	if len(missing) > 0 {
		t.Errorf("docs/%s job tables omit real ci.yml jobs (TQ-08): %v", ciJobsDoc, missing)
	}
}

// ciWorkflowJobs returns the set of top-level job keys under `jobs:` in ci.yml
// (two-space-indented `name:` lines), stopping at the next top-level key.
func ciWorkflowJobs(t *testing.T) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile("../.github/workflows/ci.yml")
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	jobs := map[string]bool{}
	inJobs := false
	jobLine := regexp.MustCompile(`^  ([A-Za-z0-9_-]+):\s*$`)
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "jobs:") {
			inJobs = true
			continue
		}
		if !inJobs {
			continue
		}
		if len(line) > 0 && line[0] != ' ' && line[0] != '\t' && line[0] != '#' {
			break // left the jobs: block
		}
		if m := jobLine.FindStringSubmatch(line); m != nil {
			jobs[m[1]] = true
		}
	}
	if len(jobs) == 0 {
		t.Fatal("parsed no jobs from ci.yml")
	}
	return jobs
}

// ciJobsDoc is the one page that lists every ci.yml job. The list moved here
// from docs/development.md, which now links to it.
const ciJobsDoc = "ci-pipeline.md"

// ciJobsSection is the heading of the section whose job tables are the list.
const ciJobsSection = "## The jobs, by stage"

// documentedCIJobs returns the job names in the first column of every table
// whose header's first cell is "Job" inside the jobs section of ci-pipeline.md.
// Other tables in the section (the integration lanes, the eBPF kernel rows)
// name lanes or kernels, not jobs, so their rows are not read.
func documentedCIJobs(t *testing.T) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(ciJobsDoc)
	if err != nil {
		t.Fatalf("read %s: %v", ciJobsDoc, err)
	}
	text := string(raw)
	i := strings.Index(text, ciJobsSection)
	if i < 0 {
		t.Fatalf("%s has no %q section", ciJobsDoc, ciJobsSection)
	}
	section := text[i:]
	// Stop at the next top-level section so later tables don't leak in.
	if j := strings.Index(section[len(ciJobsSection):], "\n## "); j >= 0 {
		section = section[:len(ciJobsSection)+j]
	}
	header := regexp.MustCompile(`^\|\s*Job\s*\|`)
	row := regexp.MustCompile("^\\|\\s*`([A-Za-z0-9_-]+)`\\s*\\|")
	docs := map[string]bool{}
	inJobTable := false
	for _, line := range strings.Split(section, "\n") {
		if !strings.HasPrefix(line, "|") {
			inJobTable = false
			continue
		}
		if header.MatchString(line) {
			inJobTable = true
			continue
		}
		if !inJobTable {
			continue
		}
		if m := row.FindStringSubmatch(line); m != nil {
			docs[m[1]] = true
		}
	}
	if len(docs) == 0 {
		t.Fatalf("parsed no documented jobs from %s", ciJobsDoc)
	}
	return docs
}
