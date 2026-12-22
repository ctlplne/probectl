// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cipolicy

import (
	"encoding/json"
	"go/build/constraint"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const proofManifest = "scripts/ci_integration_proof_duplicates.json"

type proofStep struct {
	ID       string                      `json:"id"`
	Packages map[string]map[string][]int `json:"packages"`
}

var (
	receiptScript  = regexp.MustCompile(`bash (scripts/[\w-]+\.sh)`)
	goTestCommand  = regexp.MustCompile(`go test (?:'[^']*'|[^\n|'])*`)
	goTestRun      = regexp.MustCompile(`-run[= ]'([^']+)'`)
	goTestPackage  = regexp.MustCompile(` \./([\w/-]+)`)
	testDefinition = regexp.MustCompile(`(?m)^func (Test[A-Z]\w*)\(`)
)

// TestProofReceiptsAreAllListed keeps the integration-proofs job and its list
// of receipts in step. The job's last step compares the receipts that ran with
// the list exactly, about an hour in, so a test added to a receipt command but
// not to the list (DPR-1118) turned main red after everything else had passed.
// This reads the same commands and names the missing test before a push.
func TestProofReceiptsAreAllListed(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, proofManifest))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Steps []proofStep `json:"steps"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	job := jobBlock(t, readWorkflow(t, "ci.yml"), "integration-proofs")
	checked := 0
	for _, step := range manifest.Steps {
		ran := receiptTests(t, root, receiptCommands(t, root, job, step.ID))
		checked += len(ran)
		for _, missing := range unlisted(ran, step) {
			t.Errorf("%s runs %s in step %s, but %s does not list it; integration-proofs refuses an unlisted receipt", "ci.yml", missing, step.ID, proofManifest)
		}
	}
	if checked < 40 {
		t.Fatalf("read only %d receipt tests from the proof steps; the step or command layout changed and this check no longer sees them", checked)
	}

	planted := proofStep{ID: "13-openbao", Packages: map[string]map[string][]int{"github.com/ctlplne/probectl/ee/tenantkeys": {}}}
	if got := unlisted(receiptTests(t, root, receiptCommands(t, root, job, planted.ID)), planted); len(got) < 2 {
		t.Errorf("an emptied OpenBao list reported %q; want both of its receipts named", got)
	}
}

// receiptCommands returns the shell text one proof step runs: its block in the
// job, up to the log it writes, with the receipt scripts it calls.
func receiptCommands(t *testing.T, root, job, stepID string) string {
	t.Helper()
	end := strings.Index(job, "/"+stepID+".log")
	if end < 0 {
		t.Fatalf("integration-proofs writes no log for proof step %s", stepID)
	}
	text := job[strings.LastIndex(job[:end], "- name:"):end]
	for _, script := range receiptScript.FindAllStringSubmatch(text, -1) {
		raw, err := os.ReadFile(filepath.Join(root, script[1]))
		if err != nil {
			t.Fatal(err)
		}
		text += "\n" + string(raw)
	}
	return strings.ReplaceAll(text, "\\\n", " ")
}

// receiptTests lists the tests the commands select, as "import path name". A
// command that builds a test binary, or leaves the choice to a Python runner,
// names no pattern here and is checked by its own runner.
func receiptTests(t *testing.T, root, commands string) []string {
	t.Helper()
	var out []string
	for _, command := range goTestCommand.FindAllString(commands, -1) {
		run := goTestRun.FindStringSubmatch(command)
		if run == nil || strings.Contains(command, " -list") {
			continue
		}
		pattern := regexp.MustCompile(run[1])
		for _, pkg := range goTestPackage.FindAllStringSubmatch(command, -1) {
			for _, name := range integrationTests(t, filepath.Join(root, pkg[1])) {
				if pattern.MatchString(name) {
					out = append(out, "github.com/ctlplne/probectl/"+pkg[1]+" "+name)
				}
			}
		}
	}
	return out
}

// integrationTests names the tests a package compiles on CI's Linux runner
// with -tags=integration.
func integrationTests(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no test files in %s (%v)", dir, err)
	}
	var out []string
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !builtForIntegration(string(raw)) {
			continue
		}
		for _, definition := range testDefinition.FindAllStringSubmatch(string(raw), -1) {
			out = append(out, definition[1])
		}
	}
	return out
}

func builtForIntegration(source string) bool {
	for line := range strings.Lines(source) {
		if !constraint.IsGoBuild(line) {
			continue
		}
		expr, err := constraint.Parse(strings.TrimSpace(line))
		return err == nil && expr.Eval(func(tag string) bool {
			return slices.Contains([]string{"integration", "linux", "unix", "amd64", "cgo"}, tag)
		})
	}
	return true
}

func unlisted(ran []string, step proofStep) []string {
	var out []string
	for _, test := range ran {
		pkg, name, _ := strings.Cut(test, " ")
		if _, ok := step.Packages[pkg][name]; !ok {
			out = append(out, test)
		}
	}
	return out
}
