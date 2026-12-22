// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package completeness

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// A release proof is evidence only a release can produce: it needs the signed
// artifacts, and a build from main is never signed. Its ref names a gate
// script, release:scripts/<name>.sh, and it is accepted only while the release
// workflow runs that script, unconditionally and blocking, in the job that
// creates the GitHub release and before the step that creates it; the release
// is a draft until every job has passed. Delete the step, make it conditional
// or move it after that point and the proof — and the capability's
// real_stack_proof cell — is gone.
//
// What the ledger credits is therefore the wiring: the script runs on every
// tag and a failing run cannot publish. It first executes on the next tag.
const (
	releaseProofPrefix   = "release:"
	releaseProofProfile  = "release"
	releaseWorkflowPath  = ".github/workflows/release.yml"
	releasePublishingJob = "binaries"
	releasePublishAction = "softprops/action-gh-release@"
	releaseArtifactDir   = "dist"
)

// releaseProofNarrowingEnv are the script inputs that select what a release
// proof looks at. The publishing job must leave them at their defaults: a step
// that narrowed the architectures, say, would prove less than the ref claims.
var releaseProofNarrowingEnv = []string{"ARCHES", "VERSION", "GITHUB_REPOSITORY"}

func (v *Validator) validateReleaseProof(payload string) error {
	relative, err := cleanRelative(payload)
	if err != nil {
		return err
	}
	relative = filepath.ToSlash(relative)
	if relative != payload || !strings.HasPrefix(relative, "scripts/") || filepath.Ext(relative) != ".sh" {
		return fmt.Errorf("release proof %q must name one shell script under scripts/", payload)
	}
	if err := v.rejectEvidenceSymlinkPath(relative); err != nil {
		return err
	}
	path, err := v.resolveWithinRoot(relative)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read release proof %q: %w", relative, err)
	}
	if !shellEnablesErrexitFirst(string(data)) {
		return fmt.Errorf("release proof %q does not enable errexit before its first command", relative)
	}
	return v.validateReleaseProofRunner(relative)
}

// shellEnablesErrexitFirst reports whether the script's first executable line
// turns errexit on, so no command can fail unnoticed before it.
func shellEnablesErrexitFirst(script string) bool {
	for _, line := range strings.Split(executableText([]byte(script)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		enabled, changed := shellErrexitSetting(line)
		return changed && enabled
	}
	return false
}

// validateReleaseProofRunner requires the publishing job to run the script on
// the signed artifact directory before it publishes them.
func (v *Validator) validateReleaseProofRunner(script string) error {
	command := []string{"bash", script, releaseArtifactDir}
	// The job, its shell and its environment must let the command run and fail.
	if err := v.validateWorkflowInvocation(releaseWorkflowPath, releasePublishingJob, command); err != nil {
		return err
	}
	path, err := v.resolveWithinRoot(releaseWorkflowPath)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read runner %q: %w", releaseWorkflowPath, err)
	}
	var workflow struct {
		Env  map[string]any `yaml:"env"`
		Jobs map[string]struct {
			Env   map[string]any `yaml:"env"`
			Steps []struct {
				If              any            `yaml:"if"`
				ContinueOnError any            `yaml:"continue-on-error"`
				Uses            string         `yaml:"uses"`
				Run             string         `yaml:"run"`
				Shell           any            `yaml:"shell"`
				Env             map[string]any `yaml:"env"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		return fmt.Errorf("decode runner %q: %w", releaseWorkflowPath, err)
	}
	job := workflow.Jobs[releasePublishingJob]
	proof, publish := -1, -1
	for index, step := range job.Steps {
		if publish < 0 && strings.HasPrefix(strings.TrimSpace(step.Uses), releasePublishAction) {
			publish = index
		}
		if proof >= 0 || !workflowConditionAlwaysRuns(step.If) || !workflowFailureIsBlocking(step.ContinueOnError) ||
			!workflowUsesDefaultShell(step.Shell) || !workflowEnvironmentIsSafe(command, step.Env) {
			continue
		}
		if !shellInvokes(step.Run, command) {
			continue
		}
		if key, narrowed := narrowsReleaseProof(workflow.Env, job.Env, step.Env); narrowed {
			return fmt.Errorf("runner %q job %q sets %s for release proof %q; the proof must run on its defaults", releaseWorkflowPath, releasePublishingJob, key, script)
		}
		proof = index
	}
	if publish < 0 {
		return fmt.Errorf("runner %q job %q no longer publishes the release, so release proof %q gates nothing", releaseWorkflowPath, releasePublishingJob, script)
	}
	if proof < 0 || proof > publish {
		return fmt.Errorf("runner %q job %q does not run release proof %q before it publishes the release", releaseWorkflowPath, releasePublishingJob, script)
	}
	return nil
}

func narrowsReleaseProof(environments ...map[string]any) (string, bool) {
	for _, environment := range environments {
		for key := range environment {
			for _, blocked := range releaseProofNarrowingEnv {
				if strings.EqualFold(strings.TrimSpace(key), blocked) {
					return blocked, true
				}
			}
		}
	}
	return "", false
}
