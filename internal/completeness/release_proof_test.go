// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package completeness

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	fixtureReleaseProofRef    = "release:scripts/release_foo.sh"
	fixtureReleaseProofScript = "#!/usr/bin/env bash\n# proves the signed artifact\nset -euo pipefail\ncosign verify-blob \"$1/foo\"\n"
	fixtureReleaseWorkflow    = `jobs:
  binaries:
    steps:
      - name: Sign artifacts
        run: cosign sign-blob dist/foo
      - name: Prove the signed artifact
        run: |
          set -euo pipefail
          bash scripts/release_foo.sh dist
      - name: Create GitHub release
        uses: softprops/action-gh-release@pinned-commit
`
)

// releaseProofFixture is the fixture repository with one release proof bound
// to F1 next to its integration proof.
func releaseProofFixture(t *testing.T) (string, Registry) {
	t.Helper()
	root := fixtureRepo(t)
	for relative, body := range map[string]string{
		"scripts/release_foo.sh":        fixtureReleaseProofScript,
		".github/workflows/release.yml": fixtureReleaseWorkflow,
	} {
		path := filepath.Join(root, filepath.FromSlash(relative))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeFixtureMutation(t, filepath.Join(root, "test", "real-stack-proofs.json"), `"capabilities":["F1"]}]`,
		`"capabilities":["F1"]},{"ref":"`+fixtureReleaseProofRef+`","profile":"release","capabilities":["F1"]}]`)
	registry := fixtureRegistry()
	registry.Capabilities[0].RealStackProof.Refs = append(registry.Capabilities[0].RealStackProof.Refs, fixtureReleaseProofRef)
	return root, registry
}

// A release proof is credited while the publishing job runs its script before
// it publishes: the ref validates, joins the proven set and counts as delivery.
func TestReleaseProofIsCreditedWhileTheReleaseRunsIt(t *testing.T) {
	root, registry := releaseProofFixture(t)
	validator, err := NewValidator(root)
	if err != nil {
		t.Fatalf("NewValidator rejected a wired release proof: %v", err)
	}
	if violations := validator.Validate(registry); len(violations) != 0 {
		t.Fatalf("violations = %#v, want none", violations)
	}
	proven := validator.ProvenProofRefs()
	if !proven[fixtureReleaseProofRef] {
		t.Fatalf("proven refs %v do not hold the release proof", proven)
	}
	if ledger := NewLedger("capabilities.yaml", registry, proven); ledger.Summary.DeliveredCapabilities != 1 {
		t.Fatalf("delivered_capabilities = %d, want 1", ledger.Summary.DeliveredCapabilities)
	}
}

// Every way of un-wiring the release proof reopens the gap: the gate refuses
// the catalog, so the cell cannot stay credited.
func TestReleaseProofIsRefusedOnceTheReleaseStopsRunningIt(t *testing.T) {
	const step = "      - name: Prove the signed artifact\n        run: |\n          set -euo pipefail\n          bash scripts/release_foo.sh dist\n"
	const publish = "      - name: Create GitHub release\n        uses: softprops/action-gh-release@pinned-commit\n"
	tests := []struct {
		name, path, old, replacement, wantText string
	}{
		{
			name: "step removed", path: ".github/workflows/release.yml", old: step, replacement: "",
			wantText: `missing executable command "bash scripts/release_foo.sh dist"`,
		},
		{
			name: "step commented out", path: ".github/workflows/release.yml",
			old: "          bash scripts/release_foo.sh dist", replacement: "          # bash scripts/release_foo.sh dist",
			wantText: `missing executable command`,
		},
		{
			name: "step runs after publication", path: ".github/workflows/release.yml", old: step + publish, replacement: publish + step,
			wantText: "before it publishes the release",
		},
		{
			name: "step made conditional", path: ".github/workflows/release.yml",
			old: "      - name: Prove the signed artifact\n", replacement: "      - name: Prove the signed artifact\n        if: github.event_name == 'push'\n",
			wantText: `missing executable command`,
		},
		{
			name: "step failure tolerated", path: ".github/workflows/release.yml",
			old: "      - name: Prove the signed artifact\n", replacement: "      - name: Prove the signed artifact\n        continue-on-error: true\n",
			wantText: `missing executable command`,
		},
		{
			name: "failure masked in the shell", path: ".github/workflows/release.yml",
			old: "bash scripts/release_foo.sh dist", replacement: "bash scripts/release_foo.sh dist || true",
			wantText: `missing executable command`,
		},
		{
			name: "self-test only", path: ".github/workflows/release.yml",
			old: "bash scripts/release_foo.sh dist", replacement: "bash scripts/release_foo.sh SELFTEST",
			wantText: `missing executable command`,
		},
		{
			name: "architectures narrowed", path: ".github/workflows/release.yml",
			old: "      - name: Prove the signed artifact\n", replacement: "      - name: Prove the signed artifact\n        env:\n          ARCHES: amd64\n",
			wantText: "sets ARCHES",
		},
		{
			name: "job no longer publishes", path: ".github/workflows/release.yml", old: publish, replacement: "",
			wantText: "gates nothing",
		},
		{
			name: "script without errexit", path: "scripts/release_foo.sh", old: "set -euo pipefail\n", replacement: "",
			wantText: "does not enable errexit",
		},
		{
			name: "release ref on a test profile", path: "test/real-stack-proofs.json",
			old: `"profile":"release"`, replacement: `"profile":"integration"`,
			wantText: "binds release: script refs and nothing else",
		},
		{
			name: "test ref on the release profile", path: "test/real-stack-proofs.json",
			old: `"profile":"integration"`, replacement: `"profile":"release"`,
			wantText: "binds release: script refs and nothing else",
		},
		{
			name: "ref outside scripts", path: "test/real-stack-proofs.json",
			old: fixtureReleaseProofRef, replacement: "release:docs/foo.md",
			wantText: "must name one shell script under scripts/",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root, _ := releaseProofFixture(t)
			writeFixtureMutation(t, filepath.Join(root, filepath.FromSlash(tc.path)), tc.old, tc.replacement)
			if _, err := NewValidator(root); err == nil || !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("NewValidator error = %v, want %q", err, tc.wantText)
			}
		})
	}
	t.Run("script deleted", func(t *testing.T) {
		root, _ := releaseProofFixture(t)
		if err := os.Remove(filepath.Join(root, "scripts", "release_foo.sh")); err != nil {
			t.Fatal(err)
		}
		if _, err := NewValidator(root); err == nil || !strings.Contains(err.Error(), "release_foo.sh") {
			t.Fatalf("NewValidator error = %v, want the missing script", err)
		}
	})
	t.Run("script is a symlink", func(t *testing.T) {
		root, _ := releaseProofFixture(t)
		script := filepath.Join(root, "scripts", "release_foo.sh")
		if err := os.Rename(script, script+".real"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("release_foo.sh.real", script); err != nil {
			t.Fatal(err)
		}
		if _, err := NewValidator(root); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("NewValidator error = %v, want symlink rejection", err)
		}
	})
}

// A registry row cannot cite a release proof the catalog does not bind to it.
func TestReleaseProofRefMustBeCatalogedForItsCapability(t *testing.T) {
	root, registry := releaseProofFixture(t)
	writeFixtureMutation(t, filepath.Join(root, "test", "real-stack-proofs.json"),
		`,{"ref":"`+fixtureReleaseProofRef+`","profile":"release","capabilities":["F1"]}`, "")
	validator, err := NewValidator(root)
	if err != nil {
		t.Fatal(err)
	}
	if violations := validator.Validate(registry); !containsViolation(violations, "F1", "real_stack_proof", "invalid-ref") {
		t.Fatalf("violations = %#v; want the uncataloged release proof refused", violations)
	}
}
