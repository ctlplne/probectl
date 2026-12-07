// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestFluxChartSource(t *testing.T) {
	path := filepath.Join("..", "deploy", "gitops", "flux", "ocirepository.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	load := func(t *testing.T) parsedManifest {
		t.Helper()
		var doc manifest
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		return parsedManifest{path: path, doc: doc}
	}

	if problems := checkFluxChartSource(load(t)); len(problems) != 0 {
		t.Fatalf("shipped Flux source rejected: %v", problems)
	}

	for _, tc := range []struct {
		name   string
		mutate func(*manifest)
	}{
		{"mutable tag", func(m *manifest) { m.Spec.Ref.Digest = ""; m.Spec.Ref.Tag = "0.6.6" }},
		{"invalid digest", func(m *manifest) { m.Spec.Ref.Digest = "sha256:REPLACE_ME" }},
		{"tag alongside digest", func(m *manifest) { m.Spec.Ref.Tag = "0.7.7" }},
		{"old release signer", func(m *manifest) {
			m.Spec.Verify.MatchOIDCIdentity[0].Subject = `^https://github\.com/ctlplne/probectl/\.github/workflows/release\.yml@refs/tags/v0\.6\.6$`
		}},
		{"broad release signer", func(m *manifest) {
			m.Spec.Verify.MatchOIDCIdentity[0].Subject = `^https://github\.com/ctlplne/probectl/\.github/workflows/release\.yml@refs/tags/`
		}},
		{"fork signer", func(m *manifest) {
			m.Spec.Verify.MatchOIDCIdentity[0].Subject = `^https://github\.com/attacker/probectl/\.github/workflows/release\.yml@refs/tags/v0\.7\.7$`
		}},
		{"extra OR signer", func(m *manifest) {
			m.Spec.Verify.MatchOIDCIdentity = append(m.Spec.Verify.MatchOIDCIdentity, m.Spec.Verify.MatchOIDCIdentity[0])
		}},
		{"mismatched release declaration", func(m *manifest) { m.Metadata.Annotations["probectl.io/chart-release"] = "v0.6.6" }},
		{"missing release declaration", func(m *manifest) { delete(m.Metadata.Annotations, "probectl.io/chart-release") }},
		{"wrong repository", func(m *manifest) { m.Spec.URL = "oci://ghcr.io/attacker/charts/probectl" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := load(t)
			tc.mutate(&candidate.doc)
			if problems := checkFluxChartSource(candidate); len(problems) == 0 {
				t.Fatal("unsafe Flux chart source accepted")
			}
		})
	}
}
