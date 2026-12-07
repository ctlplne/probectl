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

func TestArgoChartSource(t *testing.T) {
	fluxPath := filepath.Join("..", "deploy", "gitops", "flux", "ocirepository.yaml")
	fluxRaw, err := os.ReadFile(fluxPath)
	if err != nil {
		t.Fatal(err)
	}
	var flux manifest
	if err := yaml.Unmarshal(fluxRaw, &flux); err != nil {
		t.Fatal(err)
	}
	digest := flux.Spec.Ref.Digest
	for _, name := range []string{"application.yaml", "applicationset-multiregion.yaml"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join("..", "deploy", "gitops", "argocd", name)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var doc manifest
			if err := yaml.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			source := doc.Spec.Source
			if name == "applicationset-multiregion.yaml" {
				source = doc.Spec.Template.Spec.Source
			}
			if problems := checkArgoChartSource(path, source, digest); len(problems) != 0 {
				t.Fatalf("shipped Argo source rejected: %v", problems)
			}
			for _, tc := range []struct {
				name   string
				mutate func(*chartSource)
			}{
				{"mutable version", func(s *chartSource) { s.TargetRevision = "0.7.7" }},
				{"different digest", func(s *chartSource) {
					s.TargetRevision = "sha256:" + "0000000000000000000000000000000000000000000000000000000000000000"
				}},
				{"Helm chart source", func(s *chartSource) { s.Chart = "probectl"; s.Path = ""; s.RepoURL = "ghcr.io/ctlplne/charts" }},
				{"foreign repository", func(s *chartSource) { s.RepoURL = "oci://ghcr.io/attacker/charts/probectl" }},
				{"missing path", func(s *chartSource) { s.Path = "" }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					changed := source
					tc.mutate(&changed)
					if problems := checkArgoChartSource(path, changed, digest); len(problems) == 0 {
						t.Fatal("unsafe Argo chart source accepted")
					}
				})
			}
		})
	}
}
