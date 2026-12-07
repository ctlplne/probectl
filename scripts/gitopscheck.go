// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Command gitopscheck validates the repository's ArgoCD and Flux manifests
// without requiring a cluster or any network access.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type manifest struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name        string            `yaml:"name"`
		Namespace   string            `yaml:"namespace"`
		Annotations map[string]string `yaml:"annotations"`
	} `yaml:"metadata"`
	Data map[string]string `yaml:"data"`
	Spec struct {
		Source chartSource `yaml:"source"`
		URL    string      `yaml:"url"`
		Ref    struct {
			Digest string `yaml:"digest"`
			Tag    string `yaml:"tag"`
			Semver string `yaml:"semver"`
		} `yaml:"ref"`
		Verify struct {
			Provider          string `yaml:"provider"`
			MatchOIDCIdentity []struct {
				Issuer  string `yaml:"issuer"`
				Subject string `yaml:"subject"`
			} `yaml:"matchOIDCIdentity"`
		} `yaml:"verify"`
		Generators []struct {
			List struct {
				Elements []map[string]any `yaml:"elements"`
			} `yaml:"list"`
		} `yaml:"generators"`
		Template struct {
			Spec struct {
				Source chartSource `yaml:"source"`
			} `yaml:"spec"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

type chartSource struct {
	RepoURL        string `yaml:"repoURL"`
	Path           string `yaml:"path"`
	Chart          string `yaml:"chart"`
	TargetRevision string `yaml:"targetRevision"`
	Helm           struct {
		ValueFiles []string `yaml:"valueFiles"`
		Parameters []struct {
			Name  string `yaml:"name"`
			Value string `yaml:"value"`
		} `yaml:"parameters"`
	} `yaml:"helm"`
}

type parsedManifest struct {
	path string
	raw  []byte
	doc  manifest
}

func main() {
	root := "deploy/gitops"
	if len(os.Args) > 1 {
		root = os.Args[1]
	}
	checked, files, problems := checkGitOps(root)
	if len(problems) != 0 {
		fmt.Println("gitops gate: FAIL")
		for _, problem := range problems {
			fmt.Println("  " + problem.Error())
		}
		os.Exit(1)
	}
	fmt.Printf("gitops gate: OK (%d document(s) across %d file(s))\n", checked, files)
}

func checkGitOps(root string) (int, int, []error) {
	paths, err := filepath.Glob(filepath.Join(root, "**", "*.yaml"))
	if err != nil {
		return 0, 0, []error{err}
	}
	// filepath.Glob does not recursively expand **. Walk supplies the complete,
	// deterministic set and keeps the gate portable across operating systems.
	paths = paths[:0]
	err = filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".yaml") {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		return 0, 0, []error{err}
	}
	sort.Strings(paths)
	if len(paths) == 0 {
		return 0, 0, []error{fmt.Errorf("no manifests under %s", root)}
	}

	var parsed []parsedManifest
	var problems []error
	checked := 0
	for _, path := range paths {
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			problems = append(problems, fmt.Errorf("%s: %w", path, readErr))
			continue
		}
		decoder := yaml.NewDecoder(strings.NewReader(string(raw)))
		for {
			var doc manifest
			decodeErr := decoder.Decode(&doc)
			if errors.Is(decodeErr, io.EOF) {
				break
			}
			if decodeErr != nil {
				problems = append(problems, fmt.Errorf("%s: invalid YAML: %w", path, decodeErr))
				break
			}
			if doc.APIVersion == "" && doc.Kind == "" && doc.Metadata.Name == "" {
				continue
			}
			checked++
			parsed = append(parsed, parsedManifest{path: path, raw: raw, doc: doc})
			if doc.APIVersion == "" || doc.Kind == "" {
				problems = append(problems, fmt.Errorf("%s: a document is missing apiVersion/kind", path))
			}
		}
	}

	var multi, argo, fluxSources []parsedManifest
	for _, candidate := range parsed {
		if candidate.doc.Kind == "Application" && candidate.doc.Metadata.Name == "probectl" {
			argo = append(argo, candidate)
		}
		if candidate.doc.Kind == "ApplicationSet" && candidate.doc.Metadata.Name == "probectl-two-region" {
			multi = append(multi, candidate)
		}
		if candidate.doc.Kind == "OCIRepository" && candidate.doc.Metadata.Name == "probectl" {
			fluxSources = append(fluxSources, candidate)
		}
	}
	problems = append(problems, checkKyvernoHealth(parsed)...)
	if len(fluxSources) != 1 {
		problems = append(problems, errors.New("expected exactly one Flux OCIRepository metadata.name=probectl"))
	} else {
		problems = append(problems, checkFluxChartSource(fluxSources[0])...)
	}
	if len(argo) != 1 {
		problems = append(problems, errors.New("expected exactly one Argo CD Application metadata.name=probectl"))
	} else if len(fluxSources) == 1 {
		problems = append(problems, checkArgoChartSource(argo[0].path, argo[0].doc.Spec.Source, fluxSources[0].doc.Spec.Ref.Digest)...)
	}
	if len(multi) != 1 {
		problems = append(problems, errors.New("expected exactly one ApplicationSet metadata.name=probectl-two-region"))
		return checked, len(paths), problems
	}
	if len(fluxSources) == 1 {
		problems = append(problems, checkArgoChartSource(multi[0].path, multi[0].doc.Spec.Template.Spec.Source, fluxSources[0].doc.Spec.Ref.Digest)...)
	}
	return checked, len(paths), append(problems, checkTwoRegion(multi[0])...)
}

// checkArgoChartSource prevents either Argo sample from resolving a mutable
// chart version/tag. Argo's native OCI source accepts a digest as its revision;
// its Helm-repository source does not provide an inline signature check.
func checkArgoChartSource(path string, source chartSource, fluxDigest string) []error {
	if source.RepoURL != "oci://ghcr.io/ctlplne/charts/probectl" || source.Path != "." || source.Chart != "" ||
		fluxDigest == "" || source.TargetRevision != fluxDigest {
		return []error{fmt.Errorf("%s: Argo chart must use native OCI path . and the Flux-pinned digest", path)}
	}
	return nil
}

// checkFluxChartSource makes the released chart bytes and the release signer
// agree. Flux's identity matchers are regular expressions and ORed; a prefix
// for all refs/tags would authorize a different signed release after a tag
// move, even though the sample looks pinned.
func checkFluxChartSource(candidate parsedManifest) []error {
	doc := candidate.doc
	var problems []error
	if doc.APIVersion != "source.toolkit.fluxcd.io/v1" || doc.Kind != "OCIRepository" || doc.Metadata.Name != "probectl" {
		problems = append(problems, fmt.Errorf("%s: expected the probectl Flux OCIRepository v1 source", candidate.path))
	}
	if doc.Metadata.Namespace != "flux-system" || doc.Spec.URL != "oci://ghcr.io/ctlplne/charts/probectl" {
		problems = append(problems, fmt.Errorf("%s: Flux chart must use the official OCI repository in flux-system", candidate.path))
	}
	if ok, _ := regexp.MatchString(`^sha256:[a-f0-9]{64}$`, doc.Spec.Ref.Digest); !ok || doc.Spec.Ref.Tag != "" || doc.Spec.Ref.Semver != "" {
		problems = append(problems, fmt.Errorf("%s: Flux chart must pin one immutable sha256 digest, without a tag or semver", candidate.path))
	}
	release := doc.Metadata.Annotations["probectl.io/chart-release"]
	if ok, _ := regexp.MatchString(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$`, release); !ok {
		problems = append(problems, fmt.Errorf("%s: Flux chart must declare a valid exact release tag", candidate.path))
		return problems
	}
	if doc.Spec.Verify.Provider != "cosign" || len(doc.Spec.Verify.MatchOIDCIdentity) != 1 {
		problems = append(problems, fmt.Errorf("%s: Flux chart must have exactly one cosign signer identity", candidate.path))
		return problems
	}
	identity := doc.Spec.Verify.MatchOIDCIdentity[0]
	if identity.Issuer != `^https://token\.actions\.githubusercontent\.com$` {
		problems = append(problems, fmt.Errorf("%s: Flux chart issuer must match only GitHub Actions OIDC", candidate.path))
	}
	expected := `^https://github\.com/ctlplne/probectl/\.github/workflows/release\.yml@refs/tags/` + regexp.QuoteMeta(release) + `$`
	if identity.Subject != expected {
		problems = append(problems, fmt.Errorf("%s: Flux chart signer must match only the declared release tag", candidate.path))
	}
	return problems
}

// kyvernoHealthKinds are the probectl-agent chart's Kyverno policy kinds; each
// needs an Argo CD health check so a sync wave waits for Kyverno to enforce it
// (RTO-12).
var kyvernoHealthKinds = []string{"ImageValidatingPolicy", "ValidatingPolicy"}

// checkKyvernoHealth requires the argocd-cm merge patch with one Lua health
// check per kind that is Healthy ONLY when conditionStatus.ready is true AND
// the WebhookConfigured condition is True, and Progressing otherwise.
func checkKyvernoHealth(parsed []parsedManifest) []error {
	var cms []parsedManifest
	for _, candidate := range parsed {
		if candidate.doc.Kind == "ConfigMap" && candidate.doc.Metadata.Name == "argocd-cm" {
			cms = append(cms, candidate)
		}
	}
	if len(cms) != 1 || cms[0].doc.Metadata.Namespace != "argocd" {
		return []error{errors.New("expected exactly one argocd/argocd-cm ConfigMap carrying the Kyverno policy health checks (RTO-12)")}
	}
	var problems []error
	for _, kind := range kyvernoHealthKinds {
		key := "resource.customizations.health.policies.kyverno.io_" + kind
		lua, ok := cms[0].doc.Data[key]
		if !ok {
			problems = append(problems, fmt.Errorf("%s: missing %s (RTO-12)", cms[0].path, key))
			continue
		}
		problems = append(problems, checkHealthLua(cms[0].path, key, lua)...)
	}
	return problems
}

func checkHealthLua(path, key, lua string) []error {
	var problems []error
	for _, want := range []string{
		`hs.status = "Progressing"`,
		`if c.type == "WebhookConfigured" and c.status == "True" then`,
		`if cs.ready == true and webhookConfigured then`,
		"return hs",
	} {
		if !strings.Contains(lua, want) {
			problems = append(problems, fmt.Errorf("%s: %s must contain %q (Healthy only when ready AND registered in the webhook)", path, key, want))
		}
	}
	if strings.Count(lua, `hs.status = "Healthy"`) != 1 || strings.Index(lua, `hs.status = "Progressing"`) > strings.Index(lua, `hs.status = "Healthy"`) {
		problems = append(problems, fmt.Errorf("%s: %s must default to Progressing and set Healthy in exactly one place", path, key))
	}
	return problems
}

func checkTwoRegion(candidate parsedManifest) []error {
	var problems []error
	doc := candidate.doc
	var elements []map[string]any
	if len(doc.Spec.Generators) == 1 {
		elements = doc.Spec.Generators[0].List.Elements
	}
	regions, servers := map[string]bool{}, map[string]bool{}
	for _, element := range elements {
		region, _ := element["region"].(string)
		server, _ := element["server"].(string)
		regions[region], servers[server] = true, true
	}
	if len(elements) != 2 || len(regions) != 2 || len(servers) != 2 || regions[""] || servers[""] {
		problems = append(problems, fmt.Errorf("%s: list generator must declare exactly two distinct non-empty regions and Kubernetes APIs", candidate.path))
	}

	helm := doc.Spec.Template.Spec.Source.Helm
	if !contains(helm.ValueFiles, "values-multiregion.yaml") {
		problems = append(problems, fmt.Errorf("%s: must apply values-multiregion.yaml", candidate.path))
	}
	params := make(map[string]string, len(helm.Parameters))
	for _, parameter := range helm.Parameters {
		params[parameter.Name] = parameter.Value
	}
	required := map[string]string{
		"control.extraEnv.PROBECTL_REPLICATION_MODE": "sync",
		"control.extraEnv.PROBECTL_RPO_SECONDS":      "0",
		"control.extraEnv.PROBECTL_RTO_SECONDS":      "60",
		"secrets.existingSecret":                     "probectl-secrets",
	}
	for name, want := range required {
		if params[name] != want {
			problems = append(problems, fmt.Errorf("%s: %s must be %q", candidate.path, name, want))
		}
	}
	for _, forbidden := range []string{"postgres://", "PROBECTL_DATABASE_URL", "PROBECTL_DATABASE_READ_URL", "ENVELOPE_KEY", "SESSION_HMAC_KEY"} {
		if strings.Contains(string(candidate.raw), forbidden) {
			problems = append(problems, fmt.Errorf("%s: secret-bearing field %q must not be in GitOps YAML", candidate.path, forbidden))
		}
	}
	return problems
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
