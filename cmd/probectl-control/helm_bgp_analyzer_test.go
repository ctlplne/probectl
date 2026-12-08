// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

var jobNameRE = regexp.MustCompile(`name: probectl-bgp-analyzer-[0-9a-f]{10}\n`)

func renderHelmBGPAnalyzer(t *testing.T, source string, extra ...string) (string, error) {
	t.Helper()
	args := []string{
		"template", "probectl", "deploy/helm/probectl",
		"-f", "test/fixtures/helm-control-egress.yaml",
		"--set", "control.trustedProxies={10.244.0.0/16}",
		"--namespace", "probectl",
		"--show-only", "templates/bgp-analyzer.yaml",
		"--set", "ingress.host=h.example.com",
		"--set", "ingress.tlsSecretName=probectl-tls",
		"--set", "ingress.backendTLS.trustSecret=probectl-backend-ca",
		"--set", "ingress.backendTLS.serverName=probectl-control.probectl.svc",
		"--set", "control.tls.existingSecret=probectl-control-tls",
		"--set", "image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000",
		"--set", "secrets.envelopeKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"--set-string", "secrets.sessionHMACKey=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		"--set", "database.url=postgres://probectl:render-test@db:5432/probectl?sslmode=require",
		"--set", "bgpAnalyzer.enabled=true",
		"--set", "bgpAnalyzer.configSecret=bgp-config",
		"--set", "bgpAnalyzer.source=" + source,
		"--set", "bgpAnalyzer.image.digest=sha256:1111111111111111111111111111111111111111111111111111111111111111",
		"--set-string", "bgpAnalyzer.extraEnv.PROBECTL_BUS_BROKERS=kafka.probectl.svc:9093",
		"--set-json", `bgpAnalyzer.networkPolicy.egressTo=[{"to":[{"ipBlock":{"cidr":"10.0.0.0/8"}}],"ports":[{"protocol":"TCP","port":9093}]}]`,
	}
	args = append(args, extra...)
	cmd := exec.Command("helm", args...)
	cmd.Dir = repoRoot(t)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestHelmBGPAnalyzerEmptyEgressNamesTheRequiredSetting(t *testing.T) {
	requireOrSkipHelm(t)
	out, err := renderHelmBGPAnalyzer(t, "ris-live", "--set-json", "bgpAnalyzer.networkPolicy.egressTo=[]")
	if err == nil || !strings.Contains(out, "bgpAnalyzer.networkPolicy.egressTo must be non-empty when the analyzer is enabled") {
		t.Fatalf("empty BGP analyzer egress must fail with the setting name, got err=%v output=%s", err, out)
	}
}

// TestHelmBGPAnalyzerFiniteSourcesRunOnce (DPR-059): with an MRT dump the
// analyzer was a Deployment, so a completed run was restarted by Kubernetes
// and the same artifact re-processed and re-published until CrashLoopBackOff.
// Finite sources render as a one-shot Job per release revision; the live
// stream keeps its Deployment.
func TestHelmBGPAnalyzerFiniteSourcesRunOnce(t *testing.T) {
	requireOrSkipHelm(t)
	for _, source := range []string{"mrt", "replay"} {
		out, err := renderHelmBGPAnalyzer(t, source, "--set", "bgpAnalyzer.sourceFile=/fixtures/routes."+source)
		if err != nil {
			t.Fatalf("%s render: %v\n%s", source, err, out)
		}
		for _, want := range []string{"kind: Job", "restartPolicy: Never", "backoffLimit: 2", "ttlSecondsAfterFinished: 86400", "PROBECTL_BGP_ANALYZER_SOURCE_FILE"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: rendered analyzer lacks %q:\n%s", source, want, out)
			}
		}
		if !strings.Contains(out, "- name: PROBECTL_BGP_ANALYZER_RESTART\n              value: \"false\"") {
			t.Errorf("%s: finite Job must stop its subprocess after one pass:\n%s", source, out)
		}
		if strings.Contains(out, "kind: Deployment") {
			t.Errorf("%s: finite source must not render a Deployment", source)
		}
		// The Job is keyed by what the run depends on, not by the release
		// revision: an unrelated upgrade must not re-run the artifact.
		name := jobNameRE.FindString(out)
		if name == "" {
			t.Fatalf("%s: Job name is not digest-keyed:\n%s", source, out)
		}
		explicitFalse, err := renderHelmBGPAnalyzer(t, source, "--set", "bgpAnalyzer.sourceFile=/fixtures/routes."+source, "--set", "bgpAnalyzer.restart=false")
		if err != nil || jobNameRE.FindString(explicitFalse) != name {
			t.Fatalf("%s: explicit false must render the same finite Job as auto: err=%v\n%s", source, err, explicitFalse)
		}
		again, err := renderHelmBGPAnalyzer(t, source, "--set", "bgpAnalyzer.sourceFile=/fixtures/routes."+source, "--set", "resources.requests.cpu=250m")
		if err != nil {
			t.Fatalf("%s re-render: %v\n%s", source, err, out)
		}
		if jobNameRE.FindString(again) != name {
			t.Errorf("%s: an unrelated value change renamed the Job (would re-run the artifact)", source)
		}
		other, err := renderHelmBGPAnalyzer(t, source, "--set", "bgpAnalyzer.sourceFile=/fixtures/other."+source)
		if err != nil {
			t.Fatalf("%s other-artifact render: %v\n%s", source, err, out)
		}
		if jobNameRE.FindString(other) == name {
			t.Errorf("%s: a new artifact must get a new Job", source)
		}
	}
	out, err := renderHelmBGPAnalyzer(t, "ris-live")
	if err != nil {
		t.Fatalf("ris-live render: %v\n%s", err, out)
	}
	if !strings.Contains(out, "kind: Deployment") || strings.Contains(out, "kind: Job") || strings.Contains(out, "restartPolicy: Never") {
		t.Fatalf("ris-live must render the long-running Deployment:\n%s", out)
	}
	if !strings.Contains(out, "- name: PROBECTL_BGP_ANALYZER_RESTART\n              value: \"true\"") {
		t.Fatalf("ris-live must restart its long-running subprocess:\n%s", out)
	}
}

func TestHelmBGPAnalyzerFiniteRestartOverridesFailClosed(t *testing.T) {
	requireOrSkipHelm(t)
	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "explicit restart", args: []string{"--set", "bgpAnalyzer.restart=true"}},
		{name: "extra env restart", args: []string{"--set-string", "bgpAnalyzer.extraEnv.PROBECTL_BGP_ANALYZER_RESTART=true"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--set", "bgpAnalyzer.sourceFile=/fixtures/routes.mrt"}, tc.args...)
			if out, err := renderHelmBGPAnalyzer(t, "mrt", args...); err == nil {
				t.Fatalf("finite Job accepted a restart override:\n%s", out)
			}
		})
	}
}

func TestHelmBGPAnalyzerNATSRequiresTenantLaneAndSecret(t *testing.T) {
	requireOrSkipHelm(t)
	base := []string{
		"--set-string", "bgpAnalyzer.extraEnv.PROBECTL_BUS_MODE=nats",
		"--set-string", "bgpAnalyzer.extraEnv.PROBECTL_BUS_BROKERS=tls://nats:4222",
		"--set-string", "bgpAnalyzer.extraEnv.PROBECTL_BUS_TLS_ENABLED=true",
		"--set-string", "bgpAnalyzer.extraEnv.PROBECTL_BGP_ANALYZER_BUS_NAMESPACE=t-a",
		"--set", "bgpAnalyzer.busSecret=tenant-t-a-nats",
	}
	if out, err := renderHelmBGPAnalyzer(t, "ris-live", base...); err != nil {
		t.Fatalf("scoped NATS analyzer must render: %v\n%s", err, out)
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"missing tenant lane", []string{"--set-string", "bgpAnalyzer.extraEnv.PROBECTL_BGP_ANALYZER_BUS_NAMESPACE="}},
		{"missing credential Secret", []string{"--set", "bgpAnalyzer.busSecret="}},
		{"no TLS", []string{"--set-string", "bgpAnalyzer.extraEnv.PROBECTL_BUS_TLS_ENABLED=false"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append(append([]string{}, base...), tc.args...)
			if out, err := renderHelmBGPAnalyzer(t, "ris-live", args...); err == nil {
				t.Fatalf("unsafe NATS analyzer rendered:\n%s", out)
			}
		})
	}
}
