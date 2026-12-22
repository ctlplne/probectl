// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package flow_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/compliance"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/testsupport/shipped"
)

// segmentationRestartPolicy forbids the cost lane's corporate source from
// reaching its protected destination (controlledTrafficIPFIX, octet 190).
const segmentationRestartPolicy = `name: pci-segmentation
zones:
  - name: corp
    cidrs: ["10.190.30.0/24"]
  - name: cde
    cidrs: ["10.190.1.0/24"]
rules:
  - id: corp-to-cde
    description: Corporate systems must never reach the cardholder data environment.
    from: corp
    to: cde
`

type shippedSegmentation struct {
	Running  bool                    `json:"compliance_running"`
	Items    []compliance.RuleResult `json:"items"`
	Coverage compliance.Coverage     `json:"coverage"`
}

// TestShippedSegmentationVerdictSurvivesARestart (FX-48, F43): on the shipped
// stack a forbidden flow collected over IPFIX makes the live validator report
// a violation; after a control-plane restart the violation, its evidence and
// the coverage are rebuilt from the flow store, the rebuilt sample says how
// many flows it stands for, and the coverage says what was rebuilt. A policy the
// tenant then declares in the console judges the same stored flow.
func TestShippedSegmentationVerdictSurvivesARestart(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pci.yaml"), []byte(segmentationRestartPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	stack := shipped.Start(t, shipped.Options{Name: "segmentation-restart", TenantBand: 4, Env: map[string]string{
		"PROBECTL_DEPLOYMENT_PROFILE":    "single",
		"PROBECTL_COMPLIANCE_ENABLED":    "true",
		"PROBECTL_COMPLIANCE_POLICY_DIR": dir,
	}})
	// A tenant of its own: the stores outlive one stack, and the default
	// tenant's stored flows from earlier tests would be rebuilt with it.
	operator := stack.OnboardOperator(t, "root@msp-segmentation.example")
	lane := nativeLane{name: "red", octet: 190}
	lane.provision(t, stack, operator, "segmentation-"+strconv.FormatInt(time.Now().UnixNano(), 36))
	sent := writeShippedCostObservation(t, &lane, 0, 1<<20)
	waitForStoredShippedCostObservation(t, stack, &lane, sent, (1<<20)*10)

	live := waitForShippedSegmentation(t, stack, &lane, "live", func(r compliance.RuleResult) bool {
		return r.Verdict == compliance.VerdictViolation && r.Violations == 1 && len(r.Samples) == 1 && r.Samples[0].Flows == 0
	})
	if live.Coverage.Observations != 1 || !live.Coverage.FlowObserved {
		t.Fatalf("live coverage = %+v", live.Coverage)
	}

	stack.RestartControl(t, "control-restarted", nil)
	restored := waitForShippedSegmentation(t, stack, &lane, "restored", func(r compliance.RuleResult) bool {
		return r.Verdict == compliance.VerdictViolation && r.Violations == 1 && len(r.Samples) == 1 &&
			r.Samples[0].Flows == 1 && r.Samples[0].Src == "10.190.30.1" && r.FirstViolated != nil &&
			!r.FirstViolated.After(sent.Add(time.Second))
	})
	if restored.Coverage.Observations != 1 || !restored.Coverage.FlowObserved ||
		!strings.Contains(strings.Join(restored.Coverage.Notes, "\n"), "rebuilt from the flow store") {
		t.Fatalf("restored coverage = %+v", restored.Coverage)
	}
	for _, theme := range []string{"light", "dark"} {
		testsupport.RenderUI(t, testsupport.RenderSpec{
			URL: stack.BaseURL + "/ui/compliance", Theme: theme, Accessibility: true,
			Cookies:        []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: lane.cookie}},
			TrustCertFiles: stack.TrustCerts(), CAFile: stack.CAFile,
			Expect:         []string{"corp-to-cde", "rebuilt from the flow store after a restart or a policy change"},
			ScreenshotName: "FX-48-F43-compliance-after-restart-" + theme,
		})
	}

	// The tenant declares a policy of its own in the console, naming no file and no
	// setting. It judges the stored flow from before the policy existed.
	page := func(theme, shot string, steps []testsupport.RenderStep, expect ...string) {
		t.Helper()
		testsupport.RenderUI(t, testsupport.RenderSpec{
			URL: stack.BaseURL + "/ui/compliance", Theme: theme, Accessibility: true,
			Cookies:        []testsupport.RenderCookie{{Name: auth.SessionCookie, Value: lane.cookie}},
			TrustCertFiles: stack.TrustCerts(), CAFile: stack.CAFile,
			Expect: expect, Steps: steps, ScreenshotName: shot,
		})
	}
	page("light", "", []testsupport.RenderStep{
		{Click: "Declare a policy", Expect: []string{"Forbidden traffic"}},
		{Fill: ":nth-match(#segmentation-policy input, 1)", Value: "Card Vault"},
		{Fill: `input[placeholder="office"]`, Value: "office"},
		{Fill: `input[placeholder="10.20.0.0/16"]`, Value: "10.190.30.0/24"},
		{Fill: `input[placeholder="vault"]`, Value: "vault"},
		{Fill: `input[placeholder="10.10.0.0/16, 10.11.0.0/16"]`, Value: "10.190.1.0/24"},
		{Click: "Save policy", Expect: []string{"card-vault", "office, vault"}, Gone: true},
	}, "No policy of your own yet")
	shipped.Await(t, "the declared policy's verdict on the stored flow", 90*time.Second, func() bool {
		var status shippedSegmentation
		lane.do(t, stack, http.MethodGet, "/v1/compliance", nil, &status, http.StatusOK)
		for _, r := range status.Items {
			if r.Policy == "card-vault" {
				return r.RuleID == "office-to-vault" && r.Verdict == compliance.VerdictViolation && r.Violations == 1
			}
		}
		return false
	})
	for _, theme := range []string{"light", "dark"} {
		page(theme, "F43-own-segmentation-policy-"+theme, nil, "card-vault", "office-to-vault", "corp-to-cde")
	}
}

func waitForShippedSegmentation(t *testing.T, stack *shipped.Stack, lane *nativeLane, phase string, ok func(compliance.RuleResult) bool) shippedSegmentation {
	t.Helper()
	var last shippedSegmentation
	shipped.Await(t, phase+" segmentation violation on the shipped validator", 45*time.Second, func() bool {
		lane.do(t, stack, http.MethodGet, "/v1/compliance", nil, &last, http.StatusOK)
		return last.Running && len(last.Items) == 1 && ok(last.Items[0])
	})
	return last
}
