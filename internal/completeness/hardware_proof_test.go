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
	fixtureHardwareTest = "internal/endpoint/shipped_darwin_integration_test.go"
	fixtureHardwareRef  = fixtureHardwareTest + "#TestMacEndpointsReportTheirOwnWiFi"
	fixtureHardwareMake = "\nwifi-receipt:\n\tPROBECTL_HARDWARE_RECEIPT=$(CURDIR)/test/hardware-proofs/macos-wifi.json $(GO) test -count=1 -v -tags integration -timeout 15m -run '^TestMacEndpointsReportTheirOwnWiFi$$' ./internal/endpoint\n"
)

// hardwareProofFixture is the fixture repository with the Wi-Fi proof bound to F1
// and the receipt of a passing run.
func hardwareProofFixture(t *testing.T) (string, Registry) {
	t.Helper()
	root := fixtureRepo(t)
	for relative, body := range map[string]string{
		fixtureHardwareTest: "//go:build integration && darwin && cgo\n\npackage endpoint_test\n\nimport \"testing\"\n\n" +
			"func TestMacEndpointsReportTheirOwnWiFi(t *testing.T) {\n\tif reading := readLink(); reading == 0 {\n\t\tt.Fatal(\"no link\")\n\t}\n}\n",
		"internal/endpoint/wifi_corewlan.h":        "// what a reading holds\n",
		"internal/endpoint/wifi_corewlan_darwin.m": "// reads the link\n",
		"internal/endpoint/wifi_darwin.go":         "package endpoint\n",
		"test/hardware-proofs/macos-wifi.json":     "{}",
	} {
		path := filepath.Join(root, filepath.FromSlash(relative))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	makefile := filepath.Join(root, "Makefile")
	body, err := os.ReadFile(makefile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(makefile, append(body, fixtureHardwareMake...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteHardwareReceipt(root, filepath.Join(root, "test", "hardware-proofs", "macos-wifi.json"), fixtureHardwareRef, "darwin/arm64", 2, []string{"rssi_dbm"}); err != nil {
		t.Fatal(err)
	}
	writeFixtureMutation(t, filepath.Join(root, "test", "real-stack-proofs.json"), `"capabilities":["F1"]}]`,
		`"capabilities":["F1"]},{"ref":"test:`+fixtureHardwareRef+`","profile":"hardware","capabilities":["F1"]}]`)
	registry := fixtureRegistry()
	registry.Capabilities[0].RealStackProof.Refs = append(registry.Capabilities[0].RealStackProof.Refs, "test:"+fixtureHardwareRef)
	return root, registry
}

func TestHardwareProofIsCreditedWithItsReceipt(t *testing.T) {
	root, registry := hardwareProofFixture(t)
	validator, err := NewValidator(root)
	if err != nil {
		t.Fatalf("NewValidator rejected a recorded hardware proof: %v", err)
	}
	if violations := validator.Validate(registry); len(violations) != 0 {
		t.Fatalf("violations = %#v, want none", violations)
	}
	if !validator.ProvenProofRefs()["test:"+fixtureHardwareRef] {
		t.Fatal("the recorded proof is not in the proven set")
	}
}

// The credit goes as soon as the receipt stops describing a passing run over the
// code as it is now.
func TestHardwareProofIsRefusedOnceItsReceiptIsStale(t *testing.T) {
	const receipt = "test/hardware-proofs/macos-wifi.json"
	for _, tc := range []struct{ name, path, old, replacement, wantText string }{
		{"the reader changed", "internal/endpoint/wifi_corewlan_darwin.m", "reads the link", "makes the link up", "does not cover the current internal/endpoint/wifi_corewlan_darwin.m; run make wifi-receipt again"},
		{"a digest was edited", receipt, `wifi_darwin.go": "sha256:`, `wifi_darwin.go": "sha256:0`, "does not cover the current internal/endpoint/wifi_darwin.go"},
		{"one tenant", receipt, `"tenants": 2`, `"tenants": 1`, "not a passing two-tenant run"},
		{"nothing measured", receipt, "\"measured\": [\n    \"rssi_dbm\"\n  ]", `"measured": []`, "not a passing two-tenant run"},
		{"another platform", receipt, "darwin/arm64", "linux/arm64", "not a passing two-tenant run"},
		{"another test", receipt, "ReportTheirOwnWiFi", "ReportNothing", "not a passing two-tenant run"},
		{"an unknown field", receipt, `"tenants"`, `"note": "trust me", "tenants"`, "unknown field"},
		{"the target runs something else", "Makefile", "-run '^TestMacEndpointsReportTheirOwnWiFi$$'", "-run '^TestNothing$$'", `target "wifi-receipt" is missing`},
		{"the target writes no receipt", "Makefile", "PROBECTL_HARDWARE_RECEIPT=$(CURDIR)/test/hardware-proofs/macos-wifi.json ", "", `target "wifi-receipt" is missing`},
		{"the test builds without a radio", fixtureHardwareTest, "integration && darwin && cgo", "integration && linux", "must build as an integration test on darwin"},
		{"a test nobody listed", "test/real-stack-proofs.json", fixtureHardwareRef, "test/integration/foo_integration_test.go#TestFooHardware", "TestFooHardware"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, _ := hardwareProofFixture(t)
			writeFixtureMutation(t, filepath.Join(root, filepath.FromSlash(tc.path)), tc.old, tc.replacement)
			if _, err := NewValidator(root); err == nil || !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("NewValidator error = %v, want %q", err, tc.wantText)
			}
		})
	}
	t.Run("no receipt", func(t *testing.T) {
		root, _ := hardwareProofFixture(t)
		if err := os.Remove(filepath.Join(root, filepath.FromSlash(receipt))); err != nil {
			t.Fatal(err)
		}
		if _, err := NewValidator(root); err == nil || !strings.Contains(err.Error(), "has no receipt") {
			t.Fatalf("NewValidator error = %v, want the missing receipt", err)
		}
	})
}

func TestHardwareReceiptIsOnlyForListedProofs(t *testing.T) {
	if err := WriteHardwareReceipt(t.TempDir(), "receipt.json", "internal/foo/foo_test.go#TestFoo", "darwin/arm64", 2, []string{"x"}); err == nil {
		t.Fatal("a receipt was written for a test that is no listed hardware proof")
	}
}
