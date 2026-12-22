// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package completeness

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/build"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

// A hardware proof is evidence that no CI machine can give, because it needs a
// part only somebody's own computer has, such as a wireless interface. It is an
// ordinary integration test. A person runs it with one make target, and the
// passing run writes a receipt that is committed. The receipt holds the digest
// of every file that reads the part: change one and the credit is gone until
// somebody runs the test again.
const (
	hardwareProofProfile   = "hardware"
	hardwareReceiptSchema  = "probectl.hardware-receipt/v1"
	hardwareReceiptTenants = 2
)

// hardwareProofs is the whole list. An entry here is the decision that this one
// proof may rest on a recorded run.
var hardwareProofs = map[string]struct {
	goos, target, receipt string
	sources               []string
}{
	"internal/endpoint/shipped_darwin_integration_test.go#TestMacEndpointsReportTheirOwnWiFi": {
		goos: "darwin", target: "wifi-receipt", receipt: "test/hardware-proofs/macos-wifi.json",
		sources: []string{"internal/endpoint/wifi_corewlan.h", "internal/endpoint/wifi_corewlan_darwin.m", "internal/endpoint/wifi_darwin.go"},
	},
}

type hardwareReceipt struct {
	Schema   string            `json:"schema"`
	Test     string            `json:"test"`
	PassedOn string            `json:"passed_on"`
	Platform string            `json:"platform"`
	Tenants  int               `json:"tenants"`
	Measured []string          `json:"measured"`
	Sources  map[string]string `json:"sources"`
}

// WriteHardwareReceipt records a passing run of a listed hardware proof. It takes
// the names of what was measured and no values.
func WriteHardwareReceipt(root, path, test, platform string, tenants int, measured []string) error {
	proof, listed := hardwareProofs[test]
	if !listed {
		return fmt.Errorf("%q is not a listed hardware proof", test)
	}
	sources, err := sourceDigests(root, proof.sources)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(hardwareReceipt{Schema: hardwareReceiptSchema, Test: test, PassedOn: time.Now().UTC().Format(time.DateOnly),
		Platform: platform, Tenants: tenants, Measured: measured, Sources: sources}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o644) //nolint:gosec // a committed, public file
}

func sourceDigests(root string, sources []string) (map[string]string, error) {
	digests := make(map[string]string, len(sources))
	for _, source := range sources {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(source)))
		if err != nil {
			return nil, err
		}
		digests[source] = "sha256:" + hex.EncodeToString(crypto.Hash(data))
	}
	return digests, nil
}

// validateHardwareProof checks everything about the proof that CI can check: the
// test builds only on its platform, the make target runs exactly it, and the
// committed receipt is a passing run over the sources as they are now.
func (v *Validator) validateHardwareProof(payload string) error {
	proof, listed := hardwareProofs[payload]
	if !listed {
		return fmt.Errorf("%q is not a listed hardware proof", payload)
	}
	relative, name, _ := strings.Cut(payload, "#")
	path, err := v.resolveWithinRoot(relative)
	if err != nil {
		return err
	}
	context := build.Default
	context.CgoEnabled, context.GOOS, context.BuildTags = true, proof.goos, []string{"integration"}
	builds, err := context.MatchFile(filepath.Dir(path), filepath.Base(path))
	if err != nil || !builds {
		return fmt.Errorf("hardware proof %q must build as an integration test on %s: %v", payload, proof.goos, err)
	}
	for _, anchor := range []string{"$(GO) test -count=1", "-tags integration", "-run '^" + name + "$$'", "./" + filepath.ToSlash(filepath.Dir(relative)),
		"PROBECTL_HARDWARE_RECEIPT=$(CURDIR)/" + proof.receipt} {
		if err := v.validateMakeTarget(proof.target, anchor); err != nil {
			return err
		}
	}
	if err := v.rejectEvidenceSymlinkPath(proof.receipt); err != nil {
		return fmt.Errorf("hardware proof %q has no receipt; run make %s on a computer that has the part: %w", payload, proof.target, err)
	}
	receiptPath, err := v.resolveWithinRoot(proof.receipt)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(receiptPath)
	if err != nil {
		return err
	}
	var receipt hardwareReceipt
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&receipt); err != nil {
		return fmt.Errorf("hardware receipt %q: %w", proof.receipt, err)
	}
	if receipt.Schema != hardwareReceiptSchema || receipt.Test != payload || receipt.Tenants != hardwareReceiptTenants || len(receipt.Measured) == 0 ||
		!strings.HasPrefix(receipt.Platform, proof.goos+"/") || !regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`).MatchString(receipt.PassedOn) {
		return fmt.Errorf("hardware receipt %q is not a passing two-tenant run of %s", proof.receipt, name)
	}
	current, err := sourceDigests(v.root, proof.sources)
	if err != nil {
		return err
	}
	var stale []string
	for source, digest := range current {
		if receipt.Sources[source] != digest {
			stale = append(stale, source)
		}
	}
	if len(stale) != 0 || len(receipt.Sources) != len(current) {
		slices.Sort(stale)
		return fmt.Errorf("hardware receipt %q does not cover the current %s; run make %s again on a computer that has the part",
			proof.receipt, strings.Join(stale, ", "), proof.target)
	}
	return nil
}
