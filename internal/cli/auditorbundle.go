// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cli

// `probectl verify-bundle <file>` verifies a signed evidence bundle OFFLINE.
//
// Offline is the whole point (P7). An auditor who has to ask the server whether
// its own export is genuine has verified nothing: the check must run on the file
// they were given, on a machine of their choosing, with no network and no
// credentials. So this command talks to nothing, and it prints what the bundle
// does NOT establish as prominently as what it does.

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/compliance"
)

const maxAuditorBundleBytes = 64 << 20 // a bundle is JSON; 64 MiB is generous

func cmdVerifyBundle(cfg Config, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-bundle", flag.ContinueOnError)
	fs.SetOutput(stderr)
	// AI-05: VerifyEvidenceBundle proves the bundle is internally consistent with
	// the key EMBEDDED in it — a bundle re-signed with an attacker's own key
	// passes. The signer is only authenticated when the operator pins, out of
	// band, the fingerprint of the key they actually sign with. docs/guardrails.md G7-7.
	expected := fs.String("expected-fingerprint", "", "pinned signer fingerprint published by the operator out of band (sha256:...)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) != 1 || strings.TrimSpace(rest[0]) == "" {
		fmt.Fprintln(stderr, "usage: probectl verify-bundle [--expected-fingerprint sha256:...] <signed-evidence.json>")
		return 2
	}
	f, err := os.Open(rest[0])
	if err != nil {
		fmt.Fprintf(stderr, "verify-bundle: %v\n", err)
		return 1
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxAuditorBundleBytes+1))
	if err != nil {
		fmt.Fprintf(stderr, "verify-bundle: read: %v\n", err)
		return 1
	}
	if len(raw) > maxAuditorBundleBytes {
		fmt.Fprintf(stderr, "verify-bundle: file larger than %d bytes\n", maxAuditorBundleBytes)
		return 1
	}
	// Every contract carries its signer in the same place. The evidence export of
	// GET /v1/compliance/evidence names its contract at the top.
	var pkg struct {
		Contract string                    `json:"contract"`
		Signing  compliance.AuditorSigning `json:"signing"`
	}
	_ = json.Unmarshal(raw, &pkg)
	var m compliance.AuditorManifest
	var ev compliance.Evidence
	evidence := pkg.Contract == compliance.SignedEvidenceContract
	if evidence {
		ev, err = compliance.VerifySignedEvidence(raw)
	} else {
		m, err = compliance.VerifyEvidenceBundle(raw)
	}
	if err != nil {
		// A failed verification is the finding, so it is loud and it is an error
		// exit — a script must not be able to treat it as a pass.
		fmt.Fprintf(stderr, "verify-bundle: NOT VERIFIED: %v\n", err)
		return 1
	}
	signer := pkg.Signing.Fingerprint
	authenticated := false
	if *expected != "" {
		if !strings.EqualFold(strings.TrimSpace(*expected), strings.TrimSpace(signer)) {
			fmt.Fprintf(stderr, "verify-bundle: NOT VERIFIED: signer fingerprint %s does not match expected %s\n", signer, *expected)
			return 1
		}
		authenticated = true
	}
	// Verified says who signed it, not that every control passed. A section or
	// rule that failed is named beside the verdict and has its own exit code, so
	// a script cannot read one for the other.
	failed := []string{}
	for _, s := range m.Sections {
		if s.Status == compliance.StatusFailed {
			failed = append(failed, s.Kind)
		}
	}
	for _, rec := range ev.Records {
		if rec.Result.Violations > 0 {
			failed = append(failed, rec.Result.Policy+"/"+rec.Result.RuleID)
		}
	}
	code := 0
	switch {
	case !authenticated:
		code = 3
	case len(failed) > 0:
		code = 4
	}
	if cfg.JSON {
		out := map[string]any{
			"authenticated": authenticated,
			"signer":        signer,
			"verdict":       map[bool]string{true: "verified", false: "integrity-only"}[authenticated],
			"failed":        failed,
		}
		if evidence {
			out["evidence"] = ev
		} else {
			out["manifest"] = m
		}
		_ = printJSON(stdout, out)
		return code
	}
	verdict := "INTEGRITY-ONLY"
	if authenticated {
		verdict = "VERIFIED"
	}
	if len(failed) > 0 {
		verdict += fmt.Sprintf(", %d FAILED", len(failed))
	}
	if evidence {
		printEvidence(stdout, verdict, signer, ev, failed)
		return signerNote(stdout, authenticated, code)
	}
	fmt.Fprintf(stdout, "%s  %s\n", verdict, m.Contract)
	fmt.Fprintf(stdout, "  signer          %s\n", signer)
	fmt.Fprintf(stdout, "  bundle          %s\n", m.BundleID)
	fmt.Fprintf(stdout, "  generated       %s\n", m.CreatedAt.Format("2006-01-02 15:04:05 MST"))
	fmt.Fprintf(stdout, "  tenant scope    %s\n", m.TenantScopeDigest)
	fmt.Fprintf(stdout, "  built from      %s (%s)%s\n", m.Deployment.Version, m.Deployment.Commit,
		fipsSuffix(m.Deployment.FIPSMode))
	if m.Control != nil {
		printControlEvidenceScope(stdout, m.Control)
	}
	fmt.Fprintln(stdout, "  sections")
	for _, s := range m.Sections {
		line := fmt.Sprintf("    %-26s %s", s.Kind, strings.ToUpper(s.Status))
		if s.Reason != "" {
			line += " — " + s.Reason
		}
		fmt.Fprintln(stdout, line)
	}
	fmt.Fprintln(stdout, "  read this before relying on it")
	for _, c := range m.Caveats {
		fmt.Fprintln(stdout, "    - "+c)
	}
	return signerNote(stdout, authenticated, code)
}

func signerNote(stdout io.Writer, authenticated bool, code int) int {
	if !authenticated {
		fmt.Fprintln(stdout, "  SIGNER NOT AUTHENTICATED — re-run with --expected-fingerprint <sha256:...> "+
			"(published by the operator out of band) to prove who signed this bundle")
	}
	return code
}

// printEvidence shows a segmentation evidence export: what was checked, on how
// much traffic, and which rules were violated.
func printEvidence(stdout io.Writer, verdict, signer string, ev compliance.Evidence, failed []string) {
	fmt.Fprintf(stdout, "%s  %s\n", verdict, compliance.SignedEvidenceContract)
	fmt.Fprintf(stdout, "  signer          %s\n", signer)
	fmt.Fprintf(stdout, "  tenant          %s\n", ev.Tenant)
	fmt.Fprintf(stdout, "  generated       %s\n", ev.GeneratedAt.Format("2006-01-02 15:04:05 MST"))
	fmt.Fprintf(stdout, "  policies        %s\n", strings.Join(ev.Policies, ", "))
	fmt.Fprintf(stdout, "  rules checked   %d\n", len(ev.Records))
	fmt.Fprintf(stdout, "  observed        %d flows, %d of %d zones\n", ev.Coverage.Observations, ev.Coverage.ZonesSeen, ev.Coverage.ZonesTotal)
	for _, name := range failed {
		fmt.Fprintf(stdout, "  violated        %s\n", name)
	}
	if len(ev.Coverage.Notes) > 0 {
		fmt.Fprintln(stdout, "  read this before relying on it")
	}
	for _, note := range ev.Coverage.Notes {
		fmt.Fprintln(stdout, "    - "+note)
	}
}

func printControlEvidenceScope(stdout io.Writer, scope *compliance.ControlEvidenceScope) {
	version := "assessment guide " + scope.GuideVersion
	if scope.StandardVersion != "" {
		version = "standard " + scope.StandardVersion
	}
	fmt.Fprintf(stdout, "  control         %s %s (%s)\n", scope.Framework, scope.Reference, version)
	if scope.ProtectedZone != "" {
		fmt.Fprintf(stdout, "  protected zone  %q\n", scope.ProtectedZone)
	}
	if scope.Window != nil {
		fmt.Fprintf(stdout, "  observed from   %s\n", scope.Window.From.Format(time.RFC3339Nano))
		fmt.Fprintf(stdout, "  observed until  %s (exclusive)\n", scope.Window.To.Format(time.RFC3339Nano))
	}
}

func fipsSuffix(on bool) string {
	if on {
		return ", FIPS module active"
	}
	return ""
}
