// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Package cipolicy holds policy tests over the CI/release workflows themselves —
// the in-repo backstops that protect main when GitHub branch-protection settings
// (which live in server config, not the tree) cannot be asserted from here.
//
// EXC-GATE-04: assert the release.yml require-green-ci backstop exists (a v* tag
// cannot publish unless the full ci workflow concluded green on that exact SHA)
// and that verify-all is the umbrella that requires every other verification gate
// — so a gate added later but not folded into the umbrella fails this test
// instead of silently going unenforced.
//
// EXC-GATE-02: assert the ebpf-kernel-matrix live-load job is wired into the
// verify-all umbrella (the live load+attach runs on real LTS kernels in CI), so
// it cannot be quietly dropped from the required set.
package cipolicy

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("cipolicy: could not locate go.mod from working dir")
		}
		dir = parent
	}
}

func readWorkflow(t *testing.T, name string) string {
	t.Helper()
	return readRepoFile(t, ".github", "workflows", name)
}

func readRepoFile(t *testing.T, elems ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{repoRoot(t)}, elems...)...))
	if err != nil {
		t.Fatalf("read %s: %v", filepath.Join(elems...), err)
	}
	return string(b)
}

func jobNames(t *testing.T, wf string) []string {
	t.Helper()
	namesByJob := jobNeeds(t, wf)
	out := make([]string, 0, len(namesByJob))
	for name := range namesByJob {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// TestReleaseRequiresGreenCI is the EXC-GATE-04 backstop: a v* tag must not
// publish anything unless the full ci workflow was green on the tagged SHA. This
// holds even for a tag cut by an admin who bypassed branch protection — it
// requires the latest main-push CI verdict as the second, independent layer in
// docs/ops/branch-protection.md.
func TestReleaseRequiresGreenCI(t *testing.T) {
	rel := readWorkflow(t, "release.yml")

	if !strings.Contains(rel, "require-green-ci:") {
		t.Fatal("release.yml is missing the require-green-ci backstop job (EXC-GATE-04)")
	}
	// Every job that publishes an artifact must depend (transitively) on
	// require-green-ci, or the backstop is a no-op for that job. The job's own
	// `needs:` must name it directly OR name another job that does.
	needsByJob := jobNeeds(t, rel)
	for _, job := range []string{"images", "binaries", "publish-chart", "packages"} {
		deps, ok := needsByJob[job]
		if !ok {
			t.Errorf("release.yml has no publishing job %q (renamed?) — update this policy test", job)
			continue
		}
		if !gatesOnGreenCI(job, needsByJob, map[string]bool{}) {
			t.Errorf("publishing job %q does not gate (even transitively) on require-green-ci — needs=%v; the backstop is bypassable", job, deps)
		}
	}
}

// TestReleasePublishingGraphRequiresCompletenessGate is the CL-001 release
// backstop: every job that can build, inspect, or publish release output must
// depend, directly or transitively, on the strict capability-ledger gate. Only
// the two independent preflight jobs are allowed to run outside that graph.
// Keeping the exception set deliberately small also makes a newly added release
// job fail closed until its dependency is wired and reviewed.
func TestReleasePublishingGraphRequiresCompletenessGate(t *testing.T) {
	rel := readWorkflow(t, "release.yml")
	needsByJob := jobNeeds(t, rel)

	const gate = "completeness-release-gate"
	if _, ok := needsByJob[gate]; !ok {
		t.Fatalf("release.yml is missing the %s job (CL-001)", gate)
	}

	// These jobs execute before, or in parallel with, the completeness gate and
	// do not produce release output. Every other job belongs to the guarded
	// release graph. Today images and binaries depend on the gate directly;
	// chart, package, anonymous-pull, and air-gap jobs inherit it transitively.
	allowedBeforeCompleteness := map[string]bool{
		"require-green-ci":          true,
		"components-match-makefile": true,
		"license-trust-anchor":      true, // DPR-001 pre-gate: produces no output, refuses keyless releases
		gate:                        true,
	}
	for _, job := range []string{
		"images", "anonymous-pull-smoke", "binaries",
		"publish-chart", "packages", "airgap-bundle", "first-start", "publish-release",
	} {
		if _, ok := needsByJob[job]; !ok {
			t.Errorf("release.yml has no guarded release-graph job %q (renamed or removed?) — update this policy test", job)
		}
	}
	for _, job := range jobNames(t, rel) {
		if allowedBeforeCompleteness[job] {
			continue
		}
		if !gatesOn(job, gate, needsByJob, map[string]bool{}) {
			t.Errorf("release job %q does not gate (directly or transitively) on %s — needs=%v; release output could bypass the strict ledger", job, gate, needsByJob[job])
		}
	}
}

func TestCompletenessLedgerArtifactFailsClosed(t *testing.T) {
	workflow := readWorkflow(t, "ci.yml")
	const marker = "\n  completeness-gate:\n"
	start := strings.Index(workflow, marker)
	if start < 0 {
		t.Fatal("ci.yml is missing the completeness-gate job")
	}
	match := workflow[start+1:]
	if next := regexp.MustCompile(`(?m)^  [a-zA-Z0-9_-]+:\n`).FindStringIndex(match[len("  completeness-gate:\n"):]); next != nil {
		match = match[:len("  completeness-gate:\n")+next[0]]
	}
	for _, required := range []string{
		"test -s dist/completeness/ledger.json",
		"test -s dist/completeness/ledger.html",
		"dist/completeness/ledger.json",
		"dist/completeness/ledger.html",
		"if-no-files-found: error",
	} {
		if !strings.Contains(match, required) {
			t.Errorf("completeness-gate artifact retention is missing %q", required)
		}
	}
}

// jobNeeds maps each job name to its list of `needs:` job names (handling both
// the inline-list `needs: [a, b]` and the block-list forms).
func jobNeeds(t *testing.T, wf string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	lines := strings.Split(wf, "\n")
	jobRe := regexp.MustCompile(`^  ([a-zA-Z0-9_-]+):\s*$`)
	inJobs := false
	var cur string
	for i := 0; i < len(lines); i++ {
		ln := lines[i]
		if strings.TrimSpace(ln) == "jobs:" {
			inJobs = true
			continue
		}
		if !inJobs {
			continue
		}
		if m := jobRe.FindStringSubmatch(ln); m != nil {
			cur = m[1]
			out[cur] = nil
			continue
		}
		if cur == "" {
			continue
		}
		trimmed := strings.TrimSpace(ln)
		if strings.HasPrefix(trimmed, "needs:") {
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "needs:"))
			rest = strings.Trim(rest, "[]")
			for _, n := range strings.Split(rest, ",") {
				if n = strings.TrimSpace(n); n != "" {
					out[cur] = append(out[cur], n)
				}
			}
		}
	}
	return out
}

// gatesOnGreenCI reports whether job depends, directly or transitively, on
// require-green-ci.
func gatesOnGreenCI(job string, needsByJob map[string][]string, seen map[string]bool) bool {
	return gatesOn(job, "require-green-ci", needsByJob, seen)
}

// gatesOn reports whether job depends, directly or transitively, on required.
func gatesOn(job, required string, needsByJob map[string][]string, seen map[string]bool) bool {
	if seen[job] {
		return false
	}
	seen[job] = true
	for _, dep := range needsByJob[job] {
		if dep == required {
			return true
		}
		if gatesOn(dep, required, needsByJob, seen) {
			return true
		}
	}
	return false
}

// TestBranchProtectionDocExists guards the operator-facing doc for the one
// external GitHub setting and the post-push direct-main limitation.
func TestBranchProtectionDocExists(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "docs", "ops", "branch-protection.md"))
	if err != nil {
		t.Fatalf("docs/ops/branch-protection.md missing (EXC-GATE-04 operator runbook): %v", err)
	}
	doc := string(b)
	for _, want := range []string{"require-green-ci", "Ruleset", "post-push", "verify-all"} {
		if !strings.Contains(doc, want) {
			t.Errorf("branch-protection doc does not mention %q (the required-check guidance is incomplete)", want)
		}
	}
}

// TestVerifyAllIsTheUmbrella asserts verify-all requires the full set of
// always-running verification gates — including the ebpf-kernel-matrix
// live-load job (EXC-GATE-02), the integration job that carries the cross-plane
// e2e (EXC-GATE-05), live device/path probes, and rendered-browser a11y. A
// gate that exists but is not in verify-all's needs is advisory; this test
// makes that omission RED. Narrow, explicitly named PR-only jobs stay outside
// the umbrella because verify-all treats skipped needs as failure on push
// events. The direct-main commit-policy job is always in the umbrella and
// checks pushed ranges on main; PR-only jobs remain outside it.
func TestVerifyAllIsTheUmbrella(t *testing.T) {
	ci := readWorkflow(t, "ci.yml")

	// Pull the verify-all job's needs: block.
	needs := verifyAllNeeds(t, ci)
	if len(needs) < 10 {
		t.Fatalf("verify-all needs only %d gates — suspiciously few; parse failed or umbrella gutted: %v", len(needs), needs)
	}

	// The umbrella MUST include these load-bearing verification gates.
	required := []string{
		"main-commit-policy", "lint-go", "editions-gate", "fips-gate", "test-go", "coverage",
		"device-live",        // live SNMP/device telemetry smoke
		"path-raw-live",      // live raw-socket path probe smoke
		"web-rendered-a11y",  // rendered Chromium accessibility gate
		"ebpf-kernel-matrix", // EXC-GATE-02: live load+attach on real kernels
		"cross-tenant-isolation",
		"integration", // EXC-GATE-05: cross-plane correlation e2e rides here
	}
	have := map[string]bool{}
	for _, n := range needs {
		have[n] = true
	}
	for _, r := range required {
		if !have[r] {
			t.Errorf("verify-all does NOT require %q — that verification gate is advisory, not blocking", r)
		}
	}

	jobs := jobNames(t, ci)
	allowedOutsideUmbrella := map[string]string{
		"commitlint":       "PR-only; main pushes use main-commit-policy",
		"coverage-comment": "PR-only best-effort commenter; depends on coverage and executes no repository code",
		"dco":              "PR-only; main pushes use main-commit-policy",
	}
	var missing []string
	for _, job := range jobs {
		if job == "verify-all" {
			continue
		}
		if _, ok := allowedOutsideUmbrella[job]; ok {
			continue
		}
		if !have[job] {
			missing = append(missing, job)
		}
	}
	if len(missing) > 0 {
		t.Errorf("ci.yml jobs outside verify-all without an explicit PR-only exception: %s", strings.Join(missing, ", "))
	}

	for _, explicit := range []string{"commitlint", "dco", "main-commit-policy"} {
		if !strings.Contains(ci, explicit+":") {
			t.Errorf("commit-policy job %q is missing from ci.yml", explicit)
		}
	}
	doc := readRepoFile(t, "docs", "ops", "branch-protection.md")
	for _, want := range []string{"`verify-all`", "`main-commit-policy`", "`commitlint`", "`dco`"} {
		if !strings.Contains(doc, want) {
			t.Errorf("main Ruleset doc must describe %s", want)
		}
	}
	exporter := readRepoFile(t, "scripts", "export-receipts.sh")
	for _, want := range []string{"required_signatures", "non_fast_forward", "bypass_actors", "verify-all-summary.json", "--event push"} {
		if !strings.Contains(exporter, want) {
			t.Errorf("receipt exporter must validate %s", want)
		}
	}
	mainJob := jobBlock(t, ci, "main-commit-policy")
	for _, want := range []string{"github.event.before", "check_dco.sh", "check_main_commit_policy.mjs"} {
		if !strings.Contains(mainJob, want) {
			t.Errorf("main commit policy must include %s", want)
		}
	}

	// We assert the umbrella is not trivially small (above) and that the
	// assertion step exists.
	if !strings.Contains(ci, "verify-all is RED") {
		t.Error("verify-all is missing its fail-closed assertion (the 'verify-all is RED' guard)")
	}
}

func TestSecretScanCoversGitHistory(t *testing.T) {
	ci := readWorkflow(t, "ci.yml")
	gitleaksConfig, err := os.ReadFile(filepath.Join(repoRoot(t), ".gitleaks.toml"))
	if err != nil {
		t.Fatalf("read .gitleaks.toml: %v", err)
	}
	script, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "check_secret_scan_history.sh"))
	if err != nil {
		t.Fatalf("read secret-scan wrapper: %v", err)
	}

	for _, want := range []string{
		"secret-scan:",
		"fetch-depth: 0",
		"gitleaks/v8@v8.21.2",
		"PROBECTL_SECRET_SCAN_SELFTEST=planted",
		"./scripts/check_secret_scan_history.sh",
	} {
		if !strings.Contains(ci, want) {
			t.Errorf("ci.yml secret-scan gate is missing %q", want)
		}
	}
	for _, banned := range []string{
		"gitleaks detect --no-git",
		"gitleaks/v8@v8.18.4",
	} {
		if strings.Contains(ci, banned) {
			t.Errorf("ci.yml still contains HEAD-only/old secret-scan wiring %q", banned)
		}
	}

	for _, want := range []string{
		"\"$GITLEAKS\" git",
		"--log-opts \"$LOG_OPTS\"",
		"LOG_OPTS=\"${PROBECTL_GITLEAKS_LOG_OPTS:---all}\"",
		"planted/history_secret.pem",
	} {
		if !strings.Contains(string(script), want) {
			t.Errorf("secret-scan wrapper does not prove full-history scanning: missing %q", want)
		}
	}

	config := string(gitleaksConfig)
	for _, want := range []string{
		`id = "private-key"`,
		`id = "stripe-access-token"`,
		`condition = "AND"`,
		`95d313bd9d706c69b513fba2e36b071b4ac3d380`,
		`internal/auth/testdata/oidc_test_key\.pem`,
		`internal/control/alerts_integration_test\.go`,
		`a78802d3ea4dcce2362eb132749b086ffea7045b`,
		`4fa7ffba4a2e9773085d03a4bfff33a9504dbda6`,
		`CHANGELOG\.md`,
		`docs/diligence/known-risks\.md`,
	} {
		if !strings.Contains(config, want) {
			t.Errorf(".gitleaks.toml is missing the exact historical OIDC fixture allowlist piece %q", want)
		}
	}
}

func TestScheduledTrivyFilesystemScanFailsOnHighs(t *testing.T) {
	ci := readWorkflow(t, "ci.yml")
	securityScan := readWorkflow(t, "security-scan.yml")

	if !strings.Contains(ci, "Trivy filesystem scan (vuln)") {
		t.Error("ci.yml PR Trivy filesystem gate was renamed or removed")
	}
	if !strings.Contains(securityScan, "Gate on High and Critical") {
		t.Error("security-scan.yml scheduled Trivy filesystem gate does not advertise High/Critical blocking")
	}
	for _, want := range []string{
		"severity: CRITICAL,HIGH",
		"ignore-unfixed: true",
		`exit-code: "1"`,
	} {
		if !strings.Contains(ci, want) {
			t.Errorf("ci.yml PR Trivy filesystem gate is missing %q", want)
		}
		if !strings.Contains(securityScan, want) {
			t.Errorf("security-scan.yml scheduled Trivy filesystem gate is missing %q", want)
		}
	}
	if strings.Contains(securityScan, "Gate on Critical\n") || strings.Contains(securityScan, "severity: CRITICAL\n") {
		t.Error("security-scan.yml still appears to gate only on Critical vulnerabilities")
	}
}

func TestFIPSArtifactsCoverPOSTEntrypoints(t *testing.T) {
	makefile := readRepoFile(t, "Makefile")
	vars := map[string][]string{
		"BINARIES":      makeVariableWords(t, makefile, "BINARIES"),
		"FIPS_BINARIES": nil,
	}
	vars["FIPS_BINARIES"] = expandMakeWords(makeVariableWords(t, makefile, "FIPS_BINARIES"), vars)
	binaries := stringSet(vars["BINARIES"])
	fipsBinaries := stringSet(vars["FIPS_BINARIES"])
	if len(binaries) == 0 || len(fipsBinaries) == 0 {
		t.Fatalf("Makefile BINARIES/FIPS_BINARIES parse failed: binaries=%v fips=%v", vars["BINARIES"], vars["FIPS_BINARIES"])
	}
	for b := range binaries {
		if !fipsBinaries[b] {
			t.Errorf("FIPS_BINARIES omits Makefile binary %q — customer-shipped artifacts must have a FIPS build", b)
		}
	}

	buildFIPS := makeTargetBlock(t, makefile, "build-fips")
	if !strings.Contains(buildFIPS, "$(FIPS_BINARIES)") {
		t.Error("build-fips must loop over $(FIPS_BINARIES), not a hand-maintained partial list")
	}
	fipsGate := makeTargetBlock(t, makefile, "fips-gate")
	if !strings.Contains(fipsGate, "TestFIPSArtifactsCoverPOSTEntrypoints") {
		t.Error("fips-gate must run the CI policy test that protects FIPS artifact coverage")
	}

	cmdDir := filepath.Join(repoRoot(t), "cmd")
	postEntrypoints := map[string]bool{}
	entries, err := os.ReadDir(cmdDir)
	if err != nil {
		t.Fatalf("read cmd/: %v", err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		mainPath := filepath.Join(cmdDir, e.Name(), "main.go")
		b, err := os.ReadFile(mainPath)
		if err != nil {
			continue
		}
		main := string(b)
		if strings.Contains(main, "RunPowerOnSelfTest(") {
			postEntrypoints[e.Name()] = true
		}
		if strings.Contains(main, "PowerOnSelfTest(") && !strings.Contains(main, "RunPowerOnSelfTest(") {
			t.Errorf("%s calls the raw POST directly; entrypoints must use crypto.RunPowerOnSelfTest", mainPath)
		}
	}
	for name := range fipsBinaries {
		if !postEntrypoints[name] {
			t.Errorf("FIPS-built command %q does not call crypto.RunPowerOnSelfTest from main.go", name)
		}
	}
	for name := range postEntrypoints {
		if !fipsBinaries[name] {
			t.Errorf("POST-bearing command %q is not listed in FIPS_BINARIES", name)
		}
	}
}

func TestEditionsGateSkipsTestOnlyPackages(t *testing.T) {
	makefile := readRepoFile(t, "Makefile")
	editionsGate := makeTargetBlock(t, makefile, "editions-gate")
	for _, want := range []string{
		"{{if .GoFiles}}{{.ImportPath}}{{end}}",
		"-tags probectl_core",
		"grep -v '^github.com/ctlplne/probectl/ee'",
		"$(GO) build -tags probectl_core $$core_pkgs",
		"$(GO) test -tags probectl_core -count=1 $$core_pkgs",
	} {
		if !strings.Contains(editionsGate, want) {
			t.Errorf("editions-gate no longer has the buildable-package filter piece %q", want)
		}
	}

	entries, err := os.ReadDir(filepath.Join(repoRoot(t), "docs"))
	if err != nil {
		t.Fatalf("read docs/: %v", err)
	}
	hasTestOnlyFixture := false
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") {
			continue
		}
		if !strings.HasSuffix(name, "_test.go") {
			t.Fatalf("docs/ is no longer a test-only Go package; %s is a non-test Go file, so update this policy test", name)
		}
		hasTestOnlyFixture = true
	}
	if !hasTestOnlyFixture {
		t.Fatal("docs/ no longer has test-only Go files; the editions-gate regression fixture disappeared")
	}
}

func makeVariableWords(t *testing.T, makefile, name string) []string {
	t.Helper()
	re := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(name) + `\s*:?=\s*(.+)$`)
	m := re.FindStringSubmatch(makefile)
	if m == nil {
		t.Fatalf("Makefile missing %s variable", name)
	}
	return strings.Fields(m[1])
}

func expandMakeWords(words []string, vars map[string][]string) []string {
	out := make([]string, 0, len(words))
	for _, w := range words {
		if strings.HasPrefix(w, "$(") && strings.HasSuffix(w, ")") {
			out = append(out, vars[strings.TrimSuffix(strings.TrimPrefix(w, "$("), ")")]...)
			continue
		}
		out = append(out, w)
	}
	return uniqueSorted(out)
}

func stringSet(items []string) map[string]bool {
	out := map[string]bool{}
	for _, item := range items {
		out[item] = true
	}
	return out
}

func uniqueSorted(items []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	sort.Strings(out)
	return out
}

func makeTargetBlock(t *testing.T, makefile, target string) string {
	t.Helper()
	lines := strings.Split(makefile, "\n")
	start := -1
	prefix := target + ":"
	for i, line := range lines {
		if strings.HasPrefix(line, prefix) {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatalf("Makefile missing target %s", target)
	}
	end := len(lines)
	targetRe := regexp.MustCompile(`^[A-Za-z0-9_.-]+:`)
	for i := start + 1; i < len(lines); i++ {
		if targetRe.MatchString(lines[i]) {
			end = i
			break
		}
	}
	return strings.Join(lines[start:end], "\n")
}

// TestPRImageMatrixMatchesMakefileBinaries closes TEST-004: every binary the
// Makefile says we ship must be built by the PR image matrix. Release already
// has a shell parity gate; this gives pull requests the same early feedback.
func TestPRImageMatrixMatchesMakefileBinaries(t *testing.T) {
	want := makefileBinaries(t)
	have := ciBuildImageComponents(t, readWorkflow(t, "ci.yml"))
	if diff := stringSetDiff(want, have); diff != "" {
		t.Fatalf("ci.yml build-images matrix drifted from Makefile BINARIES (TEST-004):\n%s", diff)
	}
}

// TestArm64EBPFKernelMatrixRequiresLiveKVM closes EBPF-003/TEST-005: arm64 is
// no longer accepted as compile-only eBPF coverage. The arm64 row must run on a
// KVM-capable/native arm64 runner, execute the same live vimto test path as
// amd64, and fail closed when /dev/kvm is missing.
func TestArm64EBPFKernelMatrixRequiresLiveKVM(t *testing.T) {
	ci := readWorkflow(t, "ci.yml")
	for _, want := range []string{
		`kernel: "6.6-arm64"`,
		"runner: [self-hosted, Linux, ARM64, kvm]",
		"no /dev/kvm",
		"exit 1",
		"go test -tags ebpf -exec",
		"ebpf-kernel-matrix must live-load and attach; compiling is not a substitute",
	} {
		if !strings.Contains(ci, want) {
			t.Errorf("ci.yml no longer enforces arm64 eBPF live-load/KVM requirement %q (EBPF-003/TEST-005)", want)
		}
	}
	for _, banned := range []string{
		"runner: ubuntu-24.04-arm",
		"skipping the live kernel boot",
		"SKIP the live boot",
		"arm64 BPF objects compiled+verified above",
	} {
		if strings.Contains(ci, banned) {
			t.Errorf("ci.yml still contains old arm64 compile-only skip marker %q (EBPF-003/TEST-005)", banned)
		}
	}

	for _, path := range []string{
		"docs/ci-pipeline.md",
		"docs/ebpf-agent-build.md",
		"docs/security/agent-whitepaper.md",
	} {
		b, err := os.ReadFile(filepath.Join(repoRoot(t), filepath.FromSlash(path)))
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		doc := string(b)
		for _, want := range []string{"arm64", "live", "KVM"} {
			if !strings.Contains(doc, want) {
				t.Errorf("%s does not document %q for the arm64 eBPF live-load requirement", path, want)
			}
		}
		for _, banned := range []string{
			"TEST-005 residual risk",
			"compiles and digest-verifies",
			"compile/digest-tested, not CI live-load proven",
			"skips the live boot",
		} {
			if strings.Contains(doc, banned) {
				t.Errorf("%s still documents old arm64 compile-only residual risk %q", path, banned)
			}
		}
	}
}

// TestEBPFKernelMatrixBootsEnoughMemory closes DPR-402: at vimto's default
// 128M the 5.15 guest was SIGKILLed during the non-root attach, which runs a
// second copy of the test binary. The matrix boots 256M, the same size as the
// local reproduction lane. Both boot two CPUs: with vimto's one, an attach that
// fails at the second CPU looked fine here for two weeks (DPR-1130).
func TestEBPFKernelMatrixBootsEnoughMemory(t *testing.T) {
	ci := readWorkflow(t, "ci.yml")
	if !strings.Contains(ci, `vimto -memory size=256M -smp cpus=2 -kernel ${{ matrix.image }}`) {
		t.Error("ci.yml ebpf-kernel-matrix must boot vimto with -memory size=256M and -smp cpus=2 (DPR-402, DPR-1130)")
	}
	lane, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "ebpf-kernel-lane.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(lane), `PROBECTL_EBPF_LANE_MEMORY:-size=256M`) {
		t.Error("scripts/ebpf-kernel-lane.sh must default to the matrix's 256M (DPR-402)")
	}
	if !strings.Contains(string(lane), "vimto -memory $memory -smp cpus=2 ") {
		t.Error("scripts/ebpf-kernel-lane.sh must boot two CPUs like the matrix (DPR-1130)")
	}
}

// TestReleaseEBPFDownloadablesAreLiveBuilds closes TEST-002: the downloadable
// eBPF agent binaries and deb/rpm package inputs must be the same live
// `-tags ebpf` build as the shipped image. A plain cross-compile links the
// fixture source, so the release workflow must use the BPF generator path and
// assert `go version -m` before signing or packaging.
func TestReleaseEBPFDownloadablesAreLiveBuilds(t *testing.T) {
	rel := readWorkflow(t, "release.yml")
	for _, want := range []string{
		"bash scripts/run-ebpf-toolchain.sh bash scripts/build-release-binaries.sh",
		"pinned eBPF toolchain",
		"clang/llvm/bpftool",
		"ebpf-toolchain.txt",
		"Assert packaged eBPF binary is live",
		"matrix.agent == 'ebpf-agent'",
		"go version -m \"$bin\"",
		"TEST-002",
	} {
		if !strings.Contains(rel, want) {
			t.Errorf("release.yml is missing %q from the live eBPF downloadable/package gate (TEST-002)", want)
		}
	}

	b, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "build-release-binaries.sh"))
	if err != nil {
		t.Fatalf("read release binary builder: %v", err)
	}
	script := string(b)
	for _, want := range []string{
		"gen_bpf.sh all \"$arch\"",
		"\"$GO\" run ./gendigests .",
		"-tags ebpf",
		"\"$GO\" version -m \"$bin\"",
		"fixture-only eBPF agent",
		"probectl-ebpf-agent",
		"TOOLCHAIN_RECEIPT",
		"ebpf-toolchain.txt",
		`if [ "$component" = "probectl-ebpf-agent" ]; then`,
		`build_ebpf_binary "$arch" "$out"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("scripts/build-release-binaries.sh is missing %q from the live eBPF build/assertion path (TEST-002)", want)
		}
	}
}

func makefileBinaries(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "Makefile"))
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	re := regexp.MustCompile(`(?m)^BINARIES[[:space:]]*:=[[:space:]]*(.+)$`)
	m := re.FindStringSubmatch(string(b))
	if m == nil {
		t.Fatal("Makefile is missing BINARIES :=")
	}
	out := strings.Fields(m[1])
	sort.Strings(out)
	return out
}

func ciBuildImageComponents(t *testing.T, ci string) []string {
	t.Helper()
	lines := strings.Split(ci, "\n")
	jobRe := regexp.MustCompile(`^  ([a-zA-Z0-9_-]+):\s*$`)
	// The image matrix may use either the compact include-map form or the
	// older component-axis list. buildComponent is the Makefile binary placed
	// in the image; multiple image products may intentionally share it.
	inlineBuildComponentRe := regexp.MustCompile(`\bbuildComponent:\s*([a-zA-Z0-9_-]+)\b`)
	inJob := false
	inComponent := false
	var out []string
	for _, ln := range lines {
		if m := jobRe.FindStringSubmatch(ln); m != nil {
			if inJob && m[1] != "build-images" {
				break
			}
			inJob = m[1] == "build-images"
			inComponent = false
			continue
		}
		if !inJob {
			continue
		}
		trimmed := strings.TrimSpace(ln)
		if m := inlineBuildComponentRe.FindStringSubmatch(trimmed); m != nil {
			out = append(out, m[1])
			continue
		}
		if trimmed == "component:" {
			inComponent = true
			continue
		}
		if !inComponent {
			continue
		}
		if strings.HasPrefix(trimmed, "- ") {
			out = append(out, strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
			continue
		}
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			inComponent = false
		}
	}
	sort.Strings(out)
	return out
}

func stringSetDiff(want, have []string) string {
	wantSet := map[string]bool{}
	haveSet := map[string]bool{}
	for _, v := range want {
		wantSet[v] = true
	}
	for _, v := range have {
		haveSet[v] = true
	}
	var missing, extra []string
	for _, v := range want {
		if !haveSet[v] {
			missing = append(missing, v)
		}
	}
	for _, v := range have {
		if !wantSet[v] {
			extra = append(extra, v)
		}
	}
	if len(missing) == 0 && len(extra) == 0 {
		return ""
	}
	var b strings.Builder
	if len(missing) > 0 {
		b.WriteString("missing from ci.yml build-images: ")
		b.WriteString(strings.Join(missing, ", "))
		b.WriteByte('\n')
	}
	if len(extra) > 0 {
		b.WriteString("extra in ci.yml build-images: ")
		b.WriteString(strings.Join(extra, ", "))
		b.WriteByte('\n')
	}
	return b.String()
}

// TestEBPFLiveLoadFatalsNotSkips is the EXC-GATE-02 guard: the live eBPF
// load+attach smoke (TestLiveLoadAttachL4Flow, run by the ebpf-kernel-matrix CI
// job on real LTS kernels under QEMU) must t.Fatal when load+attach fails — it
// must NOT t.Skip a load failure, or the kernel matrix would pass vacuously on a
// broken BPF object. This asserts the test source still fails on a load error.
func TestEBPFLiveLoadFatalsNotSkips(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "internal", "ebpf", "live_smoke_ebpf_test.go"))
	if err != nil {
		t.Fatalf("read live eBPF smoke: %v", err)
	}
	src := string(b)
	if !strings.Contains(src, "func TestLiveLoadAttachL4Flow") {
		t.Fatal("the live load+attach smoke TestLiveLoadAttachL4Flow is gone — the kernel matrix has nothing to assert")
	}
	// The l4flow load+attach failure path must be a Fatalf, not a Skip.
	if !strings.Contains(src, "l4flow load+attach failed on this kernel") {
		t.Fatal("the l4flow load+attach failure assertion text changed — verify it still FATALS (no skip-on-load-failure)")
	}
	idx := strings.Index(src, "l4flow load+attach failed on this kernel")
	start := idx - 120
	if start < 0 {
		start = 0
	}
	window := src[start:idx]
	if !strings.Contains(window, "t.Fatalf") {
		t.Errorf("live load+attach failure does not t.Fatalf — a load failure must redden the kernel matrix, never skip")
	}
}

// verifyAllNeeds extracts the list of job names under the verify-all job's
// `needs:` block.
func verifyAllNeeds(t *testing.T, ci string) []string {
	t.Helper()
	lines := strings.Split(ci, "\n")
	inJob := false
	inNeeds := false
	var out []string
	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if trimmed == "verify-all:" {
			inJob = true
			continue
		}
		if inJob && !inNeeds {
			if trimmed == "needs:" {
				inNeeds = true
			}
			continue
		}
		if inNeeds {
			// list items look like "      - <name>" (possibly with a comment).
			if strings.HasPrefix(trimmed, "- ") {
				name := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
				if i := strings.Index(name, "#"); i >= 0 {
					name = strings.TrimSpace(name[:i])
				}
				if name != "" {
					out = append(out, name)
				}
				continue
			}
			// A non-list, non-comment line ends the needs block (e.g. "steps:").
			if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
				break
			}
		}
	}
	return out
}

// TestReleaseArtifactsBakeLicenseTrustAnchor (DPR-001): every shipped
// control plane must carry a license trust anchor, or it refuses every
// commercial license file. The committed internal/license/trusted_keys/*.pub
// files are embedded into every build; the release workflow refuses to
// publish a keyless tree; and every build path can additionally link the
// PROBECTL_LICENSE_PUBKEYS_B64 payload.
func TestReleaseArtifactsBakeLicenseTrustAnchor(t *testing.T) {
	rel := readWorkflow(t, "release.yml")
	needs := jobNeeds(t, rel)
	if _, ok := needs["license-trust-anchor"]; !ok {
		t.Fatal("release.yml is missing the license-trust-anchor job (DPR-001)")
	}
	for _, job := range []string{"images", "binaries"} {
		found := false
		for _, n := range needs[job] {
			if n == "license-trust-anchor" {
				found = true
			}
		}
		if !found {
			t.Errorf("release job %q does not need license-trust-anchor — a keyless release could publish (DPR-001); needs=%v", job, needs[job])
		}
	}
	for _, want := range []string{
		"bash scripts/check_license_trust_anchor.sh SELFTEST",
		"bash scripts/check_license_trust_anchor.sh --release",
		"LICENSE_PUBKEYS_B64=${{ vars.PROBECTL_LICENSE_PUBKEYS_B64 }}",
		"PROBECTL_LICENSE_PUBKEYS_B64: ${{ vars.PROBECTL_LICENSE_PUBKEYS_B64 }}",
		"license trust anchors: [1-9][0-9]*",
	} {
		if !strings.Contains(rel, want) {
			t.Errorf("release.yml is missing %q from the license trust-anchor gate (DPR-001)", want)
		}
	}
	dockerfile := readRepoFile(t, "deploy", "docker", "Dockerfile")
	for _, want := range []string{
		"ARG LICENSE_PUBKEYS_B64",
		"internal/license.builtinPubKeysB64=${LICENSE_PUBKEYS_B64}",
		"license trust anchor was not linked",
		// DPR-024: asserted only for the binaries that verify licenses.
		`grep -qx -- "${COMPONENT}" internal/license/anchored_binaries.txt`,
	} {
		if !strings.Contains(dockerfile, want) {
			t.Errorf("deploy/docker/Dockerfile is missing %q (DPR-001/DPR-024)", want)
		}
	}
	makefile := readRepoFile(t, "Makefile")
	for _, want := range []string{
		"PROBECTL_LICENSE_PUBKEYS_B64 ?=",
		"internal/license.builtinPubKeysB64=$(PROBECTL_LICENSE_PUBKEYS_B64)",
		"--build-arg LICENSE_PUBKEYS_B64=$(PROBECTL_LICENSE_PUBKEYS_B64)",
	} {
		if !strings.Contains(makefile, want) {
			t.Errorf("Makefile is missing %q (DPR-001)", want)
		}
	}
	script := readRepoFile(t, "scripts", "build-release-binaries.sh")
	for _, want := range []string{
		"internal/license.builtinPubKeysB64=${LICENSE_PUBKEYS_B64}",
		`assert_license_anchor "$out"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("scripts/build-release-binaries.sh is missing %q (DPR-001)", want)
		}
	}
	toolchain := readRepoFile(t, "scripts", "run-ebpf-toolchain.sh")
	if !strings.Contains(toolchain, `-e PROBECTL_LICENSE_PUBKEYS_B64="${PROBECTL_LICENSE_PUBKEYS_B64:-}"`) {
		t.Error("scripts/run-ebpf-toolchain.sh does not pass PROBECTL_LICENSE_PUBKEYS_B64 into the release build container (DPR-001)")
	}
	keys := readRepoFile(t, "internal", "license", "keys.go")
	if !strings.Contains(keys, "//go:embed trusted_keys") {
		t.Error("internal/license/keys.go no longer embeds trusted_keys/ — source builds would be keyless (DPR-001)")
	}
	if readme := readRepoFile(t, "internal", "license", "trusted_keys", "README.md"); !strings.Contains(readme, "probectl-license gen-key") {
		t.Error("internal/license/trusted_keys/README.md must tell the vendor how to issue and commit the anchor")
	}
}

// DPR-018: the documented "build from this checkout" docker build passes no
// VERSION/COMMIT/DATE; the image must still identify itself (the checkout's
// VERSION file suffixed -local, and the build time) instead of reporting
// 0.0.0-dev / unknown / unknown, which is indistinguishable from a stale build.
func TestDockerfileStampsVersionWithoutBuildArgs(t *testing.T) {
	dockerfile := readRepoFile(t, "deploy", "docker", "Dockerfile")
	for _, want := range []string{
		`if [ "${version}" = "0.0.0-dev" ] && [ -s VERSION ]; then version="$(tr -d '[:space:]' < VERSION)-local"; fi;`,
		`if [ "${build_date}" = "unknown" ]; then build_date="$(date -u +%Y-%m-%dT%H:%M:%SZ)"; fi;`,
		"internal/version.Version=${version}",
		"internal/version.Date=${build_date}",
	} {
		if !strings.Contains(dockerfile, want) {
			t.Errorf("deploy/docker/Dockerfile is missing %q — an unparameterized build would report 0.0.0-dev (DPR-018)", want)
		}
	}
	install := readRepoFile(t, "docs", "install.md")
	if !strings.Contains(install, "--build-arg COMMIT=$(git rev-parse --short HEAD)") {
		t.Error("docs/install.md build-from-checkout command must pass the commit, which the build context cannot derive (DPR-018)")
	}
}
