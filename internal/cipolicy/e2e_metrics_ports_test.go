// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cipolicy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestE2EProcessesDoNotEnableUnsecuredMetrics pins the HTTPS-by-default
// agent metrics posture: black-box collectors leave the listener disabled
// unless a fixture supplies an address and TLS certificate/key together.
func TestE2EProcessesDoNotEnableUnsecuredMetrics(t *testing.T) {
	root := repoRoot(t)
	mains, err := filepath.Glob(filepath.Join(root, "cmd", "*", "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	prefix := regexp.MustCompile(`agentmetrics\.ConfigFromEnv\(os\.Getenv, "([A-Z_]+)"`)
	var prefixes []string
	for _, m := range mains {
		raw, err := os.ReadFile(m)
		if err != nil {
			t.Fatal(err)
		}
		for _, sub := range prefix.FindAllStringSubmatch(string(raw), -1) {
			prefixes = append(prefixes, sub[1])
		}
	}
	if len(prefixes) < 6 {
		t.Fatalf("found %d collector metrics prefixes in cmd/*/main.go (%v), want all six", len(prefixes), prefixes)
	}
	raw, err := os.ReadFile(filepath.Join(root, "test", "e2e", "e2e_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	e2e := string(raw)
	if !strings.Contains(e2e, "cmd.Env = append(os.Environ(), env...)") {
		t.Error("test/e2e startProc must not inject an unsecured metrics listener")
	}
	for _, p := range prefixes {
		if want := p + `_METRICS_ADDR=`; strings.Contains(e2e, want) {
			t.Errorf("test/e2e startProc must not inject %s without TLS files", want)
		}
	}
}
