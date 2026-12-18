// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	agentmetrics "github.com/ctlplne/probectl/internal/agent/metrics"
	"github.com/ctlplne/probectl/internal/ebpf"
)

// releaseIntegrityScript starts the signed agent on the release runner's
// kernel (part (c) of CLM-EBPF-INTEGRITY) from a clean environment and a
// config it writes itself. Only the release job runs that part, so a change to
// what the agent accepts goes unnoticed until a release stops there: v0.7.9's
// did, because the script still set a plaintext metrics address after every
// metrics listener came to require TLS.
const releaseIntegrityScript = "../../scripts/release_ebpf_integrity.sh"

// releaseLaunchLine is the one command in the script that starts the agent.
const releaseLaunchLine = `"$agent" -config "$STAGE/agent.yaml"`

// releaseConfigHeredoc opens the config the script writes for that command.
const releaseConfigHeredoc = "cat >\"$STAGE/agent.yaml\" <<YAML\n"

// The release proof's config and environment go through the agent's own
// startup steps: the config loader, then the metrics settings.
func TestReleaseIntegrityLaunchIsOneTheAgentAccepts(t *testing.T) {
	raw, err := os.ReadFile(releaseIntegrityScript)
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	env := releaseLaunchEnv(t, script)
	config := releaseLaunchConfig(t, script)

	// The script starts the agent under `env -i`: no PROBECTL_EBPF_* setting
	// from this process may reach the loader.
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "PROBECTL_EBPF_") {
			t.Setenv(name, "")
			if err := os.Unsetenv(name); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, value := range env {
		t.Setenv(name, value)
	}
	path := filepath.Join(t.TempDir(), "agent.yaml")
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ebpf.Load(path); err != nil {
		t.Fatalf("the agent refuses the config %s writes: %v", releaseIntegrityScript, err)
	}
	if _, err := agentmetrics.New("probectl-ebpf-agent", "test", "test", metricsConfig()); err != nil {
		t.Fatalf("the agent refuses the environment %s starts it with: %v", releaseIntegrityScript, err)
	}
}

// releaseLaunchEnv returns the PROBECTL_* settings on the script's one agent
// launch. Each must be a literal: the test cannot evaluate a shell expansion.
func releaseLaunchEnv(t *testing.T, script string) map[string]string {
	t.Helper()
	var launches []string
	for _, line := range strings.Split(strings.ReplaceAll(script, "\\\n", " "), "\n") {
		if strings.Contains(line, "env -i ") && strings.Contains(line, releaseLaunchLine) {
			launches = append(launches, line)
		}
	}
	if len(launches) != 1 {
		t.Fatalf("want exactly one `env -i ... %s` in %s, found %d", releaseLaunchLine, releaseIntegrityScript, len(launches))
	}
	env := map[string]string{}
	for _, m := range regexp.MustCompile(`\b(PROBECTL_[A-Z0-9_]+)=(\S+)`).FindAllStringSubmatch(launches[0], -1) {
		value := strings.Trim(m[2], `"'`)
		if strings.Contains(value, "$") {
			t.Fatalf("%s=%s on the agent launch is a shell expansion; give it a literal value", m[1], m[2])
		}
		env[m[1]] = value
	}
	return env
}

// releaseLaunchConfig returns the agent.yaml the script writes, with its one
// expansion, $health, pointed at a real directory.
func releaseLaunchConfig(t *testing.T, script string) string {
	t.Helper()
	if n := strings.Count(script, releaseConfigHeredoc); n != 1 {
		t.Fatalf("want exactly one agent.yaml heredoc in %s, found %d", releaseIntegrityScript, n)
	}
	body := script[strings.Index(script, releaseConfigHeredoc)+len(releaseConfigHeredoc):]
	end := strings.Index(body, "\nYAML\n")
	if end < 0 {
		t.Fatalf("the agent.yaml heredoc in %s never ends", releaseIntegrityScript)
	}
	health := filepath.Join(t.TempDir(), "health")
	if err := os.MkdirAll(health, 0o700); err != nil {
		t.Fatal(err)
	}
	config := strings.ReplaceAll(body[:end+1], "$health", health)
	if strings.Contains(config, "$") {
		t.Fatalf("the agent.yaml heredoc in %s uses a shell expansion this test cannot evaluate:\n%s", releaseIntegrityScript, config)
	}
	return config
}
