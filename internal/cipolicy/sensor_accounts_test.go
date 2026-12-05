// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cipolicy

import (
	"strings"
	"testing"
)

// sensorCapabilities is each packaged sensor's whole capability set. A sensor
// missing from this map, or holding anything else, fails the test below.
var sensorCapabilities = map[string]string{
	"agent":        "",
	"device-agent": "",
	"flow-agent":   "",
	"endpoint":     "CAP_NET_RAW",
	"ebpf-agent":   "CAP_BPF CAP_PERFMON",
}

func unitDirective(unit, key string) (string, int) {
	value, count := "", 0
	for _, line := range strings.Split(unit, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), key+"="); ok {
			value, count = rest, count+1
		}
	}
	return value, count
}

// Every sensor runs as its own account, so one sensor's process cannot read
// another's identity, state or config, and holds only its own capabilities.
func TestEachSensorRunsAsItsOwnAccountWithOnlyItsCapabilities(t *testing.T) {
	t.Parallel()
	seen := map[string]string{}
	for agent, caps := range sensorCapabilities {
		unit := readRepoFile(t, "deploy", "packaging", "systemd", "probectl-"+agent+".service")
		want := "probectl-" + agent
		for _, key := range []string{"User", "Group"} {
			if got, n := unitDirective(unit, key); n != 1 || got != want {
				t.Errorf("probectl-%s.service: %s=%q (%d), want exactly %s=%s", agent, key, got, n, key, want)
			}
		}
		user, _ := unitDirective(unit, "User")
		if other, dup := seen[user]; dup {
			t.Errorf("probectl-%s and probectl-%s share the account %q", agent, other, user)
		}
		seen[user] = agent
		for _, key := range []string{"CapabilityBoundingSet", "AmbientCapabilities"} {
			if got, n := unitDirective(unit, key); n != 1 || got != caps {
				t.Errorf("probectl-%s.service: %s=%q (%d), want exactly %q", agent, key, got, n, caps)
			}
		}
		if got, _ := unitDirective(unit, "NoNewPrivileges"); got != "true" {
			t.Errorf("probectl-%s.service: NoNewPrivileges=%q, want true", agent, got)
		}
	}

	pre := readRepoFile(t, "deploy", "packaging", "scripts", "preinstall.sh")
	if !strings.Contains(pre, `useradd --system --gid "probectl-${AGENT}"`) || strings.Contains(pre, "getent passwd probectl ") {
		t.Error("preinstall.sh must create this package's own probectl-${AGENT} account, not a shared one")
	}
	post := readRepoFile(t, "deploy", "packaging", "scripts", "postinstall.sh")
	if strings.Contains(post, "chown -R") || !strings.Contains(post, `chown "root:probectl-${AGENT}" "/etc/probectl/${AGENT}.yaml"`) {
		t.Error("postinstall.sh must give only this package's config to its own group, never chown the shared tree")
	}
	nfpm := readRepoFile(t, "deploy", "packaging", "nfpm.yaml")
	if !strings.Contains(nfpm, "owner: root\n      group: probectl-${AGENT}") {
		t.Error("nfpm.yaml must ship the config as root:probectl-${AGENT}")
	}
	defaults := readRepoFile(t, "deploy", "ansible", "roles", "probectl_agents", "defaults", "main.yml")
	if !strings.Contains(defaults, `probectl_service_user: "probectl-{{ probectl_agent_type }}"`) {
		t.Error("the Ansible role must resolve probectl_service_user to the sensor's own probectl-<type> account")
	}
	role := readRepoFile(t, "deploy", "ansible", "roles", "probectl_agents", "tasks", "main.yml")
	for _, shared := range []string{"owner: probectl\n", "group: probectl\n", "become_user: probectl\n"} {
		if strings.Contains(role, shared) {
			t.Errorf("the Ansible role still uses the shared account (%q); use probectl_service_user", strings.TrimSpace(shared))
		}
	}
}
