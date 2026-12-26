// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cipolicy

import (
	"path/filepath"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

// After the computer restarts, Docker starts all containers at once. One without an address of its own takes the first
// free one, and that was the router's: it never came back, and the trial with it. So where one container of a network has
// a fixed address, every one has.
func TestNobodyInANetworkTakesAFixedAddress(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(repoRoot(t), "deploy", "compose", "*.yml"))
	if err != nil || len(files) < 10 {
		t.Fatalf("%d compose files (%v)", len(files), err)
	}
	type member struct{ service, address string }
	networks := map[string][]member{}
	for _, file := range files {
		var doc struct {
			Services map[string]struct {
				Networks yaml.Node `yaml:"networks"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal([]byte(readRepoFile(t, "deploy", "compose", filepath.Base(file))), &doc); err != nil {
			t.Fatalf("%s: %v", filepath.Base(file), err)
		}
		for name, service := range doc.Services {
			var plain []string
			var named map[string]struct {
				Address string `yaml:"ipv4_address"`
			}
			if service.Networks.Kind == yaml.SequenceNode {
				err = service.Networks.Decode(&plain)
			} else if service.Networks.Kind == yaml.MappingNode {
				err = service.Networks.Decode(&named)
			}
			if err != nil {
				t.Fatalf("%s, %s: %v", filepath.Base(file), name, err)
			}
			for _, network := range plain {
				networks[network] = append(networks[network], member{name, ""})
			}
			for network, how := range named {
				networks[network] = append(networks[network], member{name, how.Address})
			}
		}
	}
	fixed := 0
	for network, members := range networks {
		if !slices.ContainsFunc(members, func(m member) bool { return m.address != "" }) {
			continue
		}
		fixed++
		owner := map[string]string{}
		for _, m := range members {
			switch other, taken := owner[m.address]; {
			case m.address == "":
				t.Errorf("%s has no address of its own in %s, and may take that of another", m.service, network)
			case taken && other != m.service:
				t.Errorf("%s and %s both want %s in %s", m.service, other, m.address, network)
			}
			owner[m.address] = m.service
		}
	}
	if fixed != 3 {
		t.Errorf("%d networks with fixed addresses, want the 3 of the trial; the check has stopped seeing them", fixed)
	}
}
