// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cipolicy

import (
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// NetFlow, IPFIX and sFlow have no sign-in, so a flow listener's source list is
// its only door. A shipped config that lists whole private ranges leaves it open
// to every host on them; the operator names the exporters instead.
func TestShippedFlowCollectorsNameTheirExporters(t *testing.T) {
	list := regexp.MustCompile(`allowed_sources: *\[([^\]]*)\]`)
	files, lists := 0, 0
	err := filepath.WalkDir("../../deploy", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		switch filepath.Ext(path) {
		case ".yml", ".yaml", ".j2":
		default:
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		found := list.FindAllStringSubmatch(string(raw), -1)
		if len(found) > 0 {
			files++
		}
		for _, m := range found {
			lists++
			for _, entry := range strings.Split(m[1], ",") {
				entry = strings.Trim(entry, ` "'`)
				if entry == "" {
					continue
				}
				prefix, err := netip.ParsePrefix(entry)
				if err != nil {
					t.Errorf("%s: %q is not a CIDR: %v", path, entry, err)
				} else if hosts := prefix.Addr().BitLen() - prefix.Bits(); hosts > 8 {
					t.Errorf("%s: %s admits a whole range; name the routers that send", path, entry)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 3 || lists < 9 {
		t.Fatalf("found %d source lists in %d files; the search is broken, not the configs", lists, files)
	}
	tasks, err := os.ReadFile("../../deploy/ansible/roles/probectl_agents/tasks/main.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, protocol := range []string{"netflow", "ipfix", "sflow"} {
		if want := "not (probectl_flow_" + protocol + "_enabled | bool) or probectl_flow_" + protocol + "_allowed_sources | length > 0"; !strings.Contains(string(tasks), want) {
			t.Errorf("the Ansible role installs an enabled %s listener that names no exporter", protocol)
		}
	}
}
