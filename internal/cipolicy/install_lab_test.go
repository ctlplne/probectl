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

// TestTheInstallLabSetsWhatComposeNeeds: the lab replays the install of a published release, by hand
// and after a release, so nobody noticed that the production Compose file had come to need a
// password that the lab did not make.
func TestTheInstallLabSetsWhatComposeNeeds(t *testing.T) {
	read := func(parts ...string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(append([]string{"..", ".."}, parts...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	compose, lab := read("deploy", "compose", "probectl.yml"), read("test", "install-lab", "lab.sh")
	needed := regexp.MustCompile(`\$\{([A-Z_]+):\?`).FindAllStringSubmatch(compose, -1)
	if len(needed) == 0 {
		t.Fatal("the Compose file requires nothing any more; this test reads it wrongly")
	}
	for _, name := range needed {
		if !strings.Contains(lab, `echo "`+name[1]+"=") {
			t.Errorf("test/install-lab/lab.sh writes no %s, which deploy/compose/probectl.yml requires", name[1])
		}
	}
}
