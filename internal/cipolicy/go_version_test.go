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

// One Go version is written in many files, because each tool reads its own. A
// bump that misses one would test or scan with a toolchain the release does not
// ship.
func TestEveryGoVersionPinAgrees(t *testing.T) {
	pin := regexp.MustCompile(`(?m)(?:GO_VERSION(?::\s*"|=)|go-version:\s*"|golang:|^go |^toolchain go)(\d+\.\d+(?:\.\d+)?)`)
	want := regexp.MustCompile(`(?m)^go (\S+)$`).FindStringSubmatch(readRepoFile(t, "go.mod"))[1]
	files := []string{"go.mod", "go.work", "test/go.mod"}
	for _, glob := range []string{".github/workflows/*.yml", "deploy/docker/Dockerfile*", "scripts/*.sh"} {
		matches, err := filepath.Glob(filepath.Join(repoRoot(t), filepath.FromSlash(glob)))
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range matches {
			files = append(files, strings.TrimPrefix(match, repoRoot(t)+string(os.PathSeparator)))
		}
	}
	found := 0
	for _, file := range files {
		for _, m := range pin.FindAllStringSubmatch(readRepoFile(t, file), -1) {
			found++
			if m[1] != want {
				t.Errorf("%s pins Go %s in %q; go.mod has %s", file, m[1], strings.TrimSpace(m[0]), want)
			}
		}
	}
	if found < 15 {
		t.Errorf("found only %d Go version pins; the pattern no longer matches how they are written", found)
	}
}
