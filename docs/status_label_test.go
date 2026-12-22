// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package docs

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The README labels probectl alpha. A dozen pages and one console card called
// it "the beta" (DPR-1109), which tells a reader to expect more than the label
// does. A version suffix such as v0.7.0-beta.1 is a tag, not a label.
func TestNothingCallsProbectlABeta(t *testing.T) {
	label := regexp.MustCompile(`(?i)\bbeta\b`)
	tag := regexp.MustCompile(`(?i)-beta\.?\d*|beta\.\d+|apidocs-beta`)
	if !strings.Contains(readDoc(t, filepath.Join("..", "README.md")), "alpha") {
		t.Fatal("the README no longer carries the alpha label this check follows")
	}
	files := []string{filepath.Join("..", "README.md"), filepath.Join("..", "web", "src", "i18n", "messages.ts"),
		filepath.Join("contract", "product-contract.json")}
	if err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(path, ".md") && path != "third-party-licenses.md" {
			files = append(files, path)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(files) < 150 {
		t.Fatalf("read only %d files; the check has stopped seeing the docs", len(files))
	}
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if label.MatchString(tag.ReplaceAllString(line, "")) {
				t.Errorf("%s:%d calls probectl a beta; the label is alpha", path, i+1)
			}
		}
	}
}
