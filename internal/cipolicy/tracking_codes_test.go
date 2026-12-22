// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cipolicy

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// trackingCode matches the ids of our own finding, decision and sprint lists.
// They help a maintainer in a comment. In a message, a metric's help or the API
// reference they tell a user nothing and cannot be looked up.
var trackingCode = regexp.MustCompile(`\b(?:(?:DPR|DRW|D|TENANT|U|ING|RED|AUTHZ|WIRE|RTP|AUD|CORRECT|EBPF|TEN|SCALE|KEYS|OPS|ARCH|AI|VER|SUPPLY|SCHEMA|RTO|RESIL|INV|GAP|CRY|CODE|SEC|UX|PERF|TQ|SUP|FX|WEB|PLAT|PRIVACY|COMP|COMPLY)-\d+[a-z]?|S-(?:EE|T)\d+)\b`)

func TestUsersNeverSeeTrackingCodes(t *testing.T) {
	root := filepath.Join("..", "..")
	report := func(path string, line int, text string) {
		t.Errorf("%s:%d shows a user the tracking code %s; say it in words, or move it to a comment",
			strings.TrimPrefix(path, root+string(filepath.Separator)), line, trackingCode.FindString(text))
	}
	// Tools only maintainers run may name what they check.
	maintainers := regexp.MustCompile(`/(?:gen|deliveryaudit|testsupport|testdata)/`)
	for _, dir := range []string{"cmd", "internal", "ee"} {
		walk(t, filepath.Join(root, dir), ".go", func(path string, source []byte) {
			if strings.HasSuffix(path, "_test.go") || maintainers.MatchString(filepath.ToSlash(path)) {
				return
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, source, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(file, func(n ast.Node) bool {
				if s, ok := n.(*ast.BasicLit); ok && s.Kind == token.STRING && trackingCode.MatchString(s.Value) {
					report(path, fset.Position(s.Pos()).Line, s.Value)
				}
				return true
			})
		})
	}
	for _, spec := range []string{"internal/control/openapi.json", "ee/provider/openapi.json"} {
		for i, line := range strings.Split(readRepoFile(t, filepath.FromSlash(spec)), "\n") {
			if trackingCode.MatchString(line) {
				report(filepath.Join(root, spec), i+1, line)
			}
		}
	}
	// Charts, compose files and the installer: everything but comments.
	comment := regexp.MustCompile(`^\s*(?:#|//)|"\$?_*comment"|\s#\s.*$`)
	for _, ext := range []string{".yaml", ".yml", ".tpl", ".txt", ".sh", ".json", ".tf"} {
		walk(t, filepath.Join(root, "deploy"), ext, func(path string, source []byte) {
			block := false
			for i, line := range strings.Split(string(source), "\n") {
				block = block || strings.Contains(line, "{{- /*") || strings.Contains(line, "{{/*")
				if cut := comment.FindStringIndex(line); cut != nil {
					line = line[:cut[0]]
				}
				if !block && trackingCode.MatchString(line) {
					report(path, i+1, line)
				}
				block = block && !strings.Contains(line, "*/")
			}
		})
	}
}

func walk(t *testing.T, dir, ext string, visit func(path string, source []byte)) {
	t.Helper()
	if err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || filepath.Ext(path) != ext {
			return err
		}
		source, err := os.ReadFile(path)
		if err == nil {
			visit(path, source)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
