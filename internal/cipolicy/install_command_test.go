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

// TestTheConsoleNamesFilesAsTheReleaseDoes: the console's command for a new agent asked for the image
// v0.7.11 while the release tags it 0.7.11. No trial shows that, because a trial builds its images.
func TestTheConsoleNamesFilesAsTheReleaseDoes(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	console, release := read("web/src/routes/enrollment.ts"), read(".github/workflows/release.yml")
	if tags := regexp.MustCompile(`(?m)^\s+type=semver,pattern=(\S+)$`).FindAllStringSubmatch(release, -1); len(tags) != 1 || tags[0][1] != "{{version}}" {
		t.Fatalf("the release tags its images in another way now, %v: the console's command has to follow", tags)
	}
	if !strings.Contains(console, "agent:${version ?? 'latest'}`") {
		t.Error("the console's command does not name the image by the version alone")
	}
	// The build calls its version by the tag, so a binary carries the v and a package does not.
	binaries := read("scripts/build-release-binaries.sh")
	for asked, built := range map[string]string{
		"/probectl-endpoint_v${version}_windows_$arch.exe": "/probectl-endpoint_${VERSION}_windows_${arch}.exe",
		"/probectl-endpoint_v${version}_linux_":            "/${component}_${VERSION}_linux_${arch}",
	} {
		if !strings.Contains(console, asked) || !strings.Contains(binaries, built) {
			t.Errorf("the console asks for %s and the release builds %s: one of them has changed", asked, built)
		}
	}
}

// TestThePackageSpeaksOfTheConsoleAsItIs: the package told a newcomer to look for "Enroll agent", which
// the console had not called it for a while.
func TestThePackageSpeaksOfTheConsoleAsItIs(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	said := read("deploy/packaging/scripts/postinstall.sh")
	for name, where := range map[string]string{
		"Agents & collectors": "web/src/routes/admin/adminSectionList.ts",
		"Add a test agent":    "web/src/i18n/messages.ts",
	} {
		if !strings.Contains(read(where), "'"+name+"'") {
			t.Errorf("the console no longer says %q (%s): change deploy/packaging/scripts/postinstall.sh too", name, where)
		}
		if !strings.Contains(said, name) {
			t.Errorf("deploy/packaging/scripts/postinstall.sh does not say %q", name)
		}
	}
}
