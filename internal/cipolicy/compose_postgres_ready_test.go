// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cipolicy

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPostgresIsAskedOverTheNetwork: on its first start the Postgres image runs a server for its
// own set-up, on the socket only, and then stops it. pg_isready without a host asks that one, says
// "ready", and whatever waited for it meets "the database system is starting up": a first install
// on a slow or busy computer failed at its migrations.
func TestPostgresIsAskedOverTheNetwork(t *testing.T) {
	checks := 0
	for _, dir := range []string{"deploy", "test", "scripts"} {
		if err := filepath.WalkDir(filepath.Join("..", "..", dir), func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".yml") && !strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".sh") {
				return err
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for number, line := range strings.Split(string(raw), "\n") {
				if !strings.Contains(line, "pg_isready") || strings.HasPrefix(strings.TrimSpace(line), "#") {
					continue
				}
				checks++
				if !strings.Contains(strings.NewReplacer(`"`, "", ",", "").Replace(line), "-h 127.0.0.1") {
					t.Errorf("%s:%d asks Postgres on the socket: add -h 127.0.0.1", path, number+1)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if checks < 5 {
		t.Fatalf("found only %d readiness checks", checks)
	}
}
