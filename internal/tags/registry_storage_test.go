// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package tags

import (
	"io/fs"
	"regexp"
	"testing"

	"github.com/ctlplne/probectl/migrations"
)

var sqlTagKeyList = regexp.MustCompile(`(?s)key NOT IN \(([^)]*)\)`)
var sqlTagKey = regexp.MustCompile(`'([a-z][a-z0-9_]*)'`)

// A direct tenant-scoped database write must not create a native field name
// that the API rejects or that a snapshot cannot safely resolve.
func TestDatabaseTagKeyChecksMatchReservedVocabulary(t *testing.T) {
	stored := map[string]bool{}
	for _, name := range []string{"0156_tenant_tags.sql", "0281_tag_native_key_storage_check.sql"} {
		raw, err := fs.ReadFile(migrations.FS, name)
		if err != nil {
			t.Fatal(err)
		}
		match := sqlTagKeyList.FindSubmatch(raw)
		if match == nil {
			t.Fatalf("%s has no key NOT IN check", name)
		}
		for _, key := range sqlTagKey.FindAllSubmatch(match[1], -1) {
			stored[string(key[1])] = true
		}
	}
	for key := range reservedKeys {
		if !stored[key] {
			t.Errorf("database admits reserved tag key %q", key)
		}
	}
	for key := range stored {
		if !reservedKeys[key] {
			t.Errorf("database rejects nonreserved tag key %q", key)
		}
	}
}
