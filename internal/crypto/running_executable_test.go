// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package crypto

import (
	"encoding/hex"
	"os"
	"testing"
)

func TestRunningExecutableDigestIsTheStartedFilesSHA256(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := RunningExecutableDigest()
	if want := "sha256:" + hex.EncodeToString(Hash(raw)); err != nil || got != want {
		t.Fatalf("RunningExecutableDigest() = %q, %v; want the test binary's own %q", got, err, want)
	}
}
