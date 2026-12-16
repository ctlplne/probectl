// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import "testing"

func TestTestHostKeysAQuestionToTheTestsHost(t *testing.T) {
	for target, want := range map[string]string{
		"127.0.0.1:1": "127.0.0.1", "https://api.example.com/health": "api.example.com",
		"[2001:db8::1]:443": "2001:db8::1", "example.com": "example.com",
	} {
		if got := testHost(target); got != want {
			t.Errorf("%s: %q, want %q", target, got, want)
		}
	}
	if hasSubjectAnchor(map[string]string{"window": "1h"}) || !hasSubjectAnchor(map[string]string{"target": "x"}) {
		t.Fatal("anchor detection")
	}
}
