// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"strings"
	"testing"
)

func TestValidateTestRefusalsRefusesMalformedReports(t *testing.T) {
	ok := TestRefusal{TestID: "84a4f3df-a503-4ee8-8d80-3679dba2a2ef", Reason: "private_target"}
	if err := ValidateTestRefusals([]TestRefusal{ok}); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]TestRefusal{
		"non-uuid test id": {{TestID: "../x", Reason: "private_target"}},
		"injected reason":  {{TestID: ok.TestID, Reason: "<script>"}},
		"empty reason":     {{TestID: ok.TestID}},
		"too many": func() []TestRefusal {
			r := make([]TestRefusal, MaxAgentTestRefusals+1)
			for i := range r {
				r[i] = ok
			}
			return r
		}(),
	} {
		if err := ValidateTestRefusals(bad); err == nil || strings.TrimSpace(err.Error()) == "" {
			t.Fatalf("%s: want a refusal", name)
		}
	}
}
