// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package e2e

import "testing"

func TestOneShotMCPTokenIgnoresTrailingLogs(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef"
	for _, tc := range []struct {
		name, output, want string
	}{
		{"token last", "{\"msg\":\"created mcp token\"}\n" + token + "\n", token},
		{"log last", token + "\n{\"msg\":\"created mcp token\"}\n", token},
		{"missing", "{\"msg\":\"created mcp token\"}\n", ""},
		{"ambiguous", token + "\n" + token + "\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := oneShotMCPToken(tc.output)
			if (err != nil) != (tc.want == "") || got != tc.want {
				t.Fatalf("token extraction result: got match=%t err=%v, want match=%t", got != "", err, tc.want != "")
			}
		})
	}
}
