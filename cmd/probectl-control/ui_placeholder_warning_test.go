// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestWarnIfUIPlaceholderNamesTheFixOnlyForThePlaceholder(t *testing.T) {
	for _, tc := range []struct {
		name    string
		bundled bool
		want    bool
	}{
		{name: "placeholder", bundled: false, want: true},
		{name: "real bundle", bundled: true, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			warnIfUIPlaceholder(slog.New(slog.NewTextHandler(&buf, nil)), tc.bundled)
			out := buf.String()
			if got := strings.Contains(out, "web UI is not bundled"); got != tc.want {
				t.Fatalf("warning present = %v, want %v: %q", got, tc.want, out)
			}
			if tc.want && (!strings.Contains(out, "level=WARN") || !strings.Contains(out, "make ui")) {
				t.Fatalf("warning must be WARN and name `make ui`: %q", out)
			}
		})
	}
}
