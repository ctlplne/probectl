// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"testing"
)

// TestEncodingErrorClassNamesTheFieldTypeNotItsContent: a result that cannot
// be encoded is logged by class, and a value whose own encoder refused it is
// named by its Go type, never by its text (G7-6).
func TestEncodingErrorClassNamesTheFieldTypeNotItsContent(t *testing.T) {
	_, digest := json.Marshal(struct{ D NativeRoleDigest }{D: "not-a-digest"})
	_, nan := json.Marshal(math.NaN())
	_, channel := json.Marshal(struct{ C any }{C: make(chan int)}) // a field of a type JSON cannot hold
	for _, c := range []struct {
		err  error
		want string
	}{
		{errToolResultTooLarge, "too_large"},
		{fmt.Errorf("wrapped: %w", errToolResultTooLarge), "too_large"},
		{digest, "marshaler:mcp.NativeRoleDigest"},
		{nan, "unsupported_value"},
		{channel, "unsupported_type"},
		{errors.New("tenant-secret-detail"), "other"},
	} {
		if got := EncodingErrorClass(c.err); got != c.want {
			t.Fatalf("EncodingErrorClass(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}
