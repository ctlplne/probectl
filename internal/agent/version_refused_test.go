// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"errors"
	"fmt"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// An outdated agent used to log "will reconnect" every few seconds for good.
// Only the refusal of its registration means that it needs an upgrade: the same
// code on another call, such as a pull of tests that are switched off, does not.
func TestOnlyARefusedRegistrationAsksForAnUpgrade(t *testing.T) {
	refused := status.Error(codes.FailedPrecondition, "agent version incompatible")
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"registration refused for the version", fmt.Errorf("%w: %w", errRegister, refused), true},
		{"registration failed for another reason", fmt.Errorf("%w: %w", errRegister, status.Error(codes.Unavailable, "down")), false},
		{"another call refused", fmt.Errorf("pull tests: %w", refused), false},
		{"no connection", errors.New("dial"), false},
	} {
		if got := versionRefused(tc.err); got != tc.want {
			t.Errorf("%s: asks for an upgrade %t, want %t", tc.name, got, tc.want)
		}
	}
}
