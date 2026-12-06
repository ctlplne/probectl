// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
)

func TestSCIMDeprovisionReportsCleanupFailureAndAttemptsBothCredentials(t *testing.T) {
	sessionFailure := errors.New("session storage unavailable")
	tokenFailure := errors.New("token storage unavailable")
	for _, tc := range []struct {
		name       string
		sessionErr error
		tokenErr   error
	}{
		{"session failure", sessionFailure, nil},
		{"token failure", nil, tokenFailure},
		{"both failures", sessionFailure, tokenFailure},
		{"success", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			err := revokeUserAccessWith(context.Background(), "tenant-a", "user-a",
				func(_ context.Context, tenant, user string) (int64, error) {
					if tenant != "tenant-a" || user != "user-a" {
						t.Fatalf("session revocation escaped tenant/user: %q/%q", tenant, user)
					}
					calls++
					return 1, tc.sessionErr
				},
				func(_ context.Context, tenant, user string) error {
					if tenant != "tenant-a" || user != "user-a" {
						t.Fatalf("token revocation escaped tenant/user: %q/%q", tenant, user)
					}
					calls++
					return tc.tokenErr
				},
				slog.New(slog.NewTextHandler(io.Discard, nil)))
			if calls != 2 ||
				(tc.sessionErr != nil && !errors.Is(err, tc.sessionErr)) ||
				(tc.tokenErr != nil && !errors.Is(err, tc.tokenErr)) ||
				(err == nil) != (tc.sessionErr == nil && tc.tokenErr == nil) {
				t.Fatalf("cleanup calls=%d error=%v, session=%v token=%v", calls, err, tc.sessionErr, tc.tokenErr)
			}
		})
	}
}
