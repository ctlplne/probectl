// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package auth

import "testing"

// SEC-005: MFA is derived from the ID token's amr/acr. A single password is
// NOT MFA; an explicit "mfa", methods from two factor categories, or an acr
// naming mfa / aal2+ / loa2+ is.
func TestMFAFromAuthContext(t *testing.T) {
	cases := []struct {
		name string
		amr  []string
		acr  string
		want bool
	}{
		{"password only", []string{"pwd"}, "", false},
		{"explicit mfa", []string{"pwd", "mfa"}, "", true},
		{"otp second factor", []string{"pwd", "otp"}, "", true},
		{"hardware key alone", []string{"hwk"}, "", false},
		{"otp alone", []string{"otp"}, "", false},
		{"biometric alone", []string{"face"}, "", false},
		{"two possession methods", []string{"hwk", "otp"}, "", false},
		{"hardware key and biometric", []string{"hwk", "face"}, "", true},
		{"password and hardware key", []string{"pwd", "hwk"}, "", true},
		{"sms", []string{"pwd", "sms"}, "", true},
		{"pin only is not mfa", []string{"pin"}, "", false},
		{"kba only is not mfa", []string{"kba"}, "", false},
		{"case-insensitive", []string{"PWD", "OTP"}, "", true},
		{"acr aal2", nil, "urn:example:aal2", true},
		{"acr loa3", nil, "loa3", true},
		{"acr names mfa", nil, "http://schemas.example/claims/mfa", true},
		{"acr REFEDS mfa", nil, "https://refeds.org/profile/mfa", true},
		{"acr class is case sensitive", nil, "urn:example:AAL2", false},
		{"acr similar name", []string{"pwd"}, "urn:example:nomfa", false},
		{"acr different assurance level", nil, "urn:example:aal20", false},
		{"acr assurance in hostname", nil, "https://mfa.example/password", false},
		{"acr assurance in parent path", nil, "https://idp.example/mfa/password", false},
		{"acr with query", nil, "https://idp.example/mfa?level=password", false},
		{"acr assurance in fragment", nil, "https://idp.example/password#mfa", false},
		{"acr relative URI", nil, "claims/mfa", false},
		{"acr level 0", nil, "0", false},
		{"nothing", nil, "", false},
	}
	for _, tc := range cases {
		if got := mfaFromAuthContext(tc.amr, tc.acr); got != tc.want {
			t.Errorf("%s: mfaFromAuthContext(%v, %q) = %v, want %v", tc.name, tc.amr, tc.acr, got, tc.want)
		}
	}
}
