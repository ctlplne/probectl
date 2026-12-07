// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package enroll

import (
	"errors"
	"testing"
	"time"
)

func TestEffectiveTokenTTLCapsBootstrapWindow(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   time.Duration
		want time.Duration
		bad  bool
	}{
		{name: "zero default", in: 0, want: DefaultTokenTTL},
		{name: "negative default", in: -time.Second, want: DefaultTokenTTL},
		{name: "positive", in: time.Minute, want: time.Minute},
		{name: "maximum", in: MaxTokenTTL, want: MaxTokenTTL},
		{name: "over maximum", in: MaxTokenTTL + time.Second, bad: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := EffectiveTokenTTL(tc.in)
			if tc.bad {
				if !errors.Is(err, ErrTokenTTLTooLong) || got != 0 {
					t.Fatalf("EffectiveTokenTTL(%s) = (%s, %v), want refusal", tc.in, got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("EffectiveTokenTTL(%s) = (%s, %v), want (%s, nil)", tc.in, got, err, tc.want)
			}
		})
	}
}
