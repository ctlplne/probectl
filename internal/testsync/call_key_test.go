// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package testsync

import (
	"bytes"
	"testing"

	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/testspec"
)

// Each tenant has a call key of its own, and only a bundle that calls an agent
// carries it.
func TestCallKeyBelongsToOneTenant(t *testing.T) {
	const a, b = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	priv, other := []byte("one deployment"), []byte("another deployment")
	key := callKey(priv, a)
	if len(key) != 32 || !bytes.Equal(key, callKey(priv, a)) {
		t.Fatalf("a tenant's key must be stable and 32 bytes long, got %d", len(key))
	}
	if bytes.Equal(key, callKey(priv, b)) || bytes.Equal(key, callKey(other, a)) {
		t.Fatal("two tenants, or two deployments, share a call key")
	}

	test := func(enabled bool, measure string) store.Test {
		return store.Test{Type: testspec.AgentType, Target: a, Enabled: enabled,
			Params: map[string]string{testspec.SourceAgentsParam: b, testspec.MeasureParam: measure}}
	}
	for _, tc := range []struct {
		name string
		test store.Test
		want bool
	}{
		{"pings", test(true, testspec.MeasurePing), false},
		{"a call", test(true, testspec.MeasureVoice), true},
		{"a call that is switched off", test(false, testspec.MeasureVoice), false},
		{"a voice test to an echo", store.Test{Type: "voice", Target: "far.example:5004", Enabled: true}, false},
	} {
		if got := callsAgents([]store.Test{tc.test}); got != tc.want {
			t.Errorf("%s: callsAgents = %v, want %v", tc.name, got, tc.want)
		}
	}
}
