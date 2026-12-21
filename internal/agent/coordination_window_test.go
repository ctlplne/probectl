// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"context"
	"testing"
	"time"
)

// FX-48 (F2): a2a.responder_ttl bounds only how long this agent's responder
// listens. A measurement it initiates keeps its own window, so a site whose
// responder lifetime is 1 ms still measures its peers in full.
func TestInitiatorWindowIgnoresTheResponderLifetime(t *testing.T) {
	co := &Coordinator{cfg: &Config{A2A: A2AConfig{ResponderTTL: Duration(time.Millisecond)}}}
	ctx, cancel := co.initiatorContext(context.Background())
	defer cancel()
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) < a2aEchoWindow {
		t.Fatalf("an initiator with a 1 ms responder lifetime has %v left, want at least its %v echo window", time.Until(deadline), a2aEchoWindow)
	}
}
