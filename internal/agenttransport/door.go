// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agenttransport

import (
	"crypto/tls"
	"errors"
	"sync/atomic"
)

// agentDoor is where the listener gets its certificate for agents that no longer trust the one that
// everybody gets (crypto.AgentDoorName). The listener is made before that is known.
type agentDoor struct {
	source atomic.Pointer[func() (*tls.Certificate, error)]
}

func (d *agentDoor) certificate() (*tls.Certificate, error) {
	if source := d.source.Load(); source != nil {
		return (*source)()
	}
	return nil, errors.New("agent transport: no certificate for agents")
}

// WithAgentDoor names who issues the listener's certificate for agents. Without it an agent that does not
// trust the certificate that everybody gets cannot connect.
func (s *Server) WithAgentDoor(source func() (*tls.Certificate, error)) *Server {
	if source != nil {
		s.door.source.Store(&source)
	}
	return s
}
