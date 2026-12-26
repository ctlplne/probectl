// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"google.golang.org/grpc/credentials"

	"github.com/ctlplne/probectl/internal/crypto"
)

// eitherDoor connects an agent to its control plane by the certificate that everybody gets. When the agent
// does not trust that one any more, it asks for the one that the authority of its own identity has signed
// (crypto.AgentDoorName): somebody gave the server a certificate of another authority, and told no agent. One
// that trusts neither does not connect.
type eitherDoor struct {
	credentials.TransportCredentials // by the certificate that everybody gets
	own                              credentials.TransportCredentials
	useOwn                           *atomic.Bool
}

// doors remembers for each control plane which of the two certificates this agent knows it by. An agent makes a
// new client for every session, and one session ends with its first refused handshake: what it learned there has
// to be known to the next.
var doors sync.Map // address -> *atomic.Bool, true = by the agents' own certificate

func newEitherDoor(addr string, cfg *tls.Config, agentCA []byte) credentials.TransportCredentials {
	front := credentials.NewTLS(cfg)
	own, err := crypto.ThroughAgentDoor(cfg, agentCA)
	if err != nil {
		return front // an identity from outside, without the certificate of its authority
	}
	useOwn := &atomic.Bool{}
	if known, found := doors.LoadOrStore(addr, useOwn); found {
		useOwn, _ = known.(*atomic.Bool)
	}
	return eitherDoor{front, credentials.NewTLS(own), useOwn}
}

// ClientHandshake tries one door. The agent connects again in a moment, and then it is the other one's turn.
func (d eitherDoor) ClientHandshake(ctx context.Context, authority string, raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	own := d.useOwn.Load()
	door := d.TransportCredentials
	if own {
		door, authority = d.own, crypto.AgentDoorName // gRPC asks for the name that it is given here
	}
	conn, info, err := door.ClientHandshake(ctx, authority, raw)
	switch {
	case own && err != nil: // whatever ended it, the usual one gets its turn again
		d.useOwn.Store(false)
	case crypto.ServerNotTrusted(err):
		d.useOwn.Store(true)
		slog.Warn("the control plane shows a certificate that this agent does not trust: asking for the one of the agents' own authority", "error", err.Error())
	}
	return conn, info, err
}

func (d eitherDoor) Clone() credentials.TransportCredentials {
	return eitherDoor{d.TransportCredentials.Clone(), d.own.Clone(), d.useOwn}
}

// issuerBeside is the authority of an identity, which lies beside its certificate; nil if it does not.
func issuerBeside(certFile string) []byte {
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(certFile), IdentityCAFile))
	if err != nil {
		return nil
	}
	return raw
}

// rotateThroughEitherDoor asks for a new identity, and once more by the agents' own certificate if the one
// that everybody gets is not trusted. The first request never left the agent then.
func rotateThroughEitherDoor(ctx context.Context, hc *http.Client, endpoint string, cert, key, agentCA []byte) (*issuedIdentity, []byte, error) {
	id, newKey, err := requestRotation(ctx, hc, endpoint, cert, key)
	if !crypto.ServerNotTrusted(err) {
		return id, newKey, err
	}
	front, ok := hc.Transport.(*http.Transport)
	if !ok {
		return nil, nil, err
	}
	own, doorErr := crypto.ThroughAgentDoor(front.TLSClientConfig, agentCA)
	if doorErr != nil {
		return nil, nil, err
	}
	own.VerifyPeerCertificate = nil
	transport := front.Clone()
	transport.TLSClientConfig = own
	defer transport.CloseIdleConnections()
	other := *hc // it refuses to be sent elsewhere, as the first one does
	other.Transport = transport
	id, newKey, ownErr := requestRotation(ctx, &other, endpoint, cert, key)
	if ownErr != nil {
		return nil, nil, err // what everybody sees is what the operator has to look at
	}
	return id, newKey, nil
}
