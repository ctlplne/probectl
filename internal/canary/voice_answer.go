// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package canary

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

// A call between two agents of a tenant. The caller streams the packets of the
// voice test, and each of them carries a proof under the tenant's call key
// where a phone would carry sound, so they keep the size of a real call. The
// called agent sends the packets that prove themselves back as they are. It
// answers nothing else: whoever has no key cannot even tell that it listens,
// let alone have it send something somewhere.
const (
	callMACDomain = "probectl-agent-call-v1"
	callMACLen    = 16 // of an HMAC-SHA256; the smallest codec payload is 20 bytes
)

func callProof(key, header []byte) []byte {
	return crypto.Sign(key, a2aMACInput(callMACDomain, header))[:callMACLen]
}

func provesCall(key, packet []byte) bool {
	const end = rtpHeaderLen + callMACLen
	return len(packet) >= end &&
		crypto.ConstantTimeEqual(callProof(key, packet[:rtpHeaderLen]), packet[rtpHeaderLen:end])
}

// VoiceAnswerer answers the calls of a tenant's agents on one UDP port.
type VoiceAnswerer struct {
	conn net.PacketConn
	key  []byte
	done chan struct{}
}

// AnswerCalls opens a UDP port and answers the calls that prove the key, until
// Close. host is the address that the callers know this agent by: a machine
// with several answers from that one, which is where the callers listen for
// it. An address that is not its own, as behind NAT, leaves the choice to the
// machine. dscp marks what it sends, as the callers mark theirs.
func AnswerCalls(host string, port, dscp int, key []byte) (*VoiceAnswerer, error) {
	if len(key) == 0 {
		return nil, errors.New("voice: a called agent needs the tenant's call key")
	}
	if !ownAddress(host) {
		host = ""
	}
	listen := net.ListenConfig{Control: listenControl(dscp)}
	conn, err := listen.ListenPacket(context.Background(), "udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("voice: cannot answer calls on UDP port %d: %w", port, err)
	}
	a := &VoiceAnswerer{conn: conn, key: key, done: make(chan struct{})}
	go a.answer()
	return a, nil
}

// Addr is where it listens (host:port).
func (a *VoiceAnswerer) Addr() string { return a.conn.LocalAddr().String() }

// Close stops answering and gives the port back.
func (a *VoiceAnswerer) Close() {
	_ = a.conn.Close()
	<-a.done
}

func (a *VoiceAnswerer) answer() {
	defer close(a.done)
	packet := make([]byte, 2048)
	for {
		n, caller, err := a.conn.ReadFrom(packet)
		switch {
		case errors.Is(err, net.ErrClosed):
			return
		case err != nil:
			// The next packet may be fine; a socket that stays broken must not spin.
			sleepCtx(context.Background(), 100*time.Millisecond)
		case provesCall(a.key, packet[:n]):
			_, _ = a.conn.WriteTo(packet[:n], caller)
		}
	}
}

// ownAddress reports whether host is an address of this machine.
func ownAddress(host string) bool {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, address := range addresses {
		if prefix, err := netip.ParsePrefix(address.String()); err == nil && prefix.Addr().Unmap() == ip.Unmap() {
			return true
		}
	}
	return false
}
