// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package crypto

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// A company's name server falls silent, and whoever should hear of it does not: the mail server has a name, too. So
// the way to a receiver of messages is remembered. The address is used again only while no name server answers, and
// only for connections with TLS, where the certificate still has to name the receiver. A dialer that guards against
// reserved addresses looks at the remembered one just as at any other.

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

const (
	lastKnownMost = 1024
	lastKnownFor  = 7 * 24 * time.Hour
)

// lookupPatience is how long a lookup may take before the remembered address gets its turn, in what is left of the time.
var lookupPatience = 4 * time.Second

type knownAddress struct {
	address string
	at      time.Time
}

// lastKnown is where receivers were reached last, by host and port.
type lastKnown struct {
	mu    sync.Mutex
	hosts map[string]knownAddress
}

var receivers lastKnown

func (l *lastKnown) get(address string, now time.Time) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if known, ok := l.hosts[address]; ok && now.Sub(known.at) < lastKnownFor {
		return known.address
	}
	return ""
}

func (l *lastKnown) put(address, reached string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hosts == nil || len(l.hosts) >= lastKnownMost {
		l.hosts = map[string]knownAddress{}
	}
	l.hosts[address] = knownAddress{reached, now}
}

func (l *lastKnown) dial(ctx context.Context, dial dialFunc, network, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return dial(ctx, network, address)
	}
	known := l.get(address, time.Now())
	try, cancel := ctx, context.CancelFunc(func() {})
	if known != "" {
		try, cancel = context.WithTimeout(ctx, lookupPatience)
	}
	conn, err := dial(try, network, address)
	outOfTime := try.Err() != nil && ctx.Err() == nil
	cancel()
	if err == nil {
		l.put(address, conn.RemoteAddr().String(), time.Now())
		return conn, nil
	}
	var lookup *net.DNSError
	unanswered := errors.As(err, &lookup) && !lookup.IsNotFound
	if known == "" || !unanswered && !outOfTime {
		return nil, err
	}
	return dial(ctx, network, known)
}

// DialReceiver connects to somebody who receives messages, and remembers where. The caller must speak TLS on the
// connection, and check the certificate against the name.
func DialReceiver(ctx context.Context, dialer *net.Dialer, network, address string) (net.Conn, error) {
	return receivers.dial(ctx, dialer.DialContext, network, address)
}

// RememberReceivers lets a client for HTTPS addresses find them while no name server answers.
func RememberReceivers(client *http.Client) *http.Client {
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		return client
	}
	dial := dialFunc(transport.DialContext)
	if dial == nil {
		dial = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return receivers.dial(ctx, dial, network, address)
	}
	return client
}
