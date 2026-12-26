// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/agenttransport"
	"github.com/ctlplne/probectl/internal/bgp"
	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
)

// RoutesConfig lets the router on this computer tell its routes (BMP, RFC 7854). The agent passes on what the router
// says, over its own connection to the control plane. It changes nothing on the router.
type RoutesConfig struct {
	// Listen is where the router connects to, such as 127.0.0.1:1790. BMP has no encryption and no password, so the
	// agent takes it from a router on this same computer only. Empty turns this off.
	Listen string `yaml:"listen,omitempty"`
}

// DefaultRoutesListen is the address that the guides use.
const DefaultRoutesListen = "127.0.0.1:1790"

// RoutesCapability tells the control plane that this agent takes a router's feed.
const RoutesCapability = "bgp"

// Validate refuses an address that is not on this computer.
func (c RoutesConfig) Validate() error {
	if c.Listen == "" {
		return nil
	}
	addr, err := netip.ParseAddrPort(c.Listen)
	if err != nil || addr.Port() == 0 {
		return fmt.Errorf("routes.listen must be an address and a port, such as %s", DefaultRoutesListen)
	}
	if !addr.Addr().IsLoopback() {
		return fmt.Errorf("routes.listen must be on this computer itself, such as %s: what a router says over BMP is not encrypted, so it must not cross a network", DefaultRoutesListen)
	}
	return nil
}

const (
	routesMostRouters = 4
	routesPieceBytes  = 64 << 10
	routesListenAgain = 30 * time.Second
	routesQueued      = 256 // messages that wait while the control plane is busy. Then the router waits
	routesEndPatience = 30 * time.Second
)

// routesRollOver is how long one stream lasts. The control plane closes connections that are older than half an hour,
// so the agent goes on in a new one before that. The router notices nothing.
var routesRollOver = 20 * time.Minute

type routeStream interface {
	Send(*agentv1.StreamRoutesRequest) error
	CloseSend() error
	RecvMsg(any) error
}

// StreamRoutes opens a stream for the feed of one router.
func (c *Client) StreamRoutes(ctx context.Context) (routeStream, error) {
	ctx, err := agenttransport.FreshnessMetadata(ctx)
	if err != nil {
		return nil, err
	}
	return c.svc.StreamRoutes(ctx)
}

// routeRelay passes on what the routers on this computer say.
type routeRelay struct {
	open func(context.Context) (stream routeStream, done func(), err error)
	log  *slog.Logger

	mu   sync.Mutex
	wait time.Duration // before the next try after a refusal; it grows
}

// refused returns how long to wait before a router may try again. The control plane may be starting, and every router
// that comes back tells its whole table.
func (r *routeRelay) refused(lasted time.Duration) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	if lasted > time.Minute {
		r.wait = 0
	}
	r.wait = min(max(2*r.wait, time.Second), 30*time.Second)
	return r.wait
}

// runRoutes listens for the router for as long as the agent runs.
func (a *Agent) runRoutes(ctx context.Context) {
	relay := &routeRelay{open: a.openRoutes, log: a.log.With("tenant_id", a.tenantID, "agent", a.agentID)}
	for ctx.Err() == nil {
		listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", a.cfg.Routes.Listen)
		if err == nil {
			err = relay.serve(ctx, listener)
		}
		if ctx.Err() == nil {
			a.log.Error("the router on this computer cannot be heard; trying again", "address", a.cfg.Routes.Listen, "error", err.Error())
		}
		if !sleep(ctx, routesListenAgain) {
			return
		}
	}
}

// openRoutes opens a stream over a connection of its own: a table of a million routes must not hold up the results of
// the tests.
func (a *Agent) openRoutes(ctx context.Context) (routeStream, func(), error) {
	client, err := Dial(a.cfg.ControlPlane.GRPCAddr, a.cfg.TLS.CertFile, a.cfg.TLS.KeyFile, a.cfg.TLS.CAFile, a.cfg.TLS.ServerName)
	if err != nil {
		return nil, nil, err
	}
	stream, err := client.StreamRoutes(ctx)
	if err != nil {
		_ = client.Close()
		return nil, nil, err
	}
	return stream, func() { _ = client.Close() }, nil
}

func (r *routeRelay) serve(ctx context.Context, listener net.Listener) error {
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	defer func() { _ = listener.Close() }()
	r.log.Info("waiting for the router on this computer to tell its routes", "address", listener.Addr().String())
	room := make(chan struct{}, routesMostRouters)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		select {
		case room <- struct{}{}:
			go func() {
				defer func() { <-room }()
				r.pass(ctx, conn)
			}()
		default:
			r.log.Warn("more routers connect than one agent takes", "most", routesMostRouters)
			_ = conn.Close()
		}
	}
}

// pass carries one connection of a router until either side ends it.
func (r *routeRelay) pass(ctx context.Context, conn net.Conn) {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	closed := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer closed()
	defer func() { _ = conn.Close() }()
	began := time.Now()
	r.log.Info("the router connected")
	err := r.carry(ctx, conn)
	switch {
	case ctx.Err() != nil:
	case errors.Is(err, io.EOF):
		r.log.Info("the router closed its connection")
	case errors.Is(err, bgp.ErrRouterFeed):
		r.log.Warn("what connected does not speak BMP", "error", err.Error())
	default:
		wait := r.refused(time.Since(began))
		r.log.Warn("the control plane does not take the routes; the router has to connect again", "error", err.Error(), "wait", wait.String())
		_ = sleep(ctx, wait) // the router tries again at once, and would keep both busy
	}
}

// carry reads the router's messages and sends them in one stream after the other.
func (r *routeRelay) carry(ctx context.Context, conn net.Conn) error {
	messages, ended := make(chan []byte, routesQueued), make(chan error, 1)
	go func() {
		defer close(messages)
		from := bufio.NewReaderSize(conn, routesPieceBytes)
		for {
			message, err := bgp.ReadBMPMessage(from)
			if err != nil {
				ended <- err
				return
			}
			select {
			case messages <- message:
			case <-ctx.Done():
				ended <- ctx.Err()
				return
			}
		}
	}()
	source := ""
	if addr, err := netip.ParseAddrPort(conn.RemoteAddr().String()); err == nil {
		source = addr.Addr().Unmap().String()
	}
	known, resume := introduction{}, ""
	for {
		next, err := r.stream(ctx, source, resume, &known, messages)
		if err != nil {
			return err
		}
		if next == "" { // the router's messages have ended
			return <-ended
		}
		resume = next
	}
}

// stream sends messages until it is time for the next stream. It returns the name under which that one goes on, or
// nothing when the messages have ended.
func (r *routeRelay) stream(ctx context.Context, source, resume string, known *introduction, messages <-chan []byte) (string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, done, err := r.open(ctx)
	if err != nil {
		return "", err
	}
	defer done()
	// The control plane may end the stream at any time, and a quiet router sends nothing that would show it. So
	// somebody waits for the answer from the beginning.
	type answer struct {
		resume string
		err    error
	}
	answered := make(chan answer, 1)
	go func() {
		response := &agentv1.StreamRoutesResponse{}
		err := stream.RecvMsg(response)
		answered <- answer{response.GetResume(), err}
	}()
	failed := func(err error) error { // Send says only that it is over, and the answer says why
		if errors.Is(err, io.EOF) {
			return cmp.Or((<-answered).err, errRoutesEnded)
		}
		return err
	}
	// end closes the stream in order and waits until the control plane has written what it got.
	end := func() (string, error) {
		if err := stream.CloseSend(); err != nil {
			return "", err
		}
		select {
		case a := <-answered:
			return a.resume, a.err
		case <-time.After(routesEndPatience):
			return "", errors.New("the control plane does not end the feed")
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	first := &agentv1.StreamRoutesRequest{Source: source, Resume: resume}
	if resume != "" {
		first.Bmp = known.repeat()
	}
	if err := stream.Send(first); err != nil {
		return "", failed(err)
	}
	over := time.NewTimer(routesRollOver)
	defer over.Stop()
	for {
		select {
		case a := <-answered:
			return "", cmp.Or(a.err, errRoutesEnded)
		case message, more := <-messages:
			if !more {
				if err := stream.Send(&agentv1.StreamRoutesRequest{Ended: true}); err != nil {
					return "", failed(err)
				}
				_, err := end()
				return "", err
			}
			piece := make([]byte, 0, max(len(message), 4096))
			for more {
				known.note(message)
				piece = append(piece, message...)
				if len(piece) >= routesPieceBytes {
					break
				}
				select {
				case message, more = <-messages:
					continue
				default:
				}
				break
			}
			for len(piece) > 0 {
				n := min(len(piece), routesPieceBytes)
				if err := stream.Send(&agentv1.StreamRoutesRequest{Bmp: piece[:n]}); err != nil {
					return "", failed(err)
				}
				piece = piece[n:]
			}
		case <-over.C:
			next, err := end()
			if err == nil && next == "" {
				err = errRoutesEnded
			}
			return next, err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
}

var errRoutesEnded = errors.New("the control plane ended the feed")

// introduction is what somebody has to hear who begins to listen in the middle: who the router is, and which of its
// neighbors are up.
type introduction struct {
	router    []byte
	neighbors []introduced // in the order in which they came up
}

type introduced struct {
	about   string
	message []byte
}

func (i *introduction) note(message []byte) {
	introduces, ends, about := bgp.Introduces(message)
	if introduces && about == "" {
		i.router = message
		return
	}
	if introduces || ends {
		i.neighbors = slices.DeleteFunc(i.neighbors, func(n introduced) bool { return n.about == about })
	}
	if introduces {
		i.neighbors = append(i.neighbors, introduced{about, message})
	}
}

func (i *introduction) repeat() []byte {
	out := slices.Clone(i.router)
	for _, n := range i.neighbors {
		out = append(out, n.message...)
	}
	return out
}
