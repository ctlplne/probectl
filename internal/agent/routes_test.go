// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/agenttransport"
	"github.com/ctlplne/probectl/internal/bgp"
	"github.com/ctlplne/probectl/internal/crypto"
)

// heardRouters is a control plane that writes down what it hears.
type heardRouters struct {
	mu      sync.Mutex
	feeds   []*heardRouter
	refuses func(feed int) error // whether a feed breaks off at its first routes
}

type heardRouter struct {
	*heardRouters
	number                        int
	tenant, agent, source, resume string
	said                          [][]byte
	ended, goesOn                 bool
}

func (h *heardRouters) OpenRoutes(_ context.Context, tenant, agent, source, resume string) (agenttransport.RouteFeed, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	feed := &heardRouter{heardRouters: h, number: len(h.feeds), tenant: tenant, agent: agent, source: source, resume: resume}
	h.feeds = append(h.feeds, feed)
	return feed, nil
}

func (f *heardRouter) Take(_ context.Context, messages [][]byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, m := range messages {
		f.said = append(f.said, bytes.Clone(m))
	}
	if f.refuses != nil && len(messages) > 0 {
		return f.refuses(f.number)
	}
	return nil
}

func (f *heardRouter) Settle(context.Context) error { return nil }

func (f *heardRouter) End(_ context.Context, goesOn bool) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ended, f.goesOn = true, goesOn
	if goesOn {
		return fmt.Sprintf("feed-%d", f.number), nil
	}
	return "", nil
}

// until waits for something that the control plane hears.
func (h *heardRouters) until(t *testing.T, what string, is func(feeds []*heardRouter) bool) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		h.mu.Lock()
		ok := is(h.feeds)
		h.mu.Unlock()
		if ok {
			return
		}
	}
	t.Fatalf("the control plane does not see that %s", what)
}

// besideARouter starts a control plane and an agent, and returns the address that a router speaks to.
func besideARouter(t *testing.T, heard *heardRouters) (address string, stopControlPlane func()) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ca, err := crypto.GenerateCA("agents", time.Hour)
	must(err)
	dir := t.TempDir()
	write := func(name string, content []byte) string {
		path := filepath.Join(dir, name)
		must(os.WriteFile(path, content, 0o600))
		return path
	}
	serverCert, serverKey, err := ca.IssueServerCert("server", []string{"127.0.0.1"}, time.Hour)
	must(err)
	cert, key, err := ca.IssueClientCert("agent-1", crypto.AgentSPIFFEID("tenant-1", "agent-1"), time.Hour)
	must(err)
	trust := write("ca.crt", ca.CertPEM())
	server, err := agenttransport.New(write("tls.crt", serverCert), write("tls.key", serverKey), trust, nil, nil, nil, slog.New(slog.DiscardHandler))
	must(err)
	server.WithRouteFeeds(heard)
	doors, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	serverCtx, stopServer := context.WithCancel(t.Context())
	served := make(chan struct{})
	go func() { defer close(served); _ = server.ServeListener(serverCtx, doors) }()

	a := &Agent{cfg: &Config{ControlPlane: ControlPlaneConfig{GRPCAddr: doors.Addr().String()},
		TLS: TLSConfig{CertFile: write("agent.crt", cert), KeyFile: write("agent.key", key), CAFile: trust}}}
	ear, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	ctx, stop := context.WithCancel(t.Context())
	listened := make(chan struct{})
	go func() {
		defer close(listened)
		_ = (&routeRelay{open: a.openRoutes, log: slog.New(slog.DiscardHandler)}).serve(ctx, ear)
	}()
	t.Cleanup(func() { stop(); <-listened; stopServer(); <-served })
	return ear.Addr().String(), func() { stopServer(); <-served }
}

func recordedFeed(t *testing.T) []byte {
	t.Helper()
	recording, err := os.ReadFile("../bgp/testdata/feed/frr-10.7.1.bmp")
	if err != nil {
		t.Fatal(err)
	}
	return recording
}

func connectRouter(t *testing.T, address string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// The control plane ends every connection after half an hour, and a router that has to connect anew tells its whole
// table again. So the agent goes on in a new stream before that, and the router notices nothing.
func TestTheFeedOfARouterGoesOnThroughManyStreams(t *testing.T) {
	was := routesRollOver
	routesRollOver = 30 * time.Millisecond
	t.Cleanup(func() { routesRollOver = was })
	recording, heard := recordedFeed(t), &heardRouters{}
	address, _ := besideARouter(t, heard)
	router := connectRouter(t, address)
	for rest := recording; len(rest) > 0; { // the pieces end anywhere
		n := min(601, len(rest))
		if _, err := router.Write(rest[:n]); err != nil {
			t.Fatalf("the router's connection broke off with %d bytes to go: %v", len(rest), err)
		}
		rest = rest[n:]
		time.Sleep(20 * time.Millisecond)
	}
	if err := router.Close(); err != nil {
		t.Fatal(err)
	}
	heard.until(t, "the router is gone", func(feeds []*heardRouter) bool {
		return len(feeds) > 0 && feeds[len(feeds)-1].ended && !feeds[len(feeds)-1].goesOn
	})

	heard.mu.Lock()
	defer heard.mu.Unlock()
	if len(heard.feeds) < 4 {
		t.Fatalf("there were %d streams; the test needs more to say anything", len(heard.feeds))
	}
	var said []byte
	up := map[string]bool{} // the neighbors that are up when a stream begins
	for i, feed := range heard.feeds {
		if feed.tenant != "tenant-1" || feed.agent != "agent-1" || feed.source != "127.0.0.1" || !feed.ended || feed.goesOn != (i < len(heard.feeds)-1) {
			t.Fatalf("stream %d is %s %s %s, ended %t, goes on %t", i, feed.tenant, feed.agent, feed.source, feed.ended, feed.goesOn)
		}
		if want := fmt.Sprintf("feed-%d", i-1); i > 0 && feed.resume != want || i == 0 && feed.resume != "" {
			t.Errorf("stream %d goes on with %q, want %q", i, feed.resume, want)
		}
		introduction := 0
		if i > 0 {
			introduction = len(up)
			if introduces, _, about := bgp.Introduces(feed.said[0]); introduces && about == "" {
				introduction++
			}
		}
		reader := bgp.NewRouterFeed()
		for j, message := range feed.said {
			statements, err := reader.Read(t.Context(), message)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range statements {
				if s.Kind == bgp.RoutesUnreadable {
					t.Errorf("stream %d: nobody can read message %d without what came before", i, j)
				}
			}
			introduces, ends, about := bgp.Introduces(message)
			if j < introduction {
				if !introduces || about != "" && !up[about] {
					t.Errorf("stream %d begins with a message that introduces nobody who is there", i)
				}
				continue
			}
			said = append(said, message...)
			if introduces && about != "" {
				up[about] = true
			} else if ends {
				delete(up, about)
			}
		}
	}
	if !bytes.Equal(said, recording) {
		t.Errorf("the control plane heard %d bytes, and the router said %d", len(said), len(recording))
	}
}

// A feed that breaks off cannot go on: nobody knows what was lost. The router has to tell everything again, and it does
// so when it connects anew.
func TestARouterTellsEverythingAgainAfterItsFeedBrokeOff(t *testing.T) {
	recording := recordedFeed(t)
	heard := &heardRouters{refuses: func(feed int) error {
		if feed == 0 {
			return errors.New("the database is away")
		}
		return nil
	}}
	address, stopControlPlane := besideARouter(t, heard)
	speak := func() net.Conn {
		router := connectRouter(t, address)
		if _, err := router.Write(recording); err != nil {
			t.Fatal(err)
		}
		return router
	}
	closed := func(router net.Conn, why string) {
		t.Helper()
		if err := router.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := router.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("%s, and the router is not told to connect anew: %v", why, err)
		}
	}
	closed(speak(), "the control plane refused the routes")
	router := speak()
	heard.until(t, "the router told everything again", func(feeds []*heardRouter) bool {
		return len(feeds) == 2 && feeds[1].resume == "" && bytes.Equal(slices.Concat(feeds[1].said...), recording)
	})
	stopControlPlane() // the router is quiet, and has to hear of it all the same
	closed(router, "the control plane stopped")
	heard.until(t, "the feed ended", func(feeds []*heardRouter) bool { return feeds[1].ended && !feeds[1].goesOn })
}

func TestOnlyARouterIsHeard(t *testing.T) {
	heard := &heardRouters{}
	address, _ := besideARouter(t, heard)
	stranger := connectRouter(t, address)
	if _, err := io.WriteString(stranger, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if err := stranger.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if answer, err := io.ReadAll(stranger); len(answer) != 0 || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a browser got the answer %q (%v)", answer, err)
	}
	heard.until(t, "nothing was said", func(feeds []*heardRouter) bool {
		return !slices.ContainsFunc(feeds, func(f *heardRouter) bool { return len(f.said) > 0 || !f.ended })
	})
}

// BMP has neither encryption nor a password (docs/guardrails.md G7-4), so it must not cross a network.
func TestTheRouterIsHeardOnThisComputerOnly(t *testing.T) {
	for listen, want := range map[string]string{
		"": "", "127.0.0.1:1790": "", "[::1]:1790": "",
		"0.0.0.0:1790": "must be on this computer", ":1790": "must be an address and a port", "192.0.2.1:1790": "must be on this computer", "[::]:1790": "must be on this computer",
		"localhost:1790": "must be an address and a port", "127.0.0.1:0": "must be an address and a port", "127.0.0.1": "must be an address and a port",
	} {
		err := RoutesConfig{Listen: listen}.Validate()
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("listen %q: %v, want %q", listen, err, want)
		}
	}
}
