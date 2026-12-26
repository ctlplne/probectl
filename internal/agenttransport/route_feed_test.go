// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agenttransport

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/ctlplne/probectl/internal/crypto"
	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
)

// routeTestFeeds counts what gets through to it.
type routeTestFeeds struct {
	opened chan string // the tenant and the agent
	taken  chan int    // messages
	ended  chan bool   // whether the feed goes on
}

func (f *routeTestFeeds) OpenRoutes(_ context.Context, tenant, agent, _, _ string) (RouteFeed, error) {
	f.opened <- tenant + "/" + agent
	return f, nil
}

func (f *routeTestFeeds) Take(_ context.Context, messages [][]byte) error {
	if len(messages) > 0 {
		f.taken <- len(messages)
	}
	return nil
}

func (f *routeTestFeeds) Settle(context.Context) error { return nil }

func (f *routeTestFeeds) End(_ context.Context, goesOn bool) (string, error) {
	f.ended <- goesOn
	return "", nil
}

type routeTestStream struct {
	grpc.ServerStream
	ctx    context.Context
	pieces chan *agentv1.StreamRoutesRequest
}

func (s *routeTestStream) Context() context.Context                           { return s.ctx }
func (s *routeTestStream) SendAndClose(_ *agentv1.StreamRoutesResponse) error { return nil }
func (s *routeTestStream) Recv() (*agentv1.StreamRoutesRequest, error) {
	select {
	case piece, more := <-s.pieces:
		if !more {
			return nil, io.EOF
		}
		return piece, nil
	case <-s.ctx.Done():
		return nil, status.FromContextError(s.ctx.Err()).Err()
	}
}

// What a router says goes into its tenant's own tables, so the same holds for it as for every other stream of an
// agent: a verified identity of this tenant, checked with each piece, and bounded.
func TestARoutersFeedNeedsAnAgentInGoodStanding(t *testing.T) {
	dir := t.TempDir()
	ca, err := crypto.GenerateCA("agents", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, key, err := ca.IssueServerCert("control", []string{"localhost"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(writeFile(t, dir, "srv.crt", cert), writeFile(t, dir, "srv.key", key), writeFile(t, dir, "ca.crt", ca.CertPEM()), nil, nil, nil, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	peerOf := func(tenant, agent string) context.Context {
		t.Helper()
		pem, _, err := ca.IssueClientCert(agent, crypto.AgentSPIFFEID(tenant, agent), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return peerContextForLeaf(leafFromPEM(t, pem))
	}
	fresh := func(ctx context.Context) context.Context {
		t.Helper()
		ctx, err := FreshnessMetadata(ctx)
		if err != nil {
			t.Fatal(err)
		}
		md, _ := metadata.FromOutgoingContext(ctx)
		return metadata.NewIncomingContext(ctx, md)
	}
	recording, err := os.ReadFile("../bgp/testdata/feed/frr-10.7.1.bmp")
	if err != nil {
		t.Fatal(err)
	}
	feeds := &routeTestFeeds{opened: make(chan string, 100), taken: make(chan int, 100), ended: make(chan bool, 100)}
	refused := func(ctx context.Context, code codes.Code, why string) {
		t.Helper()
		stream := &routeTestStream{ctx: ctx, pieces: make(chan *agentv1.StreamRoutesRequest, 1)}
		stream.pieces <- &agentv1.StreamRoutesRequest{Bmp: recording}
		if err := srv.svc.StreamRoutes(stream); status.Code(err) != code || !strings.Contains(err.Error(), why) {
			t.Errorf("refused with %v, want %s: %s", err, code, why)
		}
		if len(feeds.opened) != 0 {
			t.Errorf("a feed was opened for %s", <-feeds.opened)
		}
	}
	alex := peerOf("tenant-1", "alex")
	refused(fresh(alex), codes.FailedPrecondition, "takes no routes")
	srv.WithRouteFeeds(feeds)
	refused(fresh(t.Context()), codes.Unauthenticated, "")
	refused(alex, codes.Unauthenticated, "envelope")
	used := fresh(alex)
	open := func(ctx context.Context) (*routeTestStream, func() error) {
		t.Helper()
		ctx, cancel := context.WithCancel(ctx)
		t.Cleanup(cancel)
		stream := &routeTestStream{ctx: ctx, pieces: make(chan *agentv1.StreamRoutesRequest, 4)}
		answer := make(chan error, 1)
		go func() { answer <- srv.svc.StreamRoutes(stream) }()
		stream.pieces <- &agentv1.StreamRoutesRequest{Source: "127.0.0.1"}
		return stream, func() error {
			t.Helper()
			select {
			case err := <-answer:
				return err
			case <-time.After(30 * time.Second):
				t.Fatal("the stream does not end")
				return nil
			}
		}
	}
	got := func(c chan string, want string) {
		t.Helper()
		select {
		case v := <-c:
			if v != want {
				t.Fatalf("opened for %s, want %s", v, want)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("nothing was opened for %s", want)
		}
	}

	// Four routers beside one agent are enough, and a fifth does not take the place of another agent's.
	var streams []*routeTestStream
	var answers []func() error
	for i := range maxRouteStreamsPerAgent {
		ctx := used
		if i > 0 {
			ctx = fresh(alex)
		}
		stream, answer := open(ctx)
		got(feeds.opened, "tenant-1/alex")
		streams, answers = append(streams, stream), append(answers, answer)
	}
	refused(used, codes.Unauthenticated, "envelope") // the same one a second time
	refused(fresh(alex), codes.ResourceExhausted, "too many routers")
	other, otherAnswer := open(fresh(peerOf("tenant-2", "alex")))
	got(feeds.opened, "tenant-2/alex")

	// One that ends makes room, whether the router is gone or only the stream.
	streams[0].pieces <- &agentv1.StreamRoutesRequest{Bmp: recording[:100]}
	streams[0].pieces <- &agentv1.StreamRoutesRequest{Bmp: recording[100:]}
	close(streams[0].pieces)
	if err := answers[0](); err != nil || !<-feeds.ended {
		t.Fatalf("a stream that ended in order: %v", err)
	}
	streams[1].pieces <- &agentv1.StreamRoutesRequest{Ended: true}
	close(streams[1].pieces)
	if err := answers[1](); err != nil || <-feeds.ended {
		t.Fatalf("a stream whose router is gone: %v", err)
	}
	streams[2].pieces <- &agentv1.StreamRoutesRequest{Bmp: recording[:100]}
	close(streams[2].pieces)
	if err := answers[2](); err != nil || <-feeds.ended {
		t.Fatalf("a stream that ended in the middle of a message must not go on: %v", err)
	}
	again, againAnswer := open(fresh(alex))
	got(feeds.opened, "tenant-1/alex")
	again.pieces <- &agentv1.StreamRoutesRequest{Bmp: []byte("GET / HTTP/1.1\r\n\r\n")}
	if err := againAnswer(); status.Code(err) != codes.InvalidArgument || <-feeds.ended {
		t.Fatalf("something else than BMP: %v", err)
	}

	// An agent that is revoked loses its feed, even if its router says nothing.
	for len(feeds.taken) > 0 {
		<-feeds.taken
	}
	srv.RevocationList().Replace(nil, []string{crypto.AgentSPIFFEID("tenant-1", "alex")})
	streams[3].pieces <- &agentv1.StreamRoutesRequest{Bmp: recording}
	if err := answers[3](); status.Code(err) != codes.Unauthenticated || len(feeds.taken) != 0 || <-feeds.ended {
		t.Fatalf("a revoked agent's feed: %v, and %d pieces were taken", err, len(feeds.taken))
	}
	other.pieces <- &agentv1.StreamRoutesRequest{Bmp: recording}
	close(other.pieces)
	if err := otherAnswer(); err != nil || len(feeds.taken) != 1 || !<-feeds.ended {
		t.Fatalf("another tenant's agent of the same name: %v", err)
	}
}
