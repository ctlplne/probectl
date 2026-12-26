// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agenttransport

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/ctlplne/probectl/internal/bgp"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/fairness"
	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// RouteFeeds takes what the routers of the tenants say about their routes.
type RouteFeeds interface {
	// OpenRoutes begins the feed of one router. The tenant and the agent come from the agent's certificate, and
	// source and resume from its first message.
	OpenRoutes(ctx context.Context, tenant, agent, source, resume string) (RouteFeed, error)
}

// RouteFeed is what one router says, from its first word to its last.
type RouteFeed interface {
	// Take reads whole BMP messages. After an error the router has to begin anew.
	Take(ctx context.Context, messages [][]byte) error
	// Settle writes what still waits, and notes that the router is there.
	Settle(ctx context.Context) error
	// End closes the feed. If it goes on in another stream, it does so under the name that End returns.
	End(ctx context.Context, goesOn bool) (string, error)
}

const (
	// A router says something several times a second at most, except when it tells its whole table. What it says is
	// written once it pauses, so that a table takes few transactions and a single route takes no time.
	routeSettleAfter = 200 * time.Millisecond
	routeAliveEvery  = time.Minute
	routeEndPatience = 10 * time.Second

	maxRouteStreamsPerAgent  = 4
	maxRouteStreamsPerTenant = 64
	maxRouteSourceBytes      = 64
	maxRouteResumeBytes      = 128
)

// WithRouteFeeds turns the feeds of routers on.
func (s *Server) WithRouteFeeds(feeds RouteFeeds) *Server {
	s.svc.routes = feeds
	return s
}

// routeStreams counts the open feeds, so that one agent or one tenant cannot take all of the server.
type routeStreams struct {
	mu       sync.Mutex
	byAgent  map[string]int
	byTenant map[string]int
}

func (r *routeStreams) admit(id crypto.SPIFFEID) (release func(), ok bool) {
	agent := id.TenantID + "/" + id.AgentID
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byAgent == nil {
		r.byAgent, r.byTenant = map[string]int{}, map[string]int{}
	}
	if r.byAgent[agent] >= maxRouteStreamsPerAgent || r.byTenant[id.TenantID] >= maxRouteStreamsPerTenant {
		return nil, false
	}
	r.byAgent[agent]++
	r.byTenant[id.TenantID]++
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.byAgent[agent]--; r.byAgent[agent] == 0 {
			delete(r.byAgent, agent)
		}
		if r.byTenant[id.TenantID]--; r.byTenant[id.TenantID] == 0 {
			delete(r.byTenant, id.TenantID)
		}
	}, true
}

// StreamRoutes takes the feed of one router. A stream that breaks off ends the feed: the router then tells everything
// once more to the next one. A stream that the agent ends while the router is there goes on in another, and the router
// notices nothing.
func (svc *service) StreamRoutes(stream grpc.ClientStreamingServer[agentv1.StreamRoutesRequest, agentv1.StreamRoutesResponse]) error {
	ctx := stream.Context()
	id, err := svc.authenticate(ctx)
	if err != nil {
		return status.Error(codes.Unauthenticated, err.Error())
	}
	if svc.freshness != nil {
		md, _ := metadata.FromIncomingContext(ctx)
		if err := svc.freshness.check(md, id.TenantID+"/"+id.AgentID); err != nil {
			svc.log.Warn("REFUSED route stream: freshness/replay check failed", "tenant", id.TenantID, "agent", id.AgentID, "error", err.Error())
			return status.Error(codes.Unauthenticated, "stream envelope rejected: "+err.Error())
		}
	}
	if svc.routes == nil {
		return status.Error(codes.FailedPrecondition, "this control plane takes no routes from routers")
	}
	release, ok := svc.routeStreams.admit(id)
	if !ok {
		return status.Error(codes.ResourceExhausted, "too many routers for one agent or one tenant")
	}
	defer release()
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	if len(first.GetSource()) > maxRouteSourceBytes || len(first.GetResume()) > maxRouteResumeBytes {
		return status.Error(codes.InvalidArgument, "the first message of a route stream is malformed")
	}
	feed, err := svc.routes.OpenRoutes(ctx, id.TenantID, id.AgentID, first.GetSource(), first.GetResume())
	if tenancy.IsProspectCollectionEnded(err) {
		return errRoutesOver
	}
	if err != nil {
		svc.log.Warn("a router's feed could not begin", "tenant", id.TenantID, "agent", id.AgentID, "error", err.Error())
		return status.Error(codes.Unavailable, "the feed could not begin")
	}
	resume, err := svc.takeRoutes(ctx, id, stream, first, feed)
	if err != nil {
		return err
	}
	return stream.SendAndClose(&agentv1.StreamRoutesResponse{Resume: resume})
}

type routePiece struct {
	req *agentv1.StreamRoutesRequest
	err error
}

// takeRoutes hands a stream to its feed until the agent ends it.
func (svc *service) takeRoutes(ctx context.Context, id crypto.SPIFFEID, stream grpc.ClientStreamingServer[agentv1.StreamRoutesRequest, agentv1.StreamRoutesResponse],
	first *agentv1.StreamRoutesRequest, feed RouteFeed) (resume string, err error) {
	goesOn, ended := false, false
	defer func() {
		// The stream may be gone, and the database still has to hear that the router is.
		endCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), routeEndPatience)
		defer cancel()
		name, endErr := feed.End(endCtx, goesOn)
		if endErr != nil {
			svc.log.Warn("the end of a router's feed was not written", "tenant", id.TenantID, "agent", id.AgentID, "error", endErr.Error())
			if err == nil {
				err = status.Error(codes.Unavailable, "the end of the feed was not written")
			}
		}
		resume = name
	}()
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	pieces := make(chan routePiece)
	go func() {
		for {
			req, err := stream.Recv()
			select {
			case pieces <- routePiece{req, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	var rest []byte
	take := func(piece []byte) error {
		// A router tells its whole table as fast as it is read, and every tenant shares the database. So it is read as fast as
		// its tenant may send, and the router waits.
		if svc.fairness != nil && len(piece) > 0 {
			if err := svc.fairness.AwaitN(ctx, id.TenantID, fairness.MeterRouteBytes, int64(len(piece))); err != nil {
				return status.FromContextError(err).Err()
			}
		}
		if current, err := svc.authenticate(ctx); err != nil || current != id {
			return status.Error(codes.Unauthenticated, "agent identity revoked, expired or changed during a route stream")
		}
		messages, left, err := bgp.SplitBMP(append(rest, piece...))
		if err != nil {
			return status.Error(codes.InvalidArgument, "what the router sends is no BMP")
		}
		if err := feed.Take(ctx, messages); err != nil {
			return svc.routesRefused(id, err)
		}
		rest = append([]byte(nil), left...)
		return nil
	}
	if err := take(first.GetBmp()); err != nil {
		return "", err
	}
	quiet := time.NewTimer(routeSettleAfter)
	defer quiet.Stop()
	for {
		select {
		case piece := <-pieces:
			if errors.Is(piece.err, io.EOF) {
				goesOn = !ended && len(rest) == 0
				return "", nil
			}
			if piece.err != nil {
				return "", piece.err
			}
			if err := take(piece.req.GetBmp()); err != nil {
				return "", err
			}
			ended = piece.req.GetEnded()
			quiet.Reset(routeSettleAfter)
		case <-quiet.C:
			if err := take(nil); err != nil {
				return "", err
			}
			if err := feed.Settle(ctx); err != nil {
				return "", svc.routesRefused(id, err)
			}
			quiet.Reset(routeAliveEvery)
		case <-svc.shutdown:
			return "", status.Error(codes.Unavailable, "the control plane stops")
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
}

var errRoutesOver = status.Error(codes.FailedPrecondition, "the time in which data may be collected for this tenant is over")

func (svc *service) routesRefused(id crypto.SPIFFEID, err error) error {
	if tenancy.IsProspectCollectionEnded(err) {
		return errRoutesOver
	}
	svc.log.Warn("a router's feed broke off", "tenant", id.TenantID, "agent", id.AgentID, "error", err.Error())
	if errors.Is(err, bgp.ErrRouterFeed) {
		return status.Error(codes.InvalidArgument, "what the router sends is no BMP")
	}
	return status.Error(codes.Unavailable, "the routes could not be written")
}
