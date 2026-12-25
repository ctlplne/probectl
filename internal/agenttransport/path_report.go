// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agenttransport

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/pathstore"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testspec"
)

// Agent path vantages (blind test G1): an agent traces the route from its own
// network toward a test's target and reports it here. The peer certificate
// names the tenant and agent; the test must belong to that tenant and the
// trace must be toward that test's own host. The round is stored under the
// agent's vantage key, apart from the control plane's history, and dated by
// the server, never the agent.

const (
	maxPathReportBytes   = 256 << 10
	maxPathReportHops    = 64
	maxPathReportNodes   = 16
	maxReportedMTUDrops  = 8
	minPathReportSpacing = 30 * time.Second
)

// WithPathStore turns agent path reports on. nil (the default) keeps ReportPath
// refused with FailedPrecondition.
func (s *Server) WithPathStore(st pathstore.Store) *Server {
	s.svc.paths = st
	return s
}

// AgentPathRound is one stored agent-traced round, handed to the map and to
// the path change evaluation (FX-47b). The tenant and agent come from the
// agent's certificate; ReceivedAt is the control plane's receipt clock, which
// is the round's observed time in the path store. Path is what the agent
// traced, toward the name or address that it went to.
type AgentPathRound struct {
	TenantID, AgentID, TestID, RoundID string
	ReceivedAt                         time.Time
	Path                               path.Path
}

// WithPathRoundObserver hands each stored agent round to observe, which draws
// it on the topology map and evaluates it for confirmed DSCP, MTU, loop and
// route changes. nil (the default) keeps agent rounds stored and drawn only.
func (s *Server) WithPathRoundObserver(observe func(context.Context, AgentPathRound)) *Server {
	s.svc.pathRounds = observe
	return s
}

// pathReportPacer admits one stored round per agent and test every
// minPathReportSpacing, so a misbehaving agent cannot flood the path store.
type pathReportPacer struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (p *pathReportPacer) admit(key string, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.last == nil {
		p.last = map[string]time.Time{}
	}
	if prev, ok := p.last[key]; ok && now.Sub(prev) < minPathReportSpacing {
		return false
	}
	if len(p.last) > 100_000 {
		p.last = map[string]time.Time{}
	}
	p.last[key] = now
	return true
}

func validReportedPath(p *path.Path) bool {
	if p == nil || len(p.Hops) == 0 || len(p.Hops) > maxPathReportHops || len(p.Links) > maxPathReportHops*maxPathReportNodes {
		return false
	}
	for _, h := range p.Hops {
		if h.TTL <= 0 || h.TTL > 255 || len(h.Nodes) > maxPathReportNodes {
			return false
		}
		for _, n := range h.Nodes {
			if n.QuotedSource != "" && !isIPv4(n.QuotedSource) {
				return false
			}
		}
	}
	if p.ProbeDSCP != nil && *p.ProbeDSCP > 63 {
		return false
	}
	return validReportedMTU(p.MTU)
}

// validReportedMTU checks an agent's path-MTU result: an untrusted report
// names at most a few routers, by address, with MTUs an IPv4 link can have.
func validReportedMTU(m *path.MTUResult) bool {
	if m == nil {
		return true
	}
	if m.Bytes != 0 && (m.Bytes < 68 || m.Bytes > 65535) || len(m.Drops) > maxReportedMTUDrops ||
		m.LinkMTU != 0 && (m.LinkMTU < 68 || m.LinkMTU > 1500) {
		return false
	}
	for _, d := range m.Drops {
		if !isIPv4(d.IP) || d.MTU < 0 || d.MTU > 65535 {
			return false
		}
	}
	return true
}

func isIPv4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil && !strings.Contains(s, ":")
}

// ReportPath stores one agent-traced path round.
func (svc *service) ReportPath(ctx context.Context, req *agentv1.ReportPathRequest) (*agentv1.ReportPathResponse, error) {
	id, err := svc.authenticate(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, "regular agent identity is required")
	}
	if svc.paths == nil || svc.pool == nil {
		return nil, status.Error(codes.FailedPrecondition, "agent path reports are not configured")
	}
	if !isCanonicalInstantID(req.GetTestId()) {
		return nil, status.Error(codes.InvalidArgument, "invalid test id")
	}
	if len(req.GetPathJson()) == 0 || len(req.GetPathJson()) > maxPathReportBytes {
		return nil, status.Error(codes.ResourceExhausted, "path report exceeds its budget")
	}
	var traced path.Path
	if err := json.Unmarshal(req.GetPathJson(), &traced); err != nil || !validReportedPath(&traced) {
		return nil, status.Error(codes.InvalidArgument, "invalid path report")
	}
	var host, toward string
	err = tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(id.TenantID)), svc.pool, func(ctx context.Context, sc tenancy.Scope) error {
		test, err := (store.Tests{}).Get(ctx, sc, req.GetTestId())
		if err != nil {
			return err
		}
		if !test.Enabled {
			return errPathTestUnavailable
		}
		host = path.TargetHost(test.Target)
		toward = host
		if test.Type == testspec.AgentType {
			toward, err = agentTestPeerHost(ctx, sc, test, id.AgentID)
		}
		return err
	})
	switch {
	case err != nil && !errors.Is(err, context.Canceled):
		return nil, status.Error(codes.NotFound, "test is unavailable to this agent")
	case err != nil:
		return nil, status.FromContextError(err).Err()
	}
	if traced.Target != toward {
		return nil, status.Error(codes.InvalidArgument, "path report is not toward the test's target")
	}
	if !svc.pathPacer.admit(id.TenantID+"/"+id.AgentID+"/"+req.GetTestId(), time.Now()) {
		return nil, status.Error(codes.ResourceExhausted, "path report too soon after the last one")
	}
	vantage := path.AgentVantage(id.AgentID)
	seen := traced // the store's key is no name to show
	traced.Target = path.VantageKey(host, vantage)
	traced.Vantage = vantage
	// The round is dated by this receipt, never by the agent's clock. The
	// path store keeps an undated round's time in milliseconds, so the
	// evaluation can match it exactly.
	receivedAt := time.Now().UTC().Truncate(time.Millisecond)
	saveCtx := pathstore.WithReceivedAt(pathstore.WithDiscoveryTest(ctx, req.GetTestId()), receivedAt)
	saveCtx, roundID, err := pathstore.NewDiscoveryRound(saveCtx)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "path round identity unavailable")
	}
	if err := tenancy.FencedTenantWrite(saveCtx, svc.fence, id.TenantID,
		errors.New("agent transport: path report carries no tenant"),
		func(ctx context.Context) error { return svc.paths.Save(ctx, id.TenantID, &traced) }); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, status.FromContextError(err).Err()
		}
		svc.log.Warn("agent path report not stored", "tenant", id.TenantID, "agent", id.AgentID, "error", err.Error())
		return nil, status.Error(codes.Unavailable, "path store is unavailable")
	}
	if svc.pathRounds != nil {
		svc.pathRounds(ctx, AgentPathRound{TenantID: id.TenantID, AgentID: id.AgentID, TestID: req.GetTestId(),
			RoundID: roundID, ReceivedAt: receivedAt, Path: seen})
	}
	return &agentv1.ReportPathResponse{}, nil
}

var errPathTestUnavailable = errors.New("agent transport: test is disabled")

// agentTestPeerHost is where an agent test's reporting agent must have traced:
// the address its peer advertises now. Only the agents the test names report
// its paths; history stays keyed by the test's target agent, so it carries on
// when an address changes. The peer lookup runs in the tenant's scope, so an
// agent of another tenant never resolves.
func agentTestPeerHost(ctx context.Context, sc tenancy.Scope, test *store.Test, agentID string) (string, error) {
	at, err := testspec.ParseAgentTest(test.Target, test.Params)
	if err != nil {
		return "", errPathTestUnavailable
	}
	peer, _, ok := at.Role(agentID)
	if !ok {
		return "", errPathTestUnavailable
	}
	addrs, err := (store.Agents{}).AdvertisedAddresses(ctx, sc, []string{peer})
	if err != nil {
		return "", err
	}
	if addrs[peer] == "" {
		return "", errPathTestUnavailable
	}
	return path.TargetHost(addrs[peer]), nil
}
