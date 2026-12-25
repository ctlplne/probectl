// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/canary"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/pathstore"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testspec"
	"github.com/ctlplne/probectl/internal/topology"
)

var pathRoundIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// WithHopGeo attaches the operator-supplied hop location table (see
// internal/path/geo.go). nil is a no-op: hops simply stay unlocated and the
// UI's geography view says so honestly. Returns the server for chaining.
func (s *Server) WithHopGeo(table *path.GeoTable) *Server {
	if table != nil {
		s.hopGeo = table
	}
	return s
}

// handleGetPath returns the latest discovered path for a test — the path-viz data
// API. It 404s when no discovery has run for the test's target yet.
func (s *Server) handleGetPath(w http.ResponseWriter, r *http.Request) error {
	test, err := s.pathDiscoveryTest(r)
	if err != nil {
		return err
	}
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	key, err := s.pathVantageKey(r, test)
	if err != nil {
		return err
	}
	p, found, err := s.pathStore.Latest(r.Context(), tid, key)
	if err != nil {
		return apierror.Internal("path lookup failed").Wrap(err)
	}
	if !found {
		return apierror.NotFound("no path has been discovered for this test yet")
	}
	normalizePathCollections(p)
	stampPathVantage(p)
	s.hopGeo.Enrich(p)
	s.nameHops(r.Context(), auth.PrincipalFrom(r.Context()), tid, p)
	writeJSON(w, http.StatusOK, p)
	return nil
}

// handleGetPathHistory returns immutable discovery rounds for one test. The
// test lookup resolves the tenant-owned target first; the path store then
// constrains every metadata/hop/link query by tenant_id + target. round_id is
// an opaque selector for stable links, never an authorization boundary.
func (s *Server) handleGetPathHistory(w http.ResponseWriter, r *http.Request) error {
	test, err := s.pathDiscoveryTest(r)
	if err != nil {
		return err
	}
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	query, err := parsePathHistoryQuery(r)
	if err != nil {
		return err
	}
	key, err := s.pathVantageKey(r, test)
	if err != nil {
		return err
	}
	rounds, err := s.readPathHistory(r.Context(), auth.PrincipalFrom(r.Context()), tid, key, query)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rounds})
	return nil
}

func (s *Server) readPathHistory(ctx context.Context, p *auth.Principal, tenant, target string, query pathstore.HistoryQuery) ([]pathstore.Snapshot, error) {
	rounds, err := s.pathStore.History(ctx, tenant, target, query)
	if err != nil {
		return nil, apierror.Internal("path history lookup failed").Wrap(err)
	}
	served := make([]*path.Path, len(rounds))
	for i := range rounds {
		normalizePathCollections(&rounds[i].Path)
		stampPathVantage(&rounds[i].Path)
		s.hopGeo.Enrich(&rounds[i].Path)
		served[i] = &rounds[i].Path
	}
	s.nameHops(ctx, p, tenant, served...)
	return rounds, nil
}

func parsePathHistoryQuery(r *http.Request) (pathstore.HistoryQuery, error) {
	var out pathstore.HistoryQuery
	parseTime := func(name string) (time.Time, error) {
		raw := r.URL.Query().Get(name)
		if raw == "" {
			return time.Time{}, nil
		}
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return time.Time{}, apierror.Validation(name + " must be an RFC3339 timestamp")
		}
		return parsed.UTC(), nil
	}
	var err error
	if out.From, err = parseTime("from"); err != nil {
		return out, err
	}
	if out.To, err = parseTime("to"); err != nil {
		return out, err
	}
	if !out.From.IsZero() && !out.To.IsZero() && out.From.After(out.To) {
		return out, apierror.Validation("from must be at or before to")
	}
	out.Limit = 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > 100 {
			return out, apierror.Validation("limit must be between 1 and 100")
		}
		out.Limit = limit
	}
	ids := r.URL.Query()["round_id"]
	if len(ids) > 2 {
		return out, apierror.Validation("at most two round_id values are allowed")
	}
	for _, id := range ids {
		if !pathRoundIDRE.MatchString(id) {
			return out, apierror.Validation("round_id is malformed")
		}
		out.IDs = append(out.IDs, id)
	}
	return out, nil
}

// handleDiscoverPath runs a path discovery for a test, stores it, and returns it.
func (s *Server) handleDiscoverPath(w http.ResponseWriter, r *http.Request) error {
	// WEB-04: lift the global WriteTimeout for this long-running response.
	extendWriteDeadline(w, pathDiscoveryWriteBudget)
	test, err := s.pathDiscoveryTest(r)
	if err != nil {
		return err
	}
	if test.Type == testspec.AgentType {
		return apierror.BadRequest("an agent-to-agent test is traced by the agents it names, every path.interval " +
			"(5 minutes by default), not by the control plane")
	}
	target := pathHost(test.Target)
	tid, err := s.principalTenant(r)
	if err != nil {
		return err
	}

	// PLAT-05: path discovery runs from the control-plane host, so it must honor
	// the SAME deny-by-default SSRF guard as agent canaries — otherwise any
	// test.write user turns the control plane into an SSRF proxy that maps the
	// provider's internal/link-local network (e.g. 169.254.169.254, the DB host).
	// allow_private_targets on the test is admin-gated + audited at write time
	// (guardAllowPrivate), so GuardFromParams reflects an authorized override.
	// Resolve once and trace the CHECKED IP so DNS rebinding cannot slip a
	// private address past the check at trace time.
	guard := canary.GuardFromParams(test.Params)
	traceTarget, err := resolveGuardedPathTarget(r.Context(), target, guard)
	if err != nil {
		return err
	}
	// Serialize with context assignment, which holds FOR SHARE on this test
	// until commit. The FOR UPDATE read waits for an in-flight assignment (or
	// makes one wait), then captures the same database clock used by bindings.
	// A remote control-plane clock or delayed ClickHouse batch cannot give an
	// earlier trace a later context.
	var discoveryStartedAt time.Time
	var lockedTarget string
	var lockedRevision time.Time
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		if err := sc.Q.QueryRow(ctx, `SELECT target,updated_at FROM tests
			WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, tid, test.ID).Scan(&lockedTarget, &lockedRevision); err != nil {
			return err
		}
		return sc.Q.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&discoveryStartedAt)
	}); err != nil {
		return apierror.Internal("path discovery clock unavailable").Wrap(err)
	}
	if lockedTarget != test.Target || !lockedRevision.Equal(test.UpdatedAt) {
		return apierror.Conflict("test configuration changed during path discovery setup")
	}
	if discoveryStartedAt.IsZero() {
		return apierror.Internal("path discovery clock unavailable")
	}

	cfg := pathDiscoveryConfig(traceTarget, test.Params)
	dctx, cancel := context.WithTimeout(tenancy.WithTenant(r.Context(), tenancy.ID(tid)), 120*time.Second)
	defer cancel()
	p, err := s.discover(dctx, cfg)
	if err != nil {
		return pathDiscoveryError(target, err)
	}
	// The trace receives the checked IP. History keeps the configured host
	// as its target key, including when the test used a DNS name.
	p.Target = target
	normalizePathCollections(p)
	stampPathVantage(p)
	var discoveryCompletedAt time.Time
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		return sc.Q.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&discoveryCompletedAt)
	}); err != nil || discoveryCompletedAt.Before(discoveryStartedAt) || discoveryCompletedAt.IsZero() {
		return apierror.Unavailable("path discovery completion clock unavailable")
	}
	saveCtx := pathstore.WithDiscoveryCompletedAt(pathstore.WithDiscoveryStartedAt(r.Context(), discoveryStartedAt), discoveryCompletedAt)
	saveCtx = pathstore.WithDiscoveryTest(saveCtx, test.ID)
	saveCtx, roundID, err := pathstore.NewDiscoveryRound(saveCtx)
	if err != nil {
		return apierror.Internal("path round identity unavailable").Wrap(err)
	}
	if err := s.pathStore.Save(saveCtx, tid, p); err != nil {
		return apierror.Internal("path save failed").Wrap(err)
	}
	if vantage, ok := pathChangeVantage(p); ok {
		s.observePathChange(r, test, roundID, vantage, discoveryStartedAt, discoveryCompletedAt)
	}
	s.mapPath(tid, *p, "control", "Control plane", time.Now())
	writeJSON(w, http.StatusOK, p)
	return nil
}

// mapPath folds a stored trace into the tenant's dependency graph (S43): the path plane feeds topology at
// save time, with no second discovery pass. It is the same for a trace of the control plane and of an agent.
func (s *Server) mapPath(tenant string, p path.Path, agent, name string, at time.Time) {
	if s.topo == nil {
		return
	}
	graph, err := s.topo.ForTenant(tenant)
	if err != nil {
		s.log.Warn("a traced path is not on the map: its tenant scope is invalid", "tenant_id", tenant)
		return
	}
	in := topology.FromPath(p, agent)
	in.AgentName = name
	graph.ObservePath(in, at)
}

// normalizePathCollections keeps the required OpenAPI array contract even for
// a zero-link discovery or a legacy snapshot whose JSON/SQL round trip decoded
// an empty collection as nil. Empty telemetry is still empty; it is never
// synthesized into evidence.
func normalizePathCollections(p *path.Path) {
	p.InferredMPLS = path.InferMPLS(p)
	if p.Hops == nil {
		p.Hops = []path.Hop{}
	}
	if p.Links == nil {
		p.Links = []path.Link{}
	}
	for i := range p.Hops {
		if p.Hops[i].Nodes == nil {
			p.Hops[i].Nodes = []path.HopNode{}
		}
	}
}

// stampPathVantage states where a path was traced from. Every stored path was
// traced by this handler's discovery, in the control-plane process: it is the
// only path writer there has ever been, so a stored round needs no vantage
// column to be labeled truthfully. When agents trace paths (D7, PD-2/D-45),
// the vantage must be stored per round and this stamp must go.
// stampPathVantage names where a stored round was traced from: the control
// plane, or the agent whose vantage key it was saved under. The served target
// is always the bare host.
func stampPathVantage(p *path.Path) {
	p.Target, p.Vantage = path.SplitVantageKey(p.Target)
}

// pathVantageKey resolves the optional ?vantage= selector: empty or
// control_plane for the control plane's own traces, or agent:<id> for one of
// the tenant's agents. An agent outside the caller's tenant is not found. An
// agent test has no control-plane traces, so its empty selector means its
// first probing agent.
func (s *Server) pathVantageKey(r *http.Request, test *store.Test) (string, error) {
	host := pathHost(test.Target)
	raw := strings.TrimSpace(r.URL.Query().Get("vantage"))
	if raw == "" && test.Type == testspec.AgentType {
		if at, err := testspec.ParseAgentTest(test.Target, test.Params); err == nil {
			raw = path.AgentVantage(at.Participants()[0])
		}
	}
	if raw == "" || raw == path.VantageControlPlane {
		return host, nil
	}
	agentID, ok := path.AgentOfVantage(raw)
	if !ok || !uuidRe.MatchString(agentID) {
		return "", apierror.Validation("vantage must be control_plane or agent:<agent id>")
	}
	if s.pool != nil {
		if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
			_, err := (store.Agents{}).Get(ctx, sc, agentID)
			return err
		}); err != nil {
			return "", apierror.NotFound("agent not found")
		}
	}
	return path.VantageKey(host, raw), nil
}

// testTarget resolves the path target (the host) of the test named in the route.
func (s *Server) testTarget(r *http.Request) (string, error) {
	test, err := s.pathDiscoveryTest(r)
	if err != nil {
		return "", err
	}
	return pathHost(test.Target), nil
}

func (s *Server) pathDiscoveryTest(r *http.Request) (*store.Test, error) {
	var test *store.Test
	err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		test, err = (store.Tests{}).Get(ctx, sc, r.PathValue("id"))
		return err
	})
	return test, err
}

// resolveGuardedPathTarget applies the SSRF guard to a path-discovery target and
// returns the concrete IPv4 literal to trace (PLAT-05). A literal target is
// checked directly; a hostname is resolved ONCE here and the checked address is
// returned, so the tracer never re-resolves and DNS rebinding cannot substitute
// a private address after the check. Denied targets are refused (403).
func resolveGuardedPathTarget(ctx context.Context, host string, guard *canary.TargetGuard) (string, error) {
	if err := guard.CheckHost(host); err != nil {
		return "", apierror.Forbidden(err.Error()).WithCode("private_target_denied")
	}
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return a.String(), nil // literal target, already checked by CheckHost
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(addrs) == 0 {
		return "", apierror.Validation(fmt.Sprintf("path: cannot resolve target %q", host))
	}
	for _, a := range addrs {
		if err := guard.CheckIP(a); err != nil {
			return "", apierror.Forbidden(err.Error()).WithCode("private_target_denied")
		}
	}
	return addrs[0].Unmap().String(), nil
}

// pathDiscoveryError maps a discovery failure to the error the caller should
// see.
//
// DPR-157: a target that does not resolve is a fact about the test, not a fault
// in the control plane, and it was reported as a 500. It is also the FIRST thing
// an operator hits, because discovery starts by resolving — so "the product is
// broken" was the default reading of "my target is wrong". The host is named so
// the message is actionable; the resolver's own text is not repeated, because it
// carries the deployment's nameserver address.
func pathDiscoveryError(target string, err error) error {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return apierror.Validation(fmt.Sprintf(
			"the test's target %q does not resolve from the control plane, so there is no path to discover", target,
		)).Wrap(err)
	}
	return apierror.Internal("path discovery failed").Wrap(err)
}

// pathHost reduces a test target to the host path discovery should trace to.
//
// DPR-154: this used to call net.SplitHostPort alone, which is only a
// host:port parser. Handed the target of an ordinary HTTP test it split
// "https://example.com/checkout" at the FIRST colon and returned "https" —
// SplitHostPort does not check that the port is numeric — so the control plane
// asked its resolver for a host called "https" and path discovery failed with
// "no such host" for every URL-shaped target. A target with a port in the URL
// ("http://10.0.0.1:8080/x") failed the split entirely and was resolved whole,
// which fails the same way. HTTP and browser tests are the common case, so J4
// (debug a lossy path) could not be completed for most of the fleet.
//
// A URL is recognized as a URL first; only then does host:port apply.
func pathHost(target string) string {
	return path.TargetHost(target)
}

// pathDiscoveryConfig is the trace an API path discovery runs. It prefers a
// raw ICMP socket (DPR-286): with CAP_NET_RAW that receives the Time Exceeded
// replies a per-hop trace needs, and without it the tracer falls back to the
// unprivileged datagram socket, which sees only the destination. Leaving
// Privileged unset made every discovery destination-only even where the
// operator had granted CAP_NET_RAW as the docs describe.
//
// Three probes per hop on each of three flows give every responder enough
// samples for response loss and forwarding loss to mean something; with one,
// an answering hop could only ever show 0%.
//
// The test's path_dscp marks the probes, and one path-MTU probe follows the
// traces where a raw socket allows it.
func pathDiscoveryConfig(target string, params map[string]string) path.Config {
	dscp, _ := testspec.PathDSCP(params)
	return path.Config{Target: target, Mode: "icmp", MaxHops: 30, TraceCount: 3, ProbesPerHop: 3,
		PerHopTimeout: 2 * time.Second, Privileged: true, DSCP: dscp, ProbeMTU: true}
}
